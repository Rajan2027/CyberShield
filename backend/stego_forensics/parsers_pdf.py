"""PDF indicators read from raw bytes. Nothing is parsed into objects, rendered, decompressed or run."""
from __future__ import annotations

import re

from backend.stego_forensics.common import Analysis, clean

KEYWORDS = re.compile(
    rb"/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFiles?|Filespec|URI|SubmitForm|RichMedia|XFA|ObjStm|Encrypt|AcroForm)(?![A-Za-z0-9])")
HEX_NAME = re.compile(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*")
INFO = re.compile(rb"/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate)\s*\(((?:\\.|[^\\)]){0,300})\)")

# What each indicator means in plain words, and how seriously to take it.
INDICATORS = {
    "JavaScript": ("medium", "Script code is declared. Readers can run it when the file is opened."),
    "JS": ("medium", "Script code is declared. Readers can run it when the file is opened."),
    "Launch": ("high", "A launch action can ask the reader to start a program."),
    "EmbeddedFile": ("medium", "A file is attached inside the PDF."),
    "EmbeddedFiles": ("medium", "A list of attached files is present."),
    "SubmitForm": ("low", "A form can send data to an address."),
    "RichMedia": ("low", "Embedded media such as Flash or video is declared."),
    "XFA": ("low", "A dynamic XML form is present."),
    "OpenAction": ("low", "Something is set to happen when the file is opened."),
    "AA": ("low", "Additional actions are set for page or form events."),
}


def analyze_pdf(data: bytes, a: Analysis) -> None:
    size = len(data)
    head = data.find(b"%PDF-", 0, 1024)
    if head > 0:
        a.add("pdf.leading_data", "Bytes come before the PDF header", "structural_anomaly", "medium", "high", "pdf header check",
              f"The PDF header starts at offset {head}, not 0.", "Some tools wrap PDFs. Polyglot files do this on purpose.",
              "Check the bytes in the Hex viewer.", offset=0, length=head)
        a.region(0, head, "gap", "Bytes before the header")
    header_end = data.find(b"\n", max(head, 0), max(head, 0) + 32)
    a.meta("pdf_version", clean(data[max(head, 0):max(head, 0) + 8].rstrip(b"\r\n "), 12))
    a.region(max(head, 0), (header_end if header_end > 0 else 8) - max(head, 0), "header", "PDF header")
    a.meta("eof_markers", len(re.findall(rb"%%EOF", data)))
    a.meta("objects", len(re.findall(rb"\d+\s+\d+\s+obj\b", data)))
    a.meta("streams", data.count(b"endstream"))
    a.meta("pages", len(re.findall(rb"/Type\s*/Page(?![A-Za-z])", data)))
    counts: dict[str, int] = {}
    first_at: dict[str, int] = {}
    for m in KEYWORDS.finditer(data):
        a.deadline.check()
        key = m.group(1).decode("ascii")
        counts[key] = counts.get(key, 0) + 1
        first_at.setdefault(key, m.start())
    for key, value in counts.items():
        a.meta(f"keyword:/{key}", value)
    for key, (severity, meaning) in INDICATORS.items():
        if key in counts:
            a.add(f"pdf.{key.lower()}", f"PDF contains /{key}", "structural_anomaly", severity, "high", "pdf keyword scan",
                  f"/{key} appears {counts[key]} time(s). {meaning}",
                  "This is an indicator, not proof of anything harmful. Many ordinary documents use it. "
                  "Keywords inside compressed object streams are not visible to this scan.",
                  "Do not open the file in a reader you do not trust until you have checked it.", offset=first_at[key],
                  count=counts[key])
    if "ObjStm" in counts:
        a.warn("The PDF stores objects inside compressed object streams, which this version does not open. "
               "Indicators inside them were not checked.")
    if "Encrypt" in counts:
        a.warn("The PDF is encrypted, so its content could not be inspected.")
    hexed = HEX_NAME.findall(data)
    if hexed:
        a.add("pdf.hex_names", "PDF names use hex escapes", "structural_anomaly", "low", "medium", "pdf keyword scan",
              f"{len(hexed)} name(s) such as {clean(hexed[0], 40)} are written with # escapes.",
              "Some producers do this for unusual characters. Hiding a keyword such as /JavaScript this way is also a known trick.",
              "Decode the names in the Hex viewer.", count=len(hexed))
    info: dict[str, str] = {}
    for m in INFO.finditer(data[:max(size, 1)]):
        info.setdefault(m.group(1).decode("ascii"), clean(m.group(2), 120))
    for field_name, text in info.items():
        a.meta(f"info:{field_name}", text)
    # Data after the last end-of-file marker.
    last = data.rfind(b"%%EOF")
    if last >= 0:
        after = last + 5
        for eol in (b"\r\n", b"\n", b"\r"):  # one line ending after %%EOF belongs to the PDF itself
            if data.startswith(eol, after):
                after += len(eol)
                break
        tail = data[after:]
        stripped = tail.strip(b"\r\n \t\x00")
        a.region(after, len(tail), "trailing" if stripped else "padding", "After the last %%EOF")
        if stripped:
            a.trailing("pdf", after, tail, expected="the last %%EOF marker", method="pdf end marker scan")
        if a.metadata.get("eof_markers", 0) > 1:
            a.add("pdf.incremental_updates", "The file has more than one %%EOF marker", "structural_anomaly", "info", "high",
                  "pdf end marker scan", f"{a.metadata['eof_markers']} end markers were found.",
                  "Incremental saves and linearized files do this. Old versions of pages can stay in the file.",
                  "Ask the sender for a flattened copy if old content matters.")
    else:
        a.add("pdf.no_eof", "The PDF has no %%EOF marker", "structural_anomaly", "low", "medium", "pdf end marker scan",
              "The end-of-file marker is missing.", "A truncated download looks the same.",
              "Compare with the original copy if one exists.")
