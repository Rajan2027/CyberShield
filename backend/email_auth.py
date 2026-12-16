"""Read SPF, DKIM and DMARC outcomes that the receiving mail server wrote into a message's headers.

This is offline analysis of headers only. No DNS lookups are made, and nothing here re-verifies a signature.
Authentication-Results is trustworthy only when it was added by your own mail provider (the topmost one);
anything below it, and any message that never passed through a server you trust, may have been forged.
"""
from __future__ import annotations

import re
from email import message_from_bytes, policy
from email.utils import getaddresses

_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_PROP = re.compile(r"\b((?:header|smtp)\.[a-z]+)\s*=\s*([^\s;]+)", re.I)
_BAD = {"fail", "softfail", "permerror", "temperror", "none", "neutral", "policy"}
_GOOD = {"pass"}


def _domain(addr: str | None) -> str:
    if not addr or "@" not in addr:
        return (addr or "").strip().strip("<>").lower()
    return addr.rsplit("@", 1)[1].strip().strip(">").lower()


def _aligned(a: str, b: str) -> bool:
    """Relaxed alignment, approximated: one name equals or is a subdomain of the other (no public-suffix list)."""
    a, b = a.lower().rstrip("."), b.lower().rstrip(".")
    return bool(a and b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def analyze(raw: bytes) -> dict:
    msg = message_from_bytes(raw, policy=policy.default)
    findings: list[dict] = []

    def add(fid: str, severity: str, title: str, detail: str) -> None:
        findings.append({"id": fid, "severity": severity, "title": title, "detail": detail})

    from_addrs = getaddresses([str(msg.get("From", ""))])
    from_domain = _domain(from_addrs[0][1]) if from_addrs else ""
    return_path = _domain(str(msg.get("Return-Path", "")).strip("<> "))
    reply_to = getaddresses([str(msg.get("Reply-To", ""))])
    reply_domain = _domain(reply_to[0][1]) if reply_to else ""

    results: dict[str, str] = {}
    props: dict[str, str] = {}
    headers = msg.get_all("Authentication-Results") or []
    top = str(headers[0]) if headers else ""
    for m in _RESULT.finditer(top):
        results.setdefault(m.group(1).lower(), m.group(2).lower())
    for m in _PROP.finditer(top):
        props.setdefault(m.group(1).lower(), m.group(2).strip("<>").lower())
    rspf = str(msg.get("Received-SPF", "")).strip().split(" ", 1)[0].lower()
    if rspf and "spf" not in results:
        results["spf"] = rspf

    if not headers and not rspf:
        add("no-auth-results", "INFO", "No authentication results in the headers",
            "No Authentication-Results or Received-SPF header was found, so SPF, DKIM and DMARC outcomes cannot be read from this copy. "
            "Copy the original message source (with all headers) from your mail client.")
    for name in ("spf", "dkim", "dmarc"):
        value = results.get(name)
        if value is None:
            if headers:
                add(f"{name}-missing", "LOW", f"No {name.upper()} result recorded", f"The receiving server did not report a {name.upper()} outcome.")
        elif value in _GOOD:
            continue
        elif value in _BAD:
            sev = "HIGH" if value == "fail" else "MEDIUM"
            add(f"{name}-{value}", sev, f"{name.upper()} result: {value}",
                f"The receiving server recorded {name.upper()}={value}. The message may not come from who it claims.")
    if headers and len(headers) > 1:
        add("multiple-auth-results", "INFO", "Several Authentication-Results headers",
            "Only the topmost one (added last, by the server closest to you) was read. Lower ones could have been added by the sender.")

    dkim_sigs = []
    for sig in msg.get_all("DKIM-Signature") or []:
        text = str(sig)
        tags = dict(re.findall(r"\b([a-z]{1,2})=([^;]+)", text.replace("\n", " ").replace("\r", "")))
        dkim_sigs.append({"domain": tags.get("d", "").strip(), "selector": tags.get("s", "").strip(), "algorithm": tags.get("a", "").strip()})
        if tags.get("a", "").strip().lower() == "rsa-sha1":
            add("dkim-sha1", "MEDIUM", "DKIM signature uses SHA-1", "rsa-sha1 is deprecated; the sender should move to rsa-sha256 or ed25519.")
    if dkim_sigs and from_domain and not any(_aligned(s["domain"], from_domain) for s in dkim_sigs):
        add("dkim-misaligned", "MEDIUM", "DKIM domain does not match the From domain",
            f"Signed by {', '.join(sorted({s['domain'] for s in dkim_sigs}))} but the visible sender is {from_domain}. "
            "A valid signature from an unrelated domain does not vouch for the sender you see.")
    spf_domain = props.get("smtp.mailfrom", "")
    spf_domain = _domain(spf_domain) if spf_domain else return_path
    if spf_domain and from_domain and not _aligned(spf_domain, from_domain):
        add("spf-misaligned", "MEDIUM", "Envelope sender domain does not match the From domain",
            f"The mail was sent for {spf_domain} but shows {from_domain} as the sender. DMARC would not count an SPF pass here.")
    if reply_domain and from_domain and not _aligned(reply_domain, from_domain):
        add("reply-to-differs", "MEDIUM", "Reply-To goes to a different domain",
            f"Replies would go to {reply_domain}, not {from_domain}. This is a common phishing pattern.")

    verdict = "unknown"
    if results:
        verdict = "authenticated" if all(results.get(k) == "pass" for k in ("spf", "dkim", "dmarc") if k in results) and not any(f["severity"] in {"HIGH", "MEDIUM"} for f in findings) else "concerns"
    return {"verdict": verdict, "from_domain": from_domain, "results": results, "dkim_signatures": dkim_sigs,
            "findings": findings,
            "note": "Read from message headers only. No DNS lookups or signature re-verification were done, and headers can be forged unless your own mail server added them."}
