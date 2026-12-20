# Steganography Analyzer

Phase 1 of the Steganography Analyzer: forensic inspection of uploaded files for data that is appended, embedded or out of place.
It is separate from the Steganography Studio, which hides and reveals messages. The Analyzer only inspects.

## What is built, and what is not

| Built (phase 1) | Not built yet |
| --- | --- |
| Upload of PNG, JPEG, BMP, TIFF, WAV, MP3, FLAC, MP4, AVI and PDF, detected by content | Pixel analysis: least-significant-bit, bit planes, chi-square, RS, sample pairs |
| Structure readers for all ten formats, with the position of every part | Audio sample analysis and spectrograms |
| Data after the end of a format, gaps, padding that holds data, private and oversized blocks | PDF object parsing and stream inspection (phase 4) |
| Validated signature carving: ZIP, PNG, JPEG, GIF, PDF, PE, ELF, RAR, 7z, gzip, bzip2, SQLite | Video frame analysis (needs ffmpeg, phase 5) |
| Metadata reading, with every value cleaned before display | Extraction of embedded content (phase 6) |
| Entropy profile, shown for context only | File comparison, PDF and CSV reports (phase 6) |
| Risk class with its arithmetic shown | |
| Cases with notes, hex viewer, search, audit log, retention, quotas | |
| Encrypted storage, analysis in a separate process | |

## How to read a result

**Nothing found is not the same as clean.** Phase 1 does not test pixel or sample values, so data written into them is not looked for.
Every result page says so, and the risk explanation never uses the word clean.

| Category | Meaning |
| --- | --- |
| Embedded content found | A structurally valid object (for example a ZIP header that passes its own checks) sits at a stated offset. It does not show how or why it is there. |
| Structure anomaly | The file's layout is unusual: extra bytes, padding that holds data, a bad checksum. Damage and ordinary software cause the same signs. |
| Statistical indicator, possible hidden data | Reserved for the pixel and sample methods of later phases. Phase 1 reports none. |
| Inconclusive | The file type is not analyzed, or the file could not be read completely. |

Severity is info, low, medium, high or critical. Confidence is low, medium or high. Every finding carries its method, evidence, a plain explanation,
**what it does not show**, and a suggested next step.

**Risk score.** Each finding adds points: low 1, medium 3, high 6, critical 10, multiplied by 0.5, 0.75 or 1 for low, medium and high confidence.
The class is critical from 12, high from 6, medium from 3, low from 1, otherwise informational. A file that could not be read completely is inconclusive.
The page lists which findings added how many points.

**Entropy** is never a finding. Compressed formats are high-entropy by design, and encrypted data looks the same as compressed data.
It is used to describe a region that something else already flagged.

## What each check looks at

| Format | Checked |
| --- | --- |
| PNG | Every chunk and its checksum, header, text chunks (including compressed ones, bounded), unknown and private chunks, data after IEND |
| JPEG | Every segment, EXIF and its tags (GPS is noted as privacy), comments, large application segments, data after the end marker |
| BMP | Header fields, reserved bytes, bytes between header and pixels, data after the pixels, size mismatch |
| TIFF | Tag tables, strip and tile references, EXIF, data after the last referenced byte |
| WAV, AVI | RIFF chunks, padding chunks that hold data, size mismatch, data after the container, extra AVI segments |
| MP3 | ID3 frames and padding, cover art, every MPEG frame, bytes between frames, ID3v1 and APE tags, data after the audio |
| FLAC | Metadata blocks, padding that holds data, pictures. Audio frames are not parsed, so data added after the last frame cannot be told apart |
| MP4 | Every box, free and skip boxes that hold data, uuid boxes, boxes with invalid sizes, data after the last box |
| PDF | Keyword indicators in the raw bytes, hex-escaped names, header offset, data after the last end-of-file marker. Compressed object streams are not opened |

## Security model

1. **Nothing uploaded is run, rendered or opened.** Parsers read bytes and measure them. Embedded objects are listed and hashed, never extracted.
2. **Files are encrypted at rest** with AES-256-GCM under a generated name. The organization and file id are bound into the ciphertext, so a file copied
   into another organization's folder, or changed, fails its integrity check.
3. **Analysis runs in a separate process** that receives only the file bytes, has no database and no secrets, has a time limit, and is killed if it hangs or is cancelled.
   On Linux and macOS it also has a memory limit. **On Windows there is a time limit and size limits but no memory limit.**
4. **Hostile files are expected.** Every loop is bounded, text inside files is cleaned of control characters, compressed text is decompressed only a little way,
   and enormous declared sizes are reported and never decoded. A fuzz test mutates every format and expects no crash.
5. **Tenant isolation.** Every query is filtered by organization. An id from another organization answers 404, the same as an id that does not exist.
6. **Roles.** Owners, admins and analysts upload, analyze, search and read bytes. Only owners and admins delete files and read the audit log.
   Viewers read findings, metadata and structure, but never the raw bytes.
7. **No outside services.** Files are never sent anywhere.
8. **File names are never used as paths.** The name is shown as text, after cleaning. The file type comes from the content.
9. **Limits.** Upload size, stored files, stored bytes, uploads per hour and parallel analyses are all limited. Files are erased after the retention period.
10. **Audit trail.** Uploads, refusals, analyses, hex reads, searches and deletions are recorded without file contents.

## Setup

Production needs an encryption key. Without it uploads answer 503 and the Settings page shows a warning.

```
python -c "from backend.stego_forensics.storage import new_key; print(new_key())"
```

Keep the key safe and backed up. **Files cannot be read without it.** Development and the desktop app create a local key file inside the storage folder.

| Variable | Meaning | Default |
| --- | --- | --- |
| `CYBERSHIELD_FORENSICS_KEY` | 32 random bytes, base64 (required in production) | none |
| `CYBERSHIELD_FORENSICS_DIR` | Where encrypted files are stored | `data/forensics` |
| `CYBERSHIELD_FORENSICS_MAX_MB` | Largest upload, 1 to 100 | 25 |
| `CYBERSHIELD_FORENSICS_RETENTION_DAYS` | Days before files are erased, 1 to 365 | 30 |
| `CYBERSHIELD_FORENSICS_TIMEOUT_SECONDS` | Time limit per file, 5 to 600 | 60 |
| `CYBERSHIELD_FORENSICS_MAX_FILES`, `_MAX_TOTAL_MB`, `_UPLOADS_PER_HOUR`, `_CONCURRENT` | Per-organization quotas | 500, 1024, 60, 2 |

Run one API process per database for now: background jobs live inside the API process.

## API

All under `/api/forensics`. Production needs a bearer token and an `X-Organization-ID` header.

| Endpoint | Purpose |
| --- | --- |
| `GET /policy`, `GET /statistics` | Limits, protections and totals |
| `POST /files` | Upload (multipart: `file`, optional `case_id`, `analyze`) |
| `POST /files/{id}/analyze`, `POST /files/{id}/cancel` | Run or stop an analysis |
| `GET /files`, `GET /files/{id}` | List with filters, or one file with its summary |
| `GET /files/{id}/findings`, `/embedded`, `/structure` | Results |
| `GET /files/{id}/hex`, `/search` | Raw bytes, up to 4 KiB at a time, and a bounded search |
| `DELETE /files/{id}` | Erase a file and its results |
| `GET/POST /cases`, `GET /cases/{id}`, `POST /cases/{id}/notes`, `POST /files/{id}/assign` | Cases |
| `GET /audit` | Audit trail (owners and admins) |

## Honest limits

- A structure check finds extra and unusual bytes. It cannot find data written into pixels or samples. Phase 2 and 3 add that.
- Signature carving finds objects with a recognizable, valid header. An encrypted or encoded payload has no signature and is not found by it.
  The tool flags large, encoded-looking text chunks as a hint.
- JPEG and PNG files can contain a legitimate preview image. Those are listed with low confidence and not raised as findings.
- Scores are a summary of what these methods found. A low score does not mean a file is safe to open.
- Tests use only benign synthetic files built from known pieces. No real malware is stored or needed.
