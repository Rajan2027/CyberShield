"""TrafficWatch adapter: offline classic Ethernet PCAP analysis."""
from __future__ import annotations

import json
import os
import tempfile

from fastapi import APIRouter, File, HTTPException, UploadFile

import backend.routes  # noqa: F401  (vendor sys.path)
from backend.routes.common import read_upload
from trafficwatch.detectors import run_all_detectors
from trafficwatch.pcap import PcapError, read_pcap
from trafficwatch.report import to_json

router = APIRouter(prefix="/api", tags=["trafficwatch"])

MAX_PCAP_BYTES = 20 * 1024 * 1024


@router.post("/trafficwatch/analyze")
async def trafficwatch_analyze(file: UploadFile = File(...)):
    data = await read_upload(file, MAX_PCAP_BYTES)
    fd, path = tempfile.mkstemp(prefix="cs-pcap-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        try:
            packets = read_pcap(path)
        except (PcapError, ValueError) as exc:
            raise HTTPException(400, f"Could not read the capture: {exc}") from exc
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    result = json.loads(to_json(run_all_detectors(packets)))
    result["packet_count"] = len(packets)
    return result
