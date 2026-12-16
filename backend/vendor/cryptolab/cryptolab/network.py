"""Network and practical demonstrations. Everything runs inside this process or on the loopback interface (127.0.0.1):
no outside host is ever contacted. Includes a real TLS handshake over in-memory pipes, a local HTTPS round trip,
a secure client-server channel, file encryption, a chunked secure file transfer, packet (pcap) analysis and sample code.
"""
from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import ssl
import struct
import tempfile
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import modern as M
from .modern import CipherError, b64d, b64e, need_int, out

# --------------------------------------------------------------- TLS record parsing
TLS_TYPES = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
HS_TYPES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions", 11: "Certificate",
            12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
            16: "ClientKeyExchange", 20: "Finished"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
CIPHER_SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
                 0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
                 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384"}


def _hello(body: bytes, kind: int) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        pos = 2 + 32
        sid = body[pos]; pos += 1 + sid
        if kind == 1:
            n = struct.unpack(">H", body[pos:pos + 2])[0]; pos += 2
            suites = [struct.unpack(">H", body[pos + i:pos + i + 2])[0] for i in range(0, n, 2)]
            info["cipher suites offered"] = len(suites)
            info["first suites"] = ", ".join(CIPHER_SUITES.get(s, hex(s)) for s in suites[:3])
            pos += n
            pos += 1 + body[pos]
        else:
            suite = struct.unpack(">H", body[pos:pos + 2])[0]
            info["cipher suite chosen"] = CIPHER_SUITES.get(suite, hex(suite)); pos += 3
        end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]; pos += 2
        while pos + 4 <= end:
            et, el = struct.unpack(">HH", body[pos:pos + 4]); data = body[pos + 4:pos + 4 + el]; pos += 4 + el
            if et == 0 and kind == 1 and len(data) > 5:
                info["server name (SNI)"] = data[5:5 + struct.unpack(">H", data[3:5])[0]].decode("ascii", "replace")
            elif et == 43:
                v = data[1:] if kind == 1 else data
                info["versions"] = ", ".join(TLS_VERSIONS.get(struct.unpack(">H", v[i:i + 2])[0], "?") for i in range(0, len(v) - 1, 2))
            elif et == 16 and len(data) > 3:
                info["ALPN"] = data[3:3 + data[2]].decode("ascii", "replace")
    except (IndexError, struct.error):
        info["note"] = "hello message truncated"
    return info


def parse_tls(data: bytes, limit: int = 200) -> list[dict[str, Any]]:
    records, pos = [], 0
    while pos + 5 <= len(data) and len(records) < limit:
        ctype, version, length = data[pos], struct.unpack(">H", data[pos + 1:pos + 3])[0], struct.unpack(">H", data[pos + 3:pos + 5])[0]
        if ctype not in TLS_TYPES or (version >> 8) != 3:
            break
        body = data[pos + 5:pos + 5 + length]
        rec: dict[str, Any] = {"type": TLS_TYPES[ctype], "version": TLS_VERSIONS.get(version, hex(version)), "length": length}
        if ctype == 22 and len(body) >= 4 and body[0] in HS_TYPES:
            rec["handshake"] = HS_TYPES[body[0]]
            if body[0] in (1, 2):
                rec.update(_hello(body[4:], body[0]))
        elif ctype == 23:
            rec["note"] = "encrypted: contents invisible to an eavesdropper"
        records.append(rec)
        pos += 5 + length
    return records


def _describe(records: list[dict[str, Any]]) -> str:
    lines = []
    for r in records:
        extra = "; ".join(f"{k}={v}" for k, v in r.items() if k not in ("type", "version", "length", "handshake"))
        lines.append(f"{r['type']}{' / ' + r['handshake'] if 'handshake' in r else ''} ({r['version']}, {r['length']} bytes)" + (f" [{extra}]" if extra else ""))
    return "\n".join(lines)


# ------------------------------------------------------------------ TLS handshake
def _demo_identity(host: str = "localhost") -> tuple[str, str, str]:
    key = M.generate_key("ec", 0, "secp256r1")
    cert = M.make_certificate(host, "CyberShield Demo", host + ",127.0.0.1", 2, key)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return pem, priv, M.fingerprint(cert.public_key())


def _server_ctx(pem: str, priv: str, tmp: Path, version: str) -> ssl.SSLContext:
    (tmp / "c.pem").write_text(pem)
    (tmp / "k.pem").write_text(priv)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
    _pin_version(ctx, version)
    return ctx


def _pin_version(ctx: ssl.SSLContext, version: str) -> None:
    if version == "1.2":
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    elif version == "1.3":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3


def _client_ctx(pem: str, version: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=pem)
    _pin_version(ctx, version)
    return ctx


def tls_handshake(version: str = "auto", message: str = "Hello over TLS") -> dict:
    if version not in ("auto", "1.2", "1.3"):
        raise CipherError("version must be auto, 1.2 or 1.3")
    pem, priv, fp = _demo_identity()
    with tempfile.TemporaryDirectory() as td:
        sctx = _server_ctx(pem, priv, Path(td), version)
    cctx = _client_ctx(pem, version)
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    client = cctx.wrap_bio(c_in, c_out, server_hostname="localhost")
    server = sctx.wrap_bio(s_in, s_out, server_side=True)
    flights: list[tuple[str, bytes]] = []
    done = {"c": False, "s": False}
    for _ in range(20):
        for name, obj, _inb, outb, peer_in in (("c", client, c_in, c_out, s_in), ("s", server, s_in, s_out, c_in)):
            if not done[name]:
                try:
                    obj.do_handshake(); done[name] = True
                except ssl.SSLWantReadError:
                    pass
            data = outb.read()
            if data:
                flights.append(("Client -> Server" if name == "c" else "Server -> Client", data)); peer_in.write(data)
        if all(done.values()):
            break
    if not all(done.values()):
        raise CipherError("The demonstration handshake did not complete")
    for peer_in, outb in ((s_in, c_out), (c_in, s_out)):
        data = outb.read()
        if data:
            peer_in.write(data)
    client.write(message.encode()); wire = c_out.read(); s_in.write(wire)
    received = server.read(4096)
    server.write(b"Echo: " + received); wire2 = s_out.read(); c_in.write(wire2)
    echoed = client.read(4096)
    cipher = client.cipher()
    fields: dict[str, Any] = {"Protocol": client.version(), "Cipher suite": cipher[0] if cipher else "?",
                              "Key size": f"{cipher[2]} bits" if cipher else "?",
                              "Server certificate fingerprint": fp, "Certificate check": "passed (client trusted the demo certificate and host name 'localhost')",
                              "Message sent": message, "Server received": received.decode("utf-8", "replace"), "Client received": echoed.decode("utf-8", "replace"),
                              "Wire bytes of the message": f"{len(wire)} (plaintext was {len(message.encode())}; the rest is record header and authentication tag)"}
    steps = []
    for i, (direction, data) in enumerate(flights, 1):
        steps.append(f"Flight {i}: {direction}, {len(data)} bytes\n  " + _describe(parse_tls(data)).replace("\n", "\n  "))
    steps.append(f"Application data: {_describe(parse_tls(wire))} then the reply: {_describe(parse_tls(wire2))}")
    notes = ["This is a genuine TLS session between two endpoints inside this server, using Python's ssl module with memory pipes.",
             "In TLS 1.3 only the Hello messages are readable on the wire; Certificate and Finished are already encrypted.",
             "Steps: ClientHello (offered suites, key share) -> ServerHello (chosen suite, key share) -> certificate and Finished -> keys derived -> application data."]
    return out(f"TLS handshake complete ({client.version()})", "\n\n".join(steps), fields, notes)


def https_demo(path: str = "/hello") -> dict:
    pem, priv, fp = _demo_identity()
    path = path if path.startswith("/") and len(path) < 200 and path.isprintable() else "/hello"
    with tempfile.TemporaryDirectory() as td:
        sctx = _server_ctx(pem, priv, Path(td), "auto")
    seen: dict[str, Any] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"message": "Hello from the demo HTTPS server", "path": self.path, "tls": self.connection.version(),
                               "cipher": self.connection.cipher()[0]}).encode()
            seen["headers"] = dict(self.headers)
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
            self.send_header("Strict-Transport-Security", "max-age=31536000"); self.end_headers(); self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    httpd.socket = sctx.wrap_socket(httpd.socket, server_side=True)
    httpd.timeout = 5
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.handle_request, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=_client_ctx(pem, "auto"), timeout=5)
        conn.connect()
        sock = conn.sock
        proto, cipher = sock.version(), sock.cipher()[0]  # type: ignore[union-attr]
        conn.request("GET", path, headers={"User-Agent": "CyberShield-demo"})
        resp = conn.getresponse(); body = resp.read().decode()
        conn.close()
    except (OSError, ssl.SSLError) as exc:
        raise CipherError(f"The local HTTPS demo failed: {exc}") from None
    finally:
        thread.join(2); httpd.server_close()
    return out(f"HTTPS GET returned {resp.status} over {proto}", body,
               {"Server": f"https://127.0.0.1:{port} (loopback only, closed afterwards)", "Protocol": proto, "Cipher suite": cipher,
                "Certificate": "self-signed demo certificate; the client explicitly trusted it and verified the address",
                "Certificate fingerprint": fp, "HSTS header": resp.getheader("Strict-Transport-Security") or "(none)"},
               ["HTTPS is HTTP carried inside TLS. The padlock means: the server proved its identity with a certificate and everything is encrypted and tamper-evident.",
                "If the client had not trusted the certificate, the handshake would have been refused."])


# ----------------------------------------------------------- secure client-server
def secure_channel(messages: str, tamper: bool = False, replay: bool = False) -> dict:
    lines = [m for m in messages.splitlines() if m.strip()][:50] or ["hello server"]
    server_id = ed25519.Ed25519PrivateKey.generate()
    s_eph, c_eph = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    s_pub = s_eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    c_pub = c_eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    transcript_hash = hashlib.sha256(c_pub + s_pub).digest()
    signature = server_id.sign(transcript_hash)
    server_id.public_key().verify(signature, transcript_hash)  # the client checks the server really holds the identity key
    shared = c_eph.exchange(x25519.X25519PublicKey.from_public_bytes(s_pub))
    okm = HKDF(hashes.SHA256(), 64, transcript_hash, b"cybershield-channel").derive(shared)
    c2s, s2c = AESGCM(okm[:32]), AESGCM(okm[32:])
    log = [f"1. Client sends its ephemeral X25519 public key ({c_pub.hex()[:16]}...)",
           f"2. Server replies with its ephemeral key and an Ed25519 signature over the transcript ({signature.hex()[:16]}...)",
           "3. Client verified the signature, so it is talking to the holder of the server identity key (defeats man-in-the-middle)",
           "4. Both derive two AES-256-GCM keys (one per direction) with HKDF from the shared secret"]
    fields: dict[str, Any] = {}
    last = b""
    for seq, text in enumerate(lines):
        nonce = seq.to_bytes(12, "big")
        packet = c2s.encrypt(nonce, text.encode(), seq.to_bytes(8, "big"))
        last = packet
        wire = bytearray(packet)
        if tamper and seq == 0:
            wire[0] ^= 1
        try:
            got = c2s.decrypt(nonce, bytes(wire), seq.to_bytes(8, "big")).decode()
            log.append(f"   message {seq}: sent {text!r} -> wire {bytes(wire).hex()[:24]}... -> server read {got!r}")
        except InvalidTag:
            log.append(f"   message {seq}: wire {bytes(wire).hex()[:24]}... -> REJECTED: authentication tag mismatch (tampering detected)")
    if replay:
        try:
            c2s.decrypt((len(lines) + 5).to_bytes(12, "big"), last, (len(lines) - 1).to_bytes(8, "big"))
        except InvalidTag:
            log.append("   replay: an attacker re-sent an old packet; the server expected the next sequence number, so it was REJECTED")
    reply = s2c.encrypt((0).to_bytes(12, "big"), b"ack: " + lines[0].encode(), b"s2c")
    log.append(f"5. Server replies, encrypted with the other direction's key ({reply.hex()[:24]}...)")
    fields["Key agreement"] = "X25519 (ephemeral, so recorded traffic stays secret even if long-term keys leak: forward secrecy)"
    fields["Authentication"] = "Ed25519 signature on the handshake transcript"
    fields["Record protection"] = "AES-256-GCM with sequence-number nonces"
    return out("Secure client-server session", "\n".join(log), fields,
               ["Educational protocol modelled on TLS 1.3 ideas. For real systems use TLS itself rather than inventing a protocol."])


# --------------------------------------------------------------- files
def file_crypt(op: str, secret: str, data_b64: str, name: str, cipher: str, mode: str, bits: int, iterations: int = 200_000) -> dict:
    if not data_b64:
        raise CipherError("Choose a file first")
    safe = "".join(ch for ch in Path(name or "file").name if ch.isalnum() or ch in "._-")[:80] or "file"
    if op == "encrypt":
        res = M.symmetric(cipher, mode, "encrypt", secret, data_b64, key_bits=bits, data_format="base64", iterations=iterations)
        token = res["result"].encode()
        return out(f"File encrypted ({cipher.upper()}-{bits} {mode.upper()})", f"{safe}.cs1 ({len(token)} bytes)", res["fields"], res["notes"],
                   [{"name": safe + ".cs1", "mime": "text/plain", "base64": b64e(token)}])
    token = b64d(data_b64).decode("utf-8", "replace")
    res = M.symmetric(cipher, mode, "decrypt", secret, token)
    return out("File decrypted", f"{safe.removesuffix('.cs1')} restored ({res['fields']['Plaintext bytes']} bytes)", res["fields"], [],
               [{"name": safe.removesuffix(".cs1") or "decrypted.bin", "mime": "application/octet-stream", "base64": res["files"][0]["base64"]}])


def file_transfer(data_b64: str, name: str, chunk_kib: int = 64, tamper_chunk: int = -1) -> dict:
    data = b64d(data_b64)
    if not data:
        raise CipherError("Choose a file first")
    chunk = need_int(chunk_kib, "chunk size (KiB)", 1, 4096) * 1024
    safe = "".join(ch for ch in Path(name or "file").name if ch.isalnum() or ch in "._-")[:80] or "file"
    manifest = {"name": safe, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "chunk": chunk}
    r_priv = x25519.X25519PrivateKey.generate()
    s_eph = x25519.X25519PrivateKey.generate()
    sender_key = HKDF(hashes.SHA256(), 32, None, b"cybershield-transfer").derive(s_eph.exchange(r_priv.public_key()))
    aes = AESGCM(sender_key)
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    pieces = [data[i:i + chunk] for i in range(0, len(data), chunk)]
    wire = [aes.encrypt(i.to_bytes(12, "big"), p, hashlib.sha256(manifest_bytes).digest() + i.to_bytes(4, "big")) for i, p in enumerate(pieces)]
    if 0 <= tamper_chunk < len(wire):
        w = bytearray(wire[tamper_chunk]); w[len(w) // 2] ^= 0xFF; wire[tamper_chunk] = bytes(w)
    recv_key = HKDF(hashes.SHA256(), 32, None, b"cybershield-transfer").derive(
        r_priv.exchange(x25519.X25519PublicKey.from_public_bytes(s_eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))))
    raddr, got = AESGCM(recv_key), bytearray()
    log = [f"Sender: file {safe}, {len(data):,} bytes, SHA-256 {manifest['sha256'][:16]}..., split into {len(pieces)} chunk(s) of up to {chunk // 1024} KiB",
           "Sender: key agreed with the recipient by X25519; every chunk is sealed with AES-256-GCM and bound to the manifest and its position"]
    for i, w in enumerate(wire):
        try:
            got += raddr.decrypt(i.to_bytes(12, "big"), w, hashlib.sha256(manifest_bytes).digest() + i.to_bytes(4, "big"))
        except InvalidTag:
            log.append(f"Receiver: chunk {i} FAILED authentication. Transfer aborted; nothing from a damaged stream is trusted.")
            return out("TRANSFER ABORTED: tampering or corruption detected", "\n".join(log), {"Chunks received OK": i, "Chunks total": len(wire)},
                       ["Without authenticated encryption a flipped bit could silently corrupt the file or be used to attack it."])
    final = hashlib.sha256(bytes(got)).hexdigest()
    ok = final == manifest["sha256"]
    log.append(f"Receiver: all {len(wire)} chunks verified; reassembled {len(got):,} bytes; SHA-256 {'matches' if ok else 'DOES NOT MATCH'} the manifest")
    return out("TRANSFER COMPLETE AND VERIFIED" if ok else "TRANSFER FAILED INTEGRITY", "\n".join(log),
               {"Bytes on the wire": sum(len(w) for w in wire), "Overhead": f"{sum(len(w) for w in wire) - len(data)} bytes (16-byte tag per chunk)", "SHA-256": final},
               ["Per-chunk tags catch damage early; the whole-file hash catches missing or reordered chunks."],
               [{"name": safe, "mime": "application/octet-stream", "base64": b64e(bytes(got))}])


# ------------------------------------------------------------ packet analysis
def _ip_payload(frame: bytes, link: int) -> tuple[str, str, int, bytes] | None:
    off = {1: 14, 113: 16, 101: 0, 0: 4}.get(link)
    if off is None:
        return None
    if link == 1 and len(frame) > 14 and struct.unpack(">H", frame[12:14])[0] == 0x8100:
        off = 18
    ip = frame[off:]
    if not ip:
        return None
    if ip[0] >> 4 == 4 and len(ip) >= 20:
        ihl = (ip[0] & 15) * 4
        return ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20])), ip[9], ip[ihl:struct.unpack(">H", ip[2:4])[0]]
    if ip[0] >> 4 == 6 and len(ip) >= 40:
        return ":".join(f"{struct.unpack('>H', ip[8 + i:10 + i])[0]:x}" for i in range(0, 16, 2)), \
            ":".join(f"{struct.unpack('>H', ip[24 + i:26 + i])[0]:x}" for i in range(0, 16, 2)), ip[6], ip[40:]
    return None


def packet_analysis(pcap_b64: str = "") -> dict:
    """Analyse a capture file (classic .pcap; capture it with Wireshark/tcpdump) or, with no file, a capture of the demo handshake."""
    if not pcap_b64:
        res = tls_handshake("auto", "packet analysis demo")
        return out("Packet analysis of the built-in TLS demo capture", res["result"], res["fields"],
                   ["No capture file was supplied, so the lab analysed its own TLS demo.",
                    "To analyse real traffic: capture with Wireshark or `tcpdump -w capture.pcap`, save as .pcap (not .pcapng), and upload it here."])
    raw = b64d(pcap_b64)
    if raw[:4] == b"\x0a\x0d\x0d\x0a":
        raise CipherError("That is a pcapng file. In Wireshark use File > Save As and choose 'Wireshark/tcpdump - pcap', then upload again.")
    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise CipherError("This is not a pcap capture file")
    link = struct.unpack(e + "I", raw[20:24])[0]
    pos, count, flows, plain = 24, 0, {}, []
    protos: dict[str, int] = {}
    while pos + 16 <= len(raw) and count < 200_000:
        incl = struct.unpack(e + "I", raw[pos + 8:pos + 12])[0]
        frame = raw[pos + 16:pos + 16 + incl]; pos += 16 + incl; count += 1
        ipp = _ip_payload(frame, link)
        if not ipp:
            protos["non-IP"] = protos.get("non-IP", 0) + 1
            continue
        src, dst, proto, payload = ipp
        name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto, f"IP proto {proto}")
        protos[name] = protos.get(name, 0) + 1
        if proto == 6 and len(payload) >= 20:
            sport, dport = struct.unpack(">HH", payload[:4]); body = payload[(payload[12] >> 4) * 4:]
            if body:
                flows.setdefault((src, sport, dst, dport), bytearray()).extend(body)
                if body[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"HTTP") or body[:7] == b"DELETE ":
                    first = body.split(b"\r")[0][:80].decode("ascii", "replace")
                    plain.append(f"{src}:{sport} -> {dst}:{dport}: {first}")
    lines = []
    for (src, sp, dst, dp), data in list(flows.items())[:30]:
        recs = parse_tls(bytes(data))
        if recs:
            lines.append(f"{src}:{sp} -> {dst}:{dp}: {len(data)} bytes of TLS\n  " + _describe(recs[:12]).replace("\n", "\n  "))
    notes = ["TCP payloads are joined in capture order per direction; retransmissions and out-of-order segments are not reassembled, so details can be incomplete.",
             "Only records and Hello messages are read: encrypted content stays encrypted."]
    if plain:
        notes.insert(0, "WARNING: unencrypted HTTP was found. Anyone on the path can read it, including passwords and cookies.")
    return out(f"Capture analysed: {count} packets, {len(flows)} TCP flow(s) with data",
               "\n".join(lines + ["-- Cleartext HTTP --"] + plain) if (lines or plain) else "(no TLS records or HTTP requests found)",
               {"Packets": count, "Protocol mix": ", ".join(f"{k}: {v}" for k, v in sorted(protos.items())) or "(none)", "Link type": link}, notes)


# --------------------------------------------------------------- sample code
SAMPLE_CODE = '''"""Secure communication with Python: authenticated encryption over a TCP socket (educational).
Requires:  pip install cryptography
Run the server in one terminal (python secure_chat.py server) and the client in another (python secure_chat.py client).
Both sides share a passphrase of ANY length; a session key is derived with scrypt and every message is sealed with AES-256-GCM.
For real applications use TLS (the ssl module) instead of designing your own protocol.
"""
import os, socket, struct, sys
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST, PORT = "127.0.0.1", 9009
PASSPHRASE = b"change this to a long random passphrase"

def key_from(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase)

def send(sock, aead, counter, text):
    nonce = counter.to_bytes(12, "big")
    blob = aead.encrypt(nonce, text.encode(), None)
    sock.sendall(struct.pack(">I", len(blob)) + blob)

def recv(sock, aead, counter):
    header = sock.recv(4)
    if len(header) < 4:
        raise ConnectionError("closed")
    (size,) = struct.unpack(">I", header)
    blob = b""
    while len(blob) < size:
        blob += sock.recv(size - len(blob))
    return aead.decrypt(counter.to_bytes(12, "big"), blob, None).decode()

def server():
    with socket.create_server((HOST, PORT)) as srv:
        conn, _ = srv.accept()
        with conn:
            salt = os.urandom(16); conn.sendall(salt)
            aead = AESGCM(key_from(PASSPHRASE, salt))
            print("client says:", recv(conn, aead, 0))
            send(conn, aead, 1 << 40, "hello from the server")

def client():
    with socket.create_connection((HOST, PORT)) as conn:
        salt = conn.recv(16)
        aead = AESGCM(key_from(PASSPHRASE, salt))
        send(conn, aead, 0, "hello from the client")
        print("server says:", recv(conn, aead, 1 << 40))

if __name__ == "__main__":
    server() if sys.argv[1:] == ["server"] else client()
'''


def python_sample() -> dict:
    return out("Secure communication sample script (Python)", SAMPLE_CODE,
               {"Primitives": "scrypt key derivation, AES-256-GCM authenticated encryption, length-prefixed framing",
                "Direction separation": "client and server use different nonce ranges so a nonce is never reused with the same key"},
               ["Download it, change the passphrase, then run the server in one terminal and the client in another.",
                "A shared passphrase cannot protect against a server that was never authenticated: real deployments use TLS certificates."],
               [{"name": "secure_chat.py", "mime": "text/x-python", "base64": b64e(SAMPLE_CODE.encode())}])
