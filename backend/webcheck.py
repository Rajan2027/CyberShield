"""Passive web security check: one read-only GET, then an assessment of what the server returned.

What it does: resolves the host, applies the same authorization gate as the port scanner, makes a single
request, and evaluates security headers, cookie flags, redirect behaviour, TLS version and the certificate.
What it does not do: crawl, follow redirects, submit forms, fuzz parameters or send any attack payload.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import warnings
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

USER_AGENT = "CyberShield-WebCheck/1.0 (passive, single request)"
MAX_BODY = 64 * 1024
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


class WebCheckError(ValueError):
    """Safe-to-display problem with the request (bad URL, refused target, connection failure)."""


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    fix: str = ""


@dataclass
class Report:
    url: str
    ip: str
    status: int | None = None
    reason: str = ""
    redirect_to: str = ""
    tls: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def add(self, *args, **kwargs) -> None:
        self.findings.append(Finding(*args, **kwargs))


def parse_url(url: str):
    url = (url or "").strip()
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise WebCheckError("Only http:// and https:// addresses can be checked.")
    if not parts.hostname:
        raise WebCheckError("The address has no host name.")
    if parts.username or parts.password:
        raise WebCheckError("Addresses with embedded credentials are not accepted.")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise WebCheckError("The port in the address is not valid.") from exc
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.scheme, parts.hostname, port, path


def _connect(scheme: str, host: str, ip: str, port: int, timeout: float, verify: bool):
    raw = socket.create_connection((ip, port), timeout=timeout)
    if scheme == "http":
        return raw, None
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: S323 (deliberate, see module docstring) # nosec B323
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1  # report weak versions instead of refusing to look
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    sock = ctx.wrap_socket(raw, server_hostname=host)
    sock.do_handshake()
    return sock, sock


def _fetch(scheme, host, ip, port, path, timeout):
    """Returns (status, reason, headers list, tls_info, cert_problem). Retries once without verification."""
    cert_problem = ""
    for verify in ((True, False) if scheme == "https" else (False,)):
        try:
            sock, tls_sock = _connect(scheme, host, ip, port, timeout, verify)
        except ssl.SSLCertVerificationError as exc:
            cert_problem = exc.verify_message or str(exc)
            continue
        except (OSError, ssl.SSLError) as exc:
            raise WebCheckError(f"Could not connect to {host}:{port}: {exc}") from exc
        tls = {}
        if tls_sock is not None:
            tls = {"version": tls_sock.version(), "cipher": (tls_sock.cipher() or ("",))[0],
                   "verified": verify, "der": tls_sock.getpeercert(binary_form=True)}
        try:
            sock.settimeout(timeout)
            host_header = host if port in (80, 443) else f"{host}:{port}"
            sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\n"
                          "Accept: text/html,*/*;q=0.5\r\nConnection: close\r\n\r\n").encode("latin-1", "ignore"))
            chunks, total = [], 0
            while total < MAX_BODY + 16384:
                data = sock.recv(8192)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
            raw = b"".join(chunks)
        except (OSError, ssl.SSLError) as exc:
            raise WebCheckError(f"The connection failed while reading the response: {exc}") from exc
        finally:
            sock.close()
        head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace").split("\r\n")
        try:
            _, status, *reason = head[0].split(" ", 2)
            status_i = int(status)
        except (ValueError, IndexError) as exc:
            raise WebCheckError("The server did not return a valid HTTP response.") from exc
        headers = []
        for line in head[1:]:
            if ":" in line:
                name, _, value = line.partition(":")
                headers.append((name.strip().lower(), value.strip()))
        return status_i, (reason[0] if reason else ""), headers, tls, cert_problem
    raise WebCheckError(f"The certificate could not be verified: {cert_problem}")


def _first(headers, name):
    return next((v for k, v in headers if k == name), None)


def _assess_headers(rep: Report, headers, https: bool) -> None:
    csp = _first(headers, "content-security-policy")
    if https and not _first(headers, "strict-transport-security"):
        rep.add("hsts-missing", "medium", "No HSTS header",
                "Browsers are not told to insist on HTTPS for this site, so a first visit over HTTP can be downgraded.",
                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains once every subdomain supports HTTPS.")
    if not csp:
        rep.add("csp-missing", "medium", "No Content-Security-Policy",
                "Without a CSP, injected script runs with the full privileges of the page.",
                "Define a policy that allows only the sources the site needs, starting with default-src 'self'.")
    elif "unsafe-inline" in csp and "script-src" in csp:
        rep.add("csp-unsafe-inline", "medium", "CSP allows inline scripts",
                "'unsafe-inline' in script-src cancels most of the protection a CSP gives against XSS.",
                "Move scripts to files, or use nonces or hashes, and remove 'unsafe-inline'.")
    if (_first(headers, "x-content-type-options") or "").lower() != "nosniff":
        rep.add("nosniff-missing", "low", "No X-Content-Type-Options: nosniff",
                "Browsers may guess a different content type than the one sent.",
                "Send X-Content-Type-Options: nosniff.")
    if not _first(headers, "x-frame-options") and not (csp and "frame-ancestors" in csp):
        rep.add("framing-open", "medium", "Page can be framed by other sites",
                "Neither X-Frame-Options nor a CSP frame-ancestors rule is set, which allows clickjacking.",
                "Send Content-Security-Policy: frame-ancestors 'none' (or 'self').")
    if not _first(headers, "referrer-policy"):
        rep.add("referrer-policy-missing", "low", "No Referrer-Policy",
                "Full page addresses may be sent to other sites in the Referer header.",
                "Send Referrer-Policy: strict-origin-when-cross-origin or stricter.")
    if not _first(headers, "permissions-policy"):
        rep.add("permissions-policy-missing", "info", "No Permissions-Policy",
                "Powerful browser features (camera, microphone, geolocation) are not explicitly restricted.",
                "Send a Permissions-Policy that disables features the site does not use.")
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = _first(headers, name)
        if value and any(ch.isdigit() for ch in value):
            rep.add(f"disclosure-{name}", "low", f"{name} header reveals a version",
                    f"The response says '{value}', which helps an attacker pick known exploits.",
                    "Remove the header or the version number in the server configuration.")
    for name, value in headers:
        if name != "set-cookie":
            continue
        cookie = value.split(";")[0].split("=")[0].strip() or "(unnamed)"
        attrs = [a.strip().lower() for a in value.split(";")[1:]]
        if https and "secure" not in attrs:
            rep.add(f"cookie-secure-{cookie}", "medium", f"Cookie '{cookie}' lacks Secure",
                    "The cookie can be sent over plain HTTP.", "Add the Secure attribute.")
        if "httponly" not in attrs:
            rep.add(f"cookie-httponly-{cookie}", "medium", f"Cookie '{cookie}' lacks HttpOnly",
                    "Page scripts can read the cookie, so an XSS flaw can steal it.", "Add HttpOnly unless a script must read it.")
        if not any(a.startswith("samesite") for a in attrs):
            rep.add(f"cookie-samesite-{cookie}", "low", f"Cookie '{cookie}' has no SameSite",
                    "The browser's default applies, which differs between browsers.", "Set SameSite=Lax or Strict.")


def _assess_tls(rep: Report, tls: dict, host: str, cert_problem: str) -> None:
    version = tls.get("version") or ""
    rep.tls = {"version": version, "cipher": tls.get("cipher", ""), "certificate_verified": bool(tls.get("verified"))}
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        rep.add("tls-old", "high", f"Server negotiated {version}",
                "This protocol version is deprecated and has known weaknesses.", "Allow TLS 1.2 and 1.3 only.")
    if cert_problem:
        rep.add("cert-untrusted", "high", "Certificate is not trusted",
                f"Verification failed: {cert_problem}.", "Install a certificate from a trusted authority that matches the host name.")
    der = tls.get("der")
    if not der:
        return
    cert = x509.load_der_x509_certificate(der)
    now = dt.datetime.now(dt.timezone.utc)
    not_after = cert.not_valid_after_utc
    days = (not_after - now).days
    key = cert.public_key()
    key_desc = (f"RSA {key.key_size}" if isinstance(key, rsa.RSAPublicKey)
                else f"EC {key.curve.name}" if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__)
    rep.tls.update({"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
                    "expires": not_after.date().isoformat(), "days_left": days, "public_key": key_desc,
                    "self_signed": cert.issuer == cert.subject})
    if days < 0:
        rep.add("cert-expired", "high", "Certificate has expired", f"It expired on {not_after.date()}.", "Renew the certificate.")
    elif days < 30:
        rep.add("cert-expiring", "medium", "Certificate expires soon", f"{days} days left (expires {not_after.date()}).", "Renew it and automate renewal.")
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        rep.add("cert-weak-key", "high", f"Certificate uses a weak {key_desc} key", "Keys under 2048 bits are considered breakable.", "Issue a new certificate with RSA 2048+ or an EC key.")
    if cert.issuer == cert.subject and not cert_problem:
        rep.add("cert-self-signed", "medium", "Certificate is self-signed", "Clients cannot verify who operates the server.", "Use a certificate from a trusted authority.")


def check_url(url: str, authorized: bool = False, timeout: float = 6.0) -> dict:
    from netscan.targets import TargetError, check_authorization, resolve_target  # path set up by backend.main

    scheme, host, port, path = parse_url(url)
    try:
        target = resolve_target(host)
        check_authorization([target], authorized)
    except TargetError as exc:
        raise WebCheckError(str(exc)) from exc
    ip = ipaddress.ip_address(target.ip)
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise WebCheckError("That address range is not checked.")
    status, reason, headers, tls, cert_problem = _fetch(scheme, host, target.ip, port, path, max(1.0, min(timeout, 15.0)))
    rep = Report(url=f"{scheme}://{host}{'' if port in (80, 443) else f':{port}'}{path}", ip=target.ip, status=status, reason=reason)
    location = _first(headers, "location") or ""
    if 300 <= status < 400 and location:
        rep.redirect_to = location
    if scheme == "http":
        if not rep.redirect_to.lower().startswith("https://"):
            rep.add("http-no-redirect", "medium", "Plain HTTP is not redirected to HTTPS",
                    "Visitors who type the address without https:// stay on an unencrypted connection.",
                    "Redirect all HTTP requests to HTTPS and add HSTS.")
    else:
        _assess_tls(rep, tls, host, cert_problem)
    _assess_headers(rep, headers, scheme == "https")
    rep.headers = {k: v for k, v in headers if k in {
        "server", "content-type", "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy", "location", "cache-control"}}
    rep.findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.id))
    counts = {s: sum(1 for f in rep.findings if f.severity == s) for s in SEVERITY_ORDER}
    return {"url": rep.url, "ip": rep.ip, "status": rep.status, "reason": rep.reason, "redirect_to": rep.redirect_to,
            "tls": rep.tls, "headers": rep.headers, "counts": counts,
            "findings": [f.__dict__ for f in rep.findings],
            "note": "One read-only request was made. Absence of findings does not prove the site is secure."}
