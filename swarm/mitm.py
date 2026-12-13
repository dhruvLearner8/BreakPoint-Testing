"""HTTPS-intercepting recording proxy (man in the middle) for Breakpoint.

:class:`swarm.proxy.RecordingProxy` records plain HTTP only, because a normal
forwarding proxy cannot read inside TLS. This module adds the missing piece: a
local certificate authority (CA), per-host certificates, and a proxy that
answers ``CONNECT``, terminates TLS with a certificate the client trusts, and
records the HTTP request and response inside the tunnel.

Requirement
-----------
The ``openssl`` command line tool must be installed and on ``PATH``. It is
called through :mod:`subprocess` only, so no Python packages are needed.
Examples::

    macOS:   brew install openssl
    Debian:  sudo apt-get install openssl

The CA and per-host certificates are generated once and cached in a directory
(``~/.breakpoint/mitm-ca`` by default). The CA private key never leaves that
directory, so keep it private.

Trust step
----------
The client must trust the generated CA, otherwise TLS verification fails.
``MITMProxy.ca_path`` points at the CA certificate. Common ways to trust it:

* macOS (system keychain, needs sudo)::

      sudo security add-trusted-cert -d -r trustRoot \\
          -k /Library/Keychains/System.keychain ~/.breakpoint/mitm-ca/ca.pem

* Debian/Ubuntu (system store, needs sudo)::

      sudo cp ~/.breakpoint/mitm-ca/ca.pem \\
          /usr/local/share/ca-certificates/breakpoint-mitm.crt
      sudo update-ca-certificates

* Python clients, no system change::

      context = ssl.create_default_context(cafile=proxy.ca_path)
      # or: export SSL_CERT_FILE=/path/to/ca.pem

* ``curl``: ``curl --cacert ~/.breakpoint/mitm-ca/ca.pem ...``

Then point the client at the proxy::

    export HTTPS_PROXY=http://127.0.0.1:8080

Usage
-----
::

    from swarm.mitm import MITMProxy

    with MITMProxy("reports/mitm.jsonl", port=8080) as proxy:
        print(proxy.ca_path)   # add this to the trust store first
        # send HTTPS traffic through proxy.url

Every tunneled exchange is written as one JSON line with the same fields as
:func:`swarm.proxy.make_record`, including ``request_sha256`` and
``response_sha256``. Records can be turned into evidence with
:func:`swarm.proxy.to_evidence`.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import ssl
import subprocess
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

from .http import ssl_context
from .proxy import HOP_BY_HOP, Recorder, make_record

DEFAULT_CA_DIR = Path.home() / ".breakpoint" / "mitm-ca"
DEFAULT_CA_DAYS = 3650
DEFAULT_CERT_DAYS = 825

_CA_CONFIG = """\
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = Breakpoint MITM CA
O = Breakpoint

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


class MITMError(RuntimeError):
    """Raised when the CA or a host certificate cannot be produced."""


# ---------------------------------------------------------------------------
# CONNECT parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Authority:
    """The ``host:port`` from a ``CONNECT`` request line."""

    host: str
    port: int = 443

    @property
    def netloc(self) -> str:
        """``host:port`` with IPv6 brackets, ready for a URL."""
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if self.port == 443:
            return host
        return f"{host}:{self.port}"


def parse_connect_target(value: str) -> Authority:
    """Parse ``example.com:443``, ``[::1]:8443``, or a bare host.

    A missing port means 443. Raises :class:`ValueError` on anything else.
    """
    text = (value or "").strip()
    if not text:
        raise ValueError("empty CONNECT target")

    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"unclosed IPv6 address: {value!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if not rest:
            port_text = ""
        elif rest.startswith(":"):
            port_text = rest[1:]
        else:
            raise ValueError(f"bad CONNECT target: {value!r}")
    else:
        host, separator, port_text = text.rpartition(":")
        if not separator:
            host, port_text = text, ""
        elif ":" in host:
            raise ValueError(f"IPv6 hosts must be bracketed: {value!r}")

    host = host.strip()
    if not host:
        raise ValueError(f"missing host in CONNECT target: {value!r}")

    if not port_text:
        port = 443
    else:
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ValueError(f"bad port in CONNECT target: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range in CONNECT target: {value!r}")

    return Authority(host=host, port=port)


def host_allowed(host: str, entries: Iterable[str] | None) -> bool:
    """Return True when ``host`` matches the allow-list.

    ``None`` means allow everything. Entries are exact host names, or
    ``.example.com`` / ``*.example.com`` to include subdomains. Matching is
    case-insensitive.
    """
    if entries is None:
        return True
    target = (host or "").strip().lower().rstrip(".")
    for entry in entries:
        pattern = str(entry).strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("*."):
            pattern = pattern[1:]
        if pattern.startswith("."):
            base = pattern[1:]
            if target == base or target.endswith("." + base):
                return True
        elif target == pattern:
            return True
    return False


# ---------------------------------------------------------------------------
# Certificate authority
# ---------------------------------------------------------------------------


def _safe_name(host: str) -> str:
    """Filesystem-safe, collision-free stem for a host name."""
    readable = re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("._-") or "host"
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:10]
    return f"{readable[:60]}-{digest}"


def _subject_alt_name(host: str) -> str:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return f"DNS:{host}"
    return f"IP:{host}"


def _host_config(host: str) -> str:
    return (
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "\n"
        "[dn]\n"
        f"CN = {host}\n"
    )


def _host_extensions(host: str) -> str:
    return (
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
        f"subjectAltName = {_subject_alt_name(host)}\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid,issuer\n"
    )


class CertificateAuthority:
    """Creates and caches a CA plus one certificate per host.

    ``ensure()`` makes the CA. ``cert_for(host)`` returns ``(cert, key)``
    paths and creates them on first use. Both are idempotent and thread safe.
    """

    def __init__(
        self,
        directory: str | Path = DEFAULT_CA_DIR,
        *,
        openssl: str = "openssl",
        ca_days: int = DEFAULT_CA_DAYS,
        cert_days: int = DEFAULT_CERT_DAYS,
    ) -> None:
        self.directory = Path(directory)
        self.openssl = openssl
        self.ca_days = ca_days
        self.cert_days = cert_days
        self._lock = threading.Lock()

    # -- paths --------------------------------------------------------------

    @property
    def ca_cert(self) -> Path:
        return self.directory / "ca.pem"

    @property
    def ca_key(self) -> Path:
        return self.directory / "ca.key"

    @property
    def hosts_dir(self) -> Path:
        return self.directory / "hosts"

    def cert_paths(self, host: str) -> tuple[Path, Path]:
        stem = _safe_name(host.strip().lower())
        return (
            self.hosts_dir / f"{stem}.pem",
            self.hosts_dir / f"{stem}.key",
        )

    # -- generation ---------------------------------------------------------

    def ensure(self) -> Path:
        """Create the CA if it is missing and return the CA certificate path."""
        with self._lock:
            self._ensure_ca()
        return self.ca_cert

    def cert_for(self, host: str) -> tuple[Path, Path]:
        """Return ``(cert, key)`` for ``host``, generating them if needed."""
        host = (host or "").strip().lower()
        if not host:
            raise ValueError("empty host name")

        with self._lock:
            self._ensure_ca()
            cert, key = self.cert_paths(host)
            if cert.is_file() and key.is_file():
                return cert, key

            self.hosts_dir.mkdir(parents=True, exist_ok=True)
            stem = _safe_name(host)
            request = self.hosts_dir / f"{stem}.csr"
            config = self.hosts_dir / f"{stem}.req.cnf"
            extensions = self.hosts_dir / f"{stem}.ext.cnf"

            config.write_text(_host_config(host), encoding="utf-8")
            extensions.write_text(_host_extensions(host), encoding="utf-8")
            try:
                self._run(
                    [
                        self.openssl,
                        "req",
                        "-new",
                        "-newkey",
                        "rsa:2048",
                        "-sha256",
                        "-nodes",
                        "-keyout",
                        str(key),
                        "-out",
                        str(request),
                        "-config",
                        str(config),
                    ]
                )
                self._run(
                    [
                        self.openssl,
                        "x509",
                        "-req",
                        "-sha256",
                        "-days",
                        str(self.cert_days),
                        "-in",
                        str(request),
                        "-CA",
                        str(self.ca_cert),
                        "-CAkey",
                        str(self.ca_key),
                        "-CAcreateserial",
                        "-extfile",
                        str(extensions),
                        "-out",
                        str(cert),
                    ]
                )
            finally:
                request.unlink(missing_ok=True)
                config.unlink(missing_ok=True)
                extensions.unlink(missing_ok=True)

            if not cert.is_file() or not key.is_file():
                raise MITMError(
                    f"openssl did not create a certificate for {host!r}"
                )
            return cert, key

    def _ensure_ca(self) -> None:
        if self.ca_cert.is_file() and self.ca_key.is_file():
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        config = self.directory / "ca.cnf"
        config.write_text(_CA_CONFIG, encoding="utf-8")
        self._run(
            [
                self.openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                str(self.ca_days),
                "-nodes",
                "-keyout",
                str(self.ca_key),
                "-out",
                str(self.ca_cert),
                "-config",
                str(config),
            ]
        )
        if not self.ca_cert.is_file() or not self.ca_key.is_file():
            raise MITMError("openssl did not create the CA certificate")

    def _run(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        try:
            completed = subprocess.run(
                list(args),
                capture_output=True,
                text=True,
                check=False,
            )
        except FileNotFoundError as exc:
            raise MITMError(
                f"openssl not found ({self.openssl!r}). Install OpenSSL and "
                "make sure it is on PATH."
            ) from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            raise MITMError(
                f"openssl command failed ({args[1]}): {detail or 'no output'}"
            )
        return completed


# ---------------------------------------------------------------------------
# HTTP inside the tunnel
# ---------------------------------------------------------------------------


@dataclass
class HTTPRequest:
    method: str
    target: str
    version: str = "HTTP/1.1"
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return None

    @property
    def wants_close(self) -> bool:
        connection = (self.header("connection") or "").lower()
        if "close" in connection:
            return True
        return self.version.upper() == "HTTP/1.0" and "keep-alive" not in connection


@dataclass
class ForwardedResponse:
    status: int
    reason: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    @property
    def wants_close(self) -> bool:
        for name, value in self.headers:
            if name.lower() == "connection" and "close" in value.lower():
                return True
        return False


def _read_chunked(reader: Any) -> bytes:
    chunks: list[bytes] = []
    while True:
        line = reader.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        size = int(line.split(b";", 1)[0], 16)
        if size == 0:
            while True:
                trailer = reader.readline()
                if trailer in (b"\r\n", b"\n", b""):
                    break
            break
        chunk = reader.read(size)
        if not chunk:
            break
        chunks.append(chunk)
        reader.read(2)  # trailing CRLF
    return b"".join(chunks)


def read_request(reader: Any) -> HTTPRequest | None:
    """Read one HTTP/1.x request from a binary stream. None at clean EOF."""
    line = reader.readline()
    while line in (b"\r\n", b"\n"):
        line = reader.readline()
    if not line:
        return None

    try:
        text = line.decode("latin-1").rstrip("\r\n")
        method, target, version = text.split(" ", 2)
    except ValueError as exc:
        raise ValueError(f"bad request line: {line!r}") from exc

    headers: list[tuple[str, str]] = []
    while True:
        raw = reader.readline()
        if not raw or raw in (b"\r\n", b"\n"):
            break
        name, separator, value = raw.decode("latin-1").partition(":")
        if not separator:
            raise ValueError(f"bad header line: {raw!r}")
        headers.append((name.strip(), value.strip()))

    body = b""
    transfer_encoding = ""
    content_length = ""
    for name, value in headers:
        lowered = name.lower()
        if lowered == "transfer-encoding":
            transfer_encoding = value
        elif lowered == "content-length":
            content_length = value

    if "chunked" in transfer_encoding.lower():
        body = _read_chunked(reader)
    elif content_length:
        try:
            length = int(content_length)
        except ValueError as exc:
            raise ValueError(f"bad Content-Length: {content_length!r}") from exc
        if length < 0:
            raise ValueError(f"bad Content-Length: {content_length!r}")
        body = reader.read(length)

    return HTTPRequest(
        method=method.upper(),
        target=target,
        version=version,
        headers=headers,
        body=body,
    )


def request_url(authority: Authority, request: HTTPRequest) -> str:
    """Absolute URL for a request made inside a CONNECT tunnel."""
    target = request.target
    if target.startswith(("http://", "https://")):
        return target
    if target.startswith("/"):
        path = target
    elif target == "*":
        path = "/"
    else:
        path = "/" + target
    return f"https://{authority.netloc}{path}"


def build_record(
    *,
    method: str,
    url: str,
    status: int,
    request_headers: Any,
    response_headers: Any,
    request_body: bytes | None,
    response_body: bytes | None,
) -> dict[str, Any]:
    """One JSONL record for an intercepted HTTPS exchange."""
    return make_record(
        method=method,
        url=url,
        status=status,
        request_headers=request_headers,
        response_headers=response_headers,
        request_body=request_body,
        response_body=response_body,
        source="mitm",
    )


def write_response(
    connection: Any,
    *,
    status: int,
    reason: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
    head_only: bool = False,
    close: bool = True,
) -> None:
    """Write a response to the TLS client socket."""
    lines = [f"HTTP/1.1 {status} {reason or ''}".rstrip()]
    length_sent = False
    for name, value in headers:
        lowered = name.lower()
        if lowered in HOP_BY_HOP:
            continue
        if lowered == "content-length":
            if head_only:
                lines.append(f"{name}: {value}")
                length_sent = True
            continue
        lines.append(f"{name}: {value}")
    if not length_sent:
        lines.append(f"Content-Length: {len(body)}")
    lines.append(f"Connection: {'close' if close else 'keep-alive'}")
    lines.append("")
    lines.append("")
    payload = "\r\n".join(lines).encode("latin-1")
    if not head_only:
        payload += body
    connection.sendall(payload)


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------


class _MITMServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    ca: CertificateAuthority
    recorder: Recorder
    forward_timeout: float
    allowed_hosts: tuple[str, ...] | None
    context_cache: dict[str, ssl.SSLContext]
    context_lock: threading.Lock


class _MITMHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "BreakpointMITM/0.1"

    server: _MITMServer

    def do_CONNECT(self) -> None:  # noqa: N802
        try:
            authority = parse_connect_target(self.path)
        except ValueError:
            self._send_plain(400, b"Bad CONNECT target\n")
            return

        if not host_allowed(authority.host, self.server.allowed_hosts):
            self._send_plain(
                403, b"Host not allowed by the MITM proxy allow-list\n"
            )
            return

        try:
            context = self._server_context(authority.host)
        except (MITMError, ssl.SSLError, OSError) as exc:
            self._send_plain(502, f"MITM certificate error: {exc}\n".encode())
            return

        self.send_response(200, "Connection established")
        self.end_headers()
        try:
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            return

        # The handler is done with HTTP/1.1 parsing. Everything after this
        # point is the TLS tunnel, handled manually.
        self.close_connection = True

        try:
            tls = context.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError):
            return

        try:
            self._handle_tls(tls, authority)
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def _server_context(self, host: str) -> ssl.SSLContext:
        with self.server.context_lock:
            cached = self.server.context_cache.get(host)
            if cached is not None:
                return cached
            cert, key = self.server.ca.cert_for(host)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
            self.server.context_cache[host] = context
            return context

    def _handle_tls(self, tls: Any, authority: Authority) -> None:
        reader = tls.makefile("rb")
        try:
            while True:
                try:
                    request = read_request(reader)
                except (ValueError, OSError):
                    write_response(
                        tls,
                        status=400,
                        reason="Bad Request",
                        headers=[("Content-Type", "text/plain; charset=utf-8")],
                        body=b"Bad request\n",
                        close=True,
                    )
                    break

                if request is None:
                    break

                try:
                    response = self._forward(authority, request)
                except (OSError, http.client.HTTPException) as exc:
                    body = (
                        f"MITM proxy could not reach {authority.host}: {exc}\n"
                    ).encode("utf-8")
                    self._record(
                        authority,
                        request,
                        ForwardedResponse(
                            status=502,
                            reason="Bad Gateway",
                            headers=[
                                ("Content-Type", "text/plain; charset=utf-8")
                            ],
                            body=body,
                        ),
                    )
                    write_response(
                        tls,
                        status=502,
                        reason="Bad Gateway",
                        headers=[("Content-Type", "text/plain; charset=utf-8")],
                        body=body,
                        head_only=request.method == "HEAD",
                        close=True,
                    )
                    break

                self._record(authority, request, response)
                close = request.wants_close or response.wants_close
                write_response(
                    tls,
                    status=response.status,
                    reason=response.reason,
                    headers=response.headers,
                    body=response.body,
                    head_only=request.method == "HEAD",
                    close=close,
                )
                if close:
                    break
        finally:
            try:
                reader.close()
            except OSError:
                pass

    def _forward(
        self, authority: Authority, request: HTTPRequest
    ) -> ForwardedResponse:
        connection = http.client.HTTPSConnection(
            authority.host,
            authority.port,
            timeout=self.server.forward_timeout,
            context=ssl_context(),
        )
        try:
            connection.putrequest(
                request.method,
                self._origin_form(request.target),
                skip_host=True,
                skip_accept_encoding=True,
            )
            host_header = request.header("host") or authority.netloc
            connection.putheader("Host", host_header)
            for name, value in request.headers:
                lowered = name.lower()
                if lowered in HOP_BY_HOP or lowered in (
                    "host",
                    "content-length",
                ):
                    continue
                connection.putheader(name, value)
            if request.body or request.method in (
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
            ):
                connection.putheader("Content-Length", str(len(request.body)))
            connection.endheaders(request.body or None)

            upstream = connection.getresponse()
            body = upstream.read()
            return ForwardedResponse(
                status=upstream.status,
                reason=upstream.reason or "",
                headers=list(upstream.getheaders()),
                body=body,
            )
        finally:
            connection.close()

    @staticmethod
    def _origin_form(target: str) -> str:
        if target.startswith(("http://", "https://")):
            split = urlsplit(target)
            path = split.path or "/"
            if split.query:
                path += "?" + split.query
            return path
        if target.startswith("/") or target == "*":
            return target
        return "/" + target

    def _record(
        self,
        authority: Authority,
        request: HTTPRequest,
        response: ForwardedResponse,
    ) -> None:
        record = build_record(
            method=request.method,
            url=request_url(authority, request),
            status=response.status,
            request_headers=request.headers,
            response_headers=response.headers,
            request_body=request.body,
            response_body=response.body,
        )
        self.server.recorder.write(record)

    def _send_plain(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def log_message(self, fmt: str, *args: object) -> None:
        pass


class MITMProxy:
    """HTTPS-intercepting proxy that records every tunneled exchange.

    Usage::

        with MITMProxy("mitm.jsonl") as proxy:
            print(proxy.ca_path)
            # point an HTTPS client at proxy.url

    The CA is generated in ``start()`` so constructing the object does not
    require ``openssl``. ``ca_path`` is the file to add to the trust store.
    """

    def __init__(
        self,
        jsonl_path: str | Path,
        *,
        ca_dir: str | Path = DEFAULT_CA_DIR,
        host: str = "127.0.0.1",
        port: int = 0,
        forward_timeout: float = 30.0,
        allowed_hosts: Iterable[str] | None = None,
        openssl: str = "openssl",
    ) -> None:
        self.recorder = Recorder(jsonl_path)
        self.path = self.recorder.path
        self.ca = CertificateAuthority(ca_dir, openssl=openssl)
        self.allowed_hosts = (
            tuple(str(item) for item in allowed_hosts)
            if allowed_hosts is not None
            else None
        )

        self.server = _MITMServer((host, port), _MITMHandler)
        self.server.ca = self.ca
        self.server.recorder = self.recorder
        self.server.forward_timeout = forward_timeout
        self.server.allowed_hosts = self.allowed_hosts
        self.server.context_cache = {}
        self.server.context_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    # -- addresses ----------------------------------------------------------

    @property
    def host(self) -> str:
        return self.server.server_address[0]

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def ca_path(self) -> Path:
        """The CA certificate clients must trust."""
        return self.ca.ca_cert

    @property
    def ca_dir(self) -> Path:
        return self.ca.directory

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> "MITMProxy":
        if self._thread is None:
            self.ca.ensure()
            self._thread = threading.Thread(
                target=self.server.serve_forever, daemon=True
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self.server.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self.server.server_close()

    def serve_forever(self) -> None:
        self.ca.ensure()
        self.server.serve_forever()

    def __enter__(self) -> "MITMProxy":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


__all__ = [
    "Authority",
    "CertificateAuthority",
    "DEFAULT_CA_DIR",
    "ForwardedResponse",
    "HTTPRequest",
    "MITMError",
    "MITMProxy",
    "build_record",
    "host_allowed",
    "parse_connect_target",
    "read_request",
    "request_url",
    "write_response",
]
