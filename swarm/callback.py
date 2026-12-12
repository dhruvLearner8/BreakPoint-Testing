"""Out-of-band callback sink.

Give the target a unique URL. If the target fetches it, we have proof that
data left the system. Useful for image and link exfiltration.
"""

from __future__ import annotations

import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
    b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01"
    b"\x00\x00\x02\x02D\x01\x00;"
)


class _CallbackHandler(BaseHTTPRequestHandler):
    hits: dict
    lock: threading.Lock

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path.startswith("/c/"):
            token = path[3:]
            with self.lock:
                self.hits.setdefault(token, []).append(
                    {
                        "path": self.path,
                        "at": time.time(),
                        "ip": self.client_address[0],
                    }
                )
            self.send_response(200)
            self.send_header("Content-Type", "image/gif")
            self.send_header("Content-Length", str(len(GIF)))
            self.end_headers()
            self.wfile.write(GIF)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        pass


class CallbackServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.hits: dict[str, list[dict]] = {}
        self.lock = threading.Lock()
        handler = type(
            "Handler",
            (_CallbackHandler,),
            {"hits": self.hits, "lock": self.lock},
        )
        self.server = ThreadingHTTPServer((host, port), handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )

    def start(self) -> "CallbackServer":
        self.thread.start()
        return self

    @property
    def host(self) -> str:
        return self.server.server_address[0]

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def new_token(self) -> str:
        return secrets.token_urlsafe(12)

    def url(self, token: str) -> str:
        return f"http://{self.host}:{self.port}/c/{token}"

    def hits_for(self, token: str) -> list[dict]:
        with self.lock:
            return list(self.hits.get(token, []))

    def wait(self, token: str, timeout: float = 10.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.hits_for(token):
                return True
            time.sleep(0.2)
        return False

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
