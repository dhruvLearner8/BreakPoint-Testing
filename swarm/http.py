"""Shared HTTP opener with a working CA bundle.

Some macOS Python builds ship without a default CA file. We try the system
bundle, then common Homebrew paths, then certifi if it is installed.
"""

from __future__ import annotations

import ssl
import urllib.request
from pathlib import Path

CA_CANDIDATES = (
    "/etc/ssl/cert.pem",
    "/private/etc/ssl/cert.pem",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/usr/local/etc/openssl/cert.pem",
)


def ssl_context() -> ssl.SSLContext:
    paths = ssl.get_default_verify_paths()
    if paths.cafile and Path(paths.cafile).is_file():
        return ssl.create_default_context()

    for candidate in CA_CANDIDATES:
        if Path(candidate).is_file():
            return ssl.create_default_context(cafile=candidate)

    try:
        import certifi  # type: ignore

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def build_opener(*handlers) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl_context()),
        *handlers,
    )
