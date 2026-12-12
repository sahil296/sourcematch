"""
net.py - HTTPS that doesn't hang on half-broken IPv6.

Python's urllib tries each resolved address in turn with the FULL timeout. On networks
where IPv6 is advertised but doesn't route (common on phone hotspots), a host with 4 IPv6
addresses costs 4 x timeout before IPv4 is even tried - pypi.org took 141 s that way.
Browsers and curl avoid this with Happy Eyeballs; we do the simple version:
IPv4 first, short per-address connect timeout, then the normal read timeout.
"""
from __future__ import annotations

import http.client
import os
import socket
import ssl
import time
import urllib.error
import urllib.request

CONNECT_TIMEOUT = 5.0  # per address


def connect(host: str, port: int, timeout: float | None) -> socket.socket:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)  # IPv4 first
    last: OSError | None = None
    for family, kind, proto, _, addr in infos:
        s = socket.socket(family, kind, proto)
        s.settimeout(min(CONNECT_TIMEOUT, timeout) if timeout else CONNECT_TIMEOUT)
        try:
            s.connect(addr)
            s.settimeout(timeout)
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError(f"no addresses for {host}")


class _HTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        if getattr(self, "_tunnel_host", None):  # going through a proxy: keep stdlib behaviour
            return super().connect()
        sock = connect(self.host, self.port, self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=self._context)


class _HTTPSOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https: a redirect must never silently drop TLS."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, f"refusing redirect to non-https URL: {newurl}",
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HTTPSHandler(context=ssl.create_default_context()),
                                      _HTTPSOnlyRedirects())


def urlopen(req, timeout: float = 30):
    return _opener.open(req, timeout=timeout)


# ---------------------------------------------------------------- diagnostics

def diagnose(hosts=("pypi.org", "files.pythonhosted.org", "api.osv.dev", "github.com")) -> dict:
    """Measure DNS + TCP connect per address family, and one real request each way."""
    out: dict = {"proxy_env": sorted(k for k in os.environ if k.lower().endswith("_proxy"))}
    for host in hosts:
        h: dict = {}
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as e:
            out[host] = {"dns_error": str(e)}
            continue
        for fam, label in ((socket.AF_INET, "ipv4"), (socket.AF_INET6, "ipv6")):
            addrs = [i[4] for i in infos if i[0] == fam][:2]
            res = []
            for a in addrs:
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.settimeout(3)
                t = time.perf_counter()
                try:
                    s.connect(a)
                    res.append(f"{a[0]} ok {1000 * (time.perf_counter() - t):.0f}ms")
                except OSError as e:
                    res.append(f"{a[0]} FAIL {type(e).__name__} after {time.perf_counter() - t:.1f}s")
                finally:
                    s.close()
            h[label] = res or ["no addresses"]
        out[host] = h
    url = "https://pypi.org/pypi/pip/json"
    for label, fn in (("sourcematch_http", lambda: urlopen(url, timeout=20).read(1)),
                      ("stdlib_urllib", lambda: urllib.request.urlopen(url, timeout=20).read(1))):
        t = time.perf_counter()
        try:
            fn()
            out[label] = f"ok {time.perf_counter() - t:.2f}s"
        except Exception as e:
            out[label] = f"FAIL after {time.perf_counter() - t:.1f}s: {e}"
    return out
