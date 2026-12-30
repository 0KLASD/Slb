#!/usr/bin/env python3
"""Freeshare -> VPLINK /links/go gate solver.

Older freeshare links resolved through a firstp payload alone.  The current
freeshare worker puts that payload behind VPLINK's ``/links/go`` gate:

  freeshare /?token=... -> vplink.in/<alias> -> article gate -> open page
    -> Turnstile + /links/go -> redirect.php -> freeshare /finish -> Telegram

VPLINK applies an anti-bypass delay to the alias session, rotates the exit IP
through the built-in edge proxy, and protects the literal ``/links/go`` path
with a Cloudflare challenge.  The local Turnstile solve yields a clearance
cookie for that same VPLINK origin which is carried into the POST, and the
returned redirect is fetched as ``/redirect.php/?tok=...`` (trailing slash) to
reach the same CakePHP route without a literal-path WAF challenge.

All VPLINK and freeshare requests are made over one pinned edge exit.  The
cooldown is measured from the first alias request; the page is fetched again
near release so the signed aro token is fresh, Turnstile is solved in a local
Chromium launched behind a small CONNECT proxy, and the form is posted after
the cooldown.  Python and Node resolvers both call this module so their
behaviour stays identical.
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import requests
    from urllib3.util.ssltransport import SSLTransport
except Exception:  # pragma: no cover - resolver already needs requests
    requests = None
    SSLTransport = None

UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)
FREESHARE_HOST = "freeshare.thankyoucloudflare.workers.dev"
BYPASSER_HOST = "bypasser.culturedalliance.workers.dev"
VPLINK_HOST = "vplink.in"
# The worker checks how old the alias session/signature is.  Measured runs
# reject at ~100s and succeed at 105-110s; leave a little clock headroom.
COOLDOWN_S = 112.0
DIRECT_OPEN_COOLDOWN_S = 118.0
FRESH_PAGE_AGE_S = 96.0
MIN_TOKEN_AGE_S = 16.0
SOLVER_TIMEOUT_S = 40.0
SOLVER_ATTEMPTS_RESOLVR = 2
TOTAL_DEADLINE_S = 540.0
RESOLVR_ENDPOINT = "https://api.resolvr.com/v1/task"
TELEGRAM_DEST_RE = re.compile(r"^https?://(?:t\.me|telegram\.(?:me|dog))/", re.I)


def _log(enabled: bool, debug_fn, *args):
    if debug_fn is not None:
        try:
            debug_fn(*args)
        except Exception:
            pass
    elif enabled:
        print("[vplink-gate]", *args, file=sys.stderr, flush=True)


class GateError(RuntimeError):
    pass


def _is_bypasser_completion(url: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url or "")
        return (
            (u.hostname or "").lower() == BYPASSER_HOST
            and re.match(r"^/c/[^/]+/?$", u.path or "") is not None
        )
    except Exception:
        return False


def _proxy_parts(proxy_url: str):
    u = urllib.parse.urlsplit(proxy_url)
    if not u.hostname:
        raise GateError("invalid edge proxy URL")
    scheme = u.scheme.lower() or "https"
    port = u.port or (443 if scheme == "https" else 80)
    return scheme, u.hostname, port, u.username, u.password


class EdgeProxy:
    """Raw CONNECT tunnels through the configured bringyour HTTPS proxy."""

    def __init__(self, proxy_url: str, timeout: float = 20.0):
        self.url = proxy_url
        self.scheme, self.host, self.port, self.username, self.password = _proxy_parts(proxy_url)
        self.timeout = timeout

    def open_tunnel(self, target_host: str, target_port: int = 443,
                    connect_timeout: float = 6.0):
        raw = socket.create_connection((self.host, self.port), timeout=connect_timeout)
        outer = raw
        if self.scheme == "https":
            outer = ssl.create_default_context().wrap_socket(raw, server_hostname=self.host)
        connect_host = target_host
        if target_host.endswith("brunhild.challenges.cloudflare.com"):
            connect_host = "104.18.94.41"
        auth = ""
        if self.username or self.password:
            cred = base64.b64encode(
                (urllib.parse.unquote(self.username or "") + ":" +
                 urllib.parse.unquote(self.password or "")).encode()
            ).decode()
            auth = f"Proxy-Authorization: Basic {cred}\r\n"
        req = (
            f"CONNECT {connect_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {connect_host}:{target_port}\r\n{auth}\r\n"
        ).encode()
        try:
            outer.sendall(req)
            hdr = b""
            while b"\r\n\r\n" not in hdr:
                d = outer.recv(4096)
                if not d:
                    raise EOFError("proxy closed connection")
                hdr += d
            first = hdr.split(b"\r\n", 1)[0]
            if b" 200" not in first:
                raise GateError("edge CONNECT failed: " + first.decode("latin1", "replace"))
        except Exception:
            try:
                outer.close()
            except Exception:
                pass
            raise
        return _Stream(outer, target_host)

    def probe_ip(self, host: str = VPLINK_HOST, connect_timeout: float = 4.0):
        st = self.open_tunnel(host, connect_timeout=connect_timeout)
        try:
            st.sendall(
                (f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                 f"User-Agent: {UA}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n").encode()
            )
            status, hdrs, setc, body = st.read_response()
            m = re.search(rb"^ip=(.+)$", body, re.M)
            if m:
                return m.group(1).decode().strip()
        finally:
            st.close()
        return None

    def open_pinned(self, host: str, target_ip: str, max_tries: int = 12,
                    connect_timeout: float = 5.0):
        last_err = None
        for _ in range(max_tries):
            st = None
            try:
                st = self.open_tunnel(host, connect_timeout=connect_timeout)
                st.sendall(
                    (f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                     f"User-Agent: {UA}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n").encode()
                )
                status, hdrs, setc, body = st.read_response()
                if status != 200:
                    st.close()
                    continue
                m = re.search(rb"^ip=(.+)$", body, re.M)
                ip = m.group(1).decode().strip() if m else None
                if ip == target_ip:
                    try:
                        st.outer.settimeout(self.timeout)
                    except Exception:
                        pass
                    return st
                st.close()
            except Exception as e:
                last_err = e
                if st is not None:
                    st.close()
        return None


class _Stream:
    def __init__(self, sock, target_host: str, wrapped: bool = False):
        self.outer = sock
        self.target_host = target_host
        self.sock = sock
        self._wrapped = wrapped
        self.buf = b""

    def _ensure_tls(self):
        # open_tunnel returns the raw CONNECT tunnel; TLS to the target is
        # wrapped on first use so open_pinned can inspect /cdn-cgi/trace.
        if self._wrapped:
            return
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["http/1.1"])
        self.sock = SSLTransport(self.outer, ctx, server_hostname=self.target_host)
        self._wrapped = True

    def _recv(self):
        self._ensure_tls()
        data = self.sock.recv(65536)
        if not data:
            raise EOFError()
        return data

    def sendall(self, data: bytes):
        self._ensure_tls()
        self.sock.sendall(data)

    def _read_until(self, marker: bytes) -> bytes:
        while marker not in self.buf:
            self.buf += self._recv()
        i = self.buf.index(marker) + len(marker)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += self._recv()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _read_chunked_raw(self) -> bytes:
        raw = b""
        while True:
            line = self._read_until(b"\r\n")
            raw += line
            size = int(line.split(b";", 1)[0].strip(), 16)
            if size == 0:
                while True:
                    tail = self._read_until(b"\r\n")
                    raw += tail
                    if tail == b"\r\n":
                        break
                return raw
            raw += self._read_exact(size)
            raw += self._read_exact(2)

    def _read_chunked(self) -> bytes:
        out = b""
        while True:
            line = self._read_until(b"\r\n")
            size = int(line.split(b";", 1)[0].strip(), 16)
            if size == 0:
                while True:
                    tail = self._read_until(b"\r\n")
                    if tail == b"\r\n":
                        break
                break
            out += self._read_exact(size)
            self._read_exact(2)
        return out

    def read_response(self, method: str = "GET"):
        head = self._read_until(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        status = int(lines[0].split()[1])
        hdrs = {}
        setc = []
        for line in lines[1:]:
            if b":" not in line:
                continue
            k, v = line.split(b":", 1)
            key = k.strip().decode("latin1").lower()
            val = v.strip().decode("latin1")
            if key == "set-cookie":
                setc.append(val)
            else:
                hdrs[key] = val
        te = hdrs.get("transfer-encoding", "").lower()
        if "chunked" in te:
            body = self._read_chunked()
        elif "content-length" in hdrs:
            body = self._read_exact(int(hdrs["content-length"]))
        elif method.upper() == "HEAD" or status in (204, 304):
            body = b""
        else:
            body = self.buf
            self.buf = b""
            try:
                while True:
                    body += self._recv()
            except EOFError:
                pass
        return status, hdrs, setc, body

    def read_response_raw(self, method: str = "GET"):
        """Return (status, headers, raw_head, raw_body) for pass-through."""
        head = self._read_until(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        status = int(lines[0].split()[1])
        hdrs = {}
        for line in lines[1:]:
            if b":" not in line:
                continue
            k, v = line.split(b":", 1)
            hdrs[k.strip().decode("latin1").lower()] = v.strip().decode("latin1")
        if method.upper() == "HEAD" or status in (204, 304):
            body = b""
        elif "chunked" in hdrs.get("transfer-encoding", "").lower():
            body = self._read_chunked_raw()
        elif "content-length" in hdrs:
            body = self._read_exact(int(hdrs["content-length"]))
        else:
            body = self.buf
            self.buf = b""
            try:
                while True:
                    body += self._recv()
            except EOFError:
                pass
        return status, hdrs, head, body

    def close(self):
        try:
            if self._wrapped:
                self.sock.close()
        except Exception:
            pass
        try:
            self.outer.close()
        except Exception:
            pass


class CookieStore:
    def __init__(self):
        self.cookies = []

    def add_set_cookies(self, host: str, set_cookies):
        for sc in set_cookies:
            parts = [p.strip() for p in sc.split(";")]
            if "=" not in parts[0]:
                continue
            name, val = parts[0].split("=", 1)
            attrs = {}
            for part in parts[1:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    attrs[k.strip().lower()] = v.strip()
                else:
                    attrs[part.strip().lower()] = True
            dom = (attrs.get("domain") or host).lstrip(".").lower()
            path = attrs.get("path", "/")
            if attrs.get("max-age") == "0" or "1970" in val:
                self.cookies = [
                    c for c in self.cookies
                    if not (c[0] == name and c[1] == dom and c[2] == path)
                ]
                continue
            self.cookies = [
                c for c in self.cookies
                if not (c[0] == name and c[1] == dom and c[2] == path)
            ]
            self.cookies.append((name, dom, path, val))

    def header(self, host: str, path: str) -> str:
        host = host.lower()
        out = []
        for name, dom, cpath, val in self.cookies:
            if (host == dom or host.endswith("." + dom)) and path.startswith(cpath):
                out.append(f"{name}={val}")
        return "; ".join(out)


class PinnedClient:
    def __init__(self, proxy: EdgeProxy, target_ip: str):
        self.proxy = proxy
        self.target_ip = target_ip
        self.conns = {}
        self.jar = CookieStore()
        self.ua = UA
        self.clearance = None
        self.gate_host = VPLINK_HOST

    def _conn(self, host: str):
        st = self.conns.get(host)
        if st is None:
            st = self.proxy.open_pinned(host, self.target_ip)
            if st is None:
                raise GateError(f"could not pin edge exit {self.target_ip} for {host}")
            try:
                st.outer.settimeout(max(20.0, float(self.proxy.timeout)))
            except Exception:
                pass
            self.conns[host] = st
        return st

    def request(self, method: str, url: str, headers=None, body=None,
                retries: int = 2, timeout: float = 20.0):
        u = urllib.parse.urlsplit(url)
        host = u.hostname
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        cookie = self.jar.header(host, urllib.parse.urlsplit(url).path or "/")
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}",
            f"User-Agent: {hdrs.get('user-agent', self.ua)}",
            f"Accept: {hdrs.get('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8')}",
            f"Accept-Language: {hdrs.get('accept-language', 'en-US,en;q=0.9')}",
            "Accept-Encoding: identity",
            "Connection: keep-alive",
        ]
        if cookie:
            lines.append(f"Cookie: {cookie}")
        skip = {
            "host", "user-agent", "accept", "accept-language", "accept-encoding",
            "connection", "cookie", "content-length",
        }
        for k, v in hdrs.items():
            if k not in skip:
                lines.append(f"{k}: {v}")
        b = body.encode() if isinstance(body, str) else (body or b"")
        if b:
            lines.append(f"Content-Length: {len(b)}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + b
        last_err = None
        for attempt in range(retries + 1):
            st = self.conns.get(host)
            if st is None:
                try:
                    st = self._conn(host)
                except Exception as e:
                    last_err = e
                    if attempt == retries:
                        raise
                    time.sleep(0.4)
                    continue
            try:
                st.sendall(raw)
                status, rh, setc, bodyb = st.read_response(method)
                try:
                    text = bodyb.decode("utf-8", "replace")
                except Exception:
                    text = ""
                self.jar.add_set_cookies(host, setc)
                if rh.get("connection", "").lower() == "close":
                    st.close()
                    self.conns.pop(host, None)
                return status, rh, setc, text
            except Exception as e:
                last_err = e
                try:
                    st.close()
                except Exception:
                    pass
                self.conns.pop(host, None)
                if attempt == retries:
                    raise
        raise last_err or GateError("request failed")

    def get(self, url: str, referer: str | None = None, **kw):
        h = {}
        if referer:
            h["Referer"] = referer
        return self.request("GET", url, headers=h, **kw)

    def close(self):
        for st in self.conns.values():
            st.close()
        self.conns = {}


# ---------------------------------------------------------------------------
# Tiny local CONNECT proxy used by the Turnstile browser
# ---------------------------------------------------------------------------

class _LocalProxyServer:
    """CONNECT proxy for one Chromium process, forwarding via the edge.

    TLS from the browser is terminated locally (Chromium is launched with
    --ignore-certificate-errors) so each upstream request can be carried over
    a tunnel pinned to the same exit IP as the VPLINK gate session.
    """

    def __init__(self, edge: EdgeProxy, target_ip: str = "",
                 cert_path: str = "", key_path: str = ""):
        self.edge = edge
        self.target_ip = target_ip
        self.cert_path = cert_path
        self.key_path = key_path
        self.server = None
        self.thread = None
        self.port = 0
        self._host_mu = threading.Lock()
        self._host_locks = {}
        self._upstreams = {}

    def _host_lock(self, host: str):
        with self._host_mu:
            lock = self._host_locks.get(host)
            if lock is None:
                lock = threading.Lock()
                self._host_locks[host] = lock
            return lock

    def _handle(self, client):
        up = None
        tls = None
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = client.recv(4096)
                if not d:
                    return
                buf += d
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n")
            method, target, _ = lines[0].decode("latin1").split(" ", 2)
            if method.upper() != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            host, port_s = target.rsplit(":", 1)
            port = int(port_s)
            host_l = host.lower()
            allowed = (
                host_l == "challenges.cloudflare.com"
                or host_l.endswith(".challenges.cloudflare.com")
                or host_l == "cloudflarecaptcha.com"
                or host_l.endswith(".cloudflarecaptcha.com")
                or host_l == "vplink.in"
                or host_l.endswith(".vplink.in")
            )
            if not allowed:
                return
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if self.target_ip:
                sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                sctx.load_cert_chain(self.cert_path, self.key_path)
                sctx.set_alpn_protocols(["http/1.1"])
                tls = sctx.wrap_socket(client, server_side=True)
                cst = _Stream(tls, host_l, wrapped=True)
                host_lock = self._host_lock(host_l)
                while True:
                    try:
                        rhead = cst._read_until(b"\r\n\r\n")
                    except Exception:
                        break
                    rlines = rhead.split(b"\r\n")
                    try:
                        rm, rt, _ = rlines[0].decode("latin1").split(" ", 2)
                    except Exception:
                        break
                    rhdr = {}
                    for line in rlines[1:]:
                        if b":" in line:
                            k, v = line.split(b":", 1)
                            rhdr[k.strip().decode("latin1").lower()] = v.strip()
                    body = b""
                    if "transfer-encoding" in rhdr and b"chunked" in rhdr["transfer-encoding"].lower():
                        body = cst._read_chunked_raw()
                    elif "content-length" in rhdr:
                        body = cst._read_exact(int(rhdr["content-length"]))
                    reqraw = rhead + body
                    if os.environ.get("VP_DEBUG"):
                        print("[local-proxy]", host_l, rm, rt[:120], "len", len(body), file=sys.stderr, flush=True)
                    resp_data = None
                    close_up = False
                    with host_lock:
                        upstream = self._upstreams.get(host_l)
                        if upstream is None:
                            upstream = self.edge.open_pinned(
                                host_l, self.target_ip, max_tries=12, connect_timeout=5.0,
                            )
                            if upstream is None:
                                tls.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                                break
                            self._upstreams[host_l] = upstream
                        try:
                            upstream.sendall(reqraw)
                            status, uhdr, raw_head, raw_body = upstream.read_response_raw(rm)
                        except Exception:
                            try:
                                upstream.close()
                            except Exception:
                                pass
                            self._upstreams.pop(host_l, None)
                            upstream = self.edge.open_pinned(
                                host_l, self.target_ip, max_tries=12, connect_timeout=5.0,
                            )
                            if upstream is None:
                                break
                            self._upstreams[host_l] = upstream
                            upstream.sendall(reqraw)
                            status, uhdr, raw_head, raw_body = upstream.read_response_raw(rm)
                        resp_data = raw_head + raw_body
                        close_up = str(uhdr.get("connection", "")).lower() == "close"
                        if close_up:
                            try:
                                upstream.close()
                            except Exception:
                                pass
                            self._upstreams.pop(host_l, None)
                    if os.environ.get("VP_DEBUG"):
                        print("[local-proxy] resp", host_l, status, "body", len(raw_body), file=sys.stderr, flush=True)
                    tls.sendall(resp_data)
                    close_cli = str(rhdr.get("connection", b"").decode("latin1")).lower() == "close"
                    if close_up or close_cli:
                        break
                return
            # Fallback when no pinned target is given: raw relay.
            try:
                up = self.edge.open_tunnel(host_l, port, connect_timeout=8.0)
                upstream_sock = up.outer
            except Exception:
                return
            if rest:
                try:
                    upstream_sock.sendall(rest)
                except Exception:
                    return

            def relay(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except Exception:
                    pass
                finally:
                    try:
                        a.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                    try:
                        b.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass

            t1 = threading.Thread(target=relay, args=(client, upstream_sock), daemon=True)
            t2 = threading.Thread(target=relay, args=(upstream_sock, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception as e:
            if os.environ.get("VP_DEBUG"):
                print("[local-proxy] error", type(e).__name__, str(e)[:120],
                      file=sys.stderr, flush=True)
        finally:
            try:
                if tls is not None:
                    tls.close()
            except Exception:
                pass
            try:
                if up is not None:
                    up.outer.close()
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass

    def start(self):
        import socketserver

        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                owner._handle(self.request)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.port

    def close(self):
        for up in list(self._upstreams.values()):
            try:
                up.close()
            except Exception:
                pass
        self._upstreams.clear()
        try:
            if self.server:
                self.server.shutdown()
                self.server.server_close()
        except Exception:
            pass
        self.server = None


# ---------------------------------------------------------------------------
# Page parsing and browser Turnstile solve
# ---------------------------------------------------------------------------

FORM_RE = re.compile(
    r"<form\b[^>]*id=[\"']go-link[\"'][^>]*action=[\"']([^\"']+)[\"'][^>]*>([\s\S]*?)</form>",
    re.I,
)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
NAME_RE = re.compile(r"name=[\"']([^\"']+)[\"']", re.I)
VALUE_RE = re.compile(r"value=[\"']([^\"']*)[\"']", re.I)
ARO_RE = re.compile(r"AroShield\.setup\(\{([\s\S]*?)\}\)")
ARO_TOKEN_RE = re.compile(r"token:\s*[\"']([^\"']+)[\"']")
WAIT_RE = re.compile(r"waitSec:\s*(\d+)")
SITE_RE = re.compile(
    r"sitekey:\s*\"([^\"]+)\"[\s\S]*?action:\s*\"([^\"]+)\"[\s\S]*?cData:\s*\"([^\"]+)\""
)


def parse_gate_page(txt: str):
    txt = txt or ""
    fm = FORM_RE.search(txt)
    if not fm:
        return None
    fields = {}
    for inp in INPUT_RE.finditer(fm.group(2)):
        tag = inp.group(0)
        nm = NAME_RE.search(tag)
        if not nm:
            continue
        val = VALUE_RE.search(tag)
        fields[nm.group(1)] = html.unescape(val.group(1)) if val else ""
    am = ARO_RE.search(txt)
    if not am:
        return None
    setup = am.group(1)
    tm = ARO_TOKEN_RE.search(setup)
    sm = SITE_RE.search(txt)
    if not (tm and sm):
        return None
    tok = tm.group(1)
    payload = {}
    try:
        p0 = tok.split(".", 1)[0]
        payload = json.loads(base64.urlsafe_b64decode(p0 + "=" * (-len(p0) % 4)).decode())
    except Exception:
        payload = {}
    wm = WAIT_RE.search(setup)
    return {
        "action_url": fm.group(1),
        "fields": fields,
        "arotok": tok,
        "payload": payload,
        "waitsec": int(wm.group(1)) if wm else 7,
        "sitekey": sm.group(1),
        "action": sm.group(2),
        "cdata": sm.group(3),
    }


def solve_antiturnstile(origin_url: str, page: dict, debug: bool, debug_fn,
                       timeout: float = SOLVER_TIMEOUT_S,
                       enabled: bool = True):
    """Primary solver: the AntiTurnstile gateway from antiturnstile_solver.py."""
    if not enabled:
        return None
    try:
        import antiturnstile_solver as ats
    except Exception as e:
        _log(debug, debug_fn, "antiturnstile unavailable:", str(e)[:140])
        return None
    token = ats.solve(
        origin_url,
        page.get("sitekey") or "",
        page.get("action") or None,
        cdata=page.get("cdata") or None,
        timeout=max(30.0, timeout),
        debug_fn=debug_fn,
    )
    if token:
        _log(debug, debug_fn, "antiturnstile solved")
        return {"token": token, "cookies": [], "proxy_ip": ""}
    _log(debug, debug_fn, "antiturnstile returned no token")
    return None


def solve_cloudflare_clearance(proxy_url: str, debug: bool, debug_fn,
                                timeout: float = 35.0,
                                host: str = VPLINK_HOST):
    """Solve the /links/go Cloudflare managed challenge locally.

    Uses proofofbots/cloudflare-challenge-solver (no browser) and returns the
    clearance cookie, the matching Chrome UA/header set and the exit address
    the solve ran through.  The gate session is then re-pinned to that exit so
    both the VPLINK token IP and cf_clearance agree.
    """
    if not proxy_url:
        return None
    try:
        import warnings
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
        from cloudflare_challenge_solver import solve as cf_solve
    except Exception as e:
        _log(debug, debug_fn, "cloudflare-challenge-solver unavailable:", str(e)[:120])
        return None
    try:
        res = cf_solve(
            f"https://{host}/links/go",
            proxy=proxy_url,
            wait=max(20.0, min(float(timeout), 45.0)),
            clearance_only=True,
        )
    except Exception as e:
        _log(debug, debug_fn, "cloudflare clearance solve failed:", str(e)[:160])
        return None
    if not isinstance(res, dict) or not res.get("cleared"):
        _log(debug, debug_fn, "cloudflare clearance not cleared:",
             (res or {}).get("verdict"), (res or {}).get("verdict_text"))
        return None
    cookies = []
    for c in res.get("cookies") or []:
        if isinstance(c, dict) and c.get("name") == "cf_clearance" and c.get("value"):
            cookies.append({"name": "cf_clearance", "value": str(c["value"])})
    if not cookies:
        _log(debug, debug_fn, "cloudflare clearance had no cf_clearance cookie")
        return None
    exit_ip = res.get("exit_address") or ((res.get("exit") or {}).get("address") or "")
    if not exit_ip:
        _log(debug, debug_fn, "cloudflare clearance had no exit address")
        return None
    headers = {}
    for pair in res.get("headers") or []:
        if isinstance(pair, (list, tuple)) and len(pair) >= 2:
            k = str(pair[0]).lower()
            if k not in ("cookie", "host", "content-length"):
                headers[k] = str(pair[1])
    ua = res.get("user_agent") or headers.get("user-agent") or UA
    _log(debug, debug_fn, "cloudflare clearance solved",
         "exit", exit_ip, "ua", ua[:48], "elapsed", res.get("elapsed_ms"))
    return {
        "cookies": cookies,
        "headers": headers,
        "user_agent": ua,
        "exit_ip": exit_ip,
    }


def solve_resolvr(edge: EdgeProxy, origin_url: str, page: dict, key: str,
                  debug: bool, debug_fn, timeout: float = SOLVER_TIMEOUT_S):
    """Solve the VPLINK Turnstile widget with the paid Resolvr API."""
    if not key or requests is None:
        _log(debug, debug_fn, "resolvr unavailable (missing key or requests)")
        return None
    payload = {
        "type": "cloudflare_turnstile",
        "url": origin_url,
        "params": {
            "sitekey": page["sitekey"],
            "data": {
                "action": page["action"],
                "cdata": page["cdata"],
            },
        },
    }
    # Resolvr cannot reach the built-in HTTPS bringyour proxy; let it solve
    # from its own exit there. Plain HTTP proxies (e.g. custom residential
    # tunnels) are passed through so the token comes from the pinned exit.
    if edge.url.lower().startswith("http://"):
        payload["proxy"] = edge.url
    headers = {"Authorization": f"Bearer {key}"}
    try:
        submitted = requests.post(
            RESOLVR_ENDPOINT, json=payload, headers=headers,
            timeout=max(15.0, min(timeout, 30.0)),
        )
        if submitted.status_code >= 400 and "proxy" in payload:
            _log(debug, debug_fn, "resolvr proxy rejected; retrying without proxy",
                 submitted.text[:100])
            payload.pop("proxy", None)
            submitted = requests.post(
                RESOLVR_ENDPOINT, json=payload, headers=headers,
                timeout=max(15.0, min(timeout, 30.0)),
            )
        submitted.raise_for_status()
        data = submitted.json()
        task_id = data.get("task_id")
    except Exception as e:
        _log(debug, debug_fn, "resolvr submit failed:", str(e)[:160])
        return None
    if not task_id:
        _log(debug, debug_fn, "resolvr returned no task_id:", str(data)[:120])
        return None
    _log(debug, debug_fn, "resolvr task", task_id)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            polled = requests.get(
                f"{RESOLVR_ENDPOINT}/{task_id}", headers=headers,
                timeout=max(15.0, min(timeout, 30.0)),
            ).json()
        except Exception as e:
            _log(debug, debug_fn, "resolvr poll failed:", str(e)[:120])
            time.sleep(0.3)
            continue
        status = polled.get("status")
        if status == "completed":
            token = (polled.get("data") or {}).get("token")
            if token:
                _log(debug, debug_fn, "resolvr solved")
                return {"token": token, "cookies": [], "proxy_ip": ""}
            _log(debug, debug_fn, "resolvr completed without token")
            return None
        if status in ("failed", "error"):
            _log(debug, debug_fn, "resolvr solve failed:",
                 str(polled.get("error") or polled.get("message") or "")[:160])
            return None
        time.sleep(0.2)
    _log(debug, debug_fn, "resolvr solve timed out")
    return None


def solve_turnstile(edge: EdgeProxy, origin_url: str, page: dict,
                    debug: bool, debug_fn, timeout: float = SOLVER_TIMEOUT_S,
                    target_ip: str = ""):
    try:
        from patchright.sync_api import sync_playwright
    except Exception as e:
        _log(debug, debug_fn, "patchright unavailable:", str(e))
        return None
    try:
        import turnstile_solver as ts
    except Exception as e:
        _log(debug, debug_fn, "local solver helpers unavailable:", str(e))
        return None
    chrome = ts._find_chrome()
    if not chrome:
        return None
    xvfb_proc = None
    display = os.environ.get("DISPLAY")
    if sys.platform.startswith("linux") and not display:
        xvfb_proc, display = ts._start_xvfb()
        if not display:
            return None
    env = os.environ.copy()
    if display:
        env["DISPLAY"] = display
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
              "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        env.pop(k, None)
    args = [a for a in ts.CHROME_ARGS if a != "--no-proxy-server"]
    args += ["--ignore-certificate-errors"]
    profile = tempfile.mkdtemp(prefix="vplink-gate-")
    cert_dir = tempfile.mkdtemp(prefix="vplink-gate-cert-") if target_ip else ""
    cert_path = os.path.join(cert_dir, "mitm_cert.pem") if cert_dir else ""
    key_path = os.path.join(cert_dir, "mitm_key.pem") if cert_dir else ""
    if target_ip:
        try:
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", key_path, "-out", cert_path, "-days", "2",
                    "-nodes", "-subj", "/CN=vplink.in",
                    "-addext", (
                        "subjectAltName=DNS:vplink.in,DNS:*.vplink.in,"
                        "DNS:challenges.cloudflare.com,"
                        "DNS:*.challenges.cloudflare.com,"
                        "DNS:cloudflarecaptcha.com,DNS:*.cloudflarecaptcha.com"
                    ),
                ],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except Exception as e:
            shutil.rmtree(profile, ignore_errors=True)
            if cert_dir:
                shutil.rmtree(cert_dir, ignore_errors=True)
            _log(debug, debug_fn, "solver cert generation failed:", str(e)[:120])
            return None
    local_proxy = _LocalProxyServer(
        edge, target_ip=target_ip, cert_path=cert_path, key_path=key_path,
    )
    port = local_proxy.start()
    token = None
    cookies_out = []
    # The MITM proxy pins every upstream tunnel to target_ip, so the browser
    # exit is the pinned session IP by construction.
    proxy_ip = target_ip
    _log(debug, debug_fn, "solver proxy exit", proxy_ip or "unknown")
    try:
        sitekey = page["sitekey"]
        action = page["action"]
        cdata = page["cdata"]
        syn_html = f"""<!doctype html><html><body><div id="aro-ts"></div>
<script>
window.__tok='';
window.aroTsLoad=function(){{
 try {{
  window.turnstile.render('#aro-ts', {{ sitekey: "{sitekey}", action: "{action}", cData: "{cdata}", callback: function(t){{ window.__tok=t; var i=document.createElement('input'); i.type='hidden'; i.name='cf-turnstile-response'; i.value=t; document.body.appendChild(i); }}, 'error-callback': function(e){{ window.__err=String(e); }} }});
 }} catch(e) {{ window.__err=String(e); }}
}};
</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=aroTsLoad" async defer></script>
</body></html>"""
        with sync_playwright() as pw:
            ctx = pw.chromium.launch_persistent_context(
                profile,
                executable_path=chrome,
                headless=False,
                args=args + [f"--proxy-server=http://127.0.0.1:{port}"],
                no_viewport=False,
                env=env,
                proxy={"server": f"http://127.0.0.1:{port}"},
                ignore_https_errors=True,
            )
            try:
                pg = ctx.pages[0] if ctx.pages else ctx.new_page()

                def handler(route):
                    req = route.request
                    if req.url == origin_url:
                        route.fulfill(status=200, content_type="text/html", body=syn_html)
                        return
                    route.continue_()

                pg.route("**/*", handler)
                try:
                    pg.goto(origin_url, wait_until="domcontentloaded", timeout=30000)
                except Exception:
                    pass
                started = time.time()
                deadline = started + timeout
                last_err = ""
                while time.time() < deadline:
                    time.sleep(0.25)
                    try:
                        tok = pg.evaluate(
                            "() => window.__tok || "
                            "(document.querySelector('input[name=\"cf-turnstile-response\"]')||{}).value || ''"
                        )
                    except Exception:
                        tok = ""
                    if tok:
                        token = tok
                        break
                    try:
                        last_err = pg.evaluate("() => window.__err || ''") or last_err
                    except Exception:
                        pass
                    if last_err:
                        break
                if not token:
                    _log(debug, debug_fn, "turnstile timeout",
                         round(time.time() - started, 1), "s", last_err[:120])
                try:
                    cookies_out = ctx.cookies()
                except Exception:
                    cookies_out = []
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass
    except Exception as e:
        _log(debug, debug_fn, "turnstile solve error:", str(e)[:160])
    finally:
        shutil.rmtree(profile, ignore_errors=True)
        if cert_dir:
            shutil.rmtree(cert_dir, ignore_errors=True)
        try:
            local_proxy.close()
        except Exception:
            pass
        if xvfb_proc is not None:
            try:
                xvfb_proc.terminate()
            except Exception:
                pass
    if not token:
        return None
    return {"token": token, "cookies": cookies_out, "proxy_ip": proxy_ip}


# ---------------------------------------------------------------------------
# Gate walk / resolution
# ---------------------------------------------------------------------------

META_RE = re.compile(
    r"(?:window\.location\.href|document\.location\.href|window\.location|location\.href)"
    r"\s*=\s*[\"']([^\"']+)[\"']",
    re.I,
)


def _gate_walk(cli: PinnedClient, alias_url: str, debug: bool, debug_fn, trace: list):
    cur, ref = alias_url, None
    for hop in range(25):
        trace.append(cur)
        st, rh, setc, txt = cli.get(cur, referer=ref)
        _log(debug, debug_fn, "gate hop", hop, cur[:100], st, len(txt))
        loc = rh.get("location")
        if st in (301, 302, 303, 307, 308) and loc:
            ref, cur = cur, urllib.parse.urljoin(cur, loc)
            continue
        if st != 200:
            raise GateError(f"vplink gate HTTP {st} at {cur[:100]}")
        low = txt.lower()
        if "vpn detected" in low or "just a moment" in low:
            raise GateError("vplink gate blocked on this edge exit")
        host = urllib.parse.urlparse(cur).hostname or ""
        # The open page carries an inline ad-click handler that reassigns
        # window.location.href to an asiafilm article.  Treat the go-link form
        # as authoritative before scanning page JS for real redirects.
        if host.endswith(VPLINK_HOST) and "go-link" in txt:
            parsed = parse_gate_page(txt)
            if not parsed:
                raise GateError("vplink gate page has no go-link payload")
            return parsed, cur, ref or "https://pipefitter.in/studyinsurances/learn_more.php"
        gate = META_RE.search(txt)
        if gate:
            ref, cur = cur, urllib.parse.urljoin(cur, gate.group(1).replace("\\/", "/"))
            continue
        if "learn_more.php" in txt and host != VPLINK_HOST:
            cli.jar.cookies = [
                c for c in cli.jar.cookies
                if c[0] not in ("user_eiop", "uopusi", "iotes", "user_in")
            ]
            cli.jar.add_set_cookies(
                host,
                ["adcadg=insurance,online_colleges,study_abroad,finance,loan; path=/"],
            )
            hm = re.search(r"href=[\"']([^\"']*learn_more\.php[^\"']*)[\"']", txt, re.I)
            nxt = (
                urllib.parse.urljoin(cur, html.unescape(hm.group(1)).replace("&amp;", "&"))
                if hm else urllib.parse.urljoin(cur, "/studyinsurances/learn_more.php")
            )
            ref, cur = cur, nxt
            continue
    raise GateError("vplink gate hop limit")


def _proxy_variants(proxy_url: str):
    variants = [proxy_url]
    m = re.search(r"edge-(\d+)", proxy_url or "")
    if m:
        for edge in ("4", "7", "1", "0"):
            alt = re.sub(r"edge-\d+", "edge-" + edge, proxy_url)
            if alt not in variants:
                variants.append(alt)
    return variants


def resolve_linkforge_token(token: str, proxy_url: str = "", debug: bool = False,
                            debug_fn=None, timeout: float = 20.0,
                            use_resolvr: bool = False,
                            resolvr_key: str = "",
                            use_antiturnstile: bool = True,
                            use_local_solver: bool = True) -> dict:
    """Return {ok, url, handled, error, trace} for a freeshare token."""
    trace = []
    if not proxy_url:
        # --proxy '' asks for a direct connection.  The pinning/cooldown path
        # needs a residential edge; leave the legacy direct flow untouched.
        return {"ok": False, "handled": False, "url": None, "trace": trace}

    root_url = f"https://{FREESHARE_HOST}/?token={token}"
    root_headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://url.shortners.workers.dev/",
    }
    variants = _proxy_variants(proxy_url)
    deadline = time.time() + TOTAL_DEADLINE_S
    last_error = "vplink gate failed"
    gate_attempted = False
    gate_trace = []

    def probe_variant(proxy_url_i):
        edge = EdgeProxy(proxy_url_i, timeout=timeout)
        found = []
        seen_ip = set()
        for _ in range(2):
            try:
                ip = edge.probe_ip(VPLINK_HOST)
            except Exception:
                continue
            if ip and ip not in seen_ip:
                seen_ip.add(ip)
                found.append((proxy_url_i, edge, ip))
        return found

    for round_i in range(3):
        if time.time() > deadline:
            break
        round_candidates = []
        with ThreadPoolExecutor(max_workers=len(variants)) as pool:
            for found in pool.map(probe_variant, variants):
                round_candidates.extend(found)
        _log(debug, debug_fn, "edge exit pool:",
             [(u.split("edge-")[-1].split(".")[0], ip) for u, _, ip in round_candidates])

        for proxy_url_i, edge, ip in round_candidates:
            if time.time() > deadline:
                break
            cli = PinnedClient(edge, ip)
            attempt_trace = []
            try:
                cli._conn(VPLINK_HOST)
                st, rh, setc, body = cli.request("GET", root_url, headers=root_headers)
                edge_tag = proxy_url_i.split("edge-")[-1].split(".")[0]
                _log(debug, debug_fn, "freeshare root", edge_tag, ip, st,
                     (rh.get("location") or "")[:100])
                if st not in (301, 302, 303, 307, 308):
                    if st == 403:
                        last_error = "freeshare root blocked this exit (HTTP 403)"
                    else:
                        last_error = f"freeshare root HTTP {st}"
                    continue
                loc = urllib.parse.urljoin(root_url, rh.get("location", ""))
                host = (urllib.parse.urlparse(loc).hostname or "").lower()
                rotations = 0
                while not (host == VPLINK_HOST or host.endswith("." + VPLINK_HOST)) and rotations < 4:
                    cli.jar.cookies = [
                        c for c in cli.jar.cookies if not c[0].startswith("tg_gate_")
                    ]
                    st2, rh2, setc2, body2 = cli.request("GET", root_url, headers=root_headers)
                    if st2 not in (301, 302, 303, 307, 308):
                        _log(debug, debug_fn, "freeshare rotate", rotations + 1, ip, st2)
                        loc = ""
                        break
                    loc = urllib.parse.urljoin(root_url, rh2.get("location", ""))
                    host = (urllib.parse.urlparse(loc).hostname or "").lower()
                    _log(debug, debug_fn, "freeshare rotate", rotations + 1, ip, st2,
                         loc[:100])
                    rotations += 1
                if host == VPLINK_HOST or host.endswith("." + VPLINK_HOST):
                    cli._conn("pipefitter.in")
                    gate_attempted = True
                    try:
                        result = _resolve_gate_session(
                            cli, loc, debug, debug_fn, attempt_trace,
                            deadline=deadline, use_resolvr=use_resolvr,
                            resolvr_key=resolvr_key,
                            use_antiturnstile=use_antiturnstile,
                            use_local_solver=use_local_solver,
                        )
                        result["handled"] = True
                        result["trace"] = attempt_trace
                        return result
                    except Exception as e:
                        last_error = str(e)
                        gate_trace = attempt_trace
                        _log(debug, debug_fn, "vplink gate failed", ip, str(e)[:160])
                        continue
                if loc:
                    # A stable non-vplink destination belongs to the legacy
                    # arolinks/remso chain; let the existing walker handle it.
                    _log(debug, debug_fn, "freeshare legacy destination", loc[:100])
                    if not gate_attempted:
                        return {"ok": False, "handled": False, "url": None,
                                "error": "", "trace": []}
            except Exception as e:
                last_error = str(e)
                _log(debug, debug_fn, "root candidate failed", ip, str(e)[:140])
            finally:
                try:
                    cli.close()
                except Exception:
                    pass
        if round_i < 2:
            time.sleep(5.0)

    if gate_attempted:
        return {"ok": False, "handled": True, "url": None,
                "error": last_error, "trace": gate_trace}
    return {"ok": False, "handled": False, "url": None,
            "error": last_error, "trace": trace}


def _open_alias_page(cli: PinnedClient, alias_url: str, debug: bool, debug_fn,
                    trace: list, deadline: float | None = None):
    """Open a VPLINK alias page after its session cooldown.

    The first alias request shows a "Please Wait.. Opening Link" page that
    points at a partner gate.  The go-link open page is only served once the
    alias session is old enough, so wait out the cooldown while keeping the
    pinned edge connection alive, then request the alias with the partner gate
    as Referer.
    """
    if not trace or trace[-1] != alias_url:
        trace.append(alias_url)
    host = getattr(cli, "gate_host", VPLINK_HOST) or VPLINK_HOST
    ua = getattr(cli, "ua", UA)
    t_alias = time.time()
    headers = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    st, rh, setc, txt = cli.request("GET", alias_url, headers=headers)
    _log(debug, debug_fn, "gate alias", alias_url[:100], st, len(txt))
    if st != 200:
        raise GateError(f"vplink alias HTTP {st}")
    low = (txt or "").lower()
    if "vpn detected" in low or "just a moment" in low:
        raise GateError("vplink gate blocked on this edge exit")
    parsed = parse_gate_page(txt) if "go-link" in txt else None
    if parsed:
        return parsed, alias_url, f"https://{VPLINK_HOST}/", t_alias
    m = META_RE.search(txt)
    if not m:
        raise GateError("vplink opening page had no gate redirect")
    gate_url = urllib.parse.urljoin(alias_url, m.group(1).replace("\\/", "/"))
    # VPLINK records the accepted partner referer in the refrer/gt cookies
    # (refrer is scoped to /links/go).  The real gate chain ends at the
    # partner's learn_more.php hop, so prime those cookies with that referer
    # before waiting; /links/go rejects the form with {"url":"#"} otherwise.
    if host == VPLINK_HOST:
        gp = urllib.parse.urlsplit(gate_url)
        seg = (gp.path or "/").strip("/").split("/")[0]
        learn_path = f"/{seg}/learn_more.php" if seg else "/learn_more.php"
        learn_url = f"{gp.scheme or 'https'}://{gp.netloc}{learn_path}"
    else:
        learn_url = gate_url
    try:
        cli.request(
            "GET", alias_url,
            headers={
                "User-Agent": ua,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Referer": learn_url,
            },
        )
    except Exception:
        pass
    gate_url = learn_url
    _log(debug, debug_fn, "gate referer primed", learn_url[:120])
    remaining = t_alias + DIRECT_OPEN_COOLDOWN_S - time.time()
    if remaining > 5:
        print(
            f"[vp] vplink: waiting {int(remaining)}s for alias cooldown...",
            file=sys.stderr, flush=True,
        )
    target = time.time() + max(0.0, remaining)
    while True:
        left = target - time.time()
        if left <= 0:
            break
        if deadline is not None and time.time() >= deadline:
            raise GateError("vplink gate deadline reached")
        step = min(20.0, left)
        if deadline is not None:
            step = min(step, max(0.1, deadline - time.time()))
        time.sleep(step)
        if time.time() >= target:
            break
        try:
            cli.request(
                "GET", f"https://{host}/cdn-cgi/speculation",
                headers={"Accept": "text/event-stream"},
            )
        except Exception:
            pass
    last_st = None
    for attempt in range(12):
        if deadline is not None and time.time() >= deadline:
            raise GateError("vplink gate deadline reached")
        try:
            st2, rh2, setc2, txt2 = cli.request(
                "GET", alias_url,
                headers={
                    "User-Agent": ua,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                    "Referer": gate_url,
                },
            )
        except Exception as e:
            last_st = None
            _log(debug, debug_fn, "gate open fetch error", attempt + 1, str(e)[:120])
            time.sleep(2.0)
            continue
        last_st = st2
        _log(debug, debug_fn, "gate open fetch", st2, len(txt2 or ""),
             "attempt", attempt + 1, "age", round(time.time() - t_alias, 1))
        if st2 == 200:
            low2 = (txt2 or "").lower()
            if "vpn detected" in low2 or "just a moment" in low2:
                raise GateError("vplink open page blocked on this edge exit")
            if "go-link" in txt2:
                parsed = parse_gate_page(txt2)
                if not parsed:
                    raise GateError("vplink open page had no go-link payload")
                return parsed, alias_url, gate_url, t_alias
        # Still early or transient; keep the pinned connection alive and retry.
        time.sleep(2.0)
        try:
            cli.request(
                "GET", f"https://{host}/cdn-cgi/speculation",
                headers={"Accept": "text/event-stream"},
            )
        except Exception:
            pass
    raise GateError(
        f"vplink open page was not ready (last HTTP {last_st})"
    )


def _resolve_gate_session(cli: PinnedClient, alias_url: str, debug: bool, debug_fn,
                          trace: list, depth: int = 0,
                          deadline: float | None = None,
                          use_resolvr: bool = False,
                          resolvr_key: str = "",
                          use_antiturnstile: bool = True,
                          use_local_solver: bool = True,
                          pre_open=None,
                          t_alias_override: float | None = None) -> dict:
    if deadline is not None and time.time() > deadline:
        raise GateError("vplink gate deadline reached")
    host = getattr(cli, "gate_host", VPLINK_HOST) or VPLINK_HOST
    if depth == 0 and use_local_solver and getattr(cli, "clearance", None) is None:
        clearance = solve_cloudflare_clearance(
            cli.proxy.url, debug, debug_fn, timeout=SOLVER_TIMEOUT_S,
            host=host,
        )
        if clearance:
            if clearance["exit_ip"] != cli.target_ip:
                _log(debug, debug_fn, "gate clearance exit", clearance["exit_ip"],
                     "re-pinning from", cli.target_ip)
                try:
                    cli.close()
                except Exception:
                    pass
                cli.target_ip = clearance["exit_ip"]
            cli.ua = clearance["user_agent"]
            cli.clearance = clearance
    edge = cli.proxy
    target = cli.target_ip
    ua = getattr(cli, "ua", UA)
    if pre_open is not None:
        t_alias = t_alias_override if t_alias_override is not None else time.time()
        parsed, open_url, open_ref = pre_open
    else:
        parsed, open_url, open_ref, t_alias = _open_alias_page(
            cli, alias_url, debug, debug_fn, trace, deadline=deadline,
        )
    _log(debug, debug_fn, "gate open", open_url, "age", round(time.time() - t_alias, 1))
    if parsed["payload"].get("ip") != target:
        raise GateError(
            "session exit mismatch: token IP %s != pinned %s"
            % (parsed["payload"].get("ip"), target)
        )
    # Wait for the alias session cooldown, pinging the pinned stream so the
    # edge provider stays attached.  The open page's Turnstile parameters are
    # stable for the session; after solving, reload it for a fresh signed
    # arolinks token and post once the page's 10s gate timer has elapsed.
    def ping_until(age):
        rem0 = age - (time.time() - t_alias)
        if rem0 > 5:
            print(
                f"[vp] vplink: waiting {int(rem0)}s for gate cooldown...",
                file=sys.stderr, flush=True,
            )
        while time.time() - t_alias < age:
            if deadline is not None and time.time() >= deadline:
                raise GateError("vplink gate deadline reached")
            time.sleep(min(12.0, max(0.0, age - (time.time() - t_alias))))
            try:
                cli.request(
                    "GET", "https://vplink.in/cdn-cgi/speculation",
                    headers={"Accept": "text/event-stream"},
                )
            except Exception as e:
                _log(debug, debug_fn, "vplink keepalive failed:", str(e)[:100])
                # try to reconnect; raises if the pinned exit is gone
                cli._conn(VPLINK_HOST)

    ping_until(FRESH_PAGE_AGE_S)
    attempts = 0
    final_page = None
    token = None
    solver_cookies = []
    solve_page = parsed
    used_antiturnstile = False
    max_attempts = SOLVER_ATTEMPTS_RESOLVR if use_resolvr else 4
    while attempts < max_attempts:
        _log(debug, debug_fn, "solve token age",
             round(time.time() - (solve_page["payload"].get("ts") or time.time()), 1),
             "session age", round(time.time() - t_alias, 1))
        if attempts == 0:
            print(
                f"[vp] vplink: solving verification (attempt 1/{max_attempts})...",
                file=sys.stderr, flush=True,
            )
        else:
            print(
                f"[vp] vplink: solving verification (attempt {attempts + 1}/{max_attempts})...",
                file=sys.stderr, flush=True,
            )
        solved = solve_antiturnstile(
            open_url, solve_page, debug, debug_fn, timeout=SOLVER_TIMEOUT_S,
            enabled=use_antiturnstile,
        )
        used_antiturnstile = bool(solved)
        if not solved:
            if use_resolvr:
                solved = solve_resolvr(
                    edge, open_url, solve_page, resolvr_key, debug, debug_fn,
                    timeout=SOLVER_TIMEOUT_S,
                )
            else:
                solved = solve_turnstile(
                    edge, open_url, solve_page, debug, debug_fn, timeout=SOLVER_TIMEOUT_S,
                    target_ip=target,
                )
        attempts += 1
        if solved and solved.get("token"):
            # The Turnstile widget parameters (sitekey/action/cData) stay
            # stable across reloads of the same alias session, while the
            # signed arolinks token is per-response.  Solve first, then fetch
            # a fresh signed page and post once its 10s gate timer has aged
            # about 11s.  This keeps the worker's freshness window satisfied
            # regardless of how long the browser solve itself took.
            st, rh, setc, fresh_txt = cli.request(
                "GET", open_url,
                headers={
                    "Referer": open_ref,
                    "User-Agent": ua,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
            )
            if st != 200:
                _log(debug, debug_fn, "fresh page after solve HTTP", st)
                continue
            fresh_page = parse_gate_page(fresh_txt)
            if not fresh_page:
                _log(debug, debug_fn, "fresh page after solve had no go-link form")
                continue
            if fresh_page["payload"].get("ip") != target:
                raise GateError("fresh token IP does not match pinned edge exit")
            if (
                fresh_page["sitekey"] != solve_page["sitekey"]
                or fresh_page["action"] != solve_page["action"]
                or fresh_page["cdata"] != solve_page["cdata"]
            ):
                _log(debug, debug_fn, "captcha params changed on fresh page; re-solving")
                solve_page = fresh_page
                continue
            solver_ip = solved.get("proxy_ip") or ""
            if solver_ip and solver_ip != target:
                _log(debug, debug_fn, "turnstile exit differs", solver_ip,
                     "pinned", target)
            token = solved["token"]
            solver_cookies = solved.get("cookies") or []
            final_page = fresh_page
            break
        _log(debug, debug_fn, "turnstile attempt", attempts, "failed")
        # Fetch a fresh page for the next solve attempt; this also rescues a
        # session that rolled its Turnstile sitekey/cData parameters.
        st, rh, setc, page_txt = cli.request(
            "GET", open_url,
            headers={
                "Referer": open_ref,
                "User-Agent": ua,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        )
        if st == 200:
            next_page = parse_gate_page(page_txt)
            if next_page and next_page["payload"].get("ip") == target:
                solve_page = next_page
    if not token or not final_page:
        raise GateError("VPLINK Turnstile was not solved")
    def post_go(token_val: str, cookies_val: list, page_val: dict):
        tok_ts = page_val["payload"].get("ts") or time.time()
        release_at = max(t_alias + COOLDOWN_S, tok_ts + MIN_TOKEN_AGE_S)
        rem = release_at - time.time()
        _log(debug, debug_fn, "release wait", round(rem, 1),
             "session age", round(time.time() - t_alias, 1),
             "token age", round(time.time() - tok_ts, 1))
        if rem > 0:
            if rem > 5:
                print(
                    f"[vp] vplink: waiting {int(rem)}s for gate timer...",
                    file=sys.stderr, flush=True,
                )
            time.sleep(rem)
        # Cloudflare challenges POST /links/go directly.  Install the local
        # solver's cf_clearance for the pinned exit, plus the Turnstile solver's
        # cookies when the browser fallback was used.
        for c in cookies_val:
            dom = (c.get("domain") or "").lower()
            if "vplink.in" in dom:
                attrs = f"domain={c.get('domain') or '.vplink.in'}; path={c.get('path') or '/'}"
                cli.jar.add_set_cookies("vplink.in", [f"{c['name']}={c['value']}; {attrs}"])
        clr = getattr(cli, "clearance", None)
        if clr:
            cli.jar.add_set_cookies(
                host,
                [f"{c['name']}={c['value']}; path=/" for c in clr.get("cookies") or []],
            )
        # The page JS sets these anti-adblock/session cookies before the form is
        # submitted; the worker rejects the go request with {"url":"#"} without them.
        cli.jar.add_set_cookies(host, ["ab=2; path=/", "PHPREFS=full; path=/"])
        _log(debug, debug_fn, "post cookies",
             [(c[0], c[2]) for c in cli.jar.cookies if c[1] == host])
        vals = dict(page_val["fields"])
        vals["_method"] = "POST"
        vals["arolinks_sec_token"] = page_val["arotok"]
        vals["cf-turnstile-response"] = token_val
        body = urllib.parse.urlencode(vals)
        headers = {}
        if clr:
            headers.update({
                k.lower(): v for k, v in (clr.get("headers") or {}).items()
                if k.lower() not in ("cookie", "host", "content-length",
                                     "accept-encoding", "accept", "referer",
                                     "sec-fetch-site", "sec-fetch-mode",
                                     "sec-fetch-user", "sec-fetch-dest",
                                     "upgrade-insecure-requests")
            })
        headers.update({
            "User-Agent": ua,
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Accept-Language": headers.get("accept-language", "en-US,en;q=0.9"),
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": f"https://{host}",
            "Referer": open_url,
            "sec-ch-ua": headers.get("sec-ch-ua", '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'),
            "sec-ch-ua-mobile": headers.get("sec-ch-ua-mobile", "?0"),
            "sec-ch-ua-platform": headers.get("sec-ch-ua-platform", '"Linux"'),
            "sec-ch-ua-platform-version": headers.get("sec-ch-ua-platform-version", '"15.0.0"'),
            "sec-ch-ua-model": headers.get("sec-ch-ua-model", '"NIC-LX2"'),
            "sec-ch-ua-arch": headers.get("sec-ch-ua-arch", '""'),
            "sec-ch-ua-bitness": headers.get("sec-ch-ua-bitness", '""'),
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "dnt": "1",
        })
        return cli.request(
            "POST", f"https://{host}/links/go", headers=headers, body=body
        )

    st, rh, setc, resp = post_go(token, solver_cookies, final_page)
    if (
        used_antiturnstile
        and st == 403
        and (
            "just a moment" in (resp or "").lower()
            or "challenge" in (rh.get("cf-mitigated") or "").lower()
        )
    ):
        # The AntiTurnstile gateway returns a widget token but not the
        # Cloudflare edge clearance cookie bound to our pinned exit, so the
        # literal /links/go WAF rejects the post. Re-solve locally in the same
        # still-valid session to obtain cf_clearance + token, then retry once.
        _log(debug, debug_fn, "links/go challenged; using local clearance fallback")
        print(
            "[vp] vplink: gate requires browser clearance; retrying with local solver...",
            file=sys.stderr, flush=True,
        )
        fallback = None
        for fb_attempt in range(2):
            if fb_attempt:
                print(
                    "[vp] vplink: local clearance attempt failed; retrying...",
                    file=sys.stderr, flush=True,
                )
            fallback = solve_turnstile(
                edge, open_url, solve_page, debug, debug_fn, timeout=SOLVER_TIMEOUT_S,
                target_ip=target,
            )
            if fallback and fallback.get("token"):
                break
        if not fallback or not fallback.get("token"):
            raise GateError("vplink links/go HTTP 403 (local clearance fallback failed)")
        st, rh, setc, fresh_txt = cli.request(
            "GET", open_url,
            headers={
                "Referer": open_ref,
                "User-Agent": ua,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        )
        if st != 200:
            raise GateError(f"vplink fresh open page after clearance HTTP {st}")
        fresh_page = parse_gate_page(fresh_txt)
        if not fresh_page:
            raise GateError("vplink fresh open page after clearance had no go-link form")
        if fresh_page["payload"].get("ip") != target:
            raise GateError("fresh token IP does not match pinned edge exit")
        if (
            fresh_page["sitekey"] != solve_page["sitekey"]
            or fresh_page["action"] != solve_page["action"]
            or fresh_page["cdata"] != solve_page["cdata"]
        ):
            raise GateError("vplink captcha params changed before clearance retry")
        token = fallback["token"]
        solver_cookies = fallback.get("cookies") or []
        final_page = fresh_page
        st, rh, setc, resp = post_go(token, solver_cookies, final_page)
    _log(debug, debug_fn, "links/go", st, (resp or "")[:160])
    if st != 200:
        raise GateError(f"vplink links/go HTTP {st}")
    try:
        payload = json.loads(resp)
    except Exception:
        payload = {}
    red = payload.get("url") or ""
    if not red or not red.startswith(("http", "/")):
        raise GateError("vplink links/go did not return a destination URL")
    red_abs = urllib.parse.urljoin(open_url, red)
    if TELEGRAM_DEST_RE.match(red_abs) or _is_bypasser_completion(red_abs):
        trace.append(red_abs)
        return {"ok": True, "url": red_abs, "handled": True,
                "via": "vplink-gate", "trace": trace}
    if "redirect.php" not in red:
        raise GateError("vplink links/go returned no redirect token")
    # /redirect.php/ avoids Cloudflare's literal-path edge challenge while
    # still reaching the same CakePHP redirect route.
    parts = urllib.parse.urlsplit(urllib.parse.urljoin(open_url, red))
    rpath = parts.path
    if rpath == "/redirect.php":
        rpath = "/redirect.php/"
    redirect_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, rpath, parts.query, ""))
    st, rh, setc, red_body = cli.request(
        "GET", redirect_url,
        headers={
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": open_url,
        },
    )
    loc = rh.get("location")
    _log(debug, debug_fn, "redirect.php", st, (loc or "")[:160])
    if st not in (301, 302, 303, 307, 308) or not loc:
        raise GateError(f"vplink redirect.php HTTP {st} without Location")
    finish = urllib.parse.urljoin(redirect_url, loc)
    if TELEGRAM_DEST_RE.match(finish) or _is_bypasser_completion(finish):
        trace.append(finish)
        return {"ok": True, "url": finish, "handled": True,
                "via": "vplink-gate", "trace": trace}
    if "freeshare" not in finish and "telegram" not in finish and "t.me" not in finish:
        raise GateError("vplink redirect landed on an unexpected host")
    trace.append(finish)
    # The worker marks the finish token redeemable only after a short delay
    # following /links/go (the capture arrived ~6s later); redeeming it
    # immediately yields the "Almost there" recovery interstitial.
    time.sleep(8.0)
    fst, frh, fsetc, fbody = cli.request(
        "GET", finish,
        headers={
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://vplink.in/",
            "sec-ch-ua": '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Linux"',
            "upgrade-insecure-requests": "1",
            "sec-fetch-site": "cross-site",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "dnt": "1",
        },
    )
    _log(debug, debug_fn, "finish", fst, (frh.get("location") or "")[:200], len(fbody))
    floc = frh.get("location")
    if fst in (301, 302, 303, 307, 308) and floc:
        final = urllib.parse.urljoin(finish, floc)
        if TELEGRAM_DEST_RE.match(final) or _is_bypasser_completion(final):
            trace.append(final)
            return {"ok": True, "url": final, "handled": True,
                    "via": "vplink-gate", "trace": trace}
        fhost = (urllib.parse.urlparse(final).hostname or "").lower()
        if (fhost == VPLINK_HOST or fhost.endswith("." + VPLINK_HOST)) and depth < 4:
            trace.append(final)
            return _resolve_gate_session(
                cli, final, debug, debug_fn, trace, depth + 1, deadline=deadline,
                use_resolvr=use_resolvr, resolvr_key=resolvr_key,
                use_antiturnstile=use_antiturnstile,
                use_local_solver=use_local_solver,
            )
        raise GateError("finish redirected to " + final[:120])
    if fst == 200 and "Almost there" in (fbody or ""):
        m = re.search(r"href=[\"']([^\"']*/finish\?[^\"']*recover=1[^\"']*)[\"']", fbody, re.I)
        if m and depth < 4:
            cont = urllib.parse.urljoin(finish, html.unescape(m.group(1)).replace("&amp;", "&"))
            r2st, r2h, r2setc, r2body = cli.request(
                "GET", cont, headers={"User-Agent": ua, "Referer": finish}
            )
            r2loc = r2h.get("location")
            _log(debug, debug_fn, "finish recover", r2st, (r2loc or "")[:160])
            if r2st in (301, 302, 303, 307, 308) and r2loc:
                nxt = urllib.parse.urljoin(cont, r2loc)
                if TELEGRAM_DEST_RE.match(nxt) or _is_bypasser_completion(nxt):
                    trace.append(nxt)
                    return {"ok": True, "url": nxt, "handled": True,
                            "via": "vplink-gate", "trace": trace}
                if VPLINK_HOST in (urllib.parse.urlparse(nxt).hostname or ""):
                    trace.append(nxt)
                    return _resolve_gate_session(
                        cli, nxt, debug, debug_fn, trace, depth + 1,
                        deadline=deadline, use_resolvr=use_resolvr,
                        resolvr_key=resolvr_key,
                        use_antiturnstile=use_antiturnstile,
                        use_local_solver=use_local_solver,
                    )
            raise GateError("freeshare recover did not reach Telegram or a vplink alias")
    raise GateError(f"freeshare finish rejected the token (HTTP {fst}, {len(fbody)} bytes)")


def resolve_vplink_direct(url: str, proxy_url: str = "", debug: bool = False,
                          debug_fn=None, timeout: float = 20.0,
                          use_resolvr: bool = False,
                          resolvr_key: str = "",
                          use_antiturnstile: bool = True,
                          use_local_solver: bool = True) -> dict:
    """Resolve a direct vplink.in/<alias> link through the /links/go gate."""
    trace = []
    host = (urllib.parse.urlparse(url).hostname or VPLINK_HOST).lower()
    if not proxy_url:
        return {"ok": False, "handled": False, "url": None,
                "error": "no proxy for direct vplink gate", "trace": trace}
    last_error = "vplink direct gate failed"
    deadline = time.time() + TOTAL_DEADLINE_S
    variants = _proxy_variants(proxy_url)
    for variant in variants:
        if time.time() >= deadline:
            last_error = "vplink direct gate deadline reached"
            break
        edge = EdgeProxy(variant, timeout=timeout)
        try:
            ip = edge.probe_ip(host)
        except Exception as e:
            last_error = str(e)
            continue
        if not ip:
            continue
        cli = PinnedClient(edge, ip)
        cli.gate_host = host
        attempt_trace = []
        try:
            cli._conn(VPLINK_HOST)
            result = _resolve_gate_session(
                cli, url, debug, debug_fn, attempt_trace,
                deadline=deadline, use_resolvr=use_resolvr,
                resolvr_key=resolvr_key,
                use_antiturnstile=use_antiturnstile,
            )
            result["handled"] = True
            result["trace"] = attempt_trace
            return result
        except Exception as e:
            last_error = str(e)
            _log(debug, debug_fn, "direct gate failed", ip, str(e)[:160])
            trace = attempt_trace or [url]
        finally:
            try:
                cli.close()
            except Exception:
                pass
    return {"ok": False, "handled": True, "url": None,
            "error": last_error, "trace": trace or [url]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Resolve a LinkForge freeshare token through the VPLINK /links/go gate")
    ap.add_argument("token")
    ap.add_argument("--proxy", default="")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--resolvr", action="store_true",
                    help="solve the gate Turnstile with Resolvr (2 attempts)")
    ap.add_argument("--resolvr-key", default="")
    ap.add_argument("--no-antiturnstile", action="store_true",
                    help="skip the primary AntiTurnstile gateway solver")
    ap.add_argument("--no-local-solver", action="store_true",
                    help="skip the local Cloudflare/browser fallback solver")
    ap.add_argument("--direct", action="store_true",
                    help="resolve a direct vplink.in alias URL")
    args = ap.parse_args(argv)
    dbg = args.debug or bool(os.environ.get("VP_DEBUG"))
    rkey = args.resolvr_key or os.environ.get("RESOLVR_API_KEY", "")
    if args.direct:
        res = resolve_vplink_direct(
            args.token, args.proxy, debug=dbg, debug_fn=None,
            timeout=args.timeout, use_resolvr=args.resolvr, resolvr_key=rkey,
            use_antiturnstile=not args.no_antiturnstile,
            use_local_solver=not args.no_local_solver,
        )
    else:
        res = resolve_linkforge_token(
            args.token, args.proxy, debug=dbg,
            debug_fn=None, timeout=args.timeout, use_resolvr=args.resolvr,
            resolvr_key=rkey, use_antiturnstile=not args.no_antiturnstile,
        )
    print(json.dumps(res))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
