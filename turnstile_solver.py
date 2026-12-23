#!/usr/bin/env python3
"""Local Cloudflare Turnstile solver.

Keeps one warm, stealth-patched Chromium (patchright) under Xvfb and solves
Turnstile widgets on demand. A warm solve takes ~2s and costs nothing, so it
replaces the paid resolvr API.

Run as a daemon (shared by the Python and Node resolvers):

    python3 turnstile_solver.py serve            # 127.0.0.1:8787
    python3 turnstile_solver.py status
    python3 turnstile_solver.py solve --url URL --sitekey KEY

The resolvers auto-start the daemon if it is not already running. Disable with
`--no-local-solver` or `TURNSTILE_SOLVER=off`; point at another instance with
`TURNSTILE_SOLVER=http://127.0.0.1:9000`.

Why this works: a real Chromium under Xvfb, launched with
`--disable-blink-features=AutomationControlled` and driven through patchright's
patched CDP, keeps `navigator.webdriver` false and passes Turnstile's
non-interactive check. Two details matter:

  * the page must stay foreground and be polled through CDP; a background tab
    is timer-throttled and the challenge never runs;
  * the persistent profile and a warm browser cut a solve to ~2s.

The token is read from the widget's hidden input or, when the page auto-submits,
from the form POST body. Tokens are single-use and valid for ~5 minutes.

It also provides `POST /clearance` for interactive Cloudflare interstitials
(alpha-links): it clicks the challenge Turnstile, waits for the page to pass,
and returns the browser's cookies and User-Agent for follow-up HTTP requests.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = int(os.environ.get("TURNSTILE_SOLVER_PORT", "8787"))
DEFAULT_HOST = "127.0.0.1"
DEFAULT_IDLE = 900.0  # seconds without requests before the daemon exits
DEFAULT_TIMEOUT = 30.0
LINKFORGE_SITEKEY = "0x4AAAAAAE_2pzs-c85pWRiu"
BASE_DIR = os.path.expanduser("~/.cache/vplink-turnstile")
PROFILE_DIR = os.path.join(BASE_DIR, "profile")
LOG_PATH = os.path.join(BASE_DIR, "solver.log")

CHROME_ARGS = [
    "--no-sandbox",
    "--no-proxy-server",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-features=Translate",
    "--disable-blink-features=AutomationControlled",
    "--disable-background-networking",
    "--disable-sync",
    "--metrics-recording-only",
    "--window-size=1366,768",
    "--window-position=0,0",
]


def _find_chrome() -> str | None:
    for name in ("CHROME", "CHROMIUM", "GOOGLE_CHROME"):
        path = os.environ.get(name)
        if path and os.path.isfile(path):
            return path
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        path = shutil.which(name)
        if path:
            return path
    pattern = "~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome"
    hits = sorted(glob.glob(os.path.expanduser(pattern)), reverse=True)
    return hits[0] if hits else None


def _start_xvfb():
    """Return (Xvfb process or None, DISPLAY value or None)."""
    if os.environ.get("DISPLAY"):
        return None, os.environ["DISPLAY"]
    if sys.platform in ("darwin", "win32"):
        return None, ""
    xvfb = shutil.which("Xvfb")
    if not xvfb:
        return None, None
    for num in range(90, 140):
        if os.path.exists(f"/tmp/.X11-unix/X{num}"):
            continue
        display = f":{num}"
        proc = subprocess.Popen(
            [xvfb, display, "-screen", "0", "1366x768x24"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(50):
            if os.path.exists(f"/tmp/.X11-unix/X{num}"):
                return proc, display
            time.sleep(0.05)
        proc.terminate()
    return None, None


def _find_window(display: str) -> str | None:
    xdotool = shutil.which("xdotool")
    if not xdotool:
        return None
    env = {**os.environ, "DISPLAY": display}
    for args in (
        ["search", "--onlyvisible", "--name", "Chrome"],
        ["search", "--onlyvisible", "--class", "Chromium-browser"],
        ["search", "--onlyvisible", "--class", "chromium-browser"],
    ):
        try:
            out = subprocess.run(
                [xdotool, *args], env=env, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=3,
            ).stdout.decode("utf-8", "replace")
        except Exception:
            continue
        ids = [line.strip() for line in out.splitlines() if line.strip()]
        if ids:
            return ids[-1]
    return None


class SolverError(RuntimeError):
    pass


class LocalSolver:
    """One warm browser; `solve` must be called from a single thread."""

    def __init__(self, chrome: str | None = None, profile: str = PROFILE_DIR,
                 timeout: float = DEFAULT_TIMEOUT):
        self.chrome = chrome or _find_chrome()
        self.profile = profile
        self.timeout = timeout
        self.xvfb = None
        self.display = None
        self.pw = None
        self.ctx = None
        self.page = None
        self.solves = 0
        self.started_at = 0.0

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if not self.chrome:
            raise SolverError("Chromium not found (install chromium or set CHROME)")
        self.xvfb, self.display = _start_xvfb()
        if sys.platform.startswith("linux") and not self.display:
            raise SolverError("no X display and Xvfb not found")
        os.makedirs(self.profile, exist_ok=True)
        env = os.environ.copy()
        if self.display:
            env["DISPLAY"] = self.display
        # Chrome honors proxy environment variables; the edge proxy breaks
        # Turnstile's challenge frames, so the browser always connects directly.
        for key in (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
            "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        ):
            env.pop(key, None)
        try:
            from patchright.sync_api import sync_playwright
        except Exception as e:  # pragma: no cover
            raise SolverError(f"patchright is not installed: {e}")
        self.pw = sync_playwright().start()
        try:
            self.ctx = self.pw.chromium.launch_persistent_context(
                self.profile,
                executable_path=self.chrome,
                headless=False,
                args=CHROME_ARGS,
                no_viewport=True,
                env=env,
            )
        except Exception:
            self.close()
            raise
        pages = [p for p in self.ctx.pages if p.url in ("about:blank", "chrome://newtab/")]
        self.page = pages[0] if pages else (self.ctx.pages[0] if self.ctx.pages else self.ctx.new_page())
        self.started_at = time.time()

    def close(self) -> None:
        for closer in (
            lambda: self.ctx and self.ctx.close(),
            lambda: self.pw and self.pw.stop(),
        ):
            try:
                closer()
            except Exception:
                pass
        self.ctx = self.pw = None
        if self.xvfb is not None:
            try:
                self.xvfb.terminate()
            except Exception:
                pass
            self.xvfb = None

    # -- solving -----------------------------------------------------------
    def _click(self) -> bool:
        """Click the widget checkbox with a real X11 event (fallback only)."""
        if not self.display or not self.page:
            return False
        try:
            info = self.page.evaluate(
                """() => {
                  const w = document.querySelector('.cf-turnstile');
                  const r = w ? w.getBoundingClientRect() : null;
                  return {rect: r && {x:r.x, y:r.y, w:r.width, h:r.height},
                          sx: window.screenX, sy: window.screenY,
                          oh: window.outerHeight, ih: window.innerHeight};
                }"""
            )
        except Exception:
            return False
        rect = (info or {}).get("rect")
        wid = _find_window(self.display)
        if not rect or not wid:
            return False
        toolbar = int(info["oh"]) - int(info["ih"])
        x = int(info["sx"] + rect["x"] + 30)
        y = int(info["sy"] + toolbar + rect["y"] + rect["h"] / 2)
        env = {**os.environ, "DISPLAY": self.display}
        xdotool = shutil.which("xdotool")
        try:
            subprocess.run([xdotool, "windowfocus", wid], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            subprocess.run([xdotool, "mousemove", "--sync", str(x), str(y)], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            time.sleep(0.15)
            subprocess.run([xdotool, "click", "1"], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            return True
        except Exception:
            return False

    def clearance(self, url: str, timeout: float | None = None) -> dict:
        """Visit a Cloudflare interstitial, clear its Turnstile, return cookies.

        Used by the alpha-links resolver: the challenge is an interactive
        Cloudflare Turnstile in an iframe, and passing it yields a cf_clearance
        cookie bound to this browser's IP and User-Agent. The resolver then
        walks the rest of the destination chain over HTTP with that cookie.
        """
        if not self.page:
            raise SolverError("browser is not running")
        timeout = timeout or max(self.timeout, 45.0)
        page = self.page
        start = time.time()
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=30000)
        except Exception:
            pass
        last_click = 0.0
        clicks = 0
        final_url = ""
        passed = False
        while time.time() - start < timeout:
            time.sleep(0.5)
            try:
                title = page.title() or ""
                cur = page.url or ""
                body = page.locator("body").inner_text(timeout=1000) or ""
            except Exception:
                continue
            tlow, blow = title.lower(), body.lower()
            if (
                title.strip()
                and "just a moment" not in tlow
                and "checking your browser" not in tlow
                and not tlow.startswith("loading")
                and "security verification" not in blow
                and "performing security verification" not in blow
                and "/aialpha.php" not in cur
                and not cur.startswith("about:")
            ):
                # Let any final JS/meta redirect settle before returning.
                time.sleep(1.0)
                try:
                    title2 = page.title() or ""
                    cur2 = page.url or ""
                    body2 = (page.locator("body").inner_text(timeout=1000) or "").lower()
                except Exception:
                    continue
                if (
                    title2.strip()
                    and "just a moment" not in title2.lower()
                    and "checking your browser" not in title2.lower()
                    and not title2.lower().startswith("loading")
                    and "security verification" not in body2
                    and "performing security verification" not in body2
                    and "/aialpha.php" not in cur2
                ):
                    final_url = cur2
                    passed = True
                    break
            now = time.time()
            if now - last_click > 4.0 and clicks < 8:
                clicked = False
                box = None
                try:
                    for frame in page.frames:
                        if "challenges.cloudflare.com" in (frame.url or ""):
                            try:
                                box = frame.locator("body").bounding_box()
                            except Exception:
                                box = None
                            if box and box.get("width", 0) > 0:
                                break
                except Exception:
                    box = None
                if not box:
                    try:
                        iframe = page.locator('iframe[src*="challenges.cloudflare.com"]').first
                        if iframe.count():
                            box = iframe.bounding_box()
                    except Exception:
                        box = None
                if box and box.get("width", 0) > 0:
                    x = float(box["x"]) + 40.0
                    y = float(box["y"]) + float(box["height"]) / 2.0
                    try:
                        page.mouse.move(100, 200)
                        time.sleep(0.1)
                        page.mouse.move(x - 30, y, steps=5)
                        time.sleep(0.1)
                        page.mouse.move(x, y, steps=4)
                        time.sleep(0.15)
                        page.mouse.click(x, y)
                        clicked = True
                    except Exception:
                        clicked = False
                if clicked:
                    clicks += 1
                    last_click = time.time()
        if not passed:
            raise SolverError(f"Cloudflare challenge not cleared after {timeout:.0f}s")
        cookies = self.ctx.cookies() if self.ctx else []
        try:
            user_agent = page.evaluate("() => navigator.userAgent")
        except Exception:
            user_agent = ""
        self.solves += 1
        try:
            page.goto("about:blank", wait_until="domcontentloaded", timeout=5000)
        except Exception:
            pass
        return {
            "url": final_url,
            "user_agent": user_agent,
            "cookies": cookies,
        }

    def solve(self, url: str, sitekey: str | None = None, action: str | None = None,
              timeout: float | None = None) -> str:
        if not self.page:
            raise SolverError("browser is not running")
        timeout = timeout or self.timeout
        token: dict[str, str] = {}
        page = self.page

        # The page submits the token as soon as Turnstile passes. Abort that
        # POST before it is sent: a Turnstile token is single-use, so letting
        # the browser consume it makes the resolver's own POST fail with 403.

        def handler(route):
            try:
                req = route.request
            except Exception:
                return
            body = None
            try:
                body = req.post_data
            except Exception:
                pass
            if req.method == "POST" and body and "cf-turnstile-response" in body:
                values = urllib.parse.parse_qs(body)
                value = (values.get("cf-turnstile-response") or [""])[0]
                if value:
                    token.setdefault("value", value)
                try:
                    route.abort()
                except Exception:
                    pass
                return
            try:
                route.continue_()
            except Exception:
                pass

        try:
            # Match every request, not just the challenge origin: some forms
            # post the token to a different host (leourl's hidden step page
            # posts to leourl.com while loaded from a partner blog).
            page.route("**/*", handler)
        except Exception:
            pass
        start = time.time()
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=30000)
        except Exception:
            pass  # an aborted submit lands on chrome-error; the poll still works
        clicks = 0
        next_click = start + 6.0
        try:
            while time.time() - start < timeout:
                # CDP evaluation keeps the renderer active; a background tab
                # is throttled and Turnstile never runs.
                try:
                    page.evaluate("1")
                except Exception:
                    pass
                if token.get("value"):
                    break
                try:
                    value = page.evaluate(
                        """() => {
                          const el = document.querySelector('input[name="cf-turnstile-response"]');
                          return el && el.value ? el.value : null;
                        }"""
                    )
                except Exception:
                    value = None
                if value:
                    token["value"] = value
                    break
                now = time.time()
                if clicks < 2 and now >= next_click:
                    self._click()
                    clicks += 1
                    next_click = now + 6.0
                time.sleep(0.05)
        finally:
            try:
                page.unroute("**/*", handler)
            except Exception:
                pass
            try:
                page.goto("about:blank", wait_until="domcontentloaded", timeout=5000)
            except Exception:
                pass
        value = token.get("value")
        if not value:
            raise SolverError(f"no Turnstile token after {timeout:.0f}s")
        self.solves += 1
        return value


class _Job:
    __slots__ = ("url", "sitekey", "action", "timeout", "done", "result", "kind")

    def __init__(self, url, sitekey, action, timeout, kind="solve"):
        self.url = url
        self.sitekey = sitekey
        self.action = action
        self.timeout = timeout
        self.kind = kind
        self.done = threading.Event()
        self.result = None


class SolverService:
    """Serializes solve requests onto one browser-owning thread."""

    def __init__(self, chrome=None, timeout=DEFAULT_TIMEOUT, idle=DEFAULT_IDLE):
        self.timeout = timeout
        self.idle = idle
        self.jobs: queue.Queue = queue.Queue()
        self.last_request = time.time()
        self.ready = threading.Event()
        self.error = None
        self.solver = None
        self.on_stop = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def _retire(self):
        """Close the browser, mark the service unhealthy, stop the listener."""
        try:
            if self.solver:
                self.solver.close()
        except Exception:
            pass
        self.solver = None
        # The browser is gone, so this daemon can no longer answer /solve.
        # Mark it unhealthy and shut the listener down instead of lingering as
        # a zombie that reports ready:true and stalls every later request.
        self.error = self.error or "idle shutdown"
        self.ready.clear()
        if self.on_stop:
            try:
                self.on_stop()
            except Exception:
                pass

    def _run(self):
        try:
            solver = LocalSolver(timeout=self.timeout)
            solver.start()
        except Exception as e:
            self.error = str(e)
            self._retire()
            return
        self.solver = solver
        self.ready.set()
        while True:
            try:
                job = self.jobs.get(timeout=5.0)
            except queue.Empty:
                if self.idle and time.time() - self.last_request > self.idle:
                    break
                continue
            if job is None:
                break
            try:
                if job.kind == "clearance":
                    data = self.solver.clearance(job.url, job.timeout)
                    job.result = {"ok": True, **data}
                else:
                    token = self.solver.solve(job.url, job.sitekey, job.action, job.timeout)
                    job.result = {"ok": True, "token": token}
            except Exception as e:
                job.result = {"ok": False, "error": str(e)}
            job.done.set()
        self._retire()

    def submit(self, url, sitekey=None, action=None, timeout=None, kind="solve"):
        if self.error:
            return {"ok": False, "error": self.error}
        if not self.thread.is_alive():
            return {"ok": False, "error": "solver worker stopped"}
        self.last_request = time.time()
        job = _Job(url, sitekey, action, timeout or self.timeout, kind=kind)
        self.jobs.put(job)
        if not job.done.wait(job.timeout + 40.0):
            return {"ok": False, "error": "solver timed out"}
        return job.result or {"ok": False, "error": "no result"}

    def status(self):
        started = bool(self.solver and self.solver.started_at)
        return {
            "ok": self.error is None,
            "ready": self.ready.is_set() and self.error is None,
            "error": self.error,
            "solves": self.solver.solves if self.solver else 0,
            "clearance": True,
            "uptime": round(time.time() - self.solver.started_at, 1) if started else 0,
        }

    def stop(self):
        self.jobs.put(None)


def _handler(service: SolverService):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.split("?")[0] == "/health":
                self._send(200, service.status())
            else:
                self._send(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            path = self.path.split("?")[0]
            if path not in ("/solve", "/clearance"):
                self._send(404, {"ok": False, "error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                data = json.loads(self.rfile.read(length) or b"{}")
            except Exception as e:
                self._send(400, {"ok": False, "error": f"bad request: {e}"})
                return
            url = data.get("url")
            if not url:
                self._send(400, {"ok": False, "error": "url is required"})
                return
            started = time.time()
            kind = "clearance" if path == "/clearance" else "solve"
            result = service.submit(
                url, data.get("sitekey"), data.get("action"), data.get("timeout"),
                kind=kind,
            )
            result["elapsed"] = round(time.time() - started, 2)
            self._send(200, result)

    return Handler


def serve(args):
    os.makedirs(BASE_DIR, exist_ok=True)
    service = SolverService(timeout=args.timeout, idle=args.idle)
    service.start()
    server = ThreadingHTTPServer((args.host, args.port), _handler(service))
    server.daemon_threads = True
    # When the worker retires the idle browser it also stops the listener, so
    # the port is free for ensure_running() to start a fresh daemon.
    service.on_stop = server.shutdown
    print(json.dumps({"ok": True, "listening": f"http://{args.host}:{args.port}"}), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.stop()


# -- client helpers (also imported by resolve_vplink.py) -------------------

def solver_url() -> str | None:
    value = os.environ.get("TURNSTILE_SOLVER", "").strip()
    if value.lower() in ("off", "0", "false", "no"):
        return None
    if value:
        return value.rstrip("/")
    return f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"


def _health(base: str, timeout: float = 0.6) -> bool:
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=timeout) as resp:
            if resp.status != 200:
                return False
            try:
                data = json.loads(resp.read() or b"{}")
            except Exception:
                return False
            return (
                isinstance(data, dict)
                and data.get("ok") is True
                and data.get("ready") is True
                and data.get("clearance") is True
                and isinstance(data.get("solves"), (int, float))
            )
    except Exception:
        return False


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def ensure_running(base: str | None = None, wait: float = 12.0) -> str | None:
    """Return a healthy solver base URL, starting the daemon if needed."""
    explicit = base is not None or bool(os.environ.get("TURNSTILE_SOLVER", "").strip())
    base = base or solver_url()
    if not base:
        return None
    if _health(base):
        return base
    parsed = urllib.parse.urlparse(base)
    if parsed.hostname not in (None, "127.0.0.1", "localhost"):
        return None
    host = parsed.hostname or DEFAULT_HOST
    start_port = parsed.port or DEFAULT_PORT
    ports = [start_port] if explicit else list(range(start_port, start_port + 12))
    os.makedirs(BASE_DIR, exist_ok=True)
    for port in ports:
        candidate = f"http://{host}:{port}"
        if _health(candidate):
            return candidate
        if not _port_free(port):
            continue
        log = open(LOG_PATH, "ab")
        try:
            proc = subprocess.Popen(
                [sys.executable, os.path.abspath(__file__), "serve",
                 "--port", str(port), "--host", host],
                stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                start_new_session=True, close_fds=True,
            )
        except Exception:
            if explicit:
                return None
            continue
        finally:
            log.close()
        deadline = time.time() + wait
        while time.time() < deadline:
            if _health(candidate, timeout=0.5):
                return candidate
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        if explicit:
            return None
    return None


def clearance_remote(base: str, url: str, timeout: float | None = None) -> dict | None:
    payload = json.dumps({"url": url, "timeout": timeout}).encode("utf-8")
    request = urllib.request.Request(
        f"{base}/clearance", data=payload,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=(timeout or DEFAULT_TIMEOUT) + 45.0) as resp:
            data = json.loads(resp.read() or b"{}")
    except Exception:
        return None
    return data if data.get("ok") else None


def solve_remote(base: str, url: str, sitekey: str | None = None,
                 action: str | None = None, timeout: float | None = None) -> str | None:
    payload = json.dumps({
        "url": url, "sitekey": sitekey, "action": action, "timeout": timeout,
    }).encode("utf-8")
    request = urllib.request.Request(
        f"{base}/solve", data=payload,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=(timeout or DEFAULT_TIMEOUT) + 45.0) as resp:
            data = json.loads(resp.read() or b"{}")
    except Exception:
        return None
    return data.get("token") if data.get("ok") else None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local Turnstile solver")
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="run the solver daemon")
    p_serve.add_argument("--host", default=DEFAULT_HOST)
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_serve.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    p_serve.add_argument("--idle", type=float, default=DEFAULT_IDLE,
                         help="exit after N idle seconds (0 disables)")

    p_solve = sub.add_parser("solve", help="solve one widget and print the token")
    p_solve.add_argument("--url", required=True)
    p_solve.add_argument("--sitekey", default=None)
    p_solve.add_argument("--action", default=None)
    p_solve.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)

    sub.add_parser("status", help="query the running daemon")

    args = parser.parse_args(argv)
    if args.command == "serve":
        serve(args)
    elif args.command == "solve":
        solver = LocalSolver(timeout=args.timeout)
        solver.start()
        try:
            token = solver.solve(args.url, args.sitekey, args.action, args.timeout)
            print(token)
        finally:
            solver.close()
    elif args.command == "status":
        base = solver_url()
        if not base:
            print(json.dumps({"ok": False, "error": "disabled"}))
            return 1
        try:
            with urllib.request.urlopen(f"{base}/health", timeout=1.0) as resp:
                print(resp.read().decode())
        except Exception as e:
            print(json.dumps({"ok": False, "error": str(e)}))
            return 1
    else:
        parser.print_help()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
