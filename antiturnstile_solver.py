#!/usr/bin/env python3
"""Primary AntiTurnstile solver gateway client.

The gateway exposes a small FastAPI interface:
  POST /createTask  {"type": "AntiTurnstile", "url", "sitekey", "action", ...}
  GET  /getTaskResult?taskId=...

It returns a Turnstile token for the requested page/action.  This module is
used as the first solver attempt by the Python and Node resolvers; existing
local-browser and Resolvr fallbacks remain available if the gateway fails.
"""

from __future__ import annotations

import os
import time

try:
    import requests
except Exception:  # pragma: no cover - resolver already requires requests
    requests = None

DEFAULT_BASE = "http://45.134.38.215:8977"
DEFAULT_KEY = "5JWJjLTg1w9Tz_BvfnI2Lpe_Nl3Y5SZH"
DEFAULT_TASK_TIMEOUT = 90.0
POLL_INTERVAL = 0.12
REQUEST_TIMEOUT = 30.0


def _disabled() -> bool:
    value = (os.environ.get("ANTITURNSTILE") or "").strip().lower()
    return value in ("off", "0", "false", "no")


def _log(debug_fn, *args):
    if debug_fn is not None:
        try:
            debug_fn(*args)
        except Exception:
            pass


def solve(
    url: str,
    sitekey: str,
    action: str | None = None,
    *,
    cdata: str | None = None,
    proxy: str | None = None,
    country: str | None = None,
    timeout: float = DEFAULT_TASK_TIMEOUT,
    debug_fn=None,
    base: str | None = None,
    key: str | None = None,
) -> str | None:
    """Return a Turnstile token, or None when the gateway is unavailable."""
    if _disabled() or requests is None:
        return None
    if not url or not sitekey:
        return None
    base_url = (base or os.environ.get("ANTITURNSTILE_BASE") or DEFAULT_BASE).rstrip("/")
    api_key = key or os.environ.get("ANTITURNSTILE_KEY") or DEFAULT_KEY
    body = {
        "type": "AntiTurnstile",
        "url": url,
        "sitekey": sitekey,
    }
    if action:
        body["action"] = action
    if cdata:
        body["cdata"] = cdata
    if proxy:
        body["proxy"] = proxy
    if country:
        body["country"] = country
    headers = {"X-API-Key": api_key}
    started = time.time()
    try:
        created = requests.post(
            base_url + "/createTask",
            json=body,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
        created.raise_for_status()
        data = created.json()
        task_id = data.get("taskId") or data.get("task_id")
    except Exception as e:
        _log(debug_fn, "antiturnstile submit failed:", str(e)[:160])
        return None
    if not task_id:
        _log(debug_fn, "antiturnstile returned no taskId:", str(data)[:120])
        return None
    _log(debug_fn, "antiturnstile task", task_id)
    deadline = time.time() + max(10.0, float(timeout))
    result = {}
    while time.time() < deadline:
        try:
            polled = requests.get(
                base_url + f"/getTaskResult?taskId={task_id}",
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )
            polled.raise_for_status()
            result = polled.json()
        except Exception as e:
            _log(debug_fn, "antiturnstile poll failed:", str(e)[:140])
            time.sleep(0.4)
            continue
        status = result.get("status")
        if status == "ready":
            token = result.get("token")
            if token:
                _log(
                    debug_fn,
                    "antiturnstile solved",
                    "solveTime", result.get("solveTime"),
                    "proxy", result.get("proxyUsed"),
                    "elapsed", round(time.time() - started, 2),
                )
                return token
            _log(debug_fn, "antiturnstile ready without token")
            return None
        if status in ("failed", "error"):
            _log(
                debug_fn,
                "antiturnstile solve failed:",
                str(result.get("error") or result.get("message") or "")[:160],
            )
            return None
        time.sleep(POLL_INTERVAL)
    _log(debug_fn, "antiturnstile solve timed out")
    return None
