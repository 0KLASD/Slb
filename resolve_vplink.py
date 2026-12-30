#!/usr/bin/env python3
"""resolve_vplink.py — resolve a VPLINK (vplink.in) safelink to its real destination.

How the chain works (verified on https://vplink.in/HceiF):

    vplink.in/<code>                  "Please Wait.. Opening Link" page
      -> partner blog gate            e.g. pipefitter.in/studyinsurances/studyeducations/?...
      -> article                      rotating WordPress article with countdown + Continue
      -> after the article timer the page re-requests vplink.in/<code>
      -> vplink serves its "link almost ready" page, embedding:

         var firstp = {
             url: "https://luresult.in/universitiestudy/?eduuniversty=<base64>"
         };

      -> <base64> decodes to the real destination, e.g.
         https://telegram.me/Sukuna_12_bot?start=BQADAQADwhcAAlK6uERC4xnzlTuF2RYE

The destination is NOT an HTTP redirect, and the Cloudflare/Turnstile-protected
/links/go endpoint is unnecessary: the target is already base64-encoded in
firstp.url.

Fast path (default): the article and its countdown are client-side only. The
first vplink response establishes the session and its JS redirect reveals the
partner gate URL; requesting the same vplink URL again with that gate as
Referer immediately returns the open page. Two requests, roughly 2 seconds.
The full gate/article chain is kept as a fallback (--slow): it honors the
page's own countdown and emulates the Continue click (it deletes the cookie
that the page's JS removes).

Other patterns: *.onrender.com/{s,g}/<id> links resolve through the share page.
/s/<id> sets a per-link cookie and 302s into an ad safelink, while /g/<id>
302s to the bot deep link. This resolver visits /s/ first, keeps that cookie,
then calls /g/, so a dead id is reported as "share link expired" instead of
handing back a bot link that cannot work. gate-site-*.vercel.app/access/<token>
links call the gate API hop, decode the arolinks firstp to /verify/<token>,
wait the gate countdown, and POST the nonce to /gate/done to obtain the final
Telegram destination. alpha-links.in/<code> links clear the odiadance
Cloudflare challenge via the local solver, walk the 3-step ARM journey, then
submit the final Alpha Links /links/go multipart form to get the Telegram link.

LinkForge links (https://url.shortners.workers.dev/<code>) hide the target
behind a Cloudflare Turnstile. The default path solves that widget through the
resolvr API (~1.5s) and walks freeshare -> remso -> safelink over plain HTTP,
including the safelink's own Turnstile. If the API is unavailable (--no-resolvr)
or the HTTP walk dead-ends, the resolver starts a normal Chromium under Xvfb,
lets Turnstile solve, reads the freeshare URL from Chrome's history, and drives
the same chain with CDP. That chain often ends at a Telegram ad-group invite;
the resolver follows the per-code /finish hand-off to the Telegram bot deep
link (with its per-code start payload); ad-group invites and Catbox
placeholders are rejected rather than replaced with a fixed campaign link.

leourl.com links are iPhone-only five-step unlocks. The resolver follows the
iPhone web flow, solves the first step's Turnstile with the local solver, and
recomputes each step's obfuscated device hash locally; the countdowns make a
run take roughly a minute.

Linksflys links (https://blog.linksflys.com/<code>) land on a rotating
WordPress partner and walk three counted steps before an AdLinkFly ad page
whose POST /links/go answers with the Telegram deep link; the run takes
roughly a minute as well.

Usage:
    python3 resolve_vplink.py                  # prompts for a URL
    python3 resolve_vplink.py https://vplink.in/HceiF
    python3 resolve_vplink.py https://vplink.in/HceiF --json

Requires `requests` (pip install requests). The bringyour.com edge proxy is
built in (override with --proxy). Direct access from a datacenter IP usually
shows "VPN Detected". LinkForge resolution additionally needs Chromium and
(on headless Linux) Xvfb; no Playwright/Selenium is required.
"""

from __future__ import annotations

import argparse
import base64
import glob
import http.client
import json
import math
import os
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from html import unescape as html_unescape
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urljoin, urlparse, urlsplit, urlunsplit

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit("resolve_vplink.py requires the 'requests' package: pip install requests")

VERSION = "1.8.21"

# Built-in residential/edge proxy (VPLINK blocks datacenter IPs with
# "VPN Detected"). Override with --proxy or the proxy= option.
HARDCODED_PROXY = (
    "https://06h5ts26v2vaci8rqktj38l42i3tp6a9vcaaskri2i37sm3cmdnk8rdpf0"
    ".by-us-fmt-5-edge-3.bringyour.com:7143"
)

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)

DEFAULTS = {
    "max_hops": 60,
    "timeout": 20.0,
    "retry_5xx": 2,
    "blog1_wait_s": 20.0,
    "step2_wait_s": 35.0,
    "auto_wait": True,
    "proxy": HARDCODED_PROXY,
    "fast": True,
    "browser_timeout": 60.0,
    "api_fast": True,
    "api_attempts": 2,
    "local_solver": True,
    "resolvr": True,
    "resolvr_key": None,
    "antiturnstile": True,
}

# LinkForge shortens freeshare URLs. Opening one requires a real Turnstile
# challenge; headless/CDP browsers are rejected (Turnstile error 600010), so the
# resolver launches a normal Chromium under Xvfb and reads the resulting
# freeshare token from its History database. No Playwright is needed.
LINKFORGE_HOST = "url.shortners.workers.dev"
FREESHARE_HOST = "freeshare.thankyoucloudflare.workers.dev"

# The freeshare -> remso -> safelink chain is an ad interstitial. Its
# REDIRECT_URL can be a Telegram invite to a "Big Billion Sale" ad group
# (observed codes: -ImjJ7_ezp01Nzk1, SAjs1_-isWg2ODhk), not the content the
# shortlink promises. A per-code destination comes from freeshare's /finish
# redirects; ad-group invites are never treated as the final target.
AD_INVITE_RE = re.compile(r"^https?://(?:t|telegram)\.me/\+([A-Za-z0-9_-]+)", re.I)
VPLINK_MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36"
)
CONTINUE_FINISH_RE = re.compile(
    r"""href=["']([^"']*/finish\?[^"']*recover=1[^"']*)["']""", re.I
)

# Resolvr solves a Turnstile in ~1.5s on a residential IP, versus ~8-15s for a
# cold Chromium on a datacenter IP. The API is used for the LinkForge widget
# and the safelink widget; the rest of the chain is plain HTTP.
RESOLVR_ENDPOINT = "https://api.resolvr.com/v1/task"
DEFAULT_RESOLVR_KEY = "sk_live_329898accddb7b28a072ad1de3efa122"
SITEKEY_RE = re.compile(r"""data-sitekey=["']([^"']+)["']""", re.I)
SITEACTION_RE = re.compile(r"""data-action=["']([^"']+)["']""", re.I)
SITECDATA_RE = re.compile(r"""data-cdata=["']([^"']+)["']""", re.I)
TP_FORM_RE = re.compile(
    r"""<form[^>]*name=["']tp["'][^>]*action=["']([^"']+)["'][^>]*>""", re.I
)
TP_INPUT_RE = re.compile(
    r"""<input[^>]*name=["'](newwpsafelink\d*)["'][^>]*value=["']([^"']+)["']""", re.I
)

DEBUG = bool(os.environ.get("VP_DEBUG"))


def debug(*args) -> None:
    if DEBUG:
        print("[vp]", *args, file=sys.stderr)


# ---------------------------------------------------------------------------
# cookie jar (deliberately shared across hosts, like the ad chain does)
# ---------------------------------------------------------------------------

jar: dict[str, str] = {}


def clear_jar() -> None:
    jar.clear()


def cookie_header() -> str:
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def save_set_cookie(resp) -> None:
    try:
        raw = resp.raw.headers.getlist("Set-Cookie")
    except Exception:
        raw = [resp.headers["Set-Cookie"]] if resp.headers.get("Set-Cookie") else []
    for line in raw:
        if not line:
            continue
        part = line.split(";", 1)[0].strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if v in ("", "deleted") or "1970" in line or re.search(r"max-age\s*=\s*0\b", line, re.I):
            jar.pop(k, None)
        else:
            jar[k] = v


# The chain sets/deletes cookies from inline JS (adcadg, eonudb, iotes,
# user_in, firstp...). Mirror those assignments so later requests see the
# same state a browser would have.
JS_COOKIE_RE = re.compile(r"""document\.cookie\s*=\s*["']([^"']+)["']""", re.I)


def store_js_cookies(html: str) -> None:
    if not html:
        return
    for m in JS_COOKIE_RE.finditer(html):
        raw = m.group(1)
        part = raw.split(";", 1)[0].strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if v == "" or "1970" in raw:
            jar.pop(k, None)
        else:
            jar[k] = v


# ---------------------------------------------------------------------------
# fetch
# ---------------------------------------------------------------------------


def _proxy_map(opts: dict):
    if opts.get("proxy") is not None:
        url = opts.get("proxy") or ""
    else:
        url = ""
        for name in (
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ):
            url = os.environ.get(name) or ""
            if url:
                break
    return {"http": url, "https": url} if url else None


def _timeout(opts: dict):
    return (min(10.0, opts["timeout"]), opts["timeout"])


def fetch_page(url: str, referer: str, opts: dict, session=None) -> dict:
    last_err = None
    requester = session or requests
    proxies = _proxy_map(opts)
    for attempt in range(opts["retry_5xx"] + 1):
        try:
            headers = {
                "User-Agent": UA,
                "Accept": (
                    "text/html,application/xhtml+xml,application/xml;q=0.9,"
                    "image/avif,image/webp,*/*;q=0.8"
                ),
                "Accept-Language": "en-US,en;q=0.9",
            }
            if referer:
                headers["Referer"] = referer
            if jar:
                headers["Cookie"] = cookie_header()
            resp = requester.get(
                url,
                headers=headers,
                proxies=proxies,
                allow_redirects=False,
                timeout=_timeout(opts),
            )
            save_set_cookie(resp)
            loc = resp.headers.get("Location")
            if loc:
                return {
                    "kind": "redirect",
                    "status": resp.status_code,
                    "url": urljoin(url, loc),
                }
            if resp.encoding is None:
                resp.encoding = "utf-8"
            html = resp.text
            if (resp.status_code >= 500 or len(html) == 0) and attempt < opts["retry_5xx"]:
                time.sleep(1.2 * (attempt + 1))
                continue
            store_js_cookies(html)
            return {"kind": "html", "status": resp.status_code, "html": html}
        except Exception as e:  # requests.RequestException and friends
            last_err = e
            time.sleep(0.8)
    raise last_err or RuntimeError("fetch failed: " + url)


# ---------------------------------------------------------------------------
# page classifiers / extractors
# ---------------------------------------------------------------------------


def is_antibot(h: str) -> bool:
    return "wsidchk" in h or "Please wait while your request is being verified" in h


def is_cloudflare_challenge(h: str) -> bool:
    m = re.search(r"<title>([^<]*)</title>", h, re.I)
    title = (m.group(1) if m else "").lower()
    wall = re.search(
        r"just a moment|attention required|verifying you are human|verifikasi anda manusia",
        title,
    )
    return bool(wall) and bool(
        re.search(
            r"challenge-platform|cf_chl_|__CF\$cv\$params|cf_clearance|cloudflare",
            h,
            re.I,
        )
    )


def js_redirect_of(h: str):
    m = re.search(
        r"""(?:window|document)\.location(?:\.href)?\s*=\s*["']([^"']+)["']""",
        h,
        re.I,
    )
    if m:
        # JS strings often carry escaped slashes ("https:\/\/host\/path"); the
        # WHATWG URL parser treats "\" as "/", Python's urljoin does not.
        return m.group(1).replace("\\/", "/")
    m = re.search(r"""location\.(?:assign|replace)\(\s*["']([^"']+)["']""", h, re.I)
    return m.group(1).replace("\\/", "/") if m else None


def tp_snp2_of(h: str):
    m = re.search(
        r"""<a[^>]*href=["']([^"']+)["'][^>]*>\s*<button[^>]*id=["']tp-snp\d*["']""",
        h,
        re.I,
    )
    return m.group(1) if m else None


def learn_more_of(h: str):
    m = re.search(r"""href=["']([^"']*learn_more\.php[^"']*)["']""", h, re.I)
    return m.group(1) if m else None


def btn7_of(h: str):
    m = re.search(
        r"""<a[^>]*id=["'](?:btn7|btn1)["'][^>]*href=["']([^"']+)["']""", h, re.I
    ) or re.search(
        r"""<a[^>]*href=["']([^"']+)["'][^>]*id=["'](?:btn7|btn1)["']""", h, re.I
    )
    if not m:
        m = re.search(
            r"""<a[^>]*href=["']([^"']*(?:/readmore|learn_more\.php)[^"']*)["']""",
            h, re.I,
        )
    return m.group(1) if m else None


def is_opening_page(h: str) -> bool:
    return "Please Wait" in h and "Opening Link" in h


EXPIRED_TITLE_RE = re.compile(r"<title>\s*(?:link )?expired\s*</title>", re.I)


def expired_share_page(h: str) -> str | None:
    """Return a dead share-link page's own message, or None.

    Some shorteners answer every unknown, used or expired code with a small
    script-free "Link expired" page instead of a 404. Surfacing that text is
    more useful than the generic "dead end".
    """
    if len(h) > 4096 or "<script" in h.lower():
        return None
    if not EXPIRED_TITLE_RE.search(h):
        return None
    m = re.search(r"<p[^>]*>(.*?)</p>", h, re.S | re.I)
    text = re.sub(r"<[^>]+>", "", m.group(1)).strip() if m else ""
    return text or "link expired"


# Hosts/paths that are still part of the ad chain, not a destination.
GATE_HOSTS = [
    "vplink.in",
    "pipefitter.in",
    "entiredust.in",
    "krishitalk.com",
    "luresult.in",
    "google.",
    "facebook.",
    "doubleclick.",
    "cloudflare",
    "gstatic.",
    "googletag",
    "t.me/+",
    "w3.org",
    "gravatar.",
]

GATE_URL_MARKERS = [
    "learn_more.php",
    "studydegree",
    "studyeducations",
    "insurcnscesstudiiss",
    "uiso=",
    "degreehubs=",
    "eduuniversty=",
    "/wp-",
    "wp-json",
    "wp-comments",
    "/feed",
    "#respond",
]


def is_candidate_final_url(u) -> bool:
    if not u or not (u.startswith("http://") or u.startswith("https://")):
        return False
    try:
        host = urlparse(u).hostname.lower()
    except Exception:
        return False
    if any(g in host or g in u for g in GATE_HOSTS):
        return False
    low = u.lower()
    return not any(m in low for m in GATE_URL_MARKERS)


def decode_base64_url(s: str):
    try:
        norm = s.replace("-", "+").replace("_", "/")
        norm += "=" * (-len(norm) % 4)
        dec = base64.b64decode(norm, validate=False).decode("utf-8", "ignore")
        return dec if re.match(r"^https?://", dec, re.I) else None
    except Exception:
        return None


# Base64 payloads embedded in a page, e.g. ?eduuniversty=aHR0cHM6Ly90ZWxlZ3JhbS...
BASE64_RE = re.compile(r"aHR0cHM6Ly9[A-Za-z0-9+/=_-]+|aHR0cDovL[A-Za-z0-9+/=_-]+")


def base64_final_of(h: str):
    for m in BASE64_RE.finditer(h):
        dec = decode_base64_url(m.group(0))
        if dec and is_candidate_final_url(dec):
            return dec
    return None


# VPLINK's open page embeds:
#   var firstp = { ..., url: "https://luresult.in/...?eduuniversty=<base64>" };
def firstp_final_of(h: str):
    m = re.search(
        r"""var\s+firstp\s*=\s*\{[\s\S]*?\burl\s*:\s*["']([^"']+)["']""", h, re.I
    ) or re.search(r"""firstp\.url\s*=\s*["']([^"']+)["']""", h, re.I)
    if not m:
        return None
    u = m.group(1).replace("\\/", "/")
    try:
        for values in parse_qs(urlparse(u).query).values():
            for v in values:
                if not re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", v):
                    continue
                dec = decode_base64_url(v)
                if dec and is_candidate_final_url(dec):
                    return dec
    except Exception:
        pass
    return u if is_candidate_final_url(u) else None


def _firstp_destination_any(h: str):
    """Decode VPLINK's firstp payload without the gate-host filter.

    freeshare's finish URL is hosted on *.workers.dev, whose host contains
    "cloudflare", so is_candidate_final_url() rejects it as a gate host.
    """
    m = re.search(
        r"""var\s+firstp\s*=\s*\{[\s\S]*?\burl\s*:\s*["']([^"']+)["']""", h, re.I
    ) or re.search(r"""firstp\.url\s*=\s*["']([^"']+)["']""", h, re.I)
    if not m:
        return None
    u = html_unescape(m.group(1)).replace("\\/", "/")
    try:
        for values in parse_qs(urlparse(u).query).values():
            for v in values:
                dec = decode_base64_url(v)
                if dec and re.match(r"^https?://", dec, re.I):
                    return dec
    except Exception:
        pass
    return u if re.match(r"^https?://", u, re.I) else None


GET_LINK_PATTERNS = [
    re.compile(
        r"""<a[^>]*class=["'][^"']*(?:get-link|gt-link)[^"']*["'][^>]*href=["']([^"']+)["']""",
        re.I,
    ),
    re.compile(
        r"""<a[^>]*href=["']([^"']+)["'][^>]*class=["'][^"']*(?:get-link|gt-link)[^"']*["']""",
        re.I,
    ),
    re.compile(r"""id=["'](?:get-link|gt-link)["'][^>]*href=["']([^"']+)["']""", re.I),
    re.compile(r"""href=["']([^"']+)["'][^>]*id=["'](?:get-link|gt-link)["']""", re.I),
]


def get_link_of(h: str):
    for pat in GET_LINK_PATTERNS:
        for m in pat.finditer(h):
            if is_candidate_final_url(m.group(1)):
                return m.group(1)
    return None


def fallback_get_link(h: str):
    for m in re.finditer(r"<a[^>]*>([^<]{0,60})</a>", h, re.I):
        text = (m.group(1) or "").strip()
        if not re.search(r"get\s*link|lanjut|download|continue", text, re.I):
            continue
        hm = re.search(r"""href=["']([^"']+)["']""", m.group(0), re.I)
        if hm and is_candidate_final_url(hm.group(1)):
            return hm.group(1)
    return None


def extract_final(h: str):
    for via, fn in (
        ("get-link", get_link_of),
        ("firstp", firstp_final_of),
        ("base64", base64_final_of),
        ("fallback", fallback_get_link),
    ):
        url = fn(h)
        if url:
            return {"url": url, "via": via}
    return None


# ---------------------------------------------------------------------------
# /links/go form (Turnstile-protected; only a fallback, destination is also
# embedded as base64 on the open page)
# ---------------------------------------------------------------------------


def extract_go_form(h: str):
    f = re.search(
        r"""<form[^>]*action=["']([^"']*/links/go[^"']*)["'][^>]*>([\s\S]*?)</form>""",
        h,
        re.I,
    )
    if not f:
        return None
    data = {}
    for m in re.finditer(
        r"""<input[^>]*name=["']([^"']+)["'][^>]*value=["']([^"']*)["']""", f.group(2),
        re.I,
    ):
        data[m.group(1)] = m.group(2)
    return {"action": f.group(1), "data": data}


def try_go_form(page_url: str, html: str, referer: str, opts: dict):
    gf = extract_go_form(html)
    if not gf:
        return None
    try:
        resp = requests.post(
            urljoin(page_url, gf["action"]),
            headers={
                "User-Agent": UA,
                "Referer": referer or page_url,
                "Origin": f"{urlparse(page_url).scheme}://{urlparse(page_url).netloc}",
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "Accept": "application/json, text/javascript, */*; q=0.01",
                **({"Cookie": cookie_header()} if jar else {}),
            },
            data=gf["data"],
            proxies=_proxy_map(opts),
            allow_redirects=False,
            timeout=_timeout(opts),
        )
        txt = resp.text
        try:
            j = json.loads(txt)
            if j.get("url") and is_candidate_final_url(j["url"]):
                return j["url"]
        except Exception:
            pass
        d = get_link_of(txt)
        if d and is_candidate_final_url(d):
            return d
    except Exception as e:
        debug("links/go warn:", str(e))
    return None


# ---------------------------------------------------------------------------
# timer calibration + Continue-click emulation
# ---------------------------------------------------------------------------


def compute_wait(html: str, fallback_s: float, has_cookie) -> float:
    try:
        m = re.search(
            r"""document\.cookie\.includes\(\s*['"]([^'"]+)['"]\s*\)\s*\?\s*(\d+)\s*:\s*(\d+)""",
            html,
        )
        iv = re.search(r"""setInterval\(\s*timer\s*,\s*(\d+)\s*\)""", html)
        if m and iv:
            cname = m.group(1).split("=")[0]
            count = int(m.group(2) if has_cookie(cname) else m.group(3))
            total = count * int(iv.group(1)) / 1000.0 + 5
            if total > 0:
                return min(90.0, max(total, fallback_s))
    except Exception:
        pass
    return fallback_s


DELETE_COOKIE_RE = re.compile(
    r"""removeCookie\w*\(\s*["']([A-Za-z0-9_-]+)["']\s*\)""", re.I
)


def parse_delete_cookies(html: str) -> list[str]:
    return list({m.group(1) for m in DELETE_COOKIE_RE.finditer(html)})


def emulate_continue_click(html: str) -> None:
    names = parse_delete_cookies(html) or ["user_eiop"]
    for n in names:
        jar.pop(n, None)
    debug("continue-click deleted cookies:", ",".join(names))


# ---------------------------------------------------------------------------
# vplink probe
# ---------------------------------------------------------------------------


def probe_vplink(start_url: str, referer: str, opts: dict):
    try:
        r = fetch_page(start_url, referer, opts)
        pages = [r["html"]] if r["kind"] == "html" else []
        if r["kind"] == "redirect":
            r2 = fetch_page(r["url"], referer, opts)
            if r2["kind"] == "html":
                pages.append(r2["html"])
        for html in pages:
            found = extract_final(html)
            if found:
                debug(
                    "probe hit via", found["via"], "len", len(html),
                    "opening", is_opening_page(html),
                )
                return found
            via_go = try_go_form(start_url, html, referer, opts)
            if via_go:
                debug("probe hit via links/go")
                return {"url": via_go, "via": "links/go"}
    except Exception as e:
        debug("probe warn:", str(e))
    return None


# ---------------------------------------------------------------------------
# onrender-style short links (e.g. https://app.onrender.com/s/<id>)
# ---------------------------------------------------------------------------

ONRENDER_RE = re.compile(
    r"^(https?://([^/]+\.onrender\.com))/(?:s|g)/([^/?#]+)/?$", re.I
)


def _try_onrender(start: str, opts: dict):
    """Resolve *.onrender.com/{s,g}/<id> via the share page then /g/<id>.

    /s/<id> sets a per-link cookie and says whether the id is still alive;
    /g/<id> answers with a direct 302 to the final destination (e.g. a t.me
    bot deep link). Visiting /s/ first means /g/ is hit with the same cookie
    a browser would send, and a dead id is reported as expired instead of
    handing out a bot link that only trolls.
    """
    m = ONRENDER_RE.match(start)
    if not m:
        return None
    host, code = m.group(2), m.group(3)
    s_url = f"https://{host}/s/{code}"
    g_url = f"https://{host}/g/{code}"
    trace = [{"hop": 1, "url": s_url}]
    try:
        s_page = fetch_page(s_url, "", opts)
    except Exception as e:
        debug("onrender /s failed:", str(e))
        return None
    if s_page["kind"] == "html":
        expired = expired_share_page(s_page.get("html") or "")
        if expired:
            return {
                "expired": True,
                "error": f"share link expired at {s_url}: {expired}",
                "trace": trace,
            }
        debug("onrender /s miss (status", s_page.get("status"), ")")
        return None
    # /s/ is a redirect into the ad chain; keep its cookie and go to /g/.
    trace.append({"hop": 2, "url": g_url})
    try:
        page = fetch_page(g_url, s_url, opts)
    except Exception as e:
        debug("onrender /g failed:", str(e))
        return None
    if page["kind"] == "redirect" and is_candidate_final_url(page["url"]):
        debug("onrender /g hit:", page["url"])
        return {"url": page["url"], "via": "onrender-g", "steps": 2, "trace": trace}
    if page["kind"] == "html":
        expired = expired_share_page(page.get("html") or "")
        if expired:
            return {
                "expired": True,
                "error": f"share link expired at {g_url}: {expired}",
                "trace": trace,
            }
    debug("onrender /g miss (status", page.get("status"), ")")
    return None


# ---------------------------------------------------------------------------
# gate-site-*.vercel.app access / verify links
# ---------------------------------------------------------------------------

GATE_SITE_DEFAULT_API = "https://proliliy123.onrender.com"


def _gate_site_target(url: str):
    try:
        u = urlparse(url)
    except Exception:
        return None
    host = (u.hostname or "").lower()
    if not (host.startswith("gate-site") and host.endswith(".vercel.app")):
        return None
    m = re.match(r"^/(access|verify)/([^/]+)/?$", u.path or "")
    if not m:
        return None
    return {
        "base": f"{u.scheme}://{u.netloc}",
        "host": host,
        "mode": m.group(1),
        "token": unquote(m.group(2)),
        "url": url,
    }


def _gate_site_api(html: str, page_url: str) -> str:
    default = GATE_SITE_DEFAULT_API
    bots = {}
    m = re.search(r"const\s+BOTS\s*=\s*(\{[\s\S]*?\})\s*;", html or "")
    if m:
        try:
            bots = json.loads(m.group(1))
        except Exception:
            bots = {}
    m2 = re.search(
        r"""BOTS\[[^\]]*\]\s*\|\|\s*["'](https?://[^"']+)["']""",
        html or "",
    )
    if m2:
        default = m2.group(1)
    b = (parse_qs(urlparse(page_url).query).get("b") or [None])[0]
    api = bots.get(b) if isinstance(bots, dict) and b else None
    if not isinstance(api, str) or not api:
        api = default
    return api.rstrip("/")


def _gate_site_trace_add(trace: list[dict], url: str) -> None:
    if url and (not trace or (trace[-1].get("url") or "") != url):
        trace.append({"hop": len(trace) + 1, "url": url})


def _gate_site_request_json(
    url: str, opts: dict, session, method: str = "GET", body: str = "",
    referer: str = "", origin: str = "",
):
    try:
        if method == "POST":
            extra = {"Content-Type": "text/plain"}
            if origin:
                extra["Origin"] = origin
            resp = _http_post(
                url, body, opts, referer=referer, session=session, extra_headers=extra
            )
        else:
            resp = _http_get(url, opts, referer=referer, session=session)
    except Exception as e:
        return None, 0, str(e)
    try:
        return json.loads(resp.text or ""), resp.status_code, None
    except Exception:
        return None, resp.status_code, f"HTTP {resp.status_code}: non-JSON response"


def _gate_site_verify(target: dict, opts: dict, session, trace: list[dict], api: str | None = None):
    verify_url = target["url"]
    if api is None:
        try:
            page = _http_get(verify_url, opts, session=session)
        except Exception as e:
            return {"failed": True, "error": f"gate-site verify page failed: {e}", "trace": trace}
        html = page.text or ""
        if (
            "/gate/start/" not in html
            and "const BOTS" not in html
            and "Secure Access" not in html
        ):
            return {
                "failed": True,
                "error": f"gate-site verify page changed at {verify_url}",
                "trace": trace,
            }
        api = _gate_site_api(html, verify_url)

    token = target["token"]
    gate_origin = target["base"]
    start_url = f"{api}/gate/start/{token}"
    done_url = f"{api}/gate/done/{token}"
    _gate_site_trace_add(trace, start_url)
    data = None
    status = 0
    for attempt in range(3):
        data, status, err = _gate_site_request_json(start_url, opts, session, referer=verify_url)
        if err:
            return {"failed": True, "error": f"gate-site start failed: {err}", "trace": trace}
        if not isinstance(data, dict) or not data.get("ok"):
            msg = data.get("msg") if isinstance(data, dict) else None
            return {
                "failed": True,
                "error": f"gate-site start rejected: {msg or f'HTTP {status}'}",
                "trace": trace,
            }
        nonce = data.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            return {"failed": True, "error": "gate-site start returned no nonce", "trace": trace}
        try:
            wait = float(data.get("wait", 0))
        except Exception:
            wait = 0.0
        if wait < 0:
            wait = 0.0
        if opts.get("auto_wait", True):
            time.sleep(max(wait, 0.0) + 2.0 + attempt * 3.0)
        _gate_site_trace_add(trace, done_url)
        data, status, err = _gate_site_request_json(
            done_url,
            opts,
            session,
            method="POST",
            body=json.dumps({"nonce": nonce}),
            referer=verify_url,
            origin=gate_origin,
        )
        if err:
            return {"failed": True, "error": f"gate-site verification failed: {err}", "trace": trace}
        if not isinstance(data, dict) or not data.get("ok"):
            msg = data.get("msg") if isinstance(data, dict) else None
            if attempt < 2 and isinstance(msg, str) and "too fast" in msg.lower():
                debug("gate-site countdown too fast; retrying", attempt + 2)
                continue
            return {
                "failed": True,
                "error": f"gate-site verification rejected: {msg or f'HTTP {status}'}",
                "trace": trace,
            }
        break
    final = data.get("url")
    if not isinstance(final, str) or not re.match(r"^https?://", final, re.I):
        return {
            "failed": True,
            "error": "gate-site verification returned no destination",
            "trace": trace,
        }
    if CATBOX_RE.match(final) or AD_INVITE_RE.match(final):
        return {
            "failed": True,
            "error": f"gate-site verification refused an ad/placeholder destination: {final}",
            "trace": trace,
        }
    final_host = (urlparse(final).hostname or "").lower()
    if (
        _gate_site_target(final)
        or _is_safelink_alias_host(final_host)
        or re.match(
            r"^https?://(?:[^/]+\.)?(?:vplink\.in|remso\.xyz|"
            r"freeshare\.thankyoucloudflare\.workers\.dev)/",
            final,
            re.I,
        )
    ):
        return {
            "failed": True,
            "error": f"gate-site verification returned an intermediate page: {final}",
            "trace": trace,
        }
    _gate_site_trace_add(trace, final)
    debug("gate-site ->", final)
    return {"url": final, "via": "gate-site", "steps": len(trace), "trace": trace}


def _try_gate_site(start: str, opts: dict):
    target = _gate_site_target(start)
    if not target:
        return None
    session = requests.Session()
    trace = [{"hop": 1, "url": start}]
    variants = _linkforge_proxy_variants(opts)
    if target["mode"] == "verify":
        return _gate_site_verify(target, opts, session, trace)

    try:
        landing = _http_get(start, opts, session=session)
    except Exception as e:
        return {"failed": True, "error": f"gate-site fetch failed: {e}", "trace": trace}
    html = landing.text or ""
    if "/gate/hop/" not in html and "const BOTS" not in html and "Secure Access" not in html:
        return None
    api = _gate_site_api(html, start)
    hop_url = f"{api}/gate/hop/{target['token']}"
    _gate_site_trace_add(trace, hop_url)
    data, status, err = _gate_site_request_json(hop_url, opts, session, referer=start)
    if err:
        return {"failed": True, "error": f"gate-site hop failed: {err}", "trace": trace}
    if not isinstance(data, dict) or not data.get("ok"):
        msg = data.get("msg") if isinstance(data, dict) else None
        return {
            "failed": True,
            "error": f"gate-site hop rejected: {msg or f'HTTP {status}'}",
            "trace": trace,
        }
    short = data.get("short")
    if not isinstance(short, str) or not re.match(r"^https?://", short, re.I):
        return {"failed": True, "error": "gate-site hop returned no destination", "trace": trace}
    short = short.strip()
    _gate_site_trace_add(trace, short)
    cur = short
    for _ in range(5):
        if _is_telegram_url(cur):
            return {"url": cur, "via": "gate-site", "steps": len(trace), "trace": trace}
        next_target = _gate_site_target(cur)
        if next_target:
            if next_target["mode"] == "verify":
                return _gate_site_verify(next_target, opts, session, trace)
            return {"failed": True, "error": "gate-site hop looped to access", "trace": trace}
        host = (urlparse(cur).hostname or "").lower()
        if _is_safelink_alias_host(host):
            dest = _safelink_alias_destination(cur, opts, session, proxy_variants=variants)
            if not dest:
                return {"failed": True, "error": f"gate-site alias failed at {cur}", "trace": trace}
            if CATBOX_RE.match(dest) or AD_INVITE_RE.match(dest):
                debug("gate-site chain refused an ad/placeholder destination:", dest[:100])
                return {
                    "failed": True,
                    "error": f"gate-site chain refused an ad/placeholder destination: {dest}",
                    "trace": trace,
                }
            _gate_site_trace_add(trace, dest)
            cur = dest
            continue
        if host == "vplink.in" or host.endswith(".vplink.in"):
            dest = _vplink_handoff_destination(cur, opts, session, trace, variants)
            if not dest:
                return {"failed": True, "error": f"gate-site vplink alias failed at {cur}", "trace": trace}
            if CATBOX_RE.match(dest) or AD_INVITE_RE.match(dest):
                debug("gate-site chain refused an ad/placeholder destination:", dest[:100])
                return {
                    "failed": True,
                    "error": f"gate-site chain refused an ad/placeholder destination: {dest}",
                    "trace": trace,
                }
            _gate_site_trace_add(trace, dest)
            cur = dest
            continue
        return {
            "failed": True,
            "error": f"gate-site hop ended at unexpected destination: {cur}",
            "trace": trace,
        }
    return {"failed": True, "error": "gate-site hop loop limit", "trace": trace}


# ---------------------------------------------------------------------------
# bypasser.culturedalliance.workers.dev math gate -> vplink -> completion
# ---------------------------------------------------------------------------

BYPASSER_HOST = "bypasser.culturedalliance.workers.dev"
BYPASSER_COMPLETION_AGE_S = 118.0
BYPASSER_UNLOCK_MARGIN_S = 2.0


def _is_bypasser_url(url: str) -> bool:
    try:
        u = urlparse(url)
    except Exception:
        return False
    if (u.hostname or "").lower() != BYPASSER_HOST:
        return False
    return bool(re.match(r"^/(?:g|c)/[^/]+/?$", u.path or ""))


def _bypasser_trace_add(trace: list[dict], url: str) -> None:
    if url and (not trace or (trace[-1].get("url") or "") != url):
        trace.append({"hop": len(trace) + 1, "url": url})


def _bypasser_completion(url: str):
    """Decode the signed GateLink completion payload without consuming it."""
    try:
        u = urlparse(url or "")
        if (u.hostname or "").lower() != BYPASSER_HOST:
            return None
        m = re.match(r"^/c/(.+?)/?$", u.path or "")
        if not m:
            return None
        payload = m.group(1).split(".", 1)[0]
        payload += "=" * (-len(payload) % 4)
        raw = base64.urlsafe_b64decode(payload).decode("utf-8", "ignore")
        data = json.loads(raw)
        dest = data.get("d") if isinstance(data, dict) else None
        if (
            isinstance(dest, str)
            and re.match(r"^https?://(?:t|telegram)\.me/", dest, re.I)
            and not AD_INVITE_RE.match(dest)
            and not CATBOX_RE.match(dest)
        ):
            return dest
    except Exception:
        return None
    return None


def _bypasser_math_answer(html: str, ct: str):
    if ct:
        try:
            payload = ct.split(".", 1)[0]
            payload += "=" * (-len(payload) % 4)
            data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8", "ignore"))
            ans = data.get("ans") if isinstance(data, dict) else None
            if isinstance(ans, bool):
                ans = None
            if isinstance(ans, int):
                return str(ans)
            if isinstance(ans, str) and re.fullmatch(r"-?\d+", ans.strip()):
                return ans.strip()
        except Exception:
            pass
    m = re.search(
        r'class=["\'][^"\']*\bmath-q\b[^"\']*["\'][^>]*>(.*?)</',
        html or "",
        re.S | re.I,
    )
    if not m:
        return None
    q = html_unescape(re.sub(r"<[^>]+>", " ", m.group(1)))
    mm = re.search(r"(-?\d+)\s*([+\-*x×÷/])\s*(-?\d+)", q)
    if not mm:
        return None
    a, b = int(mm.group(1)), int(mm.group(3))
    op = mm.group(2)
    if op == "+":
        val = a + b
    elif op == "-":
        val = a - b
    elif op in "*x×":
        val = a * b
    else:
        if b == 0:
            return None
        val = a / b
        if int(val) == val:
            val = int(val)
    return str(val)


def _bypasser_js_proof(html: str, ct: str):
    """Compute the FNV-1a 32-bit hex proof the entry page puts in js_proof."""
    pow_value = None
    if ct:
        try:
            payload = ct.split(".", 1)[0]
            payload += "=" * (-len(payload) % 4)
            data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8", "ignore"))
            if isinstance(data, dict) and isinstance(data.get("pow"), str):
                pow_value = data["pow"]
        except Exception:
            pow_value = None
    if pow_value is None:
        m = re.search(r"""var\s+s\s*=\s*["']([^"']*)["']""", html or "")
        if m:
            pow_value = m.group(1)
    if pow_value is None:
        return None
    h = 2166136261
    encoded = pow_value.encode("utf-16-le")
    for i in range(0, len(encoded), 2):
        unit = encoded[i] | (encoded[i + 1] << 8)
        h ^= unit
        h = (h * 16777619) & 0xFFFFFFFF
    return format(h, "x")


def _bypasser_completion_token(url: str):
    try:
        u = urlparse(url or "")
        if (u.hostname or "").lower() != BYPASSER_HOST:
            return None
        m = re.match(r"^/c/([^/]+)/?$", u.path or "")
        if not m:
            return None
        token = m.group(1)
        if "." in token:
            return None
        return token
    except Exception:
        return None


def _bypasser_final_error(final: str):
    if not re.match(r"^https?://", final or "", re.I):
        return "returned no destination"
    if CATBOX_RE.match(final) or AD_INVITE_RE.match(final):
        return f"refused an ad/placeholder destination: {final}"
    host = (urlparse(final).hostname or "").lower()
    if (
        host == BYPASSER_HOST
        or _is_alpha_links_url(final)
        or _is_safelink_alias_host(host)
        or host == FREESHARE_HOST
        or host == "vplink.in"
        or host.endswith(".vplink.in")
        or host == "remso.xyz"
        or host.endswith(".remso.xyz")
        or host == LINKFORGE_HOST
        or _gate_site_target(final)
    ):
        return f"returned an intermediate page: {final}"
    return None


def _bypasser_wait_completion(session, opts: dict, post_started: float, ping_url: str):
    if not opts.get("auto_wait", True):
        return
    target = post_started + BYPASSER_COMPLETION_AGE_S
    remaining = target - time.time()
    if remaining > 5:
        print(f"[vp] bypasser: waiting {int(remaining)}s for completion gate...",
              file=sys.stderr, flush=True)
    while True:
        remaining = target - time.time()
        if remaining <= 0:
            return
        time.sleep(min(20.0, remaining))
        if time.time() >= target:
            return
        try:
            _http_get(
                f"https://{BYPASSER_HOST}/cdn-cgi/trace",
                opts,
                referer=ping_url,
                session=session,
            )
        except Exception:
            pass


def _bypasser_redeem_completion(session, opts: dict, comp_url: str,
                                referer: str, trace: list[dict]):
    token = _bypasser_completion_token(comp_url)
    if not token:
        return None
    try:
        page = _http_get(comp_url, opts, referer=referer, session=session)
    except Exception as e:
        return {
            "failed": True,
            "error": f"bypasser completion fetch failed: {e}",
            "trace": trace,
        }
    loc = page.headers.get("Location")
    if page.status_code in (301, 302, 303, 307, 308) and loc:
        dest = urljoin(comp_url, loc)
        err = _bypasser_final_error(dest)
        if err:
            return {"failed": True, "error": f"bypasser unlock {err}", "trace": trace}
        _bypasser_trace_add(trace, dest)
        debug("bypasser ->", dest)
        return {"url": dest, "via": "bypasser", "steps": len(trace), "trace": trace}
    if page.status_code != 200:
        return {
            "failed": True,
            "error": f"bypasser completion rejected (HTTP {page.status_code})",
            "trace": trace,
        }
    html = page.text or ""
    nonce_m = re.search(r"""var\s+nonce\s*=\s*["']([^"']+)["']""", html)
    ut_m = re.search(r"""var\s+ut\s*=\s*["']([^"']+)["']""", html)
    if not nonce_m or not ut_m:
        tg = re.search(
            r"""https?://(?:t|telegram)\.me/[^\s"'<>\\]+""", html, re.I
        )
        if tg:
            dest = tg.group(0)
            err = _bypasser_final_error(dest)
            if err:
                return {"failed": True, "error": f"bypasser unlock {err}", "trace": trace}
            _bypasser_trace_add(trace, dest)
            debug("bypasser ->", dest)
            return {"url": dest, "via": "bypasser", "steps": len(trace), "trace": trace}
        return {
            "failed": True,
            "error": "bypasser completion page had no unlock token",
            "trace": trace,
        }
    nonce = html_unescape(nonce_m.group(1))
    ut = html_unescape(ut_m.group(1))
    total_m = re.search(r"var\s+total\s*=\s*(\d+)", html)
    total = int(total_m.group(1)) if total_m else 5
    if opts.get("auto_wait", True):
        time.sleep(max(total, 0) + BYPASSER_UNLOCK_MARGIN_S)
    unlock_url = comp_url.rstrip("/") + "/unlock"
    _bypasser_trace_add(trace, unlock_url)
    headers = {
        "User-Agent": UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/json",
        "Referer": comp_url,
        "Origin": f"https://{BYPASSER_HOST}",
    }
    try:
        unlock = session.post(
            unlock_url,
            data=json.dumps({"ut": ut}),
            headers=headers,
            proxies=_proxy_map(opts),
            timeout=_timeout(opts),
            allow_redirects=False,
        )
    except Exception as e:
        return {
            "failed": True,
            "error": f"bypasser unlock failed: {e}",
            "trace": trace,
        }
    if unlock.status_code != 200:
        return {
            "failed": True,
            "error": f"bypasser unlock rejected (HTTP {unlock.status_code})",
            "trace": trace,
        }
    try:
        payload = json.loads(unlock.text or "")
    except Exception:
        payload = {}
    dest = payload.get("destination") if isinstance(payload, dict) else None
    if not isinstance(dest, str) or not dest:
        msg = payload.get("msg") if isinstance(payload, dict) else None
        return {
            "failed": True,
            "error": "bypasser unlock returned no destination"
                     + (f": {msg}" if msg else ""),
            "trace": trace,
        }
    err = _bypasser_final_error(dest)
    if err:
        return {"failed": True, "error": f"bypasser unlock {err}", "trace": trace}
    _bypasser_trace_add(trace, dest)
    debug("bypasser ->", dest)
    return {"url": dest, "via": "bypasser", "steps": len(trace), "trace": trace}


def _resolve_bypasser(start: str, opts: dict):
    if not _is_bypasser_url(start):
        return None
    trace = [{"hop": 1, "url": start}]
    path = urlparse(start).path or ""
    if re.match(r"^/c/", path):
        comp = _bypasser_completion(start)
        if comp:
            err = _bypasser_final_error(comp)
            if err:
                return {
                    "failed": True,
                    "error": f"bypasser completion {err}",
                    "trace": trace,
                }
            _bypasser_trace_add(trace, comp)
            return {"url": comp, "via": "bypasser", "steps": len(trace), "trace": trace}
        if _bypasser_completion_token(start):
            direct_session = requests.Session()
            redeemed = _bypasser_redeem_completion(
                direct_session, opts, start, start, trace
            )
            return redeemed or {
                "failed": True,
                "error": "bypasser completion payload was invalid or expired",
                "trace": trace,
            }
        return {
            "failed": True,
            "error": "bypasser completion payload was invalid or expired",
            "trace": trace,
        }

    session = requests.Session()
    gate_started = time.time()
    try:
        page = _http_get(start, opts, session=session)
    except Exception as e:
        return {
            "failed": True,
            "error": f"bypasser gate fetch failed: {e}",
            "trace": trace,
        }
    if page.status_code != 200:
        return {
            "failed": True,
            "error": f"bypasser gate HTTP {page.status_code}",
            "trace": trace,
        }
    html = page.text or ""
    ct = _form_value(html, "ct")
    if ct:
        ct = html_unescape(ct)
    if not ct:
        return {
            "failed": True,
            "error": "bypasser gate had no verification token",
            "trace": trace,
        }
    answer = _bypasser_math_answer(html, ct)
    if answer is None:
        return {
            "failed": True,
            "error": "bypasser math gate could not be solved",
            "trace": trace,
        }
    proof = _bypasser_js_proof(html, ct)
    if proof is None and re.search(r"""name=["']js_proof["']""", html, re.I):
        return {
            "failed": True,
            "error": "bypasser js proof could not be computed",
            "trace": trace,
        }
    fm = re.search(r"<form\b[^>]*action=[\"']([^\"']+)[\"']", html, re.I)
    code = path.strip("/").split("/")[-1] if path.strip("/") else ""
    action = html_unescape(fm.group(1)) if fm else f"/g/{code}/verify"
    verify_url = urljoin(start, action)
    _bypasser_trace_add(trace, verify_url)
    post_data = {"ct": ct}
    if proof is not None:
        post_data["js_proof"] = proof
    post_data["answer"] = answer
    if opts.get("auto_wait", True):
        remain = 4.5 - (time.time() - gate_started)
        if remain > 0:
            time.sleep(remain)
    post_started = time.time()
    try:
        post = _http_post(
            verify_url, post_data, opts, referer=start, session=session,
        )
    except Exception as e:
        return {
            "failed": True,
            "error": f"bypasser verify failed: {e}",
            "trace": trace,
        }
    loc = post.headers.get("Location")
    if post.status_code not in (301, 302, 303, 307, 308) or not loc:
        return {
            "failed": True,
            "error": f"bypasser verification rejected (HTTP {post.status_code})",
            "trace": trace,
        }
    nxt = urljoin(verify_url, loc)
    _bypasser_trace_add(trace, nxt)
    if _is_telegram_url(nxt):
        return {"url": nxt, "via": "bypasser", "steps": len(trace), "trace": trace}
    comp = _bypasser_completion(nxt)
    if comp:
        _bypasser_trace_add(trace, comp)
        return {"url": comp, "via": "bypasser", "steps": len(trace), "trace": trace}
    if re.match(r"^https?://bypasser\.culturedalliance\.workers\.dev/g/", nxt, re.I):
        return {
            "failed": True,
            "error": "bypasser verification looped to another gate",
            "trace": trace,
        }
    nested = None
    for variant in _linkforge_proxy_variants(opts):
        nested = _resolve_vplink_impl(nxt, {**variant, "keep_jar": True})
        if nested.get("ok"):
            break
    if not nested or not nested.get("ok"):
        for hop in (nested or {}).get("trace") or []:
            _bypasser_trace_add(trace, hop.get("url") or "")
        return {
            "failed": True,
            "error": (nested or {}).get("error") or f"bypasser chain failed at {nxt}",
            "trace": trace,
        }
    for hop in nested.get("trace") or []:
        _bypasser_trace_add(trace, hop.get("url") or "")
    final = nested.get("url") or nxt
    _bypasser_trace_add(trace, final)
    comp = _bypasser_completion(final)
    if comp:
        err = _bypasser_final_error(comp)
        if err:
            return {
                "failed": True,
                "error": f"bypasser completion {err}",
                "trace": trace,
            }
        final = comp
        _bypasser_trace_add(trace, final)
        return {"url": final, "via": "bypasser", "steps": len(trace), "trace": trace}
    if _bypasser_completion_token(final):
        _bypasser_wait_completion(session, opts, post_started, nxt)
        redeemed = _bypasser_redeem_completion(session, opts, final, nxt, trace)
        if redeemed:
            return redeemed
    return {"url": final, "via": "bypasser", "steps": len(trace), "trace": trace}


# ---------------------------------------------------------------------------
# alpha-links.in short links (Cloudflare -> ARM journey -> Alpha Links)
# ---------------------------------------------------------------------------

ALPHA_LINKS_RE = re.compile(
    r"^https?://(?:[^/]+\.)?alpha-links\.in/([^/?#]+)/?(?:[?#].*)?$", re.I
)


def _is_alpha_links_url(url: str) -> bool:
    return bool(ALPHA_LINKS_RE.match(url or ""))


def _alpha_headers(
    ua: str, referer: str = "", accept: str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    extra: dict | None = None,
):
    headers = {
        "User-Agent": ua,
        "Accept": accept,
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        headers["Referer"] = referer
    if extra:
        headers.update(extra)
    return headers


def _alpha_http(session, method: str, url: str, headers: dict, data=None, files=None, proxies=None, opts=None):
    timeout = _timeout(opts or DEFAULTS)[1]
    last_err = None
    for attempt in range(3):
        try:
            return session.request(
                method, url, headers=headers, data=data, files=files,
                proxies=proxies, timeout=timeout, allow_redirects=False,
            )
        except requests.RequestException as e:
            last_err = e
            time.sleep(0.8 * (attempt + 1))
    raise last_err or RuntimeError("alpha-links request failed")


def _alpha_js_redirect(html: str, cur_url: str) -> str | None:
    text = html or ""
    host = (urlparse(cur_url).hostname or "").lower()
    if "google." not in host and "google.navigateTo" not in text and "redirectUrl=" not in text:
        return None
    m = re.search(r"redirectUrl='([^']+)'", text) or re.search(r'redirectUrl="([^"]+)"', text)
    if not m:
        m = re.search(
            r"""http-equiv=["']refresh["'][^>]*content=["'][^"']*url=([^"'\s>]+)""",
            text, re.I,
        ) or re.search(
            r"""content=["'][^"']*url=([^"'\s>]+)["'][^>]*http-equiv=["']refresh["']""",
            text, re.I,
        )
    if not m:
        return None
    return urljoin(cur_url, html_unescape(m.group(1).replace("&amp;", "&")))


def _alpha_google_target(url: str):
    """Return the destination wrapped in a google.com/url redirect link."""
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if "google." not in host:
            return None
        qs = parse_qs(u.query)
        for key in ("url", "q"):
            for value in qs.get(key) or []:
                target = html_unescape(str(value)).strip()
                if re.match(r"^https?://", target, re.I):
                    return target
    except Exception:
        return None
    return None


def _alpha_follow(session, url: str, referer: str, ua: str, opts: dict):
    cur, ref, resp = url, referer, None
    for _ in range(10):
        google_target = _alpha_google_target(cur)
        if google_target:
            ref, cur = cur, google_target
            continue
        resp = _alpha_http(session, "GET", cur, _alpha_headers(ua, ref), opts=opts)
        loc = resp.headers.get("Location")
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            ref, cur = cur, urljoin(cur, loc)
            continue
        if resp.status_code == 200:
            red = _alpha_js_redirect(resp.text or "", cur)
            if red:
                ref, cur = cur, red
                continue
        return resp, cur
    return resp, cur


def _alpha_decode_token(value: str) -> dict:
    try:
        part = value.split(".", 1)[0].replace("-", "+").replace("_", "/")
        part += "=" * (-len(part) % 4)
        data = json.loads(base64.b64decode(part).decode("utf-8", "ignore"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _alpha_arm_form(html: str) -> dict | None:
    for m in re.finditer(r"<form\b([^>]*)>([\s\S]*?)</form>", html or "", re.I):
        attrs, body = m.group(1), m.group(2)
        if "arm_step_" not in body and "data-arm-wait" not in body:
            continue
        action_m = re.search(r"""action=["']([^"']+)["']""", attrs, re.I)
        if not action_m:
            continue
        inp = re.search(
            r"""<input\b[^>]*name=["'](arm_step_[^"']+)["'][^>]*value=["']([^"']+)["']""",
            body, re.I,
        )
        if inp:
            field, value = inp.group(1), inp.group(2)
        else:
            inp2 = re.search(
                r"""<input\b[^>]*value=["']([^"']+)["'][^>]*name=["'](arm_step_[^"']+)["']""",
                body, re.I,
            )
            if not inp2:
                continue
            field, value = inp2.group(2), inp2.group(1)
        btn = re.search(r"<button\b[^>]*data-arm-wait[^>]*>", body, re.I) or re.search(r"<button\b[^>]*>", body, re.I)
        battrs = btn.group(0) if btn else ""

        def attr(name):
            am = re.search(re.escape(name) + r"""=["']([^"']*)["']""", battrs, re.I)
            return am.group(1) if am else None

        value = html_unescape(value) if "&" in value else value
        return {
            "action": html_unescape(action_m.group(1)),
            "field": field,
            "value": value,
            "wait": attr("data-arm-wait"),
            "wait_running": attr("data-arm-wait-running"),
            "newtab_required": attr("data-arm-newtab-required"),
            "start_token": attr("data-arm-start-token"),
            "token": _alpha_decode_token(value),
        }
    return None


def _alpha_start_url(article_url: str, start_token: str) -> str:
    sp = urlsplit(article_url)
    query = [
        (k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True)
        if k not in ("arm_newtab", "arm_nt", "arm_newtab_reset")
    ]
    query += [("arm_newtab", "1"), ("arm_nt", start_token)]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(query), sp.fragment))


def _alpha_ai3_form(html: str, page_url: str) -> dict | None:
    for m in re.finditer(r"<form\b([^>]*)>([\s\S]*?)</form>", html or "", re.I):
        attrs, body = m.group(1), m.group(2)
        if not re.search(r"""id=["']go-link["']""", attrs, re.I) and not re.search(
            r"""action=["'][^"']*/links/go["']""", attrs, re.I
        ):
            continue
        action_m = re.search(r"""action=["']([^"']+)["']""", attrs, re.I)
        action = html_unescape(action_m.group(1)) if action_m else "/links/go"
        fields: dict[str, str] = {}
        for im in re.finditer(r"<input\b([^>]*)>", body, re.I):
            tag = im.group(1)
            nm = re.search(r"""name=["']([^"']+)["']""", tag, re.I)
            if not nm:
                continue
            vm = re.search(r"""value=["']([^"']*)["']""", tag, re.I)
            fields[nm.group(1)] = html_unescape(vm.group(1) if vm else "")
        if not fields.get("_csrfToken") and not fields.get("ad_form_data"):
            continue
        timer_m = re.search(r"TIMER_SECONDS\s*=\s*(\d+)", html or "")
        return {
            "action": action if re.match(r"^https?://", action, re.I) else urljoin(page_url, action),
            "fields": fields,
            "csrf": fields.get("_csrfToken", ""),
            "timer": int(timer_m.group(1)) if timer_m else 5,
        }
    return None


def _alpha_final_error(final: str) -> str | None:
    if not re.match(r"^https?://", final or "", re.I):
        return "verification returned no destination"
    if CATBOX_RE.match(final) or AD_INVITE_RE.match(final):
        return f"verification refused an ad/placeholder destination: {final}"
    host = (urlparse(final).hostname or "").lower()
    if (
        _is_alpha_links_url(final)
        or _is_safelink_alias_host(host)
        or host == FREESHARE_HOST
        or host == "vplink.in"
        or host.endswith(".vplink.in")
        or host == "remso.xyz"
        or host.endswith(".remso.xyz")
        or host == LINKFORGE_HOST
        or _gate_site_target(final)
    ):
        return f"verification returned an intermediate page: {final}"
    return None


def _resolve_alpha_links_once(start: str, opts: dict):
    if not _is_alpha_links_url(start):
        return None
    trace = [{"hop": 1, "url": start}]

    def fail(message: str):
        return {
            "ok": False, "url": None, "steps": len(trace), "trace": trace,
            "error": message,
        }

    clearance = _local_clearance(start, opts)
    if not clearance:
        return fail("alpha-links Cloudflare challenge could not be cleared (local solver unavailable)")
    ua = clearance.get("user_agent") or UA
    cookies = clearance.get("cookies") or []
    cf = next(
        (c for c in cookies if c.get("name") == "cf_clearance" and "odiadance" in (c.get("domain") or "")),
        None,
    )
    if not cf:
        return fail("alpha-links Cloudflare clearance returned no cf_clearance cookie")
    session = requests.Session()
    session.trust_env = False
    session.cookies.set(
        "cf_clearance", cf.get("value") or "",
        domain=(cf.get("domain") or ".odiadance.com").lstrip("."),
        path=cf.get("path") or "/",
    )
    try:
        resp, cur_url = _alpha_follow(session, start, "", ua, opts)
    except Exception as e:
        return fail(f"alpha-links request failed: {e}")
    if resp is None or resp.status_code != 200:
        return fail(f"alpha-links landing failed at {cur_url}: HTTP {getattr(resp, 'status_code', 0)}")
    _gate_site_trace_add(trace, cur_url)

    final_alpha_url = None
    final_referer = None
    for _stage in range(1, 7):
        form = _alpha_arm_form(resp.text or "")
        if not form:
            return fail(f"alpha-links: no ARM step form at {cur_url}")
        if (
            form.get("wait_running") != "1"
            and form.get("newtab_required") == "1"
            and form.get("start_token")
        ):
            start_url = _alpha_start_url(cur_url, form["start_token"])
            try:
                resp, cur_url = _alpha_follow(session, start_url, cur_url, ua, opts)
            except Exception as e:
                return fail(f"alpha-links start timer failed: {e}")
            if resp is None or resp.status_code != 200:
                return fail(f"alpha-links start timer failed at {cur_url}: HTTP {getattr(resp, 'status_code', 0)}")
            updated = _alpha_arm_form(resp.text or "")
            if updated:
                form = updated
        tok = form.get("token") or {}
        wait_s = 0.0
        now = time.time()
        nb = tok.get("not_before")
        if isinstance(nb, (int, float)) and 0 < nb - now < 120:
            wait_s = nb - now + 2.0
        elif form.get("wait_running") == "1":
            try:
                remaining = float(form.get("wait") or 0)
            except Exception:
                remaining = 0.0
            if remaining > 0:
                wait_s = remaining + 2.0
        if opts.get("auto_wait", True) and wait_s > 0:
            debug("alpha-links: waiting", round(wait_s, 1), "s for step", tok.get("stage", _stage))
            time.sleep(wait_s)
        action_url = urljoin(cur_url, form["action"])
        origin = f"{urlparse(cur_url).scheme}://{urlparse(cur_url).netloc}"
        try:
            presp = _alpha_http(
                session, "POST", action_url,
                _alpha_headers(ua, cur_url, extra={
                    "Origin": origin,
                    "Content-Type": "application/x-www-form-urlencoded",
                }),
                data={form["field"]: form["value"]}, opts=opts,
            )
        except Exception as e:
            return fail(f"alpha-links step post failed: {e}")
        loc = presp.headers.get("Location")
        if presp.status_code not in (301, 302, 303, 307, 308) or not loc:
            return fail(f"alpha-links step rejected at {cur_url}: HTTP {presp.status_code}")
        next_url = urljoin(action_url, loc)
        next_host = (urlparse(next_url).hostname or "").lower()
        if next_host == "alpha-links.in" or next_host.endswith(".alpha-links.in"):
            final_alpha_url = next_url
            final_referer = cur_url
            break
        try:
            resp, cur_url = _alpha_follow(session, next_url, cur_url, ua, opts)
        except Exception as e:
            return fail(f"alpha-links step redirect failed: {e}")
        if resp is None or resp.status_code != 200:
            return fail(f"alpha-links step redirect failed at {cur_url}: HTTP {getattr(resp, 'status_code', 0)}")
        _gate_site_trace_add(trace, cur_url)
    if not final_alpha_url:
        return fail("alpha-links journey did not return the final shortlink")
    _gate_site_trace_add(trace, final_alpha_url)

    base_cookies = []
    for c in session.cookies:
        dom = (c.domain or "").lstrip(".")
        if dom.endswith("odiadance.com") or (dom.endswith("alpha-links.in") and c.name.startswith("bs_start_")):
            base_cookies.append((c.name, c.value, dom, c.path or "/"))

    variants = _ordered_proxy_variants(opts, _linkforge_proxy_variants(opts))
    last_reject = "no destination returned"
    for variant in variants:
        proxy = variant.get("proxy") or ""
        proxies = {"http": proxy, "https": proxy} if proxy else None
        asess = requests.Session()
        asess.trust_env = False
        for name, value, dom, path in base_cookies:
            asess.cookies.set(name, value, domain=dom, path=path)
        asess.cookies.set("ab", "2", domain="ai3.alpha-links.in", path="/")
        try:
            page_resp = _alpha_http(
                asess, "GET", final_alpha_url, _alpha_headers(ua, final_referer),
                proxies=proxies, opts=opts,
            )
        except Exception as e:
            debug("alpha-links final page failed on", proxy or "direct", str(e))
            continue
        if page_resp.status_code != 200:
            debug("alpha-links final page status", page_resp.status_code, "on", proxy or "direct")
            continue
        go = _alpha_ai3_form(page_resp.text or "", final_alpha_url)
        if not go:
            debug("alpha-links final page had no go-link form")
            last_reject = "final page had no go-link form"
            continue
        if opts.get("auto_wait", True) and go["timer"] > 0:
            time.sleep(go["timer"] + 1.5)
        origin = f"{urlparse(final_alpha_url).scheme}://{urlparse(final_alpha_url).netloc}"
        headers = _alpha_headers(
            ua, final_alpha_url, accept="application/json",
            extra={
                "X-Requested-With": "XMLHttpRequest",
                "X-CSRF-Token": go["csrf"],
                "Origin": origin,
            },
        )
        files = [(k, (None, v)) for k, v in go["fields"].items()]
        try:
            gr = _alpha_http(
                asess, "POST", go["action"], headers, files=files,
                proxies=proxies, opts=opts,
            )
        except Exception as e:
            debug("alpha-links final post failed on", proxy or "direct", str(e))
            last_reject = str(e)
            continue
        try:
            data = json.loads(gr.text or "")
        except Exception:
            debug("alpha-links final returned non-JSON:", gr.status_code)
            last_reject = f"HTTP {gr.status_code}"
            continue
        if data.get("status") == "success" and isinstance(data.get("url"), str) and data["url"]:
            final = data["url"].strip()
            err = _alpha_final_error(final)
            if err:
                debug("alpha-links refused destination:", final[:100])
                return fail(f"alpha-links {err}")
            _gate_site_trace_add(trace, final)
            debug("alpha-links ->", final)
            return {
                "ok": True, "url": final, "via": "alpha-links",
                "steps": len(trace), "trace": trace,
            }
        msg = data.get("message") or data.get("status") or f"HTTP {gr.status_code}"
        reason = data.get("reason")
        last_reject = str(msg) + (f" (reason {reason})" if reason is not None else "")
        debug("alpha-links final rejected on", proxy or "direct", last_reject)
    return fail(f"alpha-links verification rejected the visit: {last_reject}")


def _resolve_alpha_links(start: str, opts: dict):
    if not _is_alpha_links_url(start):
        return None
    res = _resolve_alpha_links_once(start, opts)
    if res and res.get("ok"):
        return res
    err = (res or {}).get("error", "")
    if re.search(
        r"step rejected|verification rejected|step redirect failed|"
        r"request failed|no ARM step form",
        err,
        re.I,
    ):
        debug("alpha-links retrying after transient failure:", err[:140])
        time.sleep(1.0)
        retry = _resolve_alpha_links_once(start, opts)
        if retry:
            return retry
    return res


# ---------------------------------------------------------------------------
# fast path (2 requests)
# ---------------------------------------------------------------------------


def _try_fast(start: str, opts: dict):
    """Two-request resolve.

    The first vplink response only needs to happen to establish the session
    (cookies + ref); its JS redirect also discloses the partner gate URL.
    Re-requesting the same vplink URL immediately with that gate as Referer
    returns the "open" page containing firstp -- no gate visit, no article,
    no countdown. F0/F3 experiments (fresh jar, or no Referer) fail, so both
    parts are required.
    """
    trace = [{"hop": 1, "url": start}]
    try:
        page = fetch_page(start, "", opts)
    except Exception as e:
        debug("fast hop 1 failed:", str(e))
        return None

    pages = []
    if page["kind"] == "html":
        pages.append(page["html"])
    elif page["kind"] == "redirect":
        try:
            r2 = fetch_page(page["url"], start, opts)
        except Exception as e:
            debug("fast hop 1 redirect failed:", str(e))
            return None
        if r2["kind"] == "html":
            pages.append(r2["html"])

    for html in pages:
        found = extract_final(html)
        if found:
            return {"url": found["url"], "via": found["via"], "steps": 1, "trace": trace}
        if is_cloudflare_challenge(html) or is_antibot(html):
            return None
        gate = js_redirect_of(html)
        if not gate:
            continue
        gate_url = urljoin(start, gate)
        if "vplink.in" in (urlparse(gate_url).hostname or ""):
            continue
        debug("fast gate:", gate_url)
        trace.append({"hop": 2, "url": gate_url})

        try:
            probe = fetch_page(start, gate_url, opts)
        except Exception as e:
            debug("fast probe failed:", str(e))
            return None

        probe_pages = []
        if probe["kind"] == "html":
            probe_pages.append(probe["html"])
        elif probe["kind"] == "redirect":
            try:
                p2 = fetch_page(probe["url"], gate_url, opts)
            except Exception as e:
                debug("fast probe redirect failed:", str(e))
                return None
            if p2["kind"] == "html":
                probe_pages.append(p2["html"])

        for ph in probe_pages:
            found = extract_final(ph)
            if found:
                debug("fast hit via", found["via"], "len", len(ph))
                return {"url": found["url"], "via": found["via"], "steps": 2, "trace": trace}
        debug(
            "fast probe missed (opening:",
            is_opening_page(probe_pages[0]) if probe_pages else "?",
            ")",
        )
    return None


# ---------------------------------------------------------------------------
# main resolver
# ---------------------------------------------------------------------------


def alias_of(url: str) -> str:
    try:
        return urlparse(url if url.startswith("http") else "https://" + url).path.rstrip("/").split("/")[-1]
    except Exception:
        return ""


def _resolve_slow(start: str, opts: dict) -> dict:
    trace: list[dict] = []
    seen: dict[str, int] = {}
    cur, referer = start, ""

    for hop in range(1, int(opts["max_hops"]) + 1):
        debug(f"hop {hop}: {cur}")
        trace.append({"hop": hop, "url": cur})
        count = seen.get(cur, 0) + 1
        seen[cur] = count

        if count >= 4:
            found = probe_vplink(start, cur, opts)
            if found:
                return {"ok": True, "url": found["url"], "via": found["via"], "steps": hop, "trace": trace}
            return {"ok": False, "url": None, "steps": hop, "trace": trace, "error": "loop detected at " + cur}

        try:
            page = fetch_page(cur, referer, opts)
        except Exception as e:
            return {"ok": False, "url": None, "steps": hop, "trace": trace, "error": str(e)}

        if page["kind"] == "redirect":
            referer, cur = cur, page["url"]
            continue

        html = page["html"]

        # 0. destination on any page (vplink open page, nested base64, etc.)
        found = extract_final(html)
        if found:
            return {"ok": True, "url": found["url"], "via": found["via"], "steps": hop, "trace": trace}

        # 1. antibot page
        if is_antibot(html):
            return {
                "ok": False, "url": None, "steps": hop, "trace": trace,
                "error": "antibot unsolved: " + cur + " (js-VM solver not ported; use resolve-vplink.mjs)",
            }

        if is_cloudflare_challenge(html):
            return {
                "ok": False, "url": None, "steps": hop, "trace": trace,
                "error": "Cloudflare challenge at " + cur + " (use a browser once to get cf_clearance)",
            }

        tp = tp_snp2_of(html)
        lm = learn_more_of(html)
        b7 = btn7_of(html)

        # 2. blog gate: wait the countdown, probe vplink, emulate Continue,
        #    then follow learn_more.php (never follow it before deleting the
        #    click cookie, or the server branches into the endless gate2 loop)
        if tp or lm or b7:
            is_step2 = not tp and not lm and bool(b7)
            wait_s = (
                compute_wait(html, opts["step2_wait_s"] if is_step2 else opts["blog1_wait_s"], lambda n: n in jar)
                if opts["auto_wait"]
                else 0
            )
            if wait_s > 0:
                debug(f"waiting ~{wait_s}s for gate timer")
                time.sleep(wait_s)

            probed = probe_vplink(start, cur, opts)
            if probed:
                return {"ok": True, "url": probed["url"], "via": probed["via"], "steps": hop, "trace": trace}

            emulate_continue_click(html)

            lm_url = lm
            if not lm_url and b7 and not b7.lower().startswith("javascript:"):
                lm_url = b7
            if not lm_url:
                u = urlparse(cur)
                seg = u.path.strip("/").split("/")[0] if u.path.strip("/") else ""
                lm_url = f"{u.scheme}://{u.netloc}/{seg + '/' if seg else ''}learn_more.php"
            referer, cur = cur, urljoin(cur, lm_url)
            continue

        # 3. ordinary JS redirect / landing page
        jl = js_redirect_of(html)
        if jl:
            referer, cur = cur, urljoin(cur, jl)
            continue

        # 4. still-locked vplink page: follow its only anchor
        if is_opening_page(html):
            a = re.search(r"""<a\s+[^>]*href=["']([^"']+)["']""", html, re.I)
            if a:
                referer, cur = cur, urljoin(cur, a.group(1))
                continue

        # 5. /links/go form (Turnstile-protected)
        via_go = try_go_form(cur, html, referer, opts)
        if via_go:
            return {"ok": True, "url": via_go, "via": "links/go", "steps": hop, "trace": trace}

        expired = expired_share_page(html)
        if expired:
            return {
                "ok": False, "url": None, "steps": hop, "trace": trace,
                "error": f"share link expired at {cur}: {expired}",
            }

        return {
            "ok": False, "url": None, "steps": hop, "trace": trace,
            "error": f"dead end at {cur} (len {len(html)})",
        }

    return {"ok": False, "url": None, "steps": opts["max_hops"], "trace": trace, "error": "max hops reached"}


# ---------------------------------------------------------------------------
# LinkForge (url.shortners.workers.dev) -> freeshare -> remso -> safelink
# ---------------------------------------------------------------------------

SAFE_URL_RE = re.compile(r"""https?://[^"'\s<>\\]+?/safe\.php\?[^"'\s<>\\]+""", re.I)
REDIRECT_URL_RE = re.compile(r"""REDIRECT_URL\s*=\s*['"]([^'"]+)['"]""")
TELEGRAM_URL_RE = re.compile(r"""https?://(?:t|telegram)\.me/[^\s"'<>\\]+""", re.I)
# Only campaign destinations: an invite, or a bot deep link with a start
# payload. This rejects decoys like `https://t.me/moneypws"` embedded in ads.
TELEGRAM_DEST_RE = re.compile(
    r"""https?://(?:t|telegram)\.me/(?:\+[A-Za-z0-9_-]+|[A-Za-z0-9_]{4,}\?start=[A-Za-z0-9_-]+)""",
    re.I,
)


def _is_linkforge_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host == LINKFORGE_HOST or host.endswith(".shortners.workers.dev")


# leourl.com serves its five-step unlock to phones only. The flow is:
#
#   GET  /<code>                    landing form (_token + ref)
#   GET  /cl/<code>                 landing fingerprint script (hash + device)
#   POST /<code>                    302 /s/<sid>
#   GET  /s/<sid>                   302 hidden blog step
#   GET  /c/<sid>                   per-step obfuscated iPhone-fingerprint script
#   POST /s/<sid>                   wait/Turnstile step (iPhone form fields)
#   ... five steps ...
#   POST /s/<sid>                   302 /<code>/ready?u=...&s=...
#
# Both the landing /cl script and the step /c script fingerprint an iPhone
# with a per-load script; each injects the hash and the JSON device string it
# hashes. Newer landing scripts add mediaDevices counts, speech voices and a
# WebGL extension hash to the device JSON (12 strings); leourl validates their
# shapes (non-empty device counts, decimal WebGL extension hash). The first step also
# needs a Turnstile token. We use a current iPhone UA for every request, solve
# Turnstile with the normal local solver, and compute the scripts' device
# hashes locally. Direct datacenter IPs are rejected with "Bot detected"; the
# built-in proxy is required. The device timezone must match the proxy exit
# country or the landing POST gets a VPN verification page.
LEOURL_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 "
    "Mobile/15E148 Safari/604.1"
)
LEOURL_MAX_STEPS = 12


def _is_leourl(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host == "leourl.com" or host.endswith(".leourl.com")


def _leourl_trace(trace: list[dict], url: str) -> None:
    if not url:
        return
    if trace and trace[-1].get("url") == url:
        return
    trace.append({"hop": len(trace) + 1, "url": url})


def _leourl_text(page: str, limit: int = 220) -> str:
    page = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<[^>]+>", " ", page)
    page = re.sub(r"\s+", " ", page).strip()
    return page[:limit]


def _leourl_page_error(resp, where: str) -> str | None:
    text = resp.text or ""
    low = text.lower()
    if (
        "turn off your vpn" in low
        or "turn off vpn" in low
        or "vpn or proxy" in low
        or "vpn detected" in low
    ):
        detail = _leourl_text(text) or f"HTTP {resp.status_code}"
        return f"leourl VPN/proxy block at {where}: {detail}"
    if (
        resp.status_code in (403, 419, 429)
        or "bot detected" in low
        or "session expired" in low
    ):
        detail = _leourl_text(text) or f"HTTP {resp.status_code}"
        if "please open the link again" in low:
            return (
                f"leourl rejected the landing form at {where} (HTTP "
                f"{resp.status_code}, session token or proxy exit flagged; "
                "retry with --proxy): " + detail
            )
        if "session expired" in low:
            return (
                f"leourl session expired at {where} (HTTP {resp.status_code}; "
                "retrying with a fresh session): " + detail
            )
        return f"leourl bot check at {where}: {detail}"
    if re.search(r"link (?:not found|has expired|is no longer available)", low):
        detail = _leourl_text(text) or f"HTTP {resp.status_code}"
        return f"leourl link unavailable at {where}: {detail}"
    return None


def _leourl_retryable(error: str) -> bool:
    low = (error or "").lower()
    return any(
        key in low
        for key in (
            "leourl bot check",
            "leourl vpn/proxy block",
            "leourl rejected the landing form",
            "leourl session expired",
            "leourl request failed",
        )
    )


def _leourl_request(session, method: str, url: str, opts: dict, data=None,
                    referer: str = "", origin: str = ""):
    # The hidden partner blog / step pages can be slow through the edge.
    slow_opts = {**opts, "timeout": max(opts.get("timeout", 20.0), 30.0)}
    headers = {
        "User-Agent": LEOURL_UA,
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        headers["Referer"] = referer
    if origin:
        headers["Origin"] = origin
    kwargs = {
        "headers": headers,
        "proxies": _proxy_map(opts),
        "allow_redirects": False,
        "timeout": _timeout(slow_opts),
    }
    if method == "POST":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        return session.post(url, data=data or {}, **kwargs)
    # The edge proxy occasionally drops a connect or stalls on the first
    # attempt; retry transient network errors a couple of times.
    last_err = None
    for attempt in range(3):
        try:
            return session.get(url, **kwargs)
        except (requests.exceptions.Timeout,
                requests.exceptions.ConnectionError,
                requests.exceptions.SSLError) as exc:
            last_err = exc
            debug("leourl GET retry", attempt + 1, type(exc).__name__)
            time.sleep(0.8 * (attempt + 1))
    raise last_err


def _leourl_follow(session, url: str, referer: str, opts: dict, trace: list[dict]):
    cur, ref = url, referer
    for _ in range(8):
        resp = _leourl_request(session, "GET", cur, opts, referer=ref)
        loc = resp.headers.get("Location")
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            nxt = urljoin(cur, loc)
            ref, cur = cur, nxt
            _leourl_trace(trace, cur)
            continue
        return resp, cur
    raise RuntimeError("too many leourl redirects at " + cur)


def _leourl_form(page: str):
    for match in re.finditer(r"<form\b([^>]*)>(.*?)</form>", page, re.S | re.I):
        attrs, body = match.group(1), match.group(2)
        if not (
            re.search(r"link-step-go", attrs, re.I)
            or re.search(r"leourl\.com/[se]/", attrs, re.I)
        ):
            continue
        action = re.search(r"""action\s*=\s*["']([^"']+)["']""", attrs, re.I)
        fields = {}
        for inp in re.finditer(r"<input\b([^>]*)>", body, re.I):
            tag = inp.group(1)
            name = re.search(r"""name\s*=\s*["']([^"']+)["']""", tag, re.I)
            value = re.search(r"""value\s*=\s*["']([^"']*)["']""", tag, re.I)
            if name:
                fields[name.group(1)] = html_unescape(value.group(1)) if value else ""
        return {
            "action": html_unescape(action.group(1)) if action else None,
            "fields": fields,
        }
    return None


def _leourl_final_link(page: str) -> str | None:
    for match in re.finditer(r"<a\b([^>]*)>", page, re.I):
        attrs = match.group(1)
        if not re.search(r"""\bid\s*=\s*["']?get-link\b""", attrs, re.I):
            continue
        href = re.search(r"""\bhref\s*=\s*["']([^"']+)["']""", attrs, re.I)
        if href:
            return html_unescape(href.group(1))
    return None


def _leourl_decode_script(script: str) -> str:
    match = re.search(
        r"function\s+(\w+)\s*\(\s*a\s*\)\s*\{\s*var\s+o\s*=\s*[\"']\s*[\"']\s*;\s*"
        r"for\s*\(\s*var\s+i\s*=\s*0\s*;\s*i\s*<\s*a\.length\s*;\s*i\+\+\s*\)\s*"
        r"\{\s*o\s*\+=\s*String\.fromCharCode\(\s*a\s*\[\s*i\s*\]\s*([+-])\s*(\d+)\s*\)\s*"
        r"\}\s*return\s+o\s*\}",
        script,
        re.S,
    )
    if not match:
        return script
    name, sign, number = match.group(1), match.group(2), int(match.group(3))
    delta = -number if sign == "-" else number

    def repl(call):
        chars = "".join(chr(int(value) + delta) for value in call.group(1).split(","))
        return repr(chars)

    return re.sub(
        re.escape(name) + r"\(\s*\[([0-9,]+)\]\s*\)", repl, script
    )


def _leourl_split_plus(expr: str) -> list[str]:
    parts: list[str] = []
    cur = ""
    quote = None
    escaped = False
    depth = 0
    for ch in expr:
        if quote:
            cur += ch
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur += ch
        elif ch == "+" and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def _leourl_js_string(expr: str) -> str | None:
    expr = expr.strip()
    if len(expr) < 2 or expr[0] not in "'\"" or expr[-1] != expr[0]:
        return None
    try:
        import ast

        return ast.literal_eval(expr)
    except Exception:
        body = expr[1:-1]
        return (
            body.replace("\\/", "/")
            .replace("\\'", "'")
            .replace('\\"', '"')
        )


def _leourl_layout_widths(css: list[str]) -> str | None:
    container = None
    for value in css:
        if "display:flex" in value.replace(" ", "") and re.search(
            r"(?<![-a-z])width:\s*(\d+)px", value
        ):
            container = value
            break
    if container is None:
        return None
    children = [value for value in css if value is not container and "flex:" in value]
    if len(children) < 2:
        return None

    def props(value: str) -> dict[str, str]:
        out = {}
        for part in value.split(";"):
            if ":" in part:
                key, val = part.split(":", 1)
                out[key.strip()] = val.strip()
        return out

    def px(value: str) -> float:
        match = re.search(r"(-?\d+(?:\.\d+)?)px", value)
        return float(match.group(1)) if match else 0.0

    def first_number(value: str) -> int:
        match = re.search(r"-?\d+(?:\.\d+)?", value)
        return int(float(match.group(0))) if match else 0

    def left_padding(value: str) -> float:
        values = re.findall(r"(-?\d+(?:\.\d+)?)px", value)
        if not values:
            return 0.0
        if len(values) in (1, 2):
            return float(values[-1])
        if len(values) == 3:
            return float(values[1])
        return float(values[3])

    base = props(container)
    first = props(children[0])
    second = props(children[1])
    width = px(base.get("width", ""))
    pad = left_padding(second.get("padding", "0"))
    grow_first = first_number(first.get("flex", "0"))
    grow_second = first_number(second.get("flex", "0"))
    if grow_first + grow_second == 0:
        return None
    free = width - pad
    first_width = free * grow_first / (grow_first + grow_second)
    second_width = free * grow_second / (grow_first + grow_second) + pad
    return f"{math.floor(first_width + 0.5)},{math.floor(second_width + 0.5)}"


LEOURL_DEVICE_PROFILES = (
    ["390x844", "3", "4", "5", "Asia/Manila", "-480", "en-US", "iPhone", "Apple GPU"],
    ["390x844", "3", "4", "5", "Asia/Singapore", "-480", "en-US", "iPhone", "Apple GPU"],
    ["390x844", "3", "4", "5", "America/Los_Angeles", "480", "en-US", "iPhone", "Apple GPU"],
    ["390x844", "3", "4", "5", "America/New_York", "300", "en-US", "iPhone", "Apple GPU"],
    ["390x844", "3", "4", "5", "UTC", "0", "en-US", "iPhone", "Apple GPU"],
)


def _leourl_device_string(profile=None, extended: bool = False) -> str:
    """JSON.stringify() of the iPhone device fields (all strings)."""
    import json as _json

    fields = list(profile or LEOURL_DEVICE_PROFILES[0])
    if extended and len(fields) == 9:
        # Newer fingerprint scripts also hash mediaDevices counts, speech
        # voices and the WebGL extension hash.
        fields.extend(["2.1.1", "0", "17.1234abcd"])
    return _json.dumps(fields, separators=(",", ":"))


def _leourl_fingerprint_fields(script: str, device: str | None = None):
    """Return [(input_name, value), ...] injected by a /cl or /c script.

    Both the landing (/cl/<code>) and step (/c/<sid>) scripts decode a
    per-load string table, hash the browser environment with two imul
    accumulators and append two hidden inputs: the hash and the JSON device
    string it was computed over. The script is rebuilt on every load.
    """
    page = _leourl_decode_script(script)
    lines = page.splitlines()
    extended = "enumerateDevices" in page and "speechSynthesis" in page
    if device is None:
        device = _leourl_device_string(extended=extended)
    elif extended:
        try:
            import json as _json

            fields = _json.loads(device)
            if isinstance(fields, list) and len(fields) == 9:
                fields.extend(["2.1.1", "0", "17.1234abcd"])
                device = _json.dumps(fields, separators=(",", ":"))
        except Exception:
            pass

    pairs = []
    for m in re.finditer(
        r"""\.name\s*=\s*(["'])([^"']+)\1""",
        page,
    ):
        tail = page[m.end():m.end() + 300]
        val = re.search(r"""\.value\s*=\s*(\w+)""", tail)
        pairs.append([m.group(2), val.group(1) if val else None])
    if not pairs:
        for m in re.finditer(
            r"""setAttribute\(\s*["']name["']\s*,\s*(["'])([^"']+)\1\s*\)""",
            page,
        ):
            tail = page[m.end():m.end() + 300]
            val = re.search(r"""\.value\s*=\s*(\w+)""", tail)
            if val:
                pairs.append([m.group(2), val.group(1)])
    if not pairs:
        for m in re.finditer(
            r"""getElementsByName\(\s*(["'])([^"']+)\1\s*\)""",
            page,
        ):
            tail = page[m.end():m.end() + 300]
            val = re.search(r"""\.value\s*=\s*(\w+)""", tail)
            if val:
                pairs.append([m.group(2), val.group(1)])
    # de-duplicate pair names while preserving order
    seen = set()
    uniq_pairs = []
    for name, val_var in pairs:
        if name in seen:
            continue
        seen.add(name)
        uniq_pairs.append([name, val_var])
    pairs = uniq_pairs

    hash_calls = []
    hash_var = None
    hm = re.search(
        r"(?:(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*)?"
        r"([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)"
        r"\s*\+\s*\2\s*\(\s*\3\s*,\s*(\d+)\s*,\s*(\d+)\s*\)",
        page,
    )
    if hm:
        hash_var = hm.group(1)
        fn, concat_var = hm.group(2), hm.group(3)
        hash_calls = [
            (fn, concat_var, int(hm.group(4)), int(hm.group(5))),
            (fn, concat_var, int(hm.group(6)), int(hm.group(7))),
        ]
    else:
        for line in lines:
            found = [
                (mm.group(1), mm.group(2), int(mm.group(3)), int(mm.group(4)))
                for mm in re.finditer(
                    r"\b(\w+)\s*\(\s*(\w+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", line
                )
            ]
            if len(found) >= 2:
                hash_calls = found
                hm2 = re.search(r"\b(?:var\s+)?(\w+)\s*=", line)
                if hm2:
                    hash_var = hm2.group(1)
                break
    if not hash_calls:
        return []
    concat_var = hash_calls[0][1]

    def statement_rhs(name: str) -> str | None:
        boundary = re.compile(
            r"(?:^|[;{}\n])\s*(?:\bvar\s+)?" + re.escape(name) + r"\s*="
        )
        for match in boundary.finditer(page):
            start = match.end()
            j = start
            quote = None
            escaped = False
            depth = 0
            while j < len(page):
                ch = page[j]
                if quote:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == quote:
                        quote = None
                elif ch in "'\"`":
                    quote = ch
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == ";" and depth == 0:
                    break
                j += 1
            rhs = page[start:j].strip()
            if "+" in rhs:
                return rhs
        return None

    concat_expr = statement_rhs(concat_var)
    if not concat_expr:
        return []

    values: dict[str, str] = {}

    for m in re.finditer(
        r"""(?:\bvar\s+)?(\w+)\s*=\s*\w+\s*\[\s*["']JSON["']\s*\]\s*\[\s*["']stringify["']\s*\]\s*\(\s*\[""",
        page,
    ):
        values[m.group(1)] = device
        break

    for m in re.finditer(
        r"\bvar\s+(\w+)\s*=\s*\w+\s*\[\s*[\"']Function[\"']\s*\]\s*"
        r"\[\s*[\"']prototype[\"']\s*\]\s*\[\s*[\"']toString[\"']\s*\]\s*"
        r"\[\s*[\"']call[\"']\s*\]\s*\(([^;]+)\);",
        page,
    ):
        var, arg = m.group(1), m.group(2)
        props = re.findall(r"\[\s*[\"']([^\"']+)[\"']\s*\]", arg)
        if not props:
            props = re.findall(r"\.(\w+)", arg)
        if props:
            values[var] = f"function {props[-1]}() {{\n    [native code]\n}}"
        break

    null_var = None
    index_var = None
    m = re.search(r"\bvar\s+(\w+)\s*=\s*null\s*,\s*(\w+)\s*=\s*(\d+)", page)
    if m:
        null_var, index_var = m.group(1), m.group(2)
        message = re.search(
            r"catch\s*\(\s*\w+\s*\)\s*\{\s*(\w+)\s*=\s*String\(\s*\w+\s*"
            r"\[\s*[\"']message[\"']\s*\]\s*\)",
            page,
        )
        if message:
            values[message.group(1)] = (
                f"null is not an object (evaluating '{null_var}[{index_var}]')"
            )

    for m in re.finditer(
        r"\bvar\s+(\w+)\s*=\s*String\(\s*\w+\s*\[\s*[\"']CSS[\"']\s*\]\s*"
        r"\[\s*[\"']supports[\"']\s*\]\s*\(([^;]*)\)\s*\);",
        page,
    ):
        var, arg = m.group(1), m.group(2)
        args = re.findall(r"[\"']([^\"']*)[\"']", arg)
        values[var] = "true" if args[:2] == ["-webkit-touch-callout", "none"] else "false"

    for m in re.finditer(r"\bvar\s+(\w+)\s*=\s*([^;]*maxTouchPoints[^;]*);", page):
        var, rhs = m.group(1), m.group(2)
        if var in values or "JSON" in rhs or "stringify" in rhs:
            continue
        bits = ""
        for term in _leourl_split_plus(rhs):
            term = term.strip()
            literal = _leourl_js_string(term)
            if literal is not None:
                bits += literal
            elif "maxTouchPoints" in term:
                negative = bool(re.search(r"[=!]==?\s*0\b|<\s*1\b", term))
                bits += "0" if negative else "1"
            elif "userAgentData" in term or "webdriver" in term:
                bits += "0"
        values[var] = bits

    css = [
        m.group(2)
        for m in re.finditer(r"style\.cssText\s*=\s*([\"'])(.*?)\1\s*;", page)
    ]
    widths = _leourl_layout_widths(css)
    if widths:
        for line in lines:
            m = re.search(r"\bvar\s+(\w+)\s*=\s*[^;]*offsetWidth[^;]*;", line)
            if m:
                values[m.group(1)] = widths
                break

    error_line = None
    for index, line in enumerate(lines, 1):
        if re.search(
            r"new\s+(?:\w+\s*\[\s*[\"']Error[\"']\s*\]|\w+\s*\.\s*Error|Error)\s*\(",
            line,
        ):
            error_line = index
            break
    if error_line is not None:
        for line in lines:
            m = re.search(
                r"\bvar\s+(\w+)\s*=\s*String\(\s*\w+\s*"
                r"\[\s*[\"']line[\"']\s*\]\s*\)",
                line,
            )
            if m:
                values[m.group(1)] = str(error_line)
                break

    text = ""
    for part in _leourl_split_plus(concat_expr):
        part = part.strip()
        literal = _leourl_js_string(part)
        if literal is not None:
            text += literal
        elif part in values:
            text += values[part]
        elif re.fullmatch(r"-?\d+(?:\.\d+)?", part):
            text += str(int(float(part)))
        elif "maxTouchPoints" in part:
            text += "1"
        elif "userAgentData" in part or "webdriver" in part:
            text += "0"
        else:
            return []

    def hash_term(value: str, seed: int, prime: int) -> str:
        result = seed & 0xFFFFFFFF
        units = value.encode("utf-16-le")
        for index in range(0, len(units), 2):
            code = units[index] | (units[index + 1] << 8)
            result = ((result ^ code) * prime) & 0xFFFFFFFF
        return format(result, "x")

    digest = "".join(hash_term(text, seed, prime) for _, _, seed, prime in hash_calls)

    out = []
    for name, val_var in pairs:
        if not name:
            continue
        if not val_var or val_var == hash_var:
            out.append((name, digest))
        elif val_var in values:
            out.append((name, values[val_var]))
        elif re.fullmatch(r"-?\d+(?:\.\d+)?", val_var):
            out.append((name, str(int(float(val_var)))))
        else:
            return []
    return out


def _leourl_fingerprint(script: str, device: str | None = None):
    fields = _leourl_fingerprint_fields(script, device)
    if not fields:
        return None, None
    return fields[0]


def _resolve_leourl(start: str, opts: dict) -> dict:
    proxy = opts.get("proxy") or ""
    variants = [opts]
    if "edge-" in proxy:
        for edge in ("1", "7", "4"):
            alt = re.sub(r"edge-\d+", "edge-" + edge, proxy)
            if alt != proxy and all(v.get("proxy") != alt for v in variants):
                variants.append({**opts, "proxy": alt})
    has_alts = len(variants) > 1
    last = None
    for idx, variant in enumerate(variants):
        if idx:
            debug("leourl: retrying via alternate edge proxy")
            time.sleep(1.0)
        for p_idx, profile in enumerate(LEOURL_DEVICE_PROFILES):
            device = _leourl_device_string(profile)
            result = _resolve_leourl_once(start, variant, device)
            if result.get("ok"):
                return result
            last = result
            err = result.get("error") or ""
            if not _leourl_retryable(err):
                return result
            if "vpn/proxy block" in err.lower():
                # The landing fingerprint's timezone/country must match the
                # proxy exit; try the next device profile.
                if p_idx + 1 < len(LEOURL_DEVICE_PROFILES):
                    debug(
                        "leourl: VPN/proxy check, retrying with timezone",
                        LEOURL_DEVICE_PROFILES[p_idx + 1][4],
                    )
                continue
            if has_alts:
                # Edge-3 can be flagged at a late step (bot check); switching
                # to a clean sibling edge is faster than retrying the same one.
                debug("leourl: transient block, switching edge proxy")
                break
            # No alternate edge was configured; retry once with a fresh session.
            debug("leourl: transient block, retrying with a fresh session")
            time.sleep(1.0)
            retry = _resolve_leourl_once(start, variant, device)
            if retry.get("ok"):
                return retry
            last = retry
            retry_err = retry.get("error") or ""
            if not _leourl_retryable(retry_err):
                return retry
            if "vpn/proxy block" in retry_err.lower():
                continue
            break
    return last


def _resolve_leourl_once(start: str, opts: dict, device: str | None = None) -> dict:
    if device is None:
        device = _leourl_device_string()
    trace = [{"hop": 1, "url": start}]
    session = requests.Session()

    def fail(message: str) -> dict:
        return {"ok": False, "url": None, "steps": len(trace), "trace": trace, "error": message}

    def result(final: str) -> dict:
        if CATBOX_RE.match(final):
            return fail("leourl returned the catbox placeholder: " + final)
        out = {
            "ok": True,
            "url": final,
            "via": "leourl-web",
            "steps": len(trace),
            "trace": trace,
        }
        payload = _telegram_start(final)
        if payload:
            out["start"] = payload
        return out

    try:
        landing = _leourl_request(session, "GET", start, opts)
        error = _leourl_page_error(landing, start)
        if error:
            return fail(error)
        token = _form_value(landing.text or "", "_token")
        ref = _form_value(landing.text or "", "ref") or ""
        if not token:
            return fail(
                "leourl landing page had no unlock form at "
                + start
                + (": " + _leourl_text(landing.text or "") if landing.text else "")
            )

        data = {"_token": token, "ref": ref}
        script_match = re.search(
            r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']*/cl/[^"']+)["']""",
            landing.text or "",
            re.I,
        )
        if script_match:
            cl_url = urljoin(start, script_match.group(1).replace("\\/", "/"))
            cl = _leourl_request(session, "GET", cl_url, opts, referer=start)
            if cl.status_code != 200:
                return fail(
                    "leourl landing fingerprint script failed: HTTP %s"
                    % cl.status_code
                )
            fp_fields = _leourl_fingerprint_fields(cl.text or "", device)
            if not fp_fields:
                return fail("leourl landing fingerprint script could not be parsed")
            for name, value in fp_fields:
                data[name] = value

        posted = _leourl_request(
            session,
            "POST",
            start,
            opts,
            data=data,
            referer=start,
            origin=f"{urlparse(start).scheme}://{urlparse(start).netloc}",
        )
        location = posted.headers.get("Location")
        if posted.status_code not in (301, 302, 303, 307, 308) or not location:
            error = _leourl_page_error(posted, start)
            return fail(error or ("leourl landing POST failed: HTTP %s" % posted.status_code))
        share_url = urljoin(start, location)
        match = re.search(r"/s/([^/?#]+)", share_url)
        if not match:
            return fail("leourl landing POST did not return a share session: " + share_url)
        sid = match.group(1)
        _leourl_trace(trace, share_url)

        page, current = _leourl_follow(session, share_url, start, opts, trace)
        final_dwell_done = False

        for _ in range(LEOURL_MAX_STEPS):
            body = page.text or ""
            error = _leourl_page_error(page, current)
            if error:
                return fail(error)
            final = _leourl_final_link(body)
            if final:
                final = urljoin(current, final)
                _leourl_trace(trace, final)
                return result(final)

            form = _leourl_form(body)
            if not form:
                return fail(
                    "leourl step page had no unlock form at "
                    + current
                    + (": " + _leourl_text(body) if body else "")
                )
            fields = dict(form["fields"])
            if (
                str(fields.get("step", "")) == "5"
                and not final_dwell_done
                and opts.get("auto_wait", True)
            ):
                # The final "Get link" step needs the video dwell time on
                # top of the visible 11s countdown; posting early gets the
                # generic "We couldn't verify your visit" page.
                final_dwell_done = True
                debug("leourl final step dwell: waiting 27.0 s")
                time.sleep(27.0)
                page, current = _leourl_follow(session, share_url, start, opts, trace)
                body = page.text or ""
                error = _leourl_page_error(page, current)
                if error:
                    return fail(error)
                final = _leourl_final_link(body)
                if final:
                    final = urljoin(current, final)
                    _leourl_trace(trace, final)
                    return result(final)
                form = _leourl_form(body)
                if not form:
                    return fail(
                        "leourl final step page had no unlock form at "
                        + current
                        + (": " + _leourl_text(body) if body else "")
                    )
                fields = dict(form["fields"])

            script = _leourl_request(
                session,
                "GET",
                "https://leourl.com/c/" + sid,
                opts,
                referer=current,
            )
            if script.status_code != 200:
                return fail(
                    "leourl fingerprint script failed: HTTP %s" % script.status_code
                )
            fp_fields = _leourl_fingerprint_fields(script.text or "", device)
            if not fp_fields:
                return fail("leourl fingerprint script could not be parsed")

            data = dict(fields)
            data["d"] = "ios"
            for name, value in fp_fields:
                data[name] = value

            if "human" in fields or "cf-turnstile-response" in fields:
                sitekey_match = SITEKEY_RE.search(body)
                if not sitekey_match:
                    return fail("leourl step 1 page had no Turnstile sitekey")
                turnstile = _solve_turnstile(
                    current, sitekey_match.group(1), None, opts
                )
                if not turnstile:
                    return fail(
                        "leourl step 1 needs Turnstile; the local solver and "
                        "resolvr API both failed"
                    )
                data["human"] = "1"
                data["cf-turnstile-response"] = turnstile
            else:
                stamp = fields.get("ps", "")
                try:
                    timestamp = int(stamp.split(".", 1)[0])
                except Exception:
                    timestamp = int(time.time())
                left_match = re.search(r"var\s+left\s*=\s*(\d+)", body)
                left = int(left_match.group(1)) if left_match else 5
                # The countdown starts when leourl signs `ps`, not when the
                # page reaches us. Wait from that server timestamp so page and
                # proxy latency does not get counted twice; keep a small
                # margin for the POST's trip back to leourl.
                target = timestamp + left + 0.6
                delay = max(0.0, target - time.time())
                debug("leourl wait:", round(delay, 1), "s")
                time.sleep(delay)

            action = urljoin(current, form["action"] or current)
            origin = f"{urlparse(current).scheme}://{urlparse(current).netloc}"
            step = _leourl_request(
                session,
                "POST",
                action,
                opts,
                data=data,
                referer=current,
                origin=origin,
            )
            error = _leourl_page_error(step, current)
            if error:
                return fail(error)
            location = step.headers.get("Location")
            if step.status_code in (301, 302, 303, 307, 308) and location:
                nxt = urljoin(action, location)
                if re.search(r"[?&]e=", nxt):
                    return fail("leourl rejected the step form: " + nxt)
                _leourl_trace(trace, nxt)
                page, current = _leourl_follow(session, nxt, current, opts, trace)
                continue

            final = _leourl_final_link(step.text or "")
            if final:
                final = urljoin(current, final)
                _leourl_trace(trace, final)
                return result(final)
            return fail(
                "leourl step returned no redirect at "
                + current
                + (": " + _leourl_text(step.text or "") if step.text else "")
            )

        return fail("leourl exceeded %s steps" % LEOURL_MAX_STEPS)
    except Exception as exc:
        return fail(f"leourl request failed: {exc}")


# ---------------------------------------------------------------------------
# linksflys.com: a three-step WordPress unlock, then an AdLinkFly ad page
# ---------------------------------------------------------------------------
#
# https://blog.linksflys.com/<code>
#   -> 302 https://<partner>/?sid=<original>&plan=N   (sets AppSession,
#      ref<code> and partner cookies)
#   -> HTML: window.location.href = "https://www.google.com/url?...&url=partner"
#   -> partner root (HTML: window.location.href = "<article A>")
#   -> article A, user_step=1, countdown, click -> partner article B
#   -> article B, user_step=2, countdown, click -> deletes user_step and
#      redirects back to https://blog.linksflys.com/<code>
#   -> linksflys ad page: countdown from app_vars.counter_value, then
#      POST /links/go with the #go-link hidden inputs (CSRF token +
#      ad_form_data) returns {"status":"success","url":"https://t.me/..."}.
#
# The partner rotates the article and the linksflys page has a short timer,
# so the whole flow is mirrored with the browser UA, the same cookie jar, and
# the page's own redirects/countdowns.

LINKSFLYS_HOSTS = ("linksflys.com", "blog.linksflys.com")
LINKSFLYS_MAX_STEPS = 8


def _is_linksflys(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in LINKSFLYS_HOSTS or host.endswith(".linksflys.com")


def _linksflys_request(method: str, url: str, opts: dict, data=None,
                       referer: str = "", origin: str = "",
                       xhr: bool = False, session=None, retries=None):
    headers = {
        "User-Agent": UA,
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        headers["Referer"] = referer
    if origin:
        headers["Origin"] = origin
    if xhr:
        headers["X-Requested-With"] = "XMLHttpRequest"
        headers["Accept"] = "application/json, text/javascript, */*; q=0.01"
    if method == "POST":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if jar:
        headers["Cookie"] = cookie_header()

    last_err = None
    tries = (opts["retry_5xx"] + 2) if retries is None else retries
    for attempt in range(tries):
        try:
            if session is not None and method == "POST":
                resp = session.post(
                    url, data=data or {}, headers=headers,
                    proxies=_proxy_map(opts), allow_redirects=False,
                    timeout=_timeout(opts),
                )
            elif session is not None:
                resp = session.get(
                    url, headers=headers, proxies=_proxy_map(opts),
                    allow_redirects=False, timeout=_timeout(opts),
                )
            else:
                req = requests.Request(method, url, headers=headers,
                                       data=data or {})
                with requests.Session() as fresh:
                    resp = fresh.send(
                        req.prepare(), proxies=_proxy_map(opts),
                        allow_redirects=False, timeout=_timeout(opts),
                    )
            save_set_cookie(resp)
            loc = resp.headers.get("Location")
            if loc:
                return {
                    "kind": "redirect",
                    "status": resp.status_code,
                    "url": urljoin(url, loc),
                    "html": "",
                    "headers": resp.headers,
                }
            if resp.encoding is None:
                resp.encoding = "utf-8"
            html = resp.text or ""
            return {
                "kind": "html",
                "status": resp.status_code,
                "html": html,
                "url": url,
                "headers": resp.headers,
            }
        except Exception as exc:  # requests.RequestException and friends
            last_err = exc
            time.sleep(0.8 * (attempt + 1))
    raise last_err or RuntimeError("linksflys request failed: " + url)


def _linksflys_trace(trace: list[dict], url: str) -> None:
    if not url:
        return
    if trace and trace[-1].get("url") == url:
        return
    trace.append({"hop": len(trace) + 1, "url": url})


def _linksflys_jump(html: str, current: str):
    """Next client-side destination on an unlock page, or None.

    Handles `window.location.href = "..."` / `location.replace(...)`, and
    the partner root's `<script>window.location.href = ...</script>`.
    """
    # Google's /url interstitial has a `location.replace("about:blank")` that
    # only fires for `/.*?gsc=1`; the real destination is the
    # `redirectUrl='...'` assigned to google.navigateTo. Prefer that, then the
    # ordinary window.location assignments.
    cands = []
    for pat in (
        r"""redirectUrl\s*=\s*["']([^"']+)["']""",
        r"""(?:window|document|top)\.location(?:\.href)?\s*=\s*["']([^"']+)["']""",
        r"""location\.(?:assign|replace)\(\s*["']([^"']+)["']""",
    ):
        for mm in re.finditer(pat, html, re.I):
            cands.append(mm.group(1).replace("\\/", "/").strip())
    meta = re.search(
        r"""<meta[^>]*http-equiv=["']refresh["'][^>]*content=["'][^"';]*;\s*url=([^"'>\s]+)""",
        html, re.I,
    )
    if meta:
        cands.append(meta.group(1).replace("\\/", "/"))
    nxt = ""
    for c in cands:
        if not c:
            continue
        low = c.lower()
        if low.startswith("about:") or low.startswith("javascript:"):
            continue
        nxt = c
        break
    if not nxt:
        return None
    nxt = urljoin(current, nxt)
    if _is_linksflys(nxt) and "blog." not in nxt:
        return None
    return nxt


def _linksflys_continue_target(html: str):
    """(user_step, next_url) from a partner page's Continue click JS."""
    m = re.search(
        r"""setCookiee\(\s*["']user_step["']\s*,\s*["'](\d+)["']\s*,\s*\d+\s*\)\s*;\s*window\.location\.href\s*=\s*["']([^"']+)["']""",
        html, re.I | re.S,
    )
    if not m:
        m = re.search(
            r"""setCookiee\(\s*["']user_step["']\s*,\s*["'](\d+)["'][^;]*;[^;]*window\.location\.href\s*=\s*["']([^"']+)["']""",
            html, re.I | re.S,
        )
    if not m:
        return None
    return m.group(1), m.group(2).replace("\\/", "/")


def _linksflys_step(html: str):
    """(current_step, total_steps, duration_s, next_url) on a partner page."""
    step = re.search(
        r"You are currently on step\s*<[^>]*>\s*(\d+)\s*/\s*(\d+)\s*<", html, re.I
    )
    if not step:
        step = re.search(r"You are currently on step\s+(\d+)\s*/\s*(\d+)", html, re.I)
    dur = re.search(r"""var\s+countdownDuration\s*=\s*(\d+)""", html)
    nxt = _linksflys_jump(html, "")
    if not step:
        return None
    return int(step.group(1)), int(step.group(2)), (int(dur.group(1)) if dur else 0), nxt


def _linksflys_ad_form(html: str):
    """Return (action, [ {name: value}, ... ]) for the AdLinkFly go form."""
    form = re.search(
        r"""<form[^>]*id=["']go-link["'][^>]*action=["']([^"']+)["'][^>]*>(.*?)</form>""",
        html, re.I | re.S,
    )
    if not form:
        return None
    fields = []
    for m in re.finditer(r"""<input[^>]*>""", form.group(2), re.I):
        tag = m.group(0)
        nm = re.search(r"""name=["']([^"']+)["']""", tag, re.I)
        val = re.search(r"""value=["']([^"']*)["']""", tag, re.I)
        if nm:
            fields.append((nm.group(1), val.group(1) if val else ""))
    if not fields:
        return None
    return form.group(1), fields


def _linksflys_counter(html: str) -> int:
    m = re.search(r"""counter_value["']?\s*[:=]\s*["']?(\d+)""", html)
    if m:
        return int(m.group(1))
    m = re.search(r"""<span[^>]*id=["']timer["'][^>]*>\s*(\d+)""", html, re.I)
    return int(m.group(1)) if m else 5


def _linksflys_proxy_variants(opts: dict):
    """Default proxy first, then the same edge with edge-4 substituted.

    The bringyour edge rotates exit IPs; one exit can be flagged by the
    partner while the sibling edge passes.
    """
    proxy = opts.get("proxy")
    variants = [opts]
    if proxy and "edge-3" in proxy:
        alt = proxy.replace("edge-3", "edge-4")
        variants.append({**opts, "proxy": alt})
    return variants


def _resolve_linksflys(start: str, opts: dict) -> dict:
    last = None
    for attempt, variant in enumerate(_linksflys_proxy_variants(opts)):
        if attempt:
            debug("linksflys: retrying via alternate edge proxy")
            time.sleep(1.0)
        last = _resolve_linksflys_once(start, variant)
        if last.get("ok"):
            return last
        if "VPN Detected" not in (last.get("error") or ""):
            return last
    return last


def _resolve_linksflys_once(start: str, opts: dict) -> dict:
    trace = [{"hop": 1, "url": start}]
    session = requests.Session()

    def fail(message: str) -> dict:
        return {"ok": False, "url": None, "steps": len(trace), "trace": trace,
                "error": message}

    def result(final: str, via: str = "linksflys-web") -> dict:
        if CATBOX_RE.match(final):
            return fail("linksflys returned the catbox placeholder: " + final)
        out = {"ok": True, "url": final, "via": via, "steps": len(trace),
               "trace": trace}
        payload = _telegram_start(final)
        if payload:
            out["start"] = payload
        return out

    try:
        clear_jar()
        page = _linksflys_request("GET", start, opts, session=session)
        for _ in range(4):
            if page["kind"] != "redirect":
                break
            _linksflys_trace(trace, page["url"])
            page = _linksflys_request("GET", page["url"], opts, session=session,
                                      referer=page["url"])
        if page["kind"] == "redirect":
            _linksflys_trace(trace, page["url"])

        # Phase 1: partner landing -> JS redirect (often through
        # google.com/url) -> partner root -> its JS redirect to a plain
        # article. A plain article has no counter: its "Continue" click JS
        # sets user_step and navigates to the first counted page. Mirror that
        # click (cookie + GET) so the partner renders the counted steps.
        start_host = (urlparse(start).hostname or "").lower()
        for _ in range(LINKSFLYS_MAX_STEPS):
            if page["kind"] != "html":
                break
            html = page["html"]
            if page.get("status") == 403 and (urlparse(page.get("url", "")).hostname or "").lower() != start_host:
                debug("linksflys partner 403 at", page.get("url"), "retrying via google")
                # The partner issued a 403 when the google hop didn't set all
                # cookies; re-hit the previous URL once with the same jar.
                page = _linksflys_request("GET", page.get("url"), opts, session=session,
                                          referer=page.get("url"))
                html = page["html"]
            if is_antibot(html):
                return fail("linksflys antibot page at " + page.get("url", start))
            if is_cloudflare_challenge(html):
                return fail("linksflys Cloudflare challenge at " + page.get("url", start))
            if _linksflys_step(html) or _linksflys_ad_form(html):
                break
            # Plain partner pages carry the Continue click script
            # (setCookiee user_step + window.location.href). Seed the cookie
            # before requesting the target so the partner renders a counted
            # step; don't follow the script's href alone, since an uncounted
            # article would just chain to another uncounted article.
            cont = _linksflys_continue_target(html)
            if cont:
                step_val, target = cont
                if urlparse(target).netloc.lower() != start_host:
                    target = urljoin(page.get("url", start), target)
                jar["user_step"] = step_val
                _linksflys_trace(trace, target)
                page = _linksflys_request("GET", target, opts, session=session,
                                          referer=page.get("url", start))
                continue
            nxt = _linksflys_jump(html, page.get("url", start))
            if nxt:
                _linksflys_trace(trace, nxt)
                page = _linksflys_request("GET", nxt, opts, session=session,
                                          referer=page.get("url", start))
                continue
            # No JS redirect: the partner's root page without its click
            # script (it is only injected when the session has the right
            # cookies/UA). Pick its first article, click Continue there, and
            # let the next pass follow the script's redirect with user_step.
            cur_parsed = urlparse(page.get("url", start))
            if (cur_parsed.hostname or "").lower() != start_host:
                base = f"{cur_parsed.scheme}://{cur_parsed.netloc}"
                article = None
                for href in re.findall(r"""href=["']([^"']+)["']""", html, re.I):
                    u = urljoin(base + "/", href)
                    up = urlparse(u)
                    if (up.hostname or "").lower() != start_host:
                        continue
                    path = up.path.strip("/")
                    if not path or "/" in path:
                        continue
                    low = path.lower()
                    if any(low.startswith(k) for k in (
                        "wp-", "admin", "feed", "comments", "page",
                        "category", "author", "contact", "privacy",
                        "terms", "disclaimer", "random-post",
                    )):
                        continue
                    article = u
                    break
                if not article:
                    break
                jar["user_step"] = "1"
                _linksflys_trace(trace, article)
                page = _linksflys_request("GET", article, opts, session=session,
                                          referer=page.get("url", start))
                continue
            break

        # Walk the counted steps. Each Continue script sets
        # user_step=<current step> and redirects; the last step deletes it.
        steps_done = 0
        while steps_done < LINKSFLYS_MAX_STEPS:
            if page["kind"] != "html":
                return fail("linksflys redirect loop at " + str(page.get("url")))
            html = page["html"]
            if _linksflys_ad_form(html):
                break
            step = _linksflys_step(html)
            if not step:
                return fail("linksflys page had no unlock step at " +
                            page.get("url", ""))
            cur_step, total, duration, nxt = step
            debug("linksflys step", cur_step, "/", total, "wait", duration,
                  "s ->", nxt)
            if opts.get("auto_wait", True) and duration > 0:
                time.sleep(duration + 0.4)
            current_url = page.get("url", start)
            if not nxt:
                return fail("linksflys step page had no redirect at " + current_url)
            if _is_linksflys(nxt):
                jar.pop("user_step", None)
            else:
                jar["user_step"] = str(cur_step)
            _linksflys_trace(trace, nxt)
            page = _linksflys_request("GET", nxt, opts, session=session,
                                      referer=current_url)
            steps_done += 1

        html = page["html"]
        ad = _linksflys_ad_form(html)
        if not ad:
            if page["kind"] == "redirect":
                return fail("linksflys ad page redirected to " + page["url"])
            return fail("linksflys final page had no go form at " +
                        page.get("url", str(start)))
        action, fields = ad
        counter = _linksflys_counter(html)
        debug("linksflys ad countdown:", counter, "s")
        if opts.get("auto_wait", True) and counter > 0:
            time.sleep(counter + 0.6)

        action_url = urljoin(page.get("url", start), action)
        data = {name: value for name, value in fields}
        final = None
        # The form token is short-lived; if the countdown made it stale, the
        # POST answers "Bad Request." and reloading the ad page yields a
        # fresh form (with its own timer).
        for attempt in range(3):
            posted = _linksflys_request(
                "POST", action_url, opts, data=data,
                referer=page.get("url", start),
                origin=f"{urlparse(page.get('url', start)).scheme}://"
                       f"{urlparse(page.get('url', start)).netloc}",
                xhr=True, session=session,
            )
            body = posted.get("html") or ""
            try:
                import json as _json
                payload = _json.loads(body)
                if isinstance(payload, dict):
                    final = payload.get("url") or None
                    if not final:
                        debug("linksflys go link:", payload.get("message"))
            except Exception:
                m = re.search(r"""https?://[^\s"'<>]+""", body)
                final = m.group(0).replace("\\/", "/") if m else None
            if final:
                break
            if attempt < 2:
                page = _linksflys_request("GET", start, opts, session=session,
                                          referer=page.get("url", start))
                if page["kind"] != "html":
                    return fail("linksflys ad page did not reload: " + page.get("url", ""))
                html = page["html"]
                ad = _linksflys_ad_form(html)
                if not ad:
                    return fail("linksflys ad page reloaded without a go form")
                action, fields = ad
                action_url = urljoin(page.get("url", start), action)
                data = {name: value for name, value in fields}
                counter = _linksflys_counter(html)
                debug("linksflys ad reloaded, countdown:", counter, "s")
                if opts.get("auto_wait", True) and counter > 0:
                    time.sleep(counter + 0.6)
        if not final:
            return fail("linksflys go link returned no destination")
        _linksflys_trace(trace, final)
        return result(final)
    except Exception as exc:
        return fail(f"linksflys request failed: {exc}")


def _is_safelink_family(url: str) -> bool:
    """True for the freeshare/safelink branch that needs the browser hand-off."""
    return "freeshare" in (url or "") and "token=" in (url or "")


class _FreeshareBlocked(RuntimeError):
    """The freeshare worker rejected this proxy exit (not the token itself)."""


def _is_safelink_alias_host(host: str) -> bool:
    host = (host or "").lower()
    return host == "arolinks.com" or host.endswith(".arolinks.com")


def _is_freeshare_block_page(resp) -> bool:
    if resp is None or resp.status_code not in (403, 429):
        return False
    text = html_unescape(resp.text or "").lower()
    return "this link isn't working" in text


def _linkforge_proxy_variants(opts: dict) -> list[dict]:
    """Try sibling bringyour edges, then direct, when exits are flagged."""
    variants = [opts]
    proxy = opts.get("proxy") or ""
    if "edge-" in proxy:
        for edge in ("4", "7", "1"):
            alt = re.sub(r"edge-\d+", "edge-" + edge, proxy)
            if alt != proxy and all(v.get("proxy") != alt for v in variants):
                variants.append({**opts, "proxy": alt})
        if all(v.get("proxy") != "" for v in variants):
            variants.append({**opts, "proxy": ""})
    return variants


def _ordered_proxy_variants(opts: dict, variants: list[dict] | None) -> list[dict]:
    ordered = [opts]
    for variant in variants or []:
        if all((v.get("proxy") or "") != (variant.get("proxy") or "") for v in ordered):
            ordered.append(variant)
    return ordered


def _freeshare_get_with_variants(
    url: str, opts: dict, variants: list[dict] | None, referer: str = "", session=None
):
    last_blocked = None
    last_err = None
    for variant in _ordered_proxy_variants(opts, variants):
        try:
            resp = _http_get(url, variant, referer=referer, session=session)
        except Exception as e:
            last_err = e
            debug("freeshare variant fetch failed:", str(e))
            continue
        if _is_freeshare_block_page(resp):
            last_blocked = resp
            debug("freeshare blocked on proxy exit, trying alternate proxy")
            continue
        return resp
    if last_blocked is not None:
        raise _FreeshareBlocked(
            "freeshare blocked this proxy exit (HTTP %s)" % last_blocked.status_code
        )
    if last_err is not None:
        raise last_err
    raise _FreeshareBlocked("freeshare blocked this proxy exit")


def _is_file_worker_url(url: str) -> bool:
    low = (url or "").lower()
    return low.startswith("http") and "file." in low and "workers.dev" in low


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
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        _terminate(proc)
    return None, None


def _terminate(proc) -> None:
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass


def _chrome_history_urls(profile: str) -> list[str]:
    """Read visited URLs from a live Chrome profile without locking its DB."""
    src = os.path.join(profile, "Default", "History")
    if not os.path.exists(src):
        return []
    tmp = src + ".read"
    try:
        shutil.copy2(src, tmp)
        for suffix in ("-wal", "-shm"):
            if os.path.exists(src + suffix):
                shutil.copy2(src + suffix, tmp + suffix)
        conn = sqlite3.connect(tmp)
        try:
            rows = conn.execute("select url from urls order by last_visit_time").fetchall()
        finally:
            conn.close()
        return [row[0] for row in rows if row and row[0]]
    except Exception as e:
        debug("history read warn:", str(e))
        return []
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(tmp + suffix)
            except OSError:
                pass


def _is_linkforge_browser_url(url: str) -> bool:
    low = url.lower()
    return (
        FREESHARE_HOST in low
        or "remso.xyz" in low
        or "/safe.php" in low
        or _is_file_worker_url(url)
        or bool(re.match(r"https?://(?:t|telegram)\.me/", low))
    )


CATBOX_RE = re.compile(r"^https?://files\.catbox\.moe/", re.I)

# Runs in the page after Turnstile has already passed. It clicks the safelink
# buttons, the remso "Get Link" form, and the freeshare "Continue securely"
# fallback, then reports the current URL.
BROWSER_CLICK_JS = r"""
(() => {
  const out = [];
  const seen = new Set();
  const click = (el, label) => {
    if (!el || seen.has(el)) return;
    seen.add(el);
    try { el.scrollIntoView({block:'center'}); } catch (e) {}
    try { el.click(); out.push(label); } catch (e) {}
  };
  const textOf = (el) => ((el.innerText || el.textContent || "").trim().toLowerCase().replace(/\s+/g, " "));
  document.querySelectorAll("a,button").forEach((el) => {
    const t = textOf(el);
    if (!t || t.length > 40) return;
    if (/continue securely|continue in this browser|get link|continue here|continue and back|^continue$|^verify|click here|proceed|next step/.test(t)) {
      if (!el.disabled && el.offsetParent !== null) click(el, t.slice(0, 32));
    }
  });
  for (const id of ["link", "tp98", "btn6", "finalBtn"]) {
    const el = document.getElementById(id);
    if (!el || el.disabled) continue;
    if (el.tagName === "A") {
      out.push("href:" + el.href);
      click(el, id);
    } else {
      click(el, id);
    }
  }
  // The remso go-link form must be submitted by its own timer: that handler
  // AJAXes /links/go and follows the returned /finish URL. Clicking the form
  // or its hidden button instead navigates to the raw JSON endpoint.
  const g = document.getElementById("go-link");
  if (g && g.tagName !== "FORM") {
    const b = g.querySelector("button, input[type=submit]") || g;
    click(b, "go-link");
  }
  document.querySelectorAll("a[href]").forEach((el) => {
    const h = el.href || "";
    if (/(^|\/\/)iskerts\.com\//.test(h) && !seen.has(el)) {
      out.push("iskerts:" + h);
      click(el, "iskerts-anchor");
    }
  });
  return { url: location.href, title: document.title, clicks: out };
})()
"""


def _devtools_targets(port: int) -> list[dict]:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
        conn.request("GET", "/json")
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return json.loads(data.decode("utf-8", "replace"))
    except Exception:
        return []


class _CDPWebSocket:
    """Minimal RFC 6455 client for Chrome DevTools (no extra dependencies)."""

    def __init__(self, url: str, timeout: float = 10.0):
        parsed = urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("DevTools websocket closed during handshake")
            buf += chunk
        head, self._buf = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise ConnectionError("DevTools websocket upgrade failed")
        self._id = 0

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("DevTools websocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_frame(self, opcode: int, payload: bytes = b"") -> None:
        mask = os.urandom(4)
        n = len(payload)
        header = bytearray([0x80 | opcode])
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def _recv_message(self) -> bytes:
        parts = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = b1 & 0x80
            opcode = b1 & 0x0F
            masked = b2 & 0x80
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(n)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise ConnectionError("DevTools websocket closed")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            parts.append(payload)
            if fin:
                return b"".join(parts)

    def call(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        mid = self._id
        message = json.dumps({"id": mid, "method": method, "params": params or {}})
        self._send_frame(0x1, message.encode("utf-8"))
        while True:
            msg = json.loads(self._recv_message().decode("utf-8", "replace"))
            if msg.get("id") != mid:
                continue
            if "error" in msg:
                raise RuntimeError(f"CDP {method}: {msg['error']}")
            return msg.get("result") or {}

    def close(self) -> None:
        try:
            self._send_frame(0x8)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def _browser_sitekey(ws) -> str | None:
    """Return the Turnstile sitekey rendered in a tab, if any."""
    try:
        result = ws.call(
            "Runtime.evaluate",
            {
                "expression": (
                    "(() => { const e = document.querySelector('[data-sitekey]');"
                    " return e ? e.getAttribute('data-sitekey') : null; })()"
                ),
                "returnByValue": True,
            },
        )
        value = (result.get("result") or {}).get("value")
        return value if isinstance(value, str) and value else None
    except Exception:
        return None


def _browser_inject_token(ws, token: str) -> None:
    """Fill and submit the safelink Turnstile form with a solver token."""
    expr = (
        "(() => { const tok = " + json.dumps(token) + ";"
        " let el = document.querySelector('input[name=\"cf-turnstile-response\"]');"
        " if (!el) { el = document.createElement('input'); el.type = 'hidden';"
        " el.name = 'cf-turnstile-response';"
        " (document.querySelector('form') || document.body).appendChild(el); }"
        " el.value = tok; const f = document.querySelector('form');"
        " if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); }"
        " return true; })()"
    )
    ws.call("Runtime.evaluate", {"expression": expr, "returnByValue": True})


def _is_telegram_url(url: str) -> bool:
    return bool(TELEGRAM_URL_RE.match(url or ""))


def _browser_solve_page(page: dict, opts: dict):
    """Inject a local-solver token into a page's Turnstile form.

    Returns True when the form was submitted, False when a sitekey was found
    but solving failed, and None while the widget has not rendered yet.
    """
    ws_url = page.get("webSocketDebuggerUrl")
    if not ws_url:
        return None
    try:
        ws = _CDPWebSocket(ws_url)
    except Exception:
        return None
    try:
        ws.call("Runtime.enable")
        result = ws.call(
            "Runtime.evaluate",
            {
                "expression": (
                    "(() => { const e = document.querySelector('[data-sitekey]');"
                    " return e ? {s: e.getAttribute('data-sitekey'),"
                    " a: e.getAttribute('data-action')} : null; })()"
                ),
                "returnByValue": True,
            },
        )
        info = (result.get("result") or {}).get("value") or {}
        sitekey = info.get("s")
        if not sitekey:
            return None
        token = _solve_turnstile(page.get("url") or "", sitekey, info.get("a"), opts)
        if not token:
            return False
        _browser_inject_token(ws, token)
        return True
    except Exception as e:
        debug("browser solve page warn:", str(e))
        return False
    finally:
        try:
            ws.close()
        except Exception:
            pass


def _xdotool(display: str, *args: str, timeout: float = 3.0) -> bool:
    exe = shutil.which("xdotool")
    if not exe or not display:
        return False
    env = os.environ.copy()
    env["DISPLAY"] = display
    try:
        proc = subprocess.run(
            [exe, *args],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _browser_window(display: str) -> int | None:
    exe = shutil.which("xdotool")
    if not exe or not display:
        return None
    env = os.environ.copy()
    env["DISPLAY"] = display
    for query in (
        ["search", "--onlyvisible", "--name", "Verify"],
        ["search", "--onlyvisible", "--class", "chrome"],
        ["search", "--onlyvisible", "--class", "chromium"],
    ):
        try:
            out = subprocess.run(
                [exe, *query],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=3,
            ).stdout.decode("utf-8", "replace")
        except Exception:
            continue
        ids = [line.strip() for line in out.splitlines() if line.strip().isdigit()]
        if ids:
            return int(ids[-1])
    return None


def _click_turnstile(display: str, ratio: float = 0.723) -> bool:
    """Click Turnstile's checkbox with a real X11 event, never CDP.

    CDP input events are easy for Turnstile to spot; a pointer click on the X
    display looks like the real user interaction the widget is waiting for.
    """
    exe = shutil.which("xdotool")
    wid = _browser_window(display)
    if not exe or not wid:
        return False
    env = os.environ.copy()
    env["DISPLAY"] = display
    try:
        out = subprocess.run(
            [exe, "getwindowgeometry", "--shell", str(wid)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).stdout.decode("utf-8", "replace")
    except Exception:
        return False
    geom = {}
    for line in out.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            geom[key.strip()] = value.strip()
    try:
        x, y = int(geom["X"]), int(geom["Y"])
        w, h = int(geom["WIDTH"]), int(geom["HEIGHT"])
    except (KeyError, ValueError):
        return False

    # The 300px Turnstile widget is centred; its checkbox label sits at
    # x=9..191, so the clickable centre is 50px left of the viewport centre.
    # Only the vertical position varies with the number of Chrome infobars,
    # so callers try the regular-Chrome and Chrome-for-Testing ratios in turn.
    tx = x + w // 2 - 50
    ty = y + int(h * ratio)
    sx, sy = x + w // 3, y + h // 2
    _xdotool(display, "windowfocus", str(wid))
    for step in range(1, 9):
        px = sx + (tx - sx) * step // 8
        py = sy + (ty - sy) * step // 8
        _xdotool(display, "mousemove", str(px), str(py))
        time.sleep(0.04)
    _xdotool(display, "mousemove", str(tx), str(ty))
    time.sleep(0.2)
    clicked = _xdotool(display, "mousedown", "1")
    time.sleep(0.12)
    _xdotool(display, "mouseup", "1")
    return clicked


def _browser_chain(start: str, opts: dict) -> dict:
    """Open `start`, solve Turnstile, then click through to the Telegram link.

    Returns {telegram, ad_url, urls}. The safelink only exposes its buttons to
    a real browser session, so plain HTTP stops at the ad invite. Driving the
    same Chromium through the gate yields the bot deep link (with ?start=).
    """
    chrome = _find_chrome()
    if not chrome:
        raise RuntimeError("Chromium not found (install chromium or set CHROME)")
    xvfb, display = _start_xvfb()
    if sys.platform.startswith("linux") and not display:
        raise RuntimeError("no X display and Xvfb not found")

    profile = tempfile.mkdtemp(prefix="vp-linkforge-")
    env = os.environ.copy()
    if display:
        env["DISPLAY"] = display
    # Chrome honors proxy environment variables; the edge proxy breaks
    # Turnstile's challenge frames, so force a direct browser connection.
    for key in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    ):
        env.pop(key, None)
    cmd = [
        chrome,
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
        "--user-data-dir=" + profile,
        "--window-size=1366,768",
        "--window-position=0,0",
        "--remote-debugging-port=0",
        "--remote-allow-origins=*",
        start,
    ]
    proc = None
    urls: list[str] = []
    telegram = None
    ad_url = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
        timeout_s = max(12.0, float(opts.get("browser_timeout", 60.0)))
        launch = time.time()
        attach_deadline = launch + timeout_s
        port = None
        target = None
        port_file = os.path.join(profile, "DevToolsActivePort")
        next_click = launch + 20.0
        clicks_done = 0
        last_click = 0.0
        last_url = ""
        linkforge_fails: dict = {}
        linkforge_done: set = set()
        while time.time() < attach_deadline:
            if port is None and os.path.exists(port_file):
                try:
                    with open(port_file, encoding="utf-8") as fh:
                        port = int(fh.readline().strip())
                except Exception:
                    port = None
            page = None
            if port:
                pages = [item for item in _devtools_targets(port) if item.get("type") == "page"]
                page = pages[0] if pages else None
                target = next(
                    (item for item in pages if _is_linkforge_browser_url(item.get("url") or "")),
                    None,
                )
                if target:
                    break
            if proc.poll() is not None:
                break

            now = time.time()
            current = (page or {}).get("url") or ""
            if current != last_url:
                last_url = current
                if _is_linkforge_url(current):
                    clicks_done = 0
                    last_click = 0.0
                    next_click = now + 20.0
            if _is_linkforge_url(current) and page:
                # The widget renders a moment after the page loads, so keep
                # probing until the sitekey appears instead of giving up on the
                # first pass; a real solve failure is capped per URL.
                key = (page.get("id") or "", current)
                if key not in linkforge_done and linkforge_fails.get(key, 0) < 3:
                    status = _browser_solve_page(page, opts)
                    if status is True:
                        linkforge_done.add(key)
                        debug("browser: injected LinkForge token")
                        time.sleep(0.4)
                        continue
                    if status is False:
                        linkforge_fails[key] = linkforge_fails.get(key, 0) + 1
            if display and _is_linkforge_url(current):
                if last_click and now - last_click >= 25.0:
                    # The challenge did not complete; reload for a fresh widget.
                    debug("turnstile: reloading after a failed check")
                    wid = _browser_window(display)
                    if wid:
                        _xdotool(display, "windowfocus", str(wid), "key", "ctrl+r")
                    clicks_done = 0
                    last_click = 0.0
                    next_click = now + 20.0
                elif clicks_done < 2 and now >= next_click:
                    ratio = 0.723 if clicks_done == 0 else 0.798
                    debug("turnstile: clicking the checkbox at", ratio)
                    _click_turnstile(display, ratio)
                    clicks_done += 1
                    last_click = now
                    next_click = now + 5.0
            time.sleep(0.5)

        if target:
            url = target.get("url") or ""
            if _is_telegram_url(url):
                if AD_INVITE_RE.match(url):
                    ad_url = ad_url or url
                else:
                    telegram = url
            else:
                # The finish hand-off happens in a second tab: the ad page
                # opens an article, and clicking its tp98 button bounces
                # iskerts.com -> remso.xyz -> freeshare /finish, which returns
                # the per-code Telegram deep link. Drive every tab, not just
                # the first, or we stop at the ad invite.
                sockets: dict[str, _CDPWebSocket] = {}
                injected: set[tuple[str, str]] = set()
                last_by_target: dict[str, str] = {}
                last_snapshot = None
                last_change = time.time()
                clicked_any = False
                try:
                    attach = time.time()
                    click_deadline = min(
                        max(attach + 25.0, launch + timeout_s),
                        attach + 80.0,
                    )
                    while time.time() < click_deadline:
                        items = _devtools_targets(port) if port else []
                        for item in items:
                            other = item.get("url") or ""
                            if _is_telegram_url(other):
                                if AD_INVITE_RE.match(other):
                                    ad_url = ad_url or other
                                else:
                                    telegram = other
                        if telegram:
                            break
                        for item in items:
                            if item.get("type") != "page":
                                continue
                            tid = str(item.get("id") or item.get("webSocketDebuggerUrl") or "")
                            ws_url = item.get("webSocketDebuggerUrl")
                            if not tid or not ws_url:
                                continue
                            ws = sockets.get(tid)
                            if ws is None:
                                try:
                                    ws = _CDPWebSocket(ws_url)
                                    ws.call("Runtime.enable")
                                    sockets[tid] = ws
                                except Exception as e:
                                    debug("browser tab attach warn:", str(e))
                                    continue
                            tab_url = item.get("url") or ""
                            try:
                                if "safe.php" in tab_url and (tid, tab_url) not in injected:
                                    sitekey = _browser_sitekey(ws)
                                    if sitekey:
                                        token = _solve_turnstile(tab_url, sitekey, None, opts)
                                        if token:
                                            _browser_inject_token(ws, token)
                                            injected.add((tid, tab_url))
                                            debug("browser tab: injected token", tab_url[:120])
                                            continue
                                result = ws.call(
                                    "Runtime.evaluate",
                                    {"expression": BROWSER_CLICK_JS, "returnByValue": True},
                                )
                            except Exception:
                                try:
                                    ws.close()
                                except Exception:
                                    pass
                                sockets.pop(tid, None)
                                continue
                            value = (result.get("result") or {}).get("value") or {}
                            current = value.get("url") or tab_url
                            if current and last_by_target.get(tid) != current:
                                last_by_target[tid] = current
                                debug("browser tab:", current)
                            if value.get("clicks"):
                                if "/safe.php" not in tab_url:
                                    clicked_any = True
                                debug("browser clicks:", value["clicks"])
                            if _is_telegram_url(current):
                                if AD_INVITE_RE.match(current):
                                    ad_url = ad_url or current
                                else:
                                    telegram = current
                        if telegram:
                            break
                        # Some rotating hosts serve an ad-only variant: the
                        # tp98 click lands on the t.me invite and no article
                        # tab ever opens. Detect that stall and let the caller
                        # retry with a fresh host instead of burning the full
                        # click window.
                        page_urls = [
                            item.get("url") or ""
                            for item in items
                            if item.get("type") == "page"
                        ]
                        snapshot = tuple(sorted(page_urls))
                        if snapshot != last_snapshot:
                            last_snapshot = snapshot
                            last_change = time.time()
                        on_chain = any(
                            _is_safelink_family(u)
                            or "remso.xyz" in u
                            or "iskerts.com" in u
                            or "/safe.php" in u
                            or "freeshare" in u
                            for u in page_urls
                        )
                        # A host that never reaches the article chain or the
                        # invite stalls after the clicks. Break early instead
                        # of burning the full click window; a fresh host is
                        # usually better.
                        idle = time.time() - last_change
                        if not on_chain and (
                            (ad_url and idle > 4.0)
                            or (clicked_any and idle > 6.0)
                        ):
                            debug("browser: dead-end host, retrying with a fresh host")
                            break
                        time.sleep(1.2)
                finally:
                    for ws in sockets.values():
                        try:
                            ws.close()
                        except Exception:
                            pass
    finally:
        _terminate(proc)
        time.sleep(0.4)
        latest = _chrome_history_urls(profile)
        if latest:
            urls = latest
        shutil.rmtree(profile, ignore_errors=True)
        if xvfb is not None:
            _terminate(xvfb)

    for url in urls:
        if not _is_telegram_url(url):
            continue
        if AD_INVITE_RE.match(url):
            ad_url = ad_url or url
        elif not telegram:
            telegram = url
    return {"telegram": telegram, "ad_url": ad_url, "urls": urls}


def _http_get(url: str, opts: dict, referer: str = "", session=None):
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        headers["Referer"] = referer
    requester = session or requests
    last_err = None
    for attempt in range(3):
        try:
            return requester.get(
                url,
                headers=headers,
                proxies=_proxy_map(opts),
                timeout=_timeout(opts),
                allow_redirects=False,
            )
        except requests.RequestException as e:
            last_err = e
            time.sleep(0.8 * (attempt + 1))
    raise last_err


def _get_following(url: str, opts: dict, referer: str = "", session=None):
    cur, ref = url, referer
    resp = None
    for _ in range(4):
        resp = _http_get(cur, opts, ref, session=session)
        loc = resp.headers.get("Location")
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            ref, cur = cur, urljoin(cur, loc)
            continue
        break
    return resp, cur


def _http_post(url: str, data: dict, opts: dict, referer: str = "", session=None,
               extra_headers: dict | None = None):
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    if referer:
        headers["Referer"] = referer
    if extra_headers:
        headers.update(extra_headers)
    requester = session or requests
    last_err = None
    for attempt in range(3):
        try:
            return requester.post(
                url,
                data=data,
                headers=headers,
                proxies=_proxy_map(opts),
                timeout=_timeout(opts),
                allow_redirects=False,
            )
        except requests.RequestException as e:
            last_err = e
            time.sleep(0.8 * (attempt + 1))
    raise last_err


def _vplink_handoff_destination(
    alias_url: str, opts: dict, session, trace: list[dict],
    proxy_variants: list[dict] | None = None,
):
    """Resolve a freeshare-issued vplink alias to its embedded destination.

    The mobile VPLINK template still carries the destination in `firstp`
    (the desktop page hides it). This walks the lightweight gate chain with a
    mobile UA and extracts the next freeshare `/finish` token (or a direct
    Telegram link) from that page. Some proxy exits show "VPN Detected" or
    stall on the opening page, so sibling edges are tried in turn.
    """
    variants = _ordered_proxy_variants(
        opts, proxy_variants if proxy_variants is not None else _linkforge_proxy_variants(opts)
    )
    for vi, variant in enumerate(variants):
        dest = _vplink_handoff_walk(alias_url, variant, session)
        if dest:
            return dest
        if vi + 1 < len(variants):
            debug("vplink handoff: retrying via alternate proxy")
    return None


def _vplink_handoff_walk(alias_url: str, opts: dict, session):
    cur, referer = alias_url, ""
    seen = set()
    headers_base = {
        "User-Agent": VPLINK_MOBILE_UA,
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }
    for _ in range(25):
        key = (cur, referer)
        if key in seen:
            debug("vplink handoff loop at", cur[:100])
            return None
        seen.add(key)
        headers = dict(headers_base)
        if referer:
            headers["Referer"] = referer
        resp = None
        last_err = None
        for attempt in range(3):
            try:
                resp = session.get(
                    cur,
                    headers=headers,
                    proxies=_proxy_map(opts),
                    timeout=_timeout(opts),
                    allow_redirects=False,
                )
                break
            except requests.RequestException as e:
                last_err = e
                time.sleep(0.8 * (attempt + 1))
        if resp is None:
            debug("vplink handoff fetch failed:", str(last_err))
            return None
        loc = resp.headers.get("Location")
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            referer, cur = cur, urljoin(cur, loc)
            continue
        if resp.status_code != 200:
            debug("vplink handoff status:", resp.status_code, cur[:100])
            return None
        html = resp.text or ""
        low = html.lower()
        if "vpn detected" in low or "just a moment" in low:
            debug("vplink handoff blocked on proxy exit at", cur[:100])
            return None
        # Match the mobile-template walk: JS redirect, then article gate links.
        gate = js_redirect_of(html)
        if gate:
            referer, cur = cur, urljoin(cur, gate.replace("\\/", "/"))
            continue
        host = (urlparse(cur).hostname or "").lower()
        if "learn_more.php" in html and host != "vplink.in":
            session.cookies.set(
                "adcadg", "insurance,online_colleges,study_abroad,finance,loan",
                domain=host,
            )
            hm = re.search(r"""href=["']([^"']*learn_more\.php[^"']*)["']""", html, re.I)
            nxt = (
                urljoin(cur, html_unescape(hm.group(1)).replace("&amp;", "&"))
                if hm
                else urljoin(cur, "/studyinsurances/learn_more.php")
            )
            referer, cur = cur, nxt
            continue
        if (host == "vplink.in" or host.endswith(".vplink.in")) and "go-link" in html:
            final = _firstp_destination_any(html)
            if not final:
                found = extract_final(html)
                final = found["url"] if found else None
            if final:
                return final
            debug("vplink final page had no firstp destination (len", len(html), ")")
            return None
    debug("vplink handoff loop limit at", cur[:100])
    return None


def _safelink_alias_destination(
    alias_url: str, opts: dict, session, resp=None, proxy_variants: list[dict] | None = None
):
    """Resolve a VPLINK-style safelink alias (e.g. arolinks.com/<code>).

    The first hit is an "Opening Link" gate; reloading the same alias with the
    gate as Referer returns the open page whose firstp payload wraps the next
    freeshare hand-off. Decode that payload the same way as a vplink alias.
    Some proxy exits are blocked by arolinks with a "VPN Detected" page, so try
    the sibling edge proxies before giving up.
    """
    variants = _ordered_proxy_variants(
        opts, proxy_variants if proxy_variants is not None else _linkforge_proxy_variants(opts)
    )
    for vi, variant in enumerate(variants):
        alias_resp = resp if (resp is not None and vi == 0) else None
        if alias_resp is None:
            try:
                alias_resp, _ = _get_following(alias_url, variant, session=session)
            except Exception as e:
                debug("safelink alias fetch failed:", str(e))
                continue
        html = (alias_resp.text or "").replace("\\/", "/")
        low = html.lower()
        if "vpn detected" in low or "just a moment" in low:
            debug("safelink alias blocked on proxy exit")
            continue
        dest = _firstp_destination_any(html)
        if dest:
            return dest
        gate = js_redirect_of(html)
        if not gate:
            continue
        gate_url = urljoin(alias_url, gate)
        try:
            opened = _http_get(alias_url, variant, referer=gate_url, session=session)
        except Exception as e:
            debug("safelink alias gate fetch failed:", str(e))
            continue
        if opened.status_code in (301, 302, 303, 307, 308):
            loc = opened.headers.get("Location")
            if not loc:
                continue
            try:
                opened, _ = _get_following(
                    urljoin(alias_url, loc), variant, referer=alias_url, session=session
                )
            except Exception as e:
                debug("safelink alias redirect fetch failed:", str(e))
                continue
        html = (opened.text or "").replace("\\/", "/")
        dest = _firstp_destination_any(html)
        if dest:
            return dest
        debug("safelink alias open page had no firstp destination (len", len(html), ")")
    return None


def _finish_until_telegram(
    start_url: str, opts: dict, session, trace: list[dict],
    proxy_variants: list[dict] | None = None,
):
    """Follow freeshare /finish -> vplink -> /finish until a final redirect.

    Returns the per-code Telegram deep link (never a Catbox placeholder or an
    ad-group invite), or None when the worker rejects/fails the final token.
    """
    variants = _ordered_proxy_variants(
        opts, proxy_variants if proxy_variants is not None else _linkforge_proxy_variants(opts)
    )
    cur = start_url
    for _ in range(8):
        try:
            host = (urlparse(cur).hostname or "").lower()
        except Exception:
            return None
        if host == "vplink.in" or host.endswith(".vplink.in"):
            dest = _vplink_handoff_destination(cur, opts, session, trace, variants)
            if not dest:
                return None
            if CATBOX_RE.match(dest) or AD_INVITE_RE.match(dest):
                debug("freeshare chain refused an ad/placeholder destination:", dest[:100])
                return None
            cur = dest
            continue
        if _is_safelink_alias_host(host):
            trace.append({"hop": len(trace) + 1, "url": cur})
            dest = _safelink_alias_destination(cur, opts, session, proxy_variants=variants)
            if not dest:
                debug("freeshare safelink alias had no firstp destination:", cur[:100])
                return None
            if CATBOX_RE.match(dest) or AD_INVITE_RE.match(dest):
                debug("freeshare chain refused an ad/placeholder destination:", dest[:100])
                return None
            cur = dest
            continue
        if host == FREESHARE_HOST and urlparse(cur).path.rstrip("/") == "/finish":
            trace.append({"hop": len(trace) + 1, "url": cur})
            resp = _freeshare_get_with_variants(
                cur, opts, variants, session=session
            )
            loc = resp.headers.get("Location")
            if resp.status_code in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(cur, loc)
                if CATBOX_RE.match(nxt) or AD_INVITE_RE.match(nxt):
                    debug("freeshare finish refused destination:", nxt[:100])
                    return None
                if _is_telegram_url(nxt):
                    return nxt
                cur = nxt
                continue
            html = resp.text or ""
            if resp.status_code == 200:
                m = CONTINUE_FINISH_RE.search(html)
                if m:
                    cont = urljoin(cur, html_unescape(m.group(1)).replace("&amp;", "&"))
                    trace.append({"hop": len(trace) + 1, "url": cont})
                    r2 = _freeshare_get_with_variants(
                        cont, opts, variants, referer=cur, session=session
                    )
                    loc2 = r2.headers.get("Location")
                    if r2.status_code in (301, 302, 303, 307, 308) and loc2:
                        nxt = urljoin(cont, loc2)
                        if CATBOX_RE.match(nxt) or AD_INVITE_RE.match(nxt):
                            debug("freeshare recover refused destination:", nxt[:100])
                            return None
                        if _is_telegram_url(nxt):
                            return nxt
                        cur = nxt
                        continue
                    debug(
                        "freeshare recover did not redirect:",
                        r2.status_code,
                        len(r2.text or ""),
                    )
                    return None
                debug(
                    "freeshare finish page had no Continue link:",
                    resp.status_code,
                    len(html),
                )
                return None
            debug("freeshare finish rejected token:", resp.status_code, len(html))
            return None
        if CATBOX_RE.match(cur) or AD_INVITE_RE.match(cur):
            return None
        if _is_telegram_url(cur):
            return cur
        return None
    return None


def _resolve_freeshare_token(
    token: str, opts: dict, trace: list[dict], proxy_variants: list[dict] | None = None
):
    """freeshare token -> partner rotation/finish -> final destination."""
    # safe.php sets cookies that the host root checks before rendering the
    # step page; a shared session is required. The vplink path also keeps its
    # freeshare cookies in this session for the `/finish` returns.
    variants = _ordered_proxy_variants(
        opts, proxy_variants if proxy_variants is not None else _linkforge_proxy_variants(opts)
    )
    session = requests.Session()
    freeshare_url = f"https://{FREESHARE_HOST}/?token={token}"
    resp = _http_get(freeshare_url, opts, session=session)
    if _is_freeshare_block_page(resp):
        raise _FreeshareBlocked(
            "freeshare token blocked this proxy exit (HTTP %s)" % resp.status_code
        )
    loc = resp.headers.get("Location")
    if resp.status_code not in (301, 302, 303, 307, 308) or not loc:
        debug("freeshare token miss:", resp.status_code, len(resp.text or ""))
        return None

    loc_url = urljoin(freeshare_url, loc)
    loc_host = (urlparse(loc_url).hostname or "").lower()
    if loc_host == "vplink.in" or loc_host.endswith(".vplink.in"):
        trace.append({"hop": len(trace) + 1, "url": loc_url})
        final = _finish_until_telegram(loc_url, opts, session, trace, variants)
        if final:
            debug("freeshare vplink chain ->", final)
        else:
            debug("freeshare vplink chain did not produce a final destination")
        return final
    if loc_host == FREESHARE_HOST and "/finish" in urlparse(loc_url).path:
        final = _finish_until_telegram(loc_url, opts, session, trace, variants)
        return final
    if _is_safelink_alias_host(loc_host):
        trace.append({"hop": len(trace) + 1, "url": loc_url})
        dest = _safelink_alias_destination(loc_url, opts, session, proxy_variants=variants)
        if not dest:
            debug("freeshare safelink alias had no firstp destination")
            return None
        if CATBOX_RE.match(dest) or AD_INVITE_RE.match(dest):
            debug("freeshare chain refused an ad/placeholder destination:", dest[:100])
            return None
        final = _finish_until_telegram(dest, opts, session, trace, variants)
        if final:
            debug("freeshare safelink chain ->", final)
        else:
            debug("freeshare safelink chain did not produce a final destination")
        return final

    remso_url = loc_url
    trace.append({"hop": len(trace) + 1, "url": remso_url})
    resp, _ = _get_following(remso_url, opts, session=session)
    html = (resp.text or "").replace("\\/", "/")
    match = SAFE_URL_RE.search(html)
    if not match:
        debug("remso page had no safe.php URL (len", len(html), ")")
        return None

    safe_url = match.group(0).replace("&amp;", "&")
    trace.append({"hop": len(trace) + 1, "url": safe_url})
    host = (urlparse(safe_url).hostname or "").lower()
    if not host:
        return None

    # safe.php arms the session; the host root then renders the step page and
    # embeds the final REDIRECT_URL. No button clicks or timers are needed.
    _, safe_final = _get_following(safe_url, opts, session=session)
    host = (urlparse(safe_final).hostname or host).lower()
    resp, _ = _get_following(f"https://{host}/", opts, referer=safe_final, session=session)
    html = resp.text or ""
    match = REDIRECT_URL_RE.search(html)
    if not match:
        match = REDIRECT_URL_RE.search((_get_following(safe_url, opts, session=session)[0].text or ""))
    if not match:
        debug("safelink page had no REDIRECT_URL (len", len(html), ")")
        return None

    final = match.group(1).replace("\\/", "/")
    if CATBOX_RE.match(final):
        debug("freeshare/finish returned the catbox placeholder:", final)
        return None
    trace.append({"hop": len(trace) + 1, "url": final})
    return final


def _telegram_start(url: str) -> str | None:
    try:
        return (parse_qs(urlparse(url).query).get("start") or [None])[0]
    except Exception:
        return None


GET_ID_RE = re.compile(r"^get-\d+$")
START_URL_RE = re.compile(
    r"^(https?://(?:t|telegram)\.me/[^?\s]+)\?start=(pt8ojq_[A-Za-z0-9_-]+)$", re.I
)


def _decode_get_id(payload: str) -> str | None:
    """Decode a pt8ojq_ payload and accept only the `get-<digits>` shape."""
    core = payload[:-1] if payload.endswith("_") else payload
    if not core or len(core) % 4 == 1:
        # 4n+1 is impossible for base64; Node would silently drop the last
        # character, so reject it here to keep both resolvers in sync.
        return None
    try:
        norm = core.replace("-", "+").replace("_", "/")
        norm += "=" * (-len(norm) % 4)
        dec = base64.b64decode(norm, validate=False).decode("utf-8", "ignore")
    except Exception:
        return None
    return dec if GET_ID_RE.match(dec) else None


def normalize_final(url: str) -> str:
    """Repair a malformed pt8ojq_ start payload.

    Clean codes carry `?start=pt8ojq_<base64(get-<digits>)>_`. A corrupted
    second-step token can arrive with a doubled campaign prefix and one extra
    base64 character (`pt8ojq_pt8ojq_...a_`), which decodes to `get-...k`
    instead of `get-...`. The bot then recycles the shortlink instead of
    sending the file.

    Only rewrite when the payload fails the `get-<digits>` check and dropping
    its last character makes it pass. Valid tokens (including a legitimately
    doubled prefix) are returned byte-for-byte unchanged.
    """
    m = START_URL_RE.match(url)
    if not m:
        return url
    base, start = m.group(1), m.group(2)
    if start.startswith("pt8ojq_pt8ojq_"):
        payload = start[len("pt8ojq_pt8ojq_"):]
    else:
        payload = start[len("pt8ojq_"):]
    if _decode_get_id(payload):
        return url
    core = payload[:-1] if payload.endswith("_") else payload
    if core and _decode_get_id(core[:-1]):
        repaired = "pt8ojq_" + core[:-1] + "_"
        debug("repaired malformed start payload:", start, "->", repaired)
        return f"{base}?start={repaired}"
    return url


def _linkforge_result(final: str, trace: list[dict], via: str = "linkforge", ad_url: str | None = None) -> dict:
    if AD_INVITE_RE.match(final):
        debug("linkforge ad invite rejected (no per-code destination):", final)
        return {
            "ok": False,
            "url": None,
            "steps": len(trace),
            "trace": trace,
            "error": "LinkForge chain ended at an ad-group invite; no per-code destination was found",
            "ad_url": final,
        }
    if re.match(
        r"^https?://(?:[^/]+\.)?(?:arolinks\.com|freeshare\.thankyoucloudflare\.workers\.dev|vplink\.in|remso\.xyz)/",
        final,
        re.I,
    ):
        debug("linkforge intermediate page rejected:", final)
        return {
            "ok": False,
            "url": None,
            "steps": len(trace),
            "trace": trace,
            "error": "LinkForge chain stopped at an intermediate page: " + final,
        }
    result = {"ok": True, "url": final, "via": via, "steps": len(trace), "trace": trace}
    start = _telegram_start(final)
    if start:
        result["start"] = start
    if ad_url and ad_url != final:
        result["ad_url"] = ad_url
    return result


def _resolvr_key(opts: dict) -> str | None:
    return opts.get("resolvr_key") or os.environ.get("RESOLVR_API_KEY") or DEFAULT_RESOLVR_KEY


def _resolvr_solve(url: str, sitekey: str, action: str | None, opts: dict) -> str | None:
    key = _resolvr_key(opts)
    if not key:
        return None
    payload = {"type": "cloudflare_turnstile", "url": url, "params": {"sitekey": sitekey}}
    if action:
        payload["params"]["data"] = {"action": action}
    headers = {"Authorization": f"Bearer {key}"}
    try:
        submitted = requests.post(
            RESOLVR_ENDPOINT, json=payload, headers=headers, timeout=_timeout(opts)
        )
        submitted.raise_for_status()
        task_id = submitted.json().get("task_id")
    except Exception as e:
        debug("resolvr submit failed:", str(e))
        return None
    if not task_id:
        debug("resolvr submit returned no task_id")
        return None
    deadline = time.time() + max(20.0, _timeout(opts)[1])
    while time.time() < deadline:
        try:
            polled = requests.get(
                f"{RESOLVR_ENDPOINT}/{task_id}", headers=headers, timeout=_timeout(opts)
            ).json()
        except Exception as e:
            debug("resolvr poll failed:", str(e))
            time.sleep(0.4)
            continue
        status = polled.get("status")
        if status == "completed":
            return (polled.get("data") or {}).get("token")
        if status in ("failed", "error"):
            debug("resolvr solve failed:", polled.get("error") or polled.get("message"))
            return None
        time.sleep(0.25)
    debug("resolvr solve timed out")
    return None


def _local_clearance(url: str, opts: dict) -> dict | None:
    if not opts.get("local_solver", True):
        debug("alpha-links: local solver disabled")
        return None
    try:
        import turnstile_solver as ts
    except Exception as e:
        debug("local solver import failed:", str(e))
        return None
    base = ts.ensure_running()
    if not base:
        debug("local solver unavailable")
        return None
    timeout = max(45.0, _timeout(opts)[1])
    result = ts.clearance_remote(base, url, timeout=timeout)
    if result:
        debug("cloudflare clearance: local solver")
    else:
        debug("local solver returned no clearance")
    return result


def _antiturnstile_solve(url: str, sitekey: str | None, action: str | None,
                         opts: dict, cdata: str | None = None) -> str | None:
    """Primary solver: AntiTurnstile gateway (antiturnstile_solver.py)."""
    if not opts.get("antiturnstile", True):
        return None
    try:
        import antiturnstile_solver as ats
    except Exception as e:
        debug("antiturnstile import failed:", str(e)[:120])
        return None
    token = ats.solve(
        url,
        sitekey or "",
        action,
        cdata=cdata,
        timeout=90.0,
        debug_fn=debug,
    )
    if token:
        debug("turnstile: antiturnstile solve")
    return token


def _local_solve(url: str, sitekey: str | None, action: str | None, opts: dict) -> str | None:
    """Solve through the local warm-browser daemon (turnstile_solver.py)."""
    try:
        import turnstile_solver as ts
    except Exception as e:
        debug("local solver import failed:", str(e))
        return None
    base = ts.ensure_running()
    if not base:
        debug("local solver unavailable")
        return None
    token = ts.solve_remote(base, url, sitekey, action)
    if token:
        debug("turnstile: local solve")
    else:
        debug("local solver returned no token")
    return token


def _solve_turnstile(url: str, sitekey: str | None, action: str | None, opts: dict,
                     cdata: str | None = None) -> str | None:
    """Prefer the primary AntiTurnstile gateway, then local, then resolvr."""
    token = _antiturnstile_solve(url, sitekey, action, opts, cdata=cdata)
    if token:
        return token
    if opts.get("local_solver", True):
        token = _local_solve(url, sitekey, action, opts)
        if not token:
            # A warm daemon occasionally fails one challenge (bad page state);
            # one retry is much cheaper than falling back to the paid API.
            debug("turnstile: retrying local solve")
            token = _local_solve(url, sitekey, action, opts)
        if token:
            return token
    if opts.get("resolvr", True):
        token = _resolvr_solve(url, sitekey, action, opts)
        if token:
            debug("turnstile: resolvr solve")
            return token
    return None


def _form_value(html: str, name: str) -> str | None:
    escaped = re.escape(name)
    patterns = (
        r"""<input[^>]*name=["']""" + escaped + r"""["'][^>]*value=["']([^"']*)["']""",
        r"""<input[^>]*value=["']([^"']*)["'][^>]*name=["']""" + escaped + r"""["']""",
    )
    for pattern in patterns:
        match = re.search(pattern, html, re.I)
        if match:
            return match.group(1)
    return None


def _tp_step(html: str):
    """Return (action, field, value) for a wpsafelink step form."""
    for form in re.finditer(r"<form\b[^>]*>", html, re.I):
        tag = form.group(0)
        if not re.search(r"""name=["']tp["']""", tag, re.I):
            continue
        action = re.search(r"""action=["']([^"']+)["']""", tag, re.I)
        if not action:
            continue
        tail = html[form.end():]
        field = TP_INPUT_RE.search(tail)
        if field:
            return action.group(1), field.group(1), field.group(2)
    return None


def _remso_go(page_url: str, html: str, opts: dict, session) -> str | None:
    if 'id="go-link"' not in html:
        return None
    data = {"_method": "POST", "ab": "2"}
    for name in ("_csrfToken", "ad_form_data", "_Token[fields]", "_Token[unlocked]"):
        value = _form_value(html, name)
        if value is not None:
            data[name] = value
    try:
        resp = _http_post(
            urljoin(page_url, "/links/go"),
            data,
            opts,
            referer=page_url,
            session=session,
            extra_headers={
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json, text/javascript, */*; q=0.01",
            },
        )
        payload = resp.json()
    except Exception as e:
        debug("remso go-link failed:", str(e))
        return None
    url = payload.get("url") or ""
    if not url:
        debug("remso go-link message:", payload.get("message"))
    return url or None


def _resolve_linkforge_api(start: str, opts: dict):
    """Solve Turnstile (local solver, then resolvr) and walk the chain over HTTP.

    Returns (result, handoff). `result` is a finished resolver result (a bot
    deep link or the ad-invite skip); `handoff` is the furthest chain URL the
    browser can resume from when the HTTP walk dead-ends.
    """
    if not opts.get("api_fast", True):
        return None, None
    if (
        not opts.get("antiturnstile", True)
        and not opts.get("local_solver", True)
        and not (opts.get("resolvr", True) and _resolvr_key(opts))
    ):
        return None, None
    trace: list[dict] = [{"hop": 1, "url": start}]
    session = requests.Session()
    try:
        preflight = _http_get(start, opts, session=session)
    except Exception as e:
        debug("api preflight failed:", str(e))
        return None, None
    html = preflight.text or ""
    if preflight.status_code == 404 or "Link not found" in html:
        return {
            "ok": False,
            "url": None,
            "steps": 1,
            "trace": trace,
            "error": f"LinkForge code not found: {alias_of(start)}",
        }, None

    sitekey = SITEKEY_RE.search(html)
    if not sitekey:
        debug("api: no Turnstile widget on the LinkForge page")
        return None, None
    action = SITEACTION_RE.search(html)
    cdata = SITECDATA_RE.search(html)
    token = _solve_turnstile(
        start, sitekey.group(1), action.group(1) if action else None, opts,
        cdata=cdata.group(1) if cdata else None,
    )
    if not token:
        return None, None
    try:
        resp = _http_post(start, {"cf-turnstile-response": token}, opts, referer=start, session=session)
    except Exception as e:
        debug("api post failed:", str(e))
        return None, None
    debug("linkforge api post:", resp.status_code, (resp.headers.get("Location") or "")[:120])

    location = resp.headers.get("Location") or ""
    if resp.status_code in (301, 302, 303, 307, 308) and location:
        loc = urljoin(start, location)
        if _is_safelink_family(loc):
            # This code lands in the freeshare/safelink family, whose Telegram
            # deep link only appears through the browser's finish hand-off. Skip
            # the HTTP crawl (it can only reach an ad invite) and go straight to
            # the browser instead.
            debug("api: safelink family, deferring to browser")
            return None, loc

    ad_url = None
    handoff = None
    current = start
    solves = 1
    deadline = time.time() + 30.0
    for _ in range(16):
        if time.time() > deadline:
            debug("api: chain deadline reached")
            break
        html = (resp.text or "").replace("\\/", "/")

        redirect = REDIRECT_URL_RE.search(html)
        if redirect and redirect.group(1):
            final = redirect.group(1)
            if CATBOX_RE.match(final):
                debug("api: catbox placeholder")
                return None, None
            if AD_INVITE_RE.match(final):
                ad_url = ad_url or final
            else:
                trace.append({"hop": len(trace) + 1, "url": final})
                return _linkforge_result(final, trace, via="linkforge-api", ad_url=ad_url), None

        telegram = TELEGRAM_DEST_RE.search(html)
        if telegram:
            found = telegram.group(0)
            if AD_INVITE_RE.match(found):
                ad_url = ad_url or found
            else:
                trace.append({"hop": len(trace) + 1, "url": found})
                return _linkforge_result(found, trace, via="linkforge-api", ad_url=ad_url), None

        location = resp.headers.get("Location")
        if resp.status_code in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, location)
            if _is_telegram_url(nxt):
                if AD_INVITE_RE.match(nxt):
                    ad_url = ad_url or nxt
                    break
                trace.append({"hop": len(trace) + 1, "url": nxt})
                return _linkforge_result(nxt, trace, via="linkforge-api", ad_url=ad_url), None
            if "freeshare" in nxt and "/finish" in nxt:
                debug("api: freeshare finish loop")
                break
            current = nxt
            handoff = nxt
            trace.append({"hop": len(trace) + 1, "url": current})
            try:
                resp = _http_get(current, opts, referer=start, session=session)
            except Exception as e:
                debug("api fetch failed:", str(e))
                break
            continue

        sitekey = SITEKEY_RE.search(html)
        if sitekey and solves < 2:
            action = SITEACTION_RE.search(html)
            cdata_m = SITECDATA_RE.search(html)
            token = _solve_turnstile(
                current, sitekey.group(1), action.group(1) if action else None, opts,
                cdata=cdata_m.group(1) if cdata_m else None,
            )
            if token:
                solves += 1
                host = urlparse(current).hostname or ""
                try:
                    resp = _http_post(
                        current, {"cf-turnstile-response": token}, opts,
                        referer=current, session=session,
                    )
                    handoff = current
                    # The safelink POST answers with a JS timer page that
                    # redirects to the host root; fetch the root directly.
                    if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                        current = urljoin(current, resp.headers["Location"])
                    elif host:
                        current = f"https://{host}/"
                    else:
                        break
                    handoff = current
                    trace.append({"hop": len(trace) + 1, "url": current})
                    resp = _http_get(current, opts, referer=current, session=session)
                    continue
                except Exception as e:
                    debug("api safelink post failed:", str(e))
                    break

        safe = SAFE_URL_RE.search(html)
        if safe:
            safe_url = safe.group(0).replace("&amp;", "&")
            current = safe_url
            handoff = safe_url
            trace.append({"hop": len(trace) + 1, "url": current})
            try:
                resp = _http_get(current, opts, referer=current, session=session)
            except Exception as e:
                debug("api safe.php fetch failed:", str(e))
                break
            continue

        step = _tp_step(html)
        if step:
            action_url, field, value = step
            action_url = urljoin(current, action_url)
            try:
                resp = _http_post(action_url, {field: value}, opts, referer=current, session=session)
                current = action_url
                handoff = action_url
                trace.append({"hop": len(trace) + 1, "url": current})
                continue
            except Exception as e:
                debug("api step post failed:", str(e))
                break

        go_url = _remso_go(current, html, opts, session)
        if go_url:
            if AD_INVITE_RE.match(go_url):
                ad_url = ad_url or go_url
            else:
                trace.append({"hop": len(trace) + 1, "url": go_url})
                return _linkforge_result(go_url, trace, via="linkforge-api", ad_url=ad_url), None
        break

    if ad_url:
        # An ad invite is not the destination the user wants: the per-code
        # Telegram deep link only appears after the browser's second-tab
        # finish hand-off, so hand the invite back and let the caller drive
        # the browser instead of substituting a fixed campaign link here.
        trace.append({"hop": len(trace) + 1, "url": ad_url})
        return None, ad_url
    return None, handoff


def _try_vplink_gate(token: str, opts: dict, trace: list[dict]):
    """Run the shared VPLINK gate solver for a freeshare token.

    Returns a finished resolver result when the gate answered, None when the
    token belongs to a legacy flow (or the local solver is disabled).
    """
    if not opts.get("local_solver", True) and not opts.get("antiturnstile", True):
        return None
    try:
        import vplink_gate
    except Exception as e:
        debug("vplink gate module unavailable:", str(e))
        return None
    proxy = opts.get("proxy")
    if proxy is None:
        proxy = HARDCODED_PROXY
    try:
        resolvr_key = ""
        use_resolvr = False
        if opts.get("resolvr", True):
            resolvr_key = _resolvr_key(opts) or ""
            use_resolvr = bool(resolvr_key)
        res = vplink_gate.resolve_linkforge_token(
            token,
            proxy or "",
            debug=DEBUG,
            debug_fn=(debug if DEBUG else None),
            timeout=float(opts.get("timeout", 20.0)),
            use_resolvr=use_resolvr,
            resolvr_key=resolvr_key,
            use_antiturnstile=bool(opts.get("antiturnstile", True)),
            use_local_solver=bool(opts.get("local_solver", True)),
        )
    except Exception as e:
        debug("vplink gate failed:", str(e))
        return None
    if not res:
        return None
    if res.get("ok") and res.get("url"):
        for u in res.get("trace") or []:
            trace.append({"hop": len(trace) + 1, "url": u})
        return _linkforge_result(
            res["url"], trace, via=res.get("via", "vplink-gate")
        )
    if res.get("handled"):
        for u in res.get("trace") or []:
            trace.append({"hop": len(trace) + 1, "url": u})
        return {
            "ok": False,
            "url": None,
            "steps": len(trace),
            "trace": trace,
            "error": "vplink gate did not return a per-code destination: "
                     + str(res.get("error") or "unknown error"),
        }
    return None


def _try_vplink_direct(start: str, opts: dict):
    if opts.get("proxy") == "":
        return None
    try:
        import vplink_gate
    except Exception as e:
        debug("vplink gate module unavailable:", str(e))
        return None
    proxy = opts.get("proxy")
    if proxy is None:
        proxy = HARDCODED_PROXY
    if not proxy:
        return None
    resolvr_key = ""
    use_resolvr = False
    if opts.get("resolvr", True):
        resolvr_key = _resolvr_key(opts) or ""
        use_resolvr = bool(resolvr_key)
    try:
        res = vplink_gate.resolve_vplink_direct(
            start,
            proxy,
            debug=DEBUG,
            debug_fn=(debug if DEBUG else None),
            timeout=float(opts.get("timeout", 20.0)),
            use_resolvr=use_resolvr,
            resolvr_key=resolvr_key,
            use_antiturnstile=bool(opts.get("antiturnstile", True)),
            use_local_solver=bool(opts.get("local_solver", True)),
        )
    except Exception as e:
        debug("vplink direct gate failed:", str(e))
        return None
    if not res:
        return None
    urls = res.get("trace") or [start]
    trace = [{"hop": i + 1, "url": u} for i, u in enumerate(urls)]
    if res.get("ok") and res.get("url"):
        final = res["url"]
        out = {
            "ok": True,
            "url": final,
            "via": res.get("via", "vplink-gate"),
            "steps": len(trace),
            "trace": trace,
        }
        payload = _telegram_start(final)
        if payload:
            out["start"] = payload
        return out
    if res.get("handled"):
        return {
            "ok": False,
            "url": None,
            "steps": len(trace),
            "trace": trace,
            "error": "vplink gate did not return a per-code destination: "
                     + str(res.get("error") or "unknown error"),
        }
    return None


def _resolve_linkforge(start: str, opts: dict) -> dict:
    trace: list[dict] = [{"hop": 1, "url": start}]

    # The safelink host rotates per visit. Some hosts serve the step form that
    # the HTTP walker can follow; others serve a JS timer into a plain blog.
    # A second walk usually lands on a different host, so retry before paying
    # for the slow browser fallback.
    attempts = max(1, int(opts.get("api_attempts", 2)))
    handoff = None
    for attempt in range(attempts):
        api_result, handoff = _resolve_linkforge_api(start, opts)
        if api_result:
            debug("linkforge api result:", api_result.get("via"), api_result.get("url"))
            return api_result
        if not handoff:
            break
        if AD_INVITE_RE.match(handoff):
            # HTTP can only reach the ad invite; the per-code deep link needs
            # the browser's second-tab finish hand-off, so stop retrying.
            debug("linkforge api: ad invite only, deferring to browser")
            break
        if _is_safelink_family(handoff):
            debug("linkforge api: safelink family, deferring to browser")
            break
        debug(f"api attempt {attempt + 1}/{attempts} dead-ended at", handoff[:140])
    if handoff:
        debug("linkforge api handoff:", handoff[:140])

    # Resolve the freeshare hand-off over HTTP before paying for the browser.
    # Newer freeshare tokens redirect to arolinks.com safelink aliases whose
    # firstp payload wraps /finish hand-offs; the worker's /finish responses
    # carry the per-code Telegram deep link, so walk them directly.
    proxy_variants = _linkforge_proxy_variants(opts)
    if handoff and _is_safelink_family(handoff):
        token = parse_qs(urlparse(handoff).query).get("token", [None])[0]
        if token:
            gate_result = _try_vplink_gate(token, opts, trace)
            if gate_result is not None:
                return gate_result
            early_final = None
            for vi, variant in enumerate(proxy_variants):
                early_trace = list(trace)
                try:
                    early_final = _resolve_freeshare_token(
                        token, variant, early_trace, proxy_variants=proxy_variants
                    )
                except _FreeshareBlocked as e:
                    debug("freeshare exit blocked:", str(e))
                    if vi + 1 < len(proxy_variants):
                        debug("freeshare: retrying via alternate edge proxy")
                        time.sleep(0.4)
                    continue
                except Exception as e:
                    debug("freeshare early attempt error:", str(e))
                    early_final = None
                    continue
                if early_final:
                    trace[:] = early_trace
                    return _linkforge_result(early_final, trace)
                if any(
                    "vplink.in" in (h.get("url") or "")
                    or "/finish?" in (h.get("url") or "")
                    for h in early_trace
                ):
                    trace[:] = early_trace
                    return {
                        "ok": False,
                        "url": None,
                        "steps": len(trace),
                        "trace": trace,
                        "error": "freeshare/safelink chain did not return a per-code destination (final /finish rejected the token)",
                    }

    # The API walk already fetched and validated the LinkForge page when it
    # produced a hand-off; skip the duplicate preflight in that case.
    if not handoff:
        try:
            preflight = _http_get(start, opts)
        except Exception as e:
            return {
                "ok": False, "url": None, "steps": 1, "trace": trace,
                "error": f"LinkForge preflight failed: {e}",
            }
        html = preflight.text or ""
        if preflight.status_code == 404 or "Link not found" in html:
            return {
                "ok": False, "url": None, "steps": 1, "trace": trace,
                "error": f"LinkForge code not found: {alias_of(start)}",
            }

    urls: list[str] = []
    telegram_url: str | None = None
    ad_url: str | None = None
    # When the HTTP probe already reached the safelink family, start the
    # browser at that freeshare URL: it skips the LinkForge Turnstile entirely
    # and the token re-rotates the safelink host on every load.
    browser_start = handoff if handoff and _is_safelink_family(handoff) else start
    for browser_attempt in range(2):
        try:
            browser = _browser_chain(browser_start, opts)
        except Exception as e:
            return {
                "ok": False, "url": None, "steps": 1, "trace": trace,
                "error": f"LinkForge browser failed: {e}",
            }
        urls = browser.get("urls") or []
        telegram_url = browser.get("telegram")
        ad_url = browser.get("ad_url")
        if telegram_url:
            break
        if ad_url:
            # Ad-only host variant: the tp98 click went straight to the t.me
            # invite and no article tab opened. A fresh visit usually picks a
            # host that serves the article/finish branch, so retry.
            debug("linkforge: ad-only visit, retrying browser", browser_attempt + 1)
            continue
        if any(
            _is_safelink_family(u) or _is_linkforge_browser_url(u)
            for u in urls
        ):
            break
        debug("linkforge: no redirect after browser attempt", browser_attempt + 1)
    debug("linkforge history:", [u[:140] for u in urls])

    if not ad_url and handoff and AD_INVITE_RE.match(handoff):
        ad_url = handoff

    if telegram_url:
        trace.append({"hop": len(trace) + 1, "url": telegram_url})
        return _linkforge_result(telegram_url, trace, via="linkforge-browser", ad_url=ad_url)

    token = None
    direct = None
    for url in urls:
        if token is None and "freeshare" in url and "token=" in url:
            token = url.split("token=", 1)[1].split("&", 1)[0]
        if _is_telegram_url(url):
            telegram_url = url
        elif _is_file_worker_url(url):
            direct = url

    if token:
        gate_result = _try_vplink_gate(token, opts, trace)
        if gate_result is not None:
            return gate_result
        # The safelink host rotates per visit and flag some proxy exits; rotate
        # sibling edges while walking the freeshare/safelink hand-off.
        base_trace = list(trace)
        last_trace = base_trace
        for attempt in range(6):
            attempt_trace = list(base_trace)
            variant = proxy_variants[attempt % len(proxy_variants)]
            blocked = False
            try:
                final = _resolve_freeshare_token(
                    token, variant, attempt_trace, proxy_variants=proxy_variants
                )
            except _FreeshareBlocked as e:
                debug("freeshare exit blocked:", str(e))
                final = None
                blocked = True
            except Exception as e:
                debug("freeshare attempt error:", str(e))
                final = None
            last_trace = attempt_trace
            if final:
                trace[:] = attempt_trace
                return _linkforge_result(final, trace)
            if not blocked and any(
                "vplink.in" in (h.get("url") or "")
                or "/finish?" in (h.get("url") or "")
                for h in attempt_trace
            ):
                trace[:] = attempt_trace
                break
            debug("freeshare attempt", attempt + 1, "hit a dead branch")
            if attempt < 5:
                time.sleep(0.4)
        trace[:] = last_trace

    if direct:
        try:
            resp = _http_get(direct, opts)
            loc = resp.headers.get("Location")
            if loc:
                final = urljoin(direct, loc)
            else:
                match = TELEGRAM_DEST_RE.search((resp.text or "").replace("\\/", "/"))
                final = match.group(0) if match else ""
        except Exception as e:
            debug("file worker fetch warn:", str(e))
            final = ""
        if final:
            trace.append({"hop": len(trace) + 1, "url": final})
            return _linkforge_result(final, trace)

    if telegram_url:
        trace.append({"hop": len(trace) + 1, "url": telegram_url})
        return _linkforge_result(telegram_url, trace, ad_url=ad_url)

    if ad_url:
        trace.append({"hop": len(trace) + 1, "url": ad_url})
        return _linkforge_result(ad_url, trace, via="linkforge-ad-skip")

    reason = (
        "freeshare/safelink chain returned no REDIRECT_URL (all hosts dead)"
        if token
        else "LinkForge Turnstile was not solved (no freeshare redirect in browser history)"
    )
    return {
        "ok": False,
        "url": None,
        "steps": 1,
        "trace": trace,
        "error": reason + "; install Chromium/Xvfb/xdotool or retry with a visible browser",
    }


def _resolve_vplink_impl(input_url: str, options: dict | None = None) -> dict:
    opts = {**DEFAULTS, **(options or {})}
    start = input_url if input_url.startswith("http") else "https://" + input_url

    if not (options or {}).get("keep_jar"):
        clear_jar()

    alpha = _resolve_alpha_links(start, opts)
    if alpha is not None:
        return alpha

    bypasser = _resolve_bypasser(start, opts)
    if bypasser is not None:
        if bypasser.get("failed"):
            return {
                "ok": False,
                "url": None,
                "steps": len(bypasser.get("trace", [])),
                "trace": bypasser.get("trace", []),
                "error": bypasser["error"],
            }
        return {
            "ok": True,
            "url": bypasser["url"],
            "via": bypasser["via"],
            "steps": bypasser["steps"],
            "trace": bypasser["trace"],
        }

    gate_site = _try_gate_site(start, opts)
    if gate_site is not None:
        if gate_site.get("failed"):
            return {
                "ok": False,
                "url": None,
                "steps": len(gate_site.get("trace", [])),
                "trace": gate_site.get("trace", []),
                "error": gate_site["error"],
            }
        return {
            "ok": True,
            "url": gate_site["url"],
            "via": gate_site["via"],
            "steps": gate_site["steps"],
            "trace": gate_site["trace"],
        }

    onrender = _try_onrender(start, opts)
    if onrender:
        if onrender.get("expired"):
            return {
                "ok": False,
                "url": None,
                "steps": 0,
                "trace": onrender.get("trace", []),
                "error": onrender["error"],
            }
        return {
            "ok": True,
            "url": onrender["url"],
            "via": onrender["via"],
            "steps": onrender["steps"],
            "trace": onrender["trace"],
        }
    if ONRENDER_RE.match(start):
        clear_jar()

    if _is_leourl(start):
        return _resolve_leourl(start, opts)

    if _is_linksflys(start):
        return _resolve_linksflys(start, opts)

    if _is_linkforge_url(start):
        return _resolve_linkforge(start, opts)

    try:
        _early_host = (urlparse(start).hostname or "").lower()
    except Exception:
        _early_host = ""
    if _is_safelink_alias_host(_early_host) and opts.get("proxy"):
        try:
            import vplink_gate
            _rk = ""
            _ur = False
            if opts.get("resolvr", True):
                _rk = _resolvr_key(opts) or ""
                _ur = bool(_rk)
            _res = vplink_gate.resolve_vplink_direct(
                start,
                opts.get("proxy") or "",
                debug=DEBUG,
                debug_fn=(debug if DEBUG else None),
                timeout=float(opts.get("timeout", 20.0)),
                use_resolvr=_ur,
                resolvr_key=_rk,
                use_antiturnstile=bool(opts.get("antiturnstile", True)),
                use_local_solver=bool(opts.get("local_solver", True)),
            )
        except Exception as e:
            debug("safelink alias gate failed:", str(e)[:140])
            _res = None
        if _res and _res.get("handled"):
            _urls = _res.get("trace") or [start]
            _trace = [{"hop": i + 1, "url": u} for i, u in enumerate(_urls)]
            if _res.get("ok") and _res.get("url"):
                _out = {
                    "ok": True,
                    "url": _res["url"],
                    "via": _res.get("via", "vplink-gate"),
                    "steps": len(_trace),
                    "trace": _trace,
                }
                _p = _telegram_start(_out["url"])
                if _p:
                    _out["start"] = _p
                return _out
            return {
                "ok": False,
                "url": None,
                "steps": len(_trace),
                "trace": _trace,
                "error": "vplink gate did not return a per-code destination: "
                         + str(_res.get("error") or "unknown error"),
            }

    if opts["fast"]:
        fast = None
        for vi, variant in enumerate(_linkforge_proxy_variants(opts)):
            if vi:
                clear_jar()
            fast = _try_fast(start, variant)
            if fast:
                break
            debug("fast path missed on proxy variant", vi + 1)
        if fast:
            return {
                "ok": True,
                "url": fast["url"],
                "via": fast["via"],
                "steps": fast["steps"],
                "trace": fast["trace"],
            }
        debug("fast path missed; falling back to full chain")
        clear_jar()

    try:
        _host = (urlparse(start).hostname or "").lower()
    except Exception:
        _host = ""
    if _host == "vplink.in" or _host.endswith(".vplink.in"):
        direct = _try_vplink_direct(start, opts)
        if direct is not None:
            return direct
        clear_jar()

    return _resolve_slow(start, opts)


def resolve_vplink(input_url: str, options: dict | None = None) -> dict:
    result = _resolve_vplink_impl(input_url, options)
    if result.get("ok"):
        opts = {**DEFAULTS, **(options or {})}
        # A vplink `firstp` can point at an onrender /g/<id>, which is a 302 to
        # the bot deep link; follow it so the caller gets the real destination.
        url = result.get("url") or ""
        if ONRENDER_RE.match(url):
            followed = _try_onrender(url, opts)
            if followed and followed.get("url"):
                result["url"] = followed["url"]
                result["via"] = followed["via"]
            elif followed and followed.get("expired"):
                result["ok"] = False
                result["url"] = None
                result["error"] = followed["error"]
                if followed.get("trace"):
                    result["trace"] = followed["trace"]
                return result
        old_url = result.get("url") or ""
        completion = _bypasser_completion(old_url)
        if completion:
            trace = result.get("trace") or []
            _bypasser_trace_add(trace, old_url)
            _bypasser_trace_add(trace, completion)
            result["url"] = completion
            result["via"] = "bypasser"
            result["trace"] = trace
            result["steps"] = len(trace)
        result["url"] = normalize_final(result.get("url") or "")
        start = _telegram_start(result.get("url") or "")
        if start and "start" not in result:
            result["start"] = start
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="resolve_vplink.py",
        description="Resolve a VPLINK (vplink.in) safelink to its real destination.",
    )
    p.add_argument("urls", nargs="*", help="vplink URL(s), e.g. https://vplink.in/HceiF; prompts if omitted")
    p.add_argument("--json", action="store_true", dest="as_json", help="print JSON")
    p.add_argument("--verbose", "-v", action="store_true", help="print hop trace")
    p.add_argument("--debug", action="store_true", help="print internal debug lines")
    p.add_argument("--max-hops", type=int, default=DEFAULTS["max_hops"])
    p.add_argument("--timeout", type=float, default=DEFAULTS["timeout"], help="per-request timeout in seconds")
    p.add_argument("--proxy", default=None, help="override the built-in proxy")
    p.add_argument("--slow", action="store_true", help="disable the 2-request fast path")
    p.add_argument(
        "--resolvr-key",
        default=None,
        help="resolvr API key for the Turnstile fallback (default: RESOLVR_API_KEY or built-in)",
    )
    p.add_argument(
        "--no-resolvr",
        action="store_true",
        help="skip the paid resolvr API (the local solver and browser still work)",
    )
    p.add_argument(
        "--no-local-solver",
        action="store_true",
        help="skip the local warm-browser Turnstile solver",
    )
    p.add_argument(
        "--no-antiturnstile",
        action="store_true",
        help="skip the primary AntiTurnstile gateway solver",
    )
    p.add_argument(
        "--browser-timeout",
        type=float,
        default=DEFAULTS["browser_timeout"],
        help=f"seconds to wait for LinkForge's Turnstile (default {DEFAULTS['browser_timeout']:.0f})",
    )
    p.add_argument("--version", action="version", version=VERSION)
    return p


def main(argv=None) -> int:
    global DEBUG

    args = build_parser().parse_args(argv)
    if args.debug:
        DEBUG = True

    opts = {
        "max_hops": args.max_hops,
        "timeout": args.timeout,
        "fast": not args.slow,
        "browser_timeout": args.browser_timeout,
        "api_fast": True,
        "local_solver": not args.no_local_solver,
        "resolvr": not args.no_resolvr,
        "resolvr_key": args.resolvr_key,
        "antiturnstile": not args.no_antiturnstile,
    }
    if args.proxy is not None:
        opts["proxy"] = args.proxy

    urls = args.urls
    if not urls:
        try:
            sys.stderr.write("vplink URL: ")
            sys.stderr.flush()
            typed = input().strip()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return 1
        if not typed:
            print("no URL given", file=sys.stderr)
            return 1
        urls = [typed]

    results = []
    for url in urls:
        clear_jar()
        started = time.time()
        res = resolve_vplink(url, {**opts, "keep_jar": True})
        duration = f"{time.time() - started:.1f}s"
        results.append({"input": url, **res, "duration": duration})

    if args.as_json:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            if r["ok"]:
                print(r["url"])
                if args.verbose:
                    print(f"  via {r['via']}, {r['steps']} hops, {r['duration']}")
            else:
                print(f"failed: {r['input']}: {r.get('error', 'unknown error')}", file=sys.stderr)
                if args.verbose:
                    for t in r.get("trace") or []:
                        print(f"  {t['hop']}: {t['url']}", file=sys.stderr)

    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
