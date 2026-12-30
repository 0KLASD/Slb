#!/usr/bin/env node
// resolve-vplink.mjs
//
// Resolve a VPLINK (vplink.in) "safelink" to its real destination.
//
// How the chain works (verified on https://vplink.in/HceiF):
//   vplink.in/<code>  ("Please Wait.. Opening Link")
//     -> partner blog gate (e.g. pipefitter.in/studyinsurances/studyeducations/?...)
//     -> article with a countdown / Continue button
//     -> learn_more.php  (branches on the user_eiop cookie)
//     -> second gate page / article
//     -> timed probe of vplink.in/<code>
//     -> vplink "open" page with  var firstp = { url: "https://.../?param=<base64>" }
//     -> base64 decodes to the real destination (e.g. telegram.me/...)
//
// Fast path (default): the article/timer is client-side only. The first vplink
// response establishes the session and its JS redirect reveals the partner gate
// URL; a second request to the same vplink URL with that gate as Referer
// immediately returns the "open" page. Two requests, roughly 2-3 seconds.
//
// Slow fallback (--slow): if the fast probe misses, wait the page's own
// countdown and emulate the Continue click (it deletes the cookie that
// `removeCookie*()` deletes in the page's JS).
//
// LinkForge links (https://url.shortners.workers.dev/<code>) hide the target
// behind a Cloudflare Turnstile. The default path solves that widget through
// the local solver or the resolvr API (~1.5s) and walks the freeshare ->
// (vplink | arolinks) -> /finish chain over plain HTTP, including safelink
// Turnstile pages. If the API is unavailable (--no-resolvr) or the HTTP walk
// dead-ends, the resolver launches a normal Chromium under Xvfb, reads the
// freeshare URL from Chrome's History, then drives the same chain with CDP.
// Per-code destinations come from freeshare /finish hand-offs; ad-group
// invites, Catbox placeholders and intermediate safelink URLs are rejected.
// Bringyour exits are rotated per host because freeshare and arolinks can flag
// different edges, with a direct fallback when every edge is blocked.
//
// leourl.com links are iPhone-only five-step unlocks. The resolver follows the
// iPhone web flow, solves the first step's Turnstile with the local solver,
// and recomputes each step's obfuscated device hash locally; the countdowns
// make a run take roughly a minute.
//
// Linksflys links (https://blog.linksflys.com/<code>) land on a rotating
// WordPress partner and walk three counted steps before an AdLinkFly ad page
// whose POST /links/go answers with the Telegram deep link; the run takes
// roughly a minute as well.
//
// gate-site-*.vercel.app/access/<token> links call a gate API hop, resolve the
// returned safelink alias's firstp payload to /verify/<token>, wait the gate
// countdown, and POST the nonce to /gate/done for the final Telegram deep link.
//
// alpha-links.in/<code> links clear an odiadance Cloudflare challenge via the
// local solver, walk the 3-step ARM journey, then submit the final Alpha Links
// /links/go multipart form (rotating edges on google_required) for the target.
//
// Usage:
//   node resolve-vplink.mjs https://vplink.in/HceiF
//   node resolve-vplink.mjs https://vplink.in/HceiF --json
//   node resolve-vplink.mjs https://vplink.in/HceiF --proxy 'https://host:7143'
//
// A built-in edge proxy is used by default: VPLINK usually shows "VPN Detected"
// to datacenter/VPS IPs. Pass --proxy '' to go direct.
//
// LinkForge additionally needs Chromium and (on headless Linux) Xvfb; it is
// launched directly, not through Playwright.
//
// No external dependencies.

import vm from 'node:vm';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';

const VERSION = '1.8.21';

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36';

// VPLINK blocks datacenter IPs with "VPN Detected"; this is the same built-in
// edge proxy as the Python resolver. Override with --proxy; pass an empty
// string to go direct.
const HARDCODED_PROXY =
  'https://06h5ts26v2vaci8rqktj38l42i3tp6a9vcaaskri2i37sm3cmdnk8rdpf0' +
  '.by-us-fmt-5-edge-3.bringyour.com:7143';

const DEFAULTS = {
  maxHops: 60,
  timeoutMs: 20000,
  retry5xx: 2,
  blog1WaitS: 20,
  step2WaitS: 35,
  autoWait: true,
  proxy: HARDCODED_PROXY,
  fast: true,
  browserTimeoutMs: 60000,
  apiFast: true,
  apiAttempts: 2,
  localSolver: true,
  resolvr: true,
  resolvrKey: null,
  antiturnstile: true,
};

const LINKFORGE_HOST = 'url.shortners.workers.dev';
const FREESHARE_HOST = 'freeshare.thankyoucloudflare.workers.dev';
const VPLINK_MOBILE_UA =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36';
const AD_INVITE_RE = /^https?:\/\/(?:t|telegram)\.me\/\+([A-Za-z0-9_-]+)/i;
const SAFE_URL_RE = /https?:\/\/[^"'\s<>\\]+?\/safe\.php\?[^"'\s<>\\]+/i;
const REDIRECT_URL_RE = /REDIRECT_URL\s*=\s*['"]([^'"]+)['"]/;
const TELEGRAM_URL_RE = /https?:\/\/(?:t|telegram)\.me\/[^\s"'<>\\]+/i;
const TELEGRAM_DEST_RE =
  /https?:\/\/(?:t|telegram)\.me\/(?:\+[A-Za-z0-9_-]+|[A-Za-z0-9_]{4,}\?start=[A-Za-z0-9_-]+)/i;

const RESOLVR_ENDPOINT = 'https://api.resolvr.com/v1/task';
const DEFAULT_RESOLVR_KEY = 'sk_live_329898accddb7b28a072ad1de3efa122';
const ANTITURNSTILE_BASE_DEFAULT = 'http://45.134.38.215:8977';
const ANTITURNSTILE_KEY_DEFAULT = '5JWJjLTg1w9Tz_BvfnI2Lpe_Nl3Y5SZH';
const SITEKEY_RE = /data-sitekey=["']([^"']+)["']/i;
const SITEACTION_RE = /data-action=["']([^"']+)["']/i;
const SITECDATA_RE = /data-cdata=["']([^"']+)["']/i;
const TP_INPUT_RE = /<input[^>]*name=["'](newwpsafelink\d*)["'][^>]*value=["']([^"']+)["']/i;

// ---------------------------------------------------------------------------
// cookie jar (deliberately shared across hosts, like the ad chain does)
// ---------------------------------------------------------------------------

const jar = new Map();

function cookieHeader() {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

function saveSetCookie(headers) {
  const raw =
    typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : headers.get('set-cookie')
        ? [headers.get('set-cookie')]
        : [];
  for (const line of raw) {
    if (!line) continue;
    const part = line.split(';')[0].trim();
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (v === 'deleted' || v === '') jar.delete(k);
    else jar.set(k, v);
  }
}

// The chain sets/deletes cookies from inline JS (adcadg, eonudb, iotes,
// user_in, firstp...). Mirror those assignments so later requests see the
// same state a browser would have.
function storeJSCookies(html) {
  if (!html) return;
  for (const m of html.matchAll(/document\.cookie\s*=\s*["']([^"']+)["']/gi)) {
    const raw = m[1];
    const part = raw.split(';')[0].trim();
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (v === '' || raw.includes('1970')) jar.delete(k);
    else jar.set(k, v);
  }
}

// ---------------------------------------------------------------------------
// fetch
// ---------------------------------------------------------------------------

// Node's built-in fetch reads NODE_USE_ENV_PROXY and HTTP(S)_PROXY once, at
// process startup (when the global dispatcher is created). A runtime assignment
// has no effect, so the CLI re-execs itself once with these variables set for
// the fetch paths that still rely on built-in fetch. Page/API-chain requests
// use proxyFetch below, which accepts opts.proxy per request and therefore can
// rotate edge exits per host. Localhost stays direct so the warm Turnstile
// solver is reachable.
function resolveProxy(opts) {
  if (opts.proxy !== undefined && opts.proxy !== null) return opts.proxy || '';
  for (const name of [
    'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy',
    'ALL_PROXY', 'all_proxy',
  ]) {
    if (process.env[name]) return process.env[name];
  }
  return '';
}

function proxyEnv(proxy, base = process.env) {
  const env = { ...base, VP_PROXY_APPLIED: '1' };
  if (!proxy) {
    for (const k of [
      'NODE_USE_ENV_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY',
      'http_proxy', 'https_proxy',
    ]) {
      delete env[k];
    }
    return env;
  }
  env.NODE_USE_ENV_PROXY = '1';
  env.HTTP_PROXY = proxy;
  env.HTTPS_PROXY = proxy;
  const no = new Set(
    (env.NO_PROXY || env.no_proxy || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
  for (const h of ['127.0.0.1', 'localhost', '::1']) no.add(h);
  env.NO_PROXY = [...no].join(',');
  return env;
}

// Node's built-in fetch fixes its proxy at process startup, but the ad chain
// needs to rotate sibling edge exits per host (freeshare and arolinks often
// disagree on which edge is clean). This small HTTP(S)/CONNECT client honors
// opts.proxy per request so retries can switch edges without restarting.
function waitSocketEvent(sock, event, timeoutMs) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => done(new Error(`timeout waiting for ${event}`)), timeoutMs);
    const onEvent = (...args) => done(null, args);
    const onErr = (err) => done(err);
    const onClose = () => done(new Error(`socket closed before ${event}`));
    function done(err, value) {
      clearTimeout(timer);
      sock.off(event, onEvent);
      sock.off('error', onErr);
      sock.off('close', onClose);
      if (err) reject(err);
      else resolve(value);
    }
    sock.once(event, onEvent);
    sock.once('error', onErr);
    sock.once('close', onClose);
  });
}

async function openProxyTunnel(proxy, targetHost, targetPort, tlsTarget, timeoutMs) {
  let p;
  try {
    p = new URL(proxy);
  } catch {
    throw new Error(`invalid proxy URL: ${proxy}`);
  }
  const phost = p.hostname;
  const pport = Number(p.port || (p.protocol === 'https:' ? 443 : 80));
  let sock = null;
  try {
    if (p.protocol === 'https:') {
      sock = tls.connect({
        host: phost,
        port: pport,
        ...(net.isIP(phost) ? {} : { servername: phost }),
        ALPNProtocols: ['http/1.1'],
      });
      await waitSocketEvent(sock, 'secureConnect', timeoutMs);
    } else if (p.protocol === 'http:') {
      sock = net.connect({ host: phost, port: pport });
      await waitSocketEvent(sock, 'connect', timeoutMs);
    } else {
      throw new Error(`unsupported proxy protocol: ${p.protocol}`);
    }
    let auth = '';
    if (p.username || p.password) {
      const cred = Buffer.from(
        `${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`,
      ).toString('base64');
      auth = `Proxy-Authorization: Basic ${cred}\r\n`;
    }
    sock.write(
      `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
        `Host: ${targetHost}:${targetPort}\r\n${auth}\r\n`,
    );
    let buf = Buffer.alloc(0);
    const deadline = Date.now() + timeoutMs;
    while (!buf.includes('\r\n\r\n')) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error('proxy CONNECT timeout');
      const [chunk] = await waitSocketEvent(sock, 'data', remaining);
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 65536) throw new Error('proxy CONNECT response too large');
    }
    const idx = buf.indexOf('\r\n\r\n');
    const head = buf.subarray(0, idx).toString('latin1');
    if (!/^HTTP\/1\.[01] 200/.test(head)) {
      throw new Error('proxy CONNECT failed: ' + head.slice(0, 120));
    }
    const rest = buf.subarray(idx + 4);
    if (rest.length) sock.unshift(rest);
    // Keep a listener attached while the TLS layer takes ownership so a late
    // outer-socket error cannot become an unhandled exception.
    sock.on('error', () => {});
    if (!tlsTarget) return sock;
    const inner = tls.connect({
      socket: sock,
      ...(net.isIP(targetHost) ? {} : { servername: targetHost }),
      ALPNProtocols: ['http/1.1'],
    });
    await waitSocketEvent(inner, 'secureConnect', timeoutMs);
    return inner;
  } catch (e) {
    try {
      sock?.destroy();
    } catch {}
    throw e;
  }
}

function decodeResponseBody(buf, encoding) {
  const enc = (encoding || '').toLowerCase().trim();
  try {
    if (enc === 'gzip' || enc === 'x-gzip') return zlib.gunzipSync(buf);
    if (enc === 'deflate') return zlib.inflateSync(buf);
    if (enc === 'br') return zlib.brotliDecompressSync(buf);
  } catch {}
  return buf;
}

function rawResponse(url, status, nodeHeaders, body) {
  const headers = new Map();
  for (const [k, v] of Object.entries(nodeHeaders || {})) {
    if (v === undefined) continue;
    headers.set(k.toLowerCase(), Array.isArray(v) ? v.map(String) : [String(v)]);
  }
  const text = async () => body.toString('utf8');
  return {
    status,
    ok: status >= 200 && status < 300,
    url,
    headers: {
      get(name) {
        const v = headers.get(String(name).toLowerCase());
        return v ? v.join(', ') : null;
      },
      getSetCookie() {
        return headers.get('set-cookie') || [];
      },
    },
    text,
    json: async () => JSON.parse(await text()),
  };
}

async function proxyFetch(url, init, opts) {
  const u = new URL(url);
  const isHttps = u.protocol === 'https:';
  const targetPort = Number(u.port || (isHttps ? 443 : 80));
  const targetHost = u.hostname;
  const method = (init?.method || 'GET').toUpperCase();
  const timeoutMs = Number(opts?.timeoutMs) || 20000;
  const headers = {};
  for (const [k, v] of Object.entries(init?.headers || {})) {
    if (v !== undefined && v !== null) headers[k] = String(v);
  }
  const hasHeader = (name) =>
    Object.keys(headers).some((k) => k.toLowerCase() === name.toLowerCase());
  if (!hasHeader('Host')) headers.Host = u.host;
  if (!hasHeader('Accept-Encoding')) headers['Accept-Encoding'] = 'identity';
  const hasBody = init?.body !== undefined && init?.body !== null;
  const body = hasBody
    ? Buffer.isBuffer(init.body)
      ? init.body
      : Buffer.from(String(init.body))
    : null;
  if (body && !hasHeader('Content-Length')) headers['Content-Length'] = String(body.length);
  const proxy = resolveProxy(opts || {});
  const tunnel = proxy
    ? await openProxyTunnel(proxy, targetHost, targetPort, isHttps, timeoutMs)
    : null;
  try {
    return await new Promise((resolve, reject) => {
      const reqBase = {
        host: targetHost,
        port: targetPort,
        method,
        path: u.pathname + u.search,
        headers,
      };
      const onResponse = (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const raw = Buffer.concat(chunks);
          const decoded = decodeResponseBody(raw, res.headers['content-encoding']);
          resolve(rawResponse(url, res.statusCode || 0, res.headers, decoded));
        });
        res.on('error', reject);
      };
      let req;
      if (tunnel) {
        req = http.request({
          ...reqBase,
          createConnection: () => tunnel,
        }, onResponse);
      } else if (isHttps) {
        req = https.request({ ...reqBase, agent: false }, onResponse);
      } else {
        req = http.request({ ...reqBase, agent: false }, onResponse);
      }
      req.setTimeout(timeoutMs, () => req.destroy(new Error('request timeout')));
      req.on('error', (e) => {
        try {
          tunnel?.destroy();
        } catch {}
        reject(e);
      });
      if (body) req.write(body);
      req.end();
    });
  } catch (e) {
    try {
      tunnel?.destroy();
    } catch {}
    throw e;
  }
}

async function fetchPage(url, referer, opts, userAgent = UA) {
  let lastErr = null;
  for (let attempt = 0; attempt <= opts.retry5xx; attempt++) {
    try {
      const res = await proxyFetch(url, {
        headers: {
          'User-Agent': userAgent,
          Accept:
            'text/html,application/xhtml+xml,application/xml;q=0.9,' +
            'image/avif,image/webp,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          ...(referer ? { Referer: referer } : {}),
          ...(jar.size ? { Cookie: cookieHeader() } : {}),
        },
      }, opts);
      saveSetCookie(res.headers);
      const loc = res.headers.get('location');
      if (loc) return { kind: 'redirect', status: res.status, url: new URL(loc, url).href };
      const html = await res.text();
      if ((res.status >= 500 || html.length === 0) && attempt < opts.retry5xx) {
        await sleep(1200 * (attempt + 1));
        continue;
      }
      storeJSCookies(html);
      return { kind: 'html', status: res.status, html };
    } catch (e) {
      lastErr = e;
      await sleep(800);
    }
  }
  throw lastErr || new Error('fetch failed: ' + url);
}

async function postForm(url, data, opts, referer = '', extraHeaders = {}) {
  const body = new URLSearchParams(data).toString();
  let lastErr = null;
  for (let attempt = 0; attempt <= opts.retry5xx; attempt++) {
    try {
      const res = await proxyFetch(url, {
        method: 'POST',
        headers: {
          'User-Agent': UA,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          'Content-Type': 'application/x-www-form-urlencoded',
          ...(referer ? { Referer: referer } : {}),
          ...(jar.size ? { Cookie: cookieHeader() } : {}),
          ...extraHeaders,
        },
        body,
      }, opts);
      saveSetCookie(res.headers);
      const loc = res.headers.get('location');
      if (loc) return { kind: 'redirect', status: res.status, url: new URL(loc, url).href };
      const html = await res.text();
      storeJSCookies(html);
      return { kind: 'html', status: res.status, html };
    } catch (e) {
      lastErr = e;
      await sleep(800);
    }
  }
  throw lastErr || new Error('post failed: ' + url);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------------------
// page classifiers / extractors
// ---------------------------------------------------------------------------

const debug = (...a) => {
  if (process.env.VP_DEBUG) console.error('[vp]', ...a);
};

const isAntibot = (h) =>
  h.includes('wsidchk') || h.includes('Please wait while your request is being verified');

const isCloudflareChallenge = (h) => {
  const title = (h.match(/<title>([^<]*)<\/title>/i)?.[1] || '').toLowerCase();
  const wall = /just a moment|attention required|verifying you are human|verifikasi anda manusia/.test(
    title,
  );
  return wall && /challenge-platform|cf_chl_|__CF\$cv\$params|cf_clearance|cloudflare/i.test(h);
};

const jsRedirectOf = (h) => {
  const raw =
    h.match(/(?:window|document)\.location(?:\.href)?\s*=\s*["']([^"']+)["']/i)?.[1] ||
    h.match(/location\.(?:assign|replace)\(\s*["']([^"']+)["']/i)?.[1] ||
    null;
  // JS strings often carry escaped slashes ("https:\/\/host\/path"). The
  // WHATWG URL parser turns each "\/" into "//", so unescape first.
  return raw ? raw.replace(/\\\//g, '/') : null;
};

const tpSnp2Of = (h) =>
  h.match(/<a[^>]*href=["']([^"']+)["'][^>]*>\s*<button[^>]*id=["']tp-snp\d*["']/i)?.[1] ||
  null;

const learnMoreOf = (h) =>
  h.match(/href=["']([^"']*learn_more\.php[^"']*)["']/i)?.[1] || null;

const btn7Of = (h) =>
  h.match(/<a[^>]*id=["'](?:btn7|btn1)["'][^>]*href=["']([^"']+)["']/i)?.[1] ||
  h.match(/<a[^>]*href=["']([^"']+)["'][^>]*id=["'](?:btn7|btn1)["']/i)?.[1] ||
  h.match(/<a[^>]*href=["']([^"']*(?:\/readmore|learn_more\.php)[^"']*)["']/i)?.[1] ||
  null;

const isOpeningPage = (h) => h.includes('Please Wait') && h.includes('Opening Link');

// Some shorteners answer every unknown, used or expired code with a small
// script-free "Link expired" page instead of a 404. Surfacing that text is
// more useful than the generic "dead end".
const EXPIRED_TITLE_RE = /<title>\s*(?:link )?expired\s*<\/title>/i;

function expiredSharePage(h) {
  if (h.length > 4096 || /<script/i.test(h)) return null;
  if (!EXPIRED_TITLE_RE.test(h)) return null;
  const m = h.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
  const text = m ? m[1].replace(/<[^>]+>/g, '').trim() : '';
  return text || 'link expired';
}

// Hosts/paths that are still part of the ad chain, not a destination.
const GATE_HOSTS = [
  'vplink.in',
  'pipefitter.in',
  'entiredust.in',
  'krishitalk.com',
  'luresult.in',
  'google.',
  'facebook.',
  'doubleclick.',
  'cloudflare',
  'gstatic.',
  'googletag',
  't.me/+',
  'w3.org',
  'gravatar.',
];

const GATE_URL_MARKERS = [
  'learn_more.php',
  'studydegree',
  'studyeducations',
  'insurcnscesstudiiss',
  'uiso=',
  'degreehubs=',
  'eduuniversty=',
  '/wp-',
  'wp-json',
  'wp-comments',
  '/feed',
  '#respond',
];

function isCandidateFinalUrl(u) {
  if (!u || (!u.startsWith('http://') && !u.startsWith('https://'))) return false;
  try {
    const host = new URL(u).hostname.toLowerCase();
    if (GATE_HOSTS.some((g) => host.includes(g) || u.includes(g))) return false;
    const low = u.toLowerCase();
    return !GATE_URL_MARKERS.some((m) => low.includes(m));
  } catch {
    return false;
  }
}


function decodeBase64Url(s) {
  try {
    const normalized = s.replace(/-/g, '+').replace(/_/g, '/');
    const dec = Buffer.from(normalized, 'base64').toString('utf8');
    return /^https?:\/\//i.test(dec) ? dec : null;
  } catch {
    return null;
  }
}

// Base64 payloads embedded in a page, e.g. ?eduuniversty=aHR0cHM6Ly90ZWxlZ3JhbS...
function base64FinalOf(h) {
  for (const m of h.matchAll(/aHR0cHM6Ly9[A-Za-z0-9+/=_-]+|aHR0cDovL[A-Za-z0-9+/=_-]+/g)) {
    const dec = decodeBase64Url(m[0]);
    if (dec && isCandidateFinalUrl(dec)) return dec;
  }
  return null;
}

// VPLINK's open page embeds:
//   var firstp = { ..., url: "https://luresult.in/...?eduuniversty=<base64>" };
function firstpFinalOf(h) {
  const m =
    h.match(/var\s+firstp\s*=\s*\{[\s\S]*?\burl\s*:\s*["']([^"']+)["']/i) ||
    h.match(/firstp\.url\s*=\s*["']([^"']+)["']/i);
  if (!m) return null;
  const u = m[1].replace(/\\\//g, '/');
  try {
    const parsed = new URL(u);
    for (const [, v] of parsed.searchParams) {
      if (!/^[A-Za-z0-9+/=_-]{16,}$/.test(v)) continue;
      const dec = decodeBase64Url(v);
      if (dec && isCandidateFinalUrl(dec)) return dec;
    }
  } catch {}
  return isCandidateFinalUrl(u) ? u : null;
}

function firstpAnyUrl(h) {
  const m =
    h.match(/var\s+firstp\s*=\s*\{[\s\S]*?\burl\s*:\s*["']([^"']+)["']/i) ||
    h.match(/firstp\.url\s*=\s*["']([^"']+)["']/i);
  if (!m) return null;
  const u = m[1].replace(/&amp;/gi, '&').replace(/\\\//g, '/');
  try {
    const parsed = new URL(u);
    for (const [, v] of parsed.searchParams) {
      const dec = decodeBase64Url(v);
      if (dec && /^https?:\/\//i.test(dec)) return dec;
    }
  } catch {}
  return /^https?:\/\//i.test(u) ? u : null;
}

function getLinkOf(h) {
  if (isOpeningPage(h)) return null; // intermediary vplink page
  const pats = [
    /<a[^>]*class=["'][^"']*(?:get-link|gt-link)[^"']*["'][^>]*href=["']([^"']+)["']/gi,
    /<a[^>]*href=["']([^"']+)["'][^>]*class=["'][^"']*(?:get-link|gt-link)[^"']*["']/gi,
    /id=["'](?:get-link|gt-link)["'][^>]*href=["']([^"']+)["']/gi,
    /href=["']([^"']+)["'][^>]*id=["'](?:get-link|gt-link)["']/gi,
  ];
  for (const re of pats) {
    for (const m of h.matchAll(re)) {
      if (isCandidateFinalUrl(m[1])) return m[1];
    }
  }
  return null;
}

function fallbackGetLink(h) {
  for (const m of h.matchAll(/<a[^>]*>([^<]{0,60})<\/a>/gi)) {
    const text = (m[1] || '').trim();
    if (!/get\s*link|lanjut|download|continue/i.test(text)) continue;
    const href = m[0].match(/href=["']([^"']+)["']/i)?.[1];
    if (href && isCandidateFinalUrl(href)) return href;
  }
  return null;
}

function extractFinal(h) {
  const candidates = [
    ['get-link', () => getLinkOf(h)],
    ['firstp', () => firstpFinalOf(h)],
    ['base64', () => base64FinalOf(h)],
    ['fallback', () => fallbackGetLink(h)],
  ];
  for (const [via, fn] of candidates) {
    const url = fn();
    if (url) return { url, via };
  }
  return null;
}

// ---------------------------------------------------------------------------
// /links/go form (the Turnstile-protected path; destination is also embedded
// as base64, so this is only a fallback)
// ---------------------------------------------------------------------------

function extractGoForm(h) {
  const f = h.match(/<form[^>]*action=["']([^"']*\/links\/go[^"']*)["'][^>]*>([\s\S]*?)<\/form>/i);
  if (!f) return null;
  const data = {};
  for (const m of f[2].matchAll(/<input[^>]*name=["']([^"']+)["'][^>]*value=["']([^"']*)["']/gi)) {
    data[m[1]] = m[2];
  }
  return { action: f[1], data };
}

async function tryGoForm(pageUrl, html, referer, opts) {
  const gf = extractGoForm(html);
  if (!gf) return null;
  try {
    const res = await fetch(new URL(gf.action, pageUrl).href, {
      method: 'POST',
      headers: {
        'User-Agent': UA,
        Referer: referer || pageUrl,
        Origin: new URL(pageUrl).origin,
        'X-Requested-With': 'XMLHttpRequest',
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        Accept: 'application/json, text/javascript, */*; q=0.01',
        ...(jar.size ? { Cookie: cookieHeader() } : {}),
      },
      body: new URLSearchParams(gf.data).toString(),
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
    const txt = await res.text();
    try {
      const j = JSON.parse(txt);
      if (j.url && isCandidateFinalUrl(j.url)) return j.url;
    } catch {}
    const d = getLinkOf(txt);
    if (d && isCandidateFinalUrl(d)) return d;
  } catch (e) {
    debug('links/go warn:', e.message);
  }
  return null;
}

// ---------------------------------------------------------------------------
// antibot solver (entiredust.in-style wsidchk/a0C); here as a fallback because
// some partner blogs rotate to that gate
// ---------------------------------------------------------------------------

function solveAntibot(html, pageUrl) {
  const code = [...html.matchAll(/<script(?![^>]*src)[^>]*>([\s\S]*?)<\/script>/gi)]
    .find((m) => m[1].includes('wsidchk') || m[1].includes('failedChecks'))?.[1];
  if (!code) return null;

  let form = null;
  const fakeForm = {
    children: [],
    appendChild(c) {
      this.children.push(c);
    },
    submit() {
      form = {
        action: fakeForm.action,
        method: fakeForm.method,
        params: Object.fromEntries(
          fakeForm.children.filter((c) => c.name).map((c) => [c.name, c.value]),
        ),
      };
    },
  };
  const mockDoc = {
    getElementById: () => ({ appendChild: () => {} }),
    createElement: (t) =>
      t === 'form' ? fakeForm : { name: '', value: '', type: '' },
    addEventListener: (e, cb) => cb(),
    attachEvent: (e, cb) => cb(),
  };
  class FakeArray {
    get length() {
      return 0;
    }
  }
  class FakeItem {}
  const mockWin = {
    URLSearchParams,
    document: mockDoc,
    addEventListener: (e, cb) => cb(),
    attachEvent: (e, cb) => cb(),
    PluginArray: FakeArray,
    Plugin: FakeItem,
    MimeTypeArray: FakeArray,
    MimeType: FakeItem,
    navigator: {
      userAgent: UA,
      appVersion: '5.0 (Windows NT 10.0; Win64; x64)',
      languages: ['en-US', 'en'],
      language: 'en-US',
      plugins: new FakeArray(),
      mimeTypes: new FakeArray(),
    },
    outerWidth: 1920,
    outerHeight: 1080,
    setTimeout: (cb) => cb(),
    XMLHttpRequest: class {
      open() {}
      send() {}
    },
  };
  mockWin.window = mockWin;
  try {
    vm.createContext(mockWin);
    vm.runInContext(code, mockWin);
  } catch (e) {
    debug('antibot vm warn:', e.message);
  }
  if (!form) return null;
  const u = new URL(form.action, pageUrl);
  for (const [k, v] of Object.entries(form.params)) u.searchParams.set(k, v);
  return u.href;
}

// ---------------------------------------------------------------------------
// timer calibration + Continue-click emulation
// ---------------------------------------------------------------------------

function computeWait(html, fallbackS, hasCookie) {
  try {
    const m = html.match(
      /document\.cookie\.includes\(\s*['"]([^'"]+)['"]\s*\)\s*\?\s*(\d+)\s*:\s*(\d+)/,
    );
    const iv = html.match(/setInterval\(\s*timer\s*,\s*(\d+)\s*\)/);
    if (m && iv) {
      const cname = m[1].split('=')[0];
      const count = parseInt(hasCookie(cname) ? m[2] : m[3], 10);
      const total = (count * parseInt(iv[1], 10)) / 1000 + 5;
      if (Number.isFinite(total) && total > 0) {
        return Math.min(90, Math.max(total, fallbackS));
      }
    }
  } catch {}
  return fallbackS;
}

function parseDeleteCookies(html) {
  const names = new Set();
  for (const m of html.matchAll(/removeCookie\w*\(\s*["']([A-Za-z0-9_-]+)["']\s*\)/gi)) {
    names.add(m[1]);
  }
  return [...names];
}

function emulateContinueClick(html) {
  const names = parseDeleteCookies(html);
  if (!names.length) names.push('user_eiop');
  for (const n of names) jar.delete(n);
  debug('continue-click deleted cookies:', names.join(','));
}

// ---------------------------------------------------------------------------
// vplink probe
// ---------------------------------------------------------------------------

async function probeVplink(startUrl, referer, opts) {
  try {
    const r = await fetchPage(startUrl, referer, opts);
    const pages = [r.kind === 'html' ? r.html : null];
    if (r.kind === 'redirect') {
      const r2 = await fetchPage(r.url, referer, opts);
      if (r2.kind === 'html') pages.push(r2.html);
    }
    for (const html of pages) {
      if (!html) continue;
      const found = extractFinal(html);
      if (found) {
        debug('probe hit via', found.via, 'len', html.length, 'opening', isOpeningPage(html));
        return found;
      }
      const viaGo = await tryGoForm(startUrl, html, referer, opts);
      if (viaGo) {
        debug('probe hit via links/go');
        return { url: viaGo, via: 'links/go' };
      }
    }
  } catch (e) {
    debug('probe warn:', e.message);
  }
  return null;
}

// ---------------------------------------------------------------------------
// onrender-style short links (e.g. https://app.onrender.com/s/<id>)
// ---------------------------------------------------------------------------

const ONRENDER_RE = /^(https?:\/\/([^/]+\.onrender\.com))\/(?:s|g)\/([^/?#]+)\/?$/i;

// /s/<id> funnels through an ad safelink, while /g/<id> answers with a direct
// 302 to the final destination and needs no cookies or prior visit. Unknown
// ids return a 200 "Link expired" page.
// /s/<id> sets a per-link cookie and says whether the id is still alive;
// /g/<id> then answers with a direct 302 to the final destination. Visiting
// /s/ first means /g/ is hit with the same cookie a browser would send, and a
// dead id is reported as expired instead of handing out a bot link that only
// trolls.
async function tryOnrender(start, opts) {
  const m = ONRENDER_RE.exec(start);
  if (!m) return null;
  const sUrl = `https://${m[2]}/s/${m[3]}`;
  const gUrl = `https://${m[2]}/g/${m[3]}`;
  const trace = [{ hop: 1, url: sUrl }];
  try {
    const sPage = await fetchPage(sUrl, '', opts);
    if (sPage.kind === 'html') {
      const expired = expiredSharePage(sPage.html || '');
      if (expired) {
        return { expired: true, error: `share link expired at ${sUrl}: ${expired}`, trace };
      }
      debug('onrender /s miss (status', sPage.status, ')');
      return null;
    }
    // /s/ is a redirect into the ad chain; keep its cookie and go to /g/.
    trace.push({ hop: 2, url: gUrl });
    const page = await fetchPage(gUrl, sUrl, opts);
    if (page.kind === 'redirect' && isCandidateFinalUrl(page.url)) {
      debug('onrender /g hit:', page.url);
      return { url: page.url, via: 'onrender-g', steps: 2, trace };
    }
    if (page.kind === 'html') {
      const expired = expiredSharePage(page.html || '');
      if (expired) {
        return { expired: true, error: `share link expired at ${gUrl}: ${expired}`, trace };
      }
    }
    debug('onrender /g miss (status', page.status, ')');
  } catch (e) {
    debug('onrender fast failed:', e.message);
  }
  return null;
}

async function followOnrender(url, opts) {
  if (!ONRENDER_RE.test(url)) return null;
  return tryOnrender(url, opts);
}

// ---------------------------------------------------------------------------
// gate-site-*.vercel.app access / verify links
// ---------------------------------------------------------------------------

const GATE_SITE_DEFAULT_API = 'https://proliliy123.onrender.com';

function parseGateSiteTarget(input) {
  let u;
  try {
    u = new URL(input);
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  if (!(host.startsWith('gate-site') && host.endsWith('.vercel.app'))) return null;
  const m = /^\/(access|verify)\/([^/]+)\/?$/.exec(u.pathname || '');
  if (!m) return null;
  return {
    base: `${u.protocol}//${u.host}`,
    host,
    mode: m[1],
    token: decodeURIComponent(m[2]),
    url: input,
  };
}

function gateSiteApiFromPage(html, pageUrl) {
  let defaultApi = GATE_SITE_DEFAULT_API;
  let bots = {};
  const m = /const\s+BOTS\s*=\s*(\{[\s\S]*?\})\s*;/.exec(html || '');
  if (m) {
    try {
      bots = JSON.parse(m[1]);
    } catch {
      bots = {};
    }
  }
  const m2 = /BOTS\[[^\]]*\]\s*\|\|\s*["'](https?:\/\/[^"']+)["']/.exec(html || '');
  if (m2) defaultApi = m2[1];
  let b = null;
  try {
    b = new URL(pageUrl).searchParams.get('b');
  } catch {}
  let api = b && bots && typeof bots === 'object' ? bots[b] : null;
  if (typeof api !== 'string' || !api) api = defaultApi;
  return api.replace(/\/+$/, '');
}

function gateSiteAddTrace(trace, url) {
  if (url && (trace.length === 0 || (trace[trace.length - 1].url || '') !== url)) {
    trace.push({ hop: trace.length + 1, url });
  }
}

async function gateSiteRequestJson(url, opts, request = {}) {
  const method = request.method || 'GET';
  const body = request.body !== undefined ? request.body : null;
  let lastErr = null;
  for (let attempt = 0; attempt <= opts.retry5xx; attempt += 1) {
    try {
      const headers = {
        'User-Agent': UA,
        Accept: 'application/json, text/plain, */*',
        'Accept-Language': 'en-US,en;q=0.9',
        ...(request.referer ? { Referer: request.referer } : {}),
        ...(request.origin ? { Origin: request.origin } : {}),
        ...(method === 'POST' ? { 'Content-Type': 'text/plain' } : {}),
        ...(jar.size ? { Cookie: cookieHeader() } : {}),
      };
      const res = await proxyFetch(
        url,
        { method, headers, ...(body !== null ? { body } : {}) },
        opts,
      );
      saveSetCookie(res.headers);
      const text = await res.text();
      if ((res.status >= 500 || !text) && attempt < opts.retry5xx) {
        await sleep(1200 * (attempt + 1));
        continue;
      }
      try {
        return { data: JSON.parse(text), status: res.status, error: null };
      } catch {
        return {
          data: null,
          status: res.status,
          error: `HTTP ${res.status}: non-JSON response`,
        };
      }
    } catch (e) {
      lastErr = e;
      await sleep(800 * (attempt + 1));
    }
  }
  return {
    data: null,
    status: 0,
    error: (lastErr && lastErr.message) || 'gate-site request failed',
  };
}

async function gateSiteVerify(target, opts, trace, api = null) {
  const verifyUrl = target.url;
  if (!api) {
    let page;
    try {
      page = await fetchPage(verifyUrl, '', opts);
    } catch (e) {
      return { failed: true, error: `gate-site verify page failed: ${e.message}`, trace };
    }
    const html = page.kind === 'html' ? page.html || '' : '';
    if (
      !html.includes('/gate/start/') &&
      !html.includes('const BOTS') &&
      !html.includes('Secure Access')
    ) {
      return {
        failed: true,
        error: `gate-site verify page changed at ${verifyUrl}`,
        trace,
      };
    }
    api = gateSiteApiFromPage(html, verifyUrl);
  }

  const token = target.token;
  const gateOrigin = target.base;
  const startUrl = `${api}/gate/start/${token}`;
  const doneUrl = `${api}/gate/done/${token}`;
  gateSiteAddTrace(trace, startUrl);
  let res = null;
  let data = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    res = await gateSiteRequestJson(startUrl, opts, { referer: verifyUrl });
    if (res.error) {
      return { failed: true, error: `gate-site start failed: ${res.error}`, trace };
    }
    data = res.data;
    if (!data || typeof data !== 'object' || !data.ok) {
      const msg = data && typeof data === 'object' ? data.msg : null;
      return {
        failed: true,
        error: `gate-site start rejected: ${msg || `HTTP ${res.status}`}`,
        trace,
      };
    }
    const nonce = data.nonce;
    if (typeof nonce !== 'string' || !nonce) {
      return { failed: true, error: 'gate-site start returned no nonce', trace };
    }
    let wait = Number(data.wait ?? 0);
    if (!Number.isFinite(wait) || wait < 0) wait = 0;
    if (opts.autoWait !== false) {
      await sleep((Math.max(wait, 0) + 2.0 + attempt * 3.0) * 1000);
    }
    gateSiteAddTrace(trace, doneUrl);
    res = await gateSiteRequestJson(doneUrl, opts, {
      method: 'POST',
      body: JSON.stringify({ nonce }),
      referer: verifyUrl,
      origin: gateOrigin,
    });
    if (res.error) {
      return { failed: true, error: `gate-site verification failed: ${res.error}`, trace };
    }
    data = res.data;
    if (!data || typeof data !== 'object' || !data.ok) {
      const msg = data && typeof data === 'object' ? data.msg : null;
      if (
        attempt < 2 &&
        typeof msg === 'string' &&
        msg.toLowerCase().includes('too fast')
      ) {
        debug('gate-site countdown too fast; retrying', attempt + 2);
        continue;
      }
      return {
        failed: true,
        error: `gate-site verification rejected: ${msg || `HTTP ${res.status}`}`,
        trace,
      };
    }
    break;
  }
  const final = data.url;
  if (typeof final !== 'string' || !/^https?:\/\//i.test(final)) {
    return { failed: true, error: 'gate-site verification returned no destination', trace };
  }
  if (/^https?:\/\/files\.catbox\.moe\//i.test(final) || AD_INVITE_RE.test(final)) {
    return {
      failed: true,
      error: `gate-site verification refused an ad/placeholder destination: ${final}`,
      trace,
    };
  }
  let finalHost = '';
  try {
    finalHost = new URL(final).hostname.toLowerCase();
  } catch {}
  if (
    parseGateSiteTarget(final) ||
    isSafelinkAliasHost(finalHost) ||
    /^https?:\/\/(?:[^/]+\.)?(?:vplink\.in|remso\.xyz|freeshare\.thankyoucloudflare\.workers\.dev)\//i.test(
      final,
    )
  ) {
    return {
      failed: true,
      error: `gate-site verification returned an intermediate page: ${final}`,
      trace,
    };
  }
  gateSiteAddTrace(trace, final);
  debug('gate-site ->', final);
  return { url: final, via: 'gate-site', steps: trace.length, trace };
}

async function resolveGateSite(start, opts) {
  const target = parseGateSiteTarget(start);
  if (!target) return null;
  jar.clear();
  const trace = [{ hop: 1, url: start }];
  const variants = linkforgeProxyVariants(opts);
  if (target.mode === 'verify') {
    return await gateSiteVerify(target, opts, trace);
  }

  let landing;
  try {
    landing = await fetchPage(start, '', opts);
  } catch (e) {
    return { failed: true, error: `gate-site fetch failed: ${e.message}`, trace };
  }
  const html = landing.kind === 'html' ? landing.html || '' : '';
  if (
    !html.includes('/gate/hop/') &&
    !html.includes('const BOTS') &&
    !html.includes('Secure Access')
  ) {
    return null;
  }
  const api = gateSiteApiFromPage(html, start);
  const hopUrl = `${api}/gate/hop/${target.token}`;
  gateSiteAddTrace(trace, hopUrl);
  let res = await gateSiteRequestJson(hopUrl, opts, { referer: start });
  if (res.error) {
    return { failed: true, error: `gate-site hop failed: ${res.error}`, trace };
  }
  let data = res.data;
  if (!data || typeof data !== 'object' || !data.ok) {
    const msg = data && typeof data === 'object' ? data.msg : null;
    return {
      failed: true,
      error: `gate-site hop rejected: ${msg || `HTTP ${res.status}`}`,
      trace,
    };
  }
  let short = data.short;
  if (typeof short !== 'string' || !/^https?:\/\//i.test(short)) {
    return { failed: true, error: 'gate-site hop returned no destination', trace };
  }
  short = short.trim();
  gateSiteAddTrace(trace, short);
  let cur = short;
  for (let i = 0; i < 5; i += 1) {
    if (isTelegramUrl(cur)) {
      return { url: cur, via: 'gate-site', steps: trace.length, trace };
    }
    const nextTarget = parseGateSiteTarget(cur);
    if (nextTarget) {
      if (nextTarget.mode === 'verify') {
        return await gateSiteVerify(nextTarget, opts, trace);
      }
      return { failed: true, error: 'gate-site hop looped to access', trace };
    }
    let host = '';
    try {
      host = new URL(cur).hostname.toLowerCase();
    } catch {}
    if (isSafelinkAliasHost(host)) {
      const dest = await safelinkAliasDestination(cur, opts, trace, null, variants);
      if (!dest) {
        return { failed: true, error: `gate-site alias failed at ${cur}`, trace };
      }
      if (/^https?:\/\/files\.catbox\.moe\//i.test(dest) || AD_INVITE_RE.test(dest)) {
        debug('gate-site chain refused an ad/placeholder destination:', dest.slice(0, 100));
        return {
          failed: true,
          error: `gate-site chain refused an ad/placeholder destination: ${dest}`,
          trace,
        };
      }
      gateSiteAddTrace(trace, dest);
      cur = dest;
      continue;
    }
    if (host === 'vplink.in' || host.endsWith('.vplink.in')) {
      const dest = await vplinkHandoffDestination(cur, opts, trace, variants);
      if (!dest) {
        return { failed: true, error: `gate-site vplink alias failed at ${cur}`, trace };
      }
      if (/^https?:\/\/files\.catbox\.moe\//i.test(dest) || AD_INVITE_RE.test(dest)) {
        debug('gate-site chain refused an ad/placeholder destination:', dest.slice(0, 100));
        return {
          failed: true,
          error: `gate-site chain refused an ad/placeholder destination: ${dest}`,
          trace,
        };
      }
      gateSiteAddTrace(trace, dest);
      cur = dest;
      continue;
    }
    return {
      failed: true,
      error: `gate-site hop ended at unexpected destination: ${cur}`,
      trace,
    };
  }
  return { failed: true, error: 'gate-site hop loop limit', trace };
}

// ---------------------------------------------------------------------------
// bypasser.culturedalliance.workers.dev math gate -> vplink -> completion
// ---------------------------------------------------------------------------

const BYPASSER_HOST = 'bypasser.culturedalliance.workers.dev';
const BYPASSER_COMPLETION_AGE_MS = 118000;
const BYPASSER_UNLOCK_MARGIN_MS = 2000;

function isBypasserUrl(url) {
  try {
    const u = new URL(url);
    if (u.hostname.toLowerCase() !== BYPASSER_HOST) return false;
    return /^\/(?:g|c)\/[^/]+\/?$/.test(u.pathname || '');
  } catch {
    return false;
  }
}

function bypasserCompletion(url) {
  try {
    const u = new URL(url);
    if (u.hostname.toLowerCase() !== BYPASSER_HOST) return null;
    const m = /^\/c\/(.+?)\/?$/.exec(u.pathname || '');
    if (!m) return null;
    const part = m[1].split('.')[0];
    const padded = part + '='.repeat((4 - (part.length % 4)) % 4);
    const raw = Buffer.from(
      padded.replace(/-/g, '+').replace(/_/g, '/'),
      'base64',
    ).toString('utf8');
    const data = JSON.parse(raw);
    const dest = data && typeof data.d === 'string' ? data.d : null;
    if (
      dest &&
      /^https?:\/\/(?:t|telegram)\.me\//i.test(dest) &&
      !AD_INVITE_RE.test(dest) &&
      !/^https?:\/\/files\.catbox\.moe\//i.test(dest)
    ) {
      return dest;
    }
  } catch {}
  return null;
}

function bypasserMathAnswer(html, ct) {
  if (ct) {
    try {
      const part = ct.split('.')[0];
      const padded = part + '='.repeat((4 - (part.length % 4)) % 4);
      const raw = Buffer.from(
        padded.replace(/-/g, '+').replace(/_/g, '/'),
        'base64',
      ).toString('utf8');
      const data = JSON.parse(raw);
      const ans = data && data.ans;
      if (typeof ans === 'number' && Number.isInteger(ans)) return String(ans);
      if (typeof ans === 'string' && /^-?\d+$/.test(ans.trim())) return ans.trim();
    } catch {}
  }
  const m = (html || '').match(
    /class=["'][^"']*\bmath-q\b[^"']*["'][^>]*>([\s\S]*?)</i,
  );
  if (!m) return null;
  const q = decodeEntities(m[1].replace(/<[^>]+>/g, ' '));
  const mm = /(-?\d+)\s*([+\-*x×÷/])\s*(-?\d+)/.exec(q);
  if (!mm) return null;
  const a = parseInt(mm[1], 10);
  const b = parseInt(mm[3], 10);
  const op = mm[2];
  let val;
  if (op === '+') val = a + b;
  else if (op === '-') val = a - b;
  else if (op === '*' || op === 'x' || op === '×') val = a * b;
  else {
    if (b === 0) return null;
    val = a / b;
    if (Number.isInteger(val)) val = val;
  }
  return String(val);
}

function bypasserJsProof(html, ct) {
  let powValue = null;
  if (ct) {
    try {
      const part = ct.split('.')[0];
      const padded = part + '='.repeat((4 - (part.length % 4)) % 4);
      const raw = Buffer.from(
        padded.replace(/-/g, '+').replace(/_/g, '/'),
        'base64',
      ).toString('utf8');
      const data = JSON.parse(raw);
      if (data && typeof data.pow === 'string') powValue = data.pow;
    } catch {}
  }
  if (powValue === null) {
    const m = /var\s+s\s*=\s*["']([^"']*)["']/.exec(html || '');
    if (m) powValue = m[1];
  }
  if (powValue === null) return null;
  let h = 2166136261;
  for (let i = 0; i < powValue.length; i += 1) {
    h ^= powValue.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16);
}

function bypasserCompletionToken(url) {
  try {
    const u = new URL(url);
    if (u.hostname.toLowerCase() !== BYPASSER_HOST) return null;
    const m = /^\/c\/([^/]+)\/?$/.exec(u.pathname || '');
    if (!m || m[1].includes('.')) return null;
    return m[1];
  } catch {
    return null;
  }
}

function bypasserFinalError(final) {
  if (!/^https?:\/\//i.test(final || '')) return 'returned no destination';
  if (
    /^https?:\/\/files\.catbox\.moe\//i.test(final) ||
    AD_INVITE_RE.test(final)
  ) {
    return `refused an ad/placeholder destination: ${final}`;
  }
  let host = '';
  try {
    host = new URL(final).hostname.toLowerCase();
  } catch {}
  if (
    host === BYPASSER_HOST ||
    isAlphaLinksUrl(final) ||
    isSafelinkAliasHost(host) ||
    host === FREESHARE_HOST ||
    host === 'vplink.in' ||
    host.endsWith('.vplink.in') ||
    host === 'remso.xyz' ||
    host.endsWith('.remso.xyz') ||
    host === LINKFORGE_HOST ||
    parseGateSiteTarget(final)
  ) {
    return `returned an intermediate page: ${final}`;
  }
  return null;
}

function createBypasserHttpSession(opts, baseUrl) {
  const target = new URL(baseUrl);
  const host = target.hostname;
  const isHttps = target.protocol === 'https:';
  const port = Number(target.port || (isHttps ? 443 : 80));
  const proxy = resolveProxy(opts) || '';
  const timeoutMs = Number(opts.timeoutMs) || 20000;
  let agent;
  if (proxy) {
    agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    agent.createConnection = (options, callback) => {
      openProxyTunnel(proxy, host, port, isHttps, timeoutMs)
        .then((sock) => callback(null, sock))
        .catch((err) => callback(err));
    };
  } else if (isHttps) {
    agent = new https.Agent({ keepAlive: true, maxSockets: 1 });
  } else {
    agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  }
  async function request(method, pathOrUrl, headers = {}, body = null) {
    let reqPath = pathOrUrl;
    if (/^https?:\/\//i.test(pathOrUrl)) {
      const u = new URL(pathOrUrl);
      if (u.hostname.toLowerCase() !== host.toLowerCase()) {
        throw new Error('cross-host pinned request');
      }
      reqPath = u.pathname + u.search;
    }
    const h = {};
    for (const [k, v] of Object.entries(headers || {})) {
      if (v !== undefined && v !== null) h[k] = String(v);
    }
    const hasHeader = (name) =>
      Object.keys(h).some((k) => k.toLowerCase() === name.toLowerCase());
    if (!hasHeader('Host')) h.Host = target.host;
    if (!hasHeader('Accept-Encoding')) h['Accept-Encoding'] = 'identity';
    const payload =
      body === null || body === undefined ? null : Buffer.from(String(body));
    if (payload && !hasHeader('Content-Length')) {
      h['Content-Length'] = String(payload.length);
    }
    return await new Promise((resolve, reject) => {
      const onResponse = (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const raw = Buffer.concat(chunks);
          const decoded = decodeResponseBody(raw, res.headers['content-encoding']);
          resolve({
            status: res.statusCode || 0,
            headers: res.headers || {},
            text: decoded.toString('utf8'),
          });
        });
        res.on('error', reject);
      };
      const req = (proxy || !isHttps ? http : https).request(
        { host, port, method, path: reqPath, headers: h, agent },
        onResponse,
      );
      req.setTimeout(timeoutMs, () => req.destroy(new Error('request timeout')));
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }
  return {
    request,
    close() {
      try {
        agent.destroy();
      } catch {}
    },
  };
}

async function bypasserWaitCompletion(session, opts, postStarted, pingUrl) {
  if (opts.autoWait === false) return;
  const target = postStarted + BYPASSER_COMPLETION_AGE_MS;
  let remaining = target - Date.now();
  if (remaining > 5000) {
    process.stderr.write(
      `[vp] bypasser: waiting ${Math.floor(remaining / 1000)}s for completion gate...\n`,
    );
  }
  while (true) {
    remaining = target - Date.now();
    if (remaining <= 0) return;
    await sleep(Math.min(20000, remaining));
    if (Date.now() >= target) return;
    try {
      await session.request(
        'GET',
        `https://${BYPASSER_HOST}/cdn-cgi/trace`,
        {
          'User-Agent': UA,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          ...(pingUrl ? { Referer: pingUrl } : {}),
        },
      );
    } catch {}
  }
}

async function bypasserRedeemCompletion(session, opts, compUrl, referer, trace) {
  const token = bypasserCompletionToken(compUrl);
  if (!token) return null;
  let page;
  try {
    page = await session.request('GET', compUrl, {
      'User-Agent': UA,
      Accept:
        'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.9',
      ...(referer ? { Referer: referer } : {}),
    });
  } catch (e) {
    return {
      failed: true,
      error: `bypasser completion fetch failed: ${e.message}`,
      trace,
    };
  }
  const loc = page.headers.location;
  if (
    [301, 302, 303, 307, 308].includes(page.status) &&
    typeof loc === 'string' &&
    loc
  ) {
    const dest = new URL(loc, compUrl).href;
    const err = bypasserFinalError(dest);
    if (err) {
      return { failed: true, error: `bypasser unlock ${err}`, trace };
    }
    gateSiteAddTrace(trace, dest);
    debug('bypasser ->', dest);
    return { url: dest, via: 'bypasser', steps: trace.length, trace };
  }
  if (page.status !== 200) {
    return {
      failed: true,
      error: `bypasser completion rejected (HTTP ${page.status})`,
      trace,
    };
  }
  const html = page.text || '';
  const nonceM = /var\s+nonce\s*=\s*["']([^"']+)["']/.exec(html);
  const utM = /var\s+ut\s*=\s*["']([^"']+)["']/.exec(html);
  if (!nonceM || !utM) {
    const tg = /https?:\/\/(?:t|telegram)\.me\/[^\s"'<>\\]+/i.exec(html);
    if (tg) {
      const dest = tg[0];
      const err = bypasserFinalError(dest);
      if (err) {
        return { failed: true, error: `bypasser unlock ${err}`, trace };
      }
      gateSiteAddTrace(trace, dest);
      debug('bypasser ->', dest);
      return { url: dest, via: 'bypasser', steps: trace.length, trace };
    }
    return {
      failed: true,
      error: 'bypasser completion page had no unlock token',
      trace,
    };
  }
  const nonce = decodeEntities(nonceM[1]);
  const ut = decodeEntities(utM[1]);
  const totalM = /var\s+total\s*=\s*(\d+)/.exec(html);
  const total = totalM ? parseInt(totalM[1], 10) : 5;
  if (opts.autoWait !== false) {
    await sleep(Math.max(total, 0) * 1000 + BYPASSER_UNLOCK_MARGIN_MS);
  }
  const unlockUrl = compUrl.replace(/\/+$/, '') + '/unlock';
  gateSiteAddTrace(trace, unlockUrl);
  let unlock;
  try {
    unlock = await session.request(
      'POST',
      unlockUrl,
      {
        'User-Agent': UA,
        Accept: 'application/json, text/plain, */*',
        'Accept-Language': 'en-US,en;q=0.9',
        'Content-Type': 'application/json',
        Referer: compUrl,
        Origin: `https://${BYPASSER_HOST}`,
      },
      JSON.stringify({ ut }),
    );
  } catch (e) {
    return { failed: true, error: `bypasser unlock failed: ${e.message}`, trace };
  }
  if (unlock.status !== 200) {
    return {
      failed: true,
      error: `bypasser unlock rejected (HTTP ${unlock.status})`,
      trace,
    };
  }
  let payload = {};
  try {
    payload = JSON.parse(unlock.text || '');
  } catch {}
  const dest = payload && typeof payload.destination === 'string' ? payload.destination : null;
  if (!dest) {
    const msg = payload && typeof payload.msg === 'string' ? payload.msg : null;
    return {
      failed: true,
      error:
        'bypasser unlock returned no destination' + (msg ? `: ${msg}` : ''),
      trace,
    };
  }
  const err = bypasserFinalError(dest);
  if (err) {
    return { failed: true, error: `bypasser unlock ${err}`, trace };
  }
  gateSiteAddTrace(trace, dest);
  debug('bypasser ->', dest);
  return { url: dest, via: 'bypasser', steps: trace.length, trace };
}

async function resolveBypasser(start, opts) {
  if (!isBypasserUrl(start)) return null;
  const trace = [{ hop: 1, url: start }];
  let u;
  try {
    u = new URL(start);
  } catch {
    return { failed: true, error: 'bypasser invalid URL', trace };
  }
  if (/^\/c\//.test(u.pathname || '')) {
    const comp = bypasserCompletion(start);
    if (comp) {
      const err = bypasserFinalError(comp);
      if (err) {
        return { failed: true, error: `bypasser completion ${err}`, trace };
      }
      gateSiteAddTrace(trace, comp);
      return { url: comp, via: 'bypasser', steps: trace.length, trace };
    }
    if (bypasserCompletionToken(start)) {
      const session = createBypasserHttpSession(opts, start);
      try {
        const redeemed = await bypasserRedeemCompletion(
          session,
          opts,
          start,
          start,
          trace,
        );
        return (
          redeemed || {
            failed: true,
            error: 'bypasser completion payload was invalid or expired',
            trace,
          }
        );
      } finally {
        session.close();
      }
    }
    return {
      failed: true,
      error: 'bypasser completion payload was invalid or expired',
      trace,
    };
  }

  const session = createBypasserHttpSession(opts, start);
  try {
    const gateStarted = Date.now();
    let page;
    try {
      page = await session.request('GET', start, {
        'User-Agent': UA,
        Accept:
          'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
      });
    } catch (e) {
      return { failed: true, error: `bypasser gate fetch failed: ${e.message}`, trace };
    }
    if (page.status !== 200) {
      return {
        failed: true,
        error: `bypasser gate HTTP ${page.status || 0}`,
        trace,
      };
    }
    const html = page.text || '';
    let ct = formValue(html, 'ct');
    if (ct) ct = decodeEntities(ct);
    if (!ct) {
      return { failed: true, error: 'bypasser gate had no verification token', trace };
    }
    const answer = bypasserMathAnswer(html, ct);
    if (answer === null) {
      return { failed: true, error: 'bypasser math gate could not be solved', trace };
    }
    const proof = bypasserJsProof(html, ct);
    if (proof === null && /name=["']js_proof["']/i.test(html)) {
      return { failed: true, error: 'bypasser js proof could not be computed', trace };
    }
    const fm = /<form\b[^>]*action=["']([^"']+)["']/i.exec(html);
    const segments = (u.pathname || '').replace(/^\/+|\/+$/g, '').split('/');
    const code = segments[segments.length - 1] || '';
    const action = fm ? decodeEntities(fm[1]) : `/g/${code}/verify`;
    const verifyUrl = new URL(action, start).href;
    gateSiteAddTrace(trace, verifyUrl);
    const postData = { ct };
    if (proof !== null) postData.js_proof = proof;
    postData.answer = answer;
    if (opts.autoWait !== false) {
      const remain = 4500 - (Date.now() - gateStarted);
      if (remain > 0) await sleep(remain);
    }
    const postStarted = Date.now();
    let post;
    try {
      post = await session.request(
        'POST',
        verifyUrl,
        {
          'User-Agent': UA,
          Accept:
            'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          'Content-Type': 'application/x-www-form-urlencoded',
          Referer: start,
        },
        new URLSearchParams(postData).toString(),
      );
    } catch (e) {
      return { failed: true, error: `bypasser verify failed: ${e.message}`, trace };
    }
    const postLoc = post.headers.location;
    if (
      ![301, 302, 303, 307, 308].includes(post.status) ||
      typeof postLoc !== 'string' ||
      !postLoc
    ) {
      return {
        failed: true,
        error: `bypasser verification rejected (HTTP ${post.status || 0})`,
        trace,
      };
    }
    const nxt = new URL(postLoc, verifyUrl).href;
    gateSiteAddTrace(trace, nxt);
    if (isTelegramUrl(nxt)) {
      return { url: nxt, via: 'bypasser', steps: trace.length, trace };
    }
    const comp = bypasserCompletion(nxt);
    if (comp) {
      const err = bypasserFinalError(comp);
      if (err) {
        return { failed: true, error: `bypasser completion ${err}`, trace };
      }
      gateSiteAddTrace(trace, comp);
      return { url: comp, via: 'bypasser', steps: trace.length, trace };
    }
    if (/^https?:\/\/bypasser\.culturedalliance\.workers\.dev\/g\//i.test(nxt)) {
      return {
        failed: true,
        error: 'bypasser verification looped to another gate',
        trace,
      };
    }
    let nested = null;
    for (const variant of linkforgeProxyVariants(opts)) {
      nested = await resolveVplinkImpl(nxt, variant);
      if (nested && nested.ok) break;
    }
    if (!nested || !nested.ok) {
      for (const hop of (nested && nested.trace) || []) {
        gateSiteAddTrace(trace, hop.url || '');
      }
      return {
        failed: true,
        error: (nested && nested.error) || `bypasser chain failed at ${nxt}`,
        trace,
      };
    }
    for (const hop of nested.trace || []) {
      gateSiteAddTrace(trace, hop.url || '');
    }
    let final = nested.url || nxt;
    gateSiteAddTrace(trace, final);
    const comp2 = bypasserCompletion(final);
    if (comp2) {
      const err = bypasserFinalError(comp2);
      if (err) {
        return { failed: true, error: `bypasser completion ${err}`, trace };
      }
      final = comp2;
      gateSiteAddTrace(trace, final);
      return { url: final, via: 'bypasser', steps: trace.length, trace };
    }
    if (bypasserCompletionToken(final)) {
      await bypasserWaitCompletion(session, opts, postStarted, nxt);
      const redeemed = await bypasserRedeemCompletion(
        session,
        opts,
        final,
        nxt,
        trace,
      );
      if (redeemed) return redeemed;
    }
    return { url: final, via: 'bypasser', steps: trace.length, trace };
  } finally {
    session.close();
  }
}

// ---------------------------------------------------------------------------
// alpha-links.in short links (Cloudflare -> ARM journey -> Alpha Links)
// ---------------------------------------------------------------------------

const ALPHA_LINKS_RE = /^https?:\/\/(?:[^/]+\.)?alpha-links\.in\/([^/?#]+)\/?(?:[?#].*)?$/i;

function isAlphaLinksUrl(url) {
  return ALPHA_LINKS_RE.test(url || '');
}

function alphaHeaders(ua, referer = '', accept = null, extra = null) {
  const headers = {
    'User-Agent': ua,
    Accept:
      accept ||
      'text/html,application/xhtml+xml,application/xml;q=0.9,' +
        'image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
  };
  if (referer) headers.Referer = referer;
  if (extra) Object.assign(headers, extra);
  return headers;
}

async function alphaRequest(url, opts, request = {}) {
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const headers = alphaHeaders(
        request.ua || UA,
        request.referer || '',
        request.accept || null,
        request.extraHeaders || null,
      );
      if (jar.size) headers.Cookie = cookieHeader();
      const res = await proxyFetch(
        url,
        {
          method: request.method || 'GET',
          headers,
          ...(request.body !== undefined && request.body !== null
            ? { body: request.body }
            : {}),
        },
        opts,
      );
      saveSetCookie(res.headers);
      const text = await res.text();
      return { status: res.status, headers: res.headers, text };
    } catch (e) {
      lastErr = e;
      await sleep(800 * (attempt + 1));
    }
  }
  throw lastErr || new Error('alpha-links request failed');
}

function alphaJsRedirect(html, curUrl) {
  const text = html || '';
  let host = '';
  try {
    host = new URL(curUrl).hostname.toLowerCase();
  } catch {}
  if (
    !host.includes('google.') &&
    !text.includes('google.navigateTo') &&
    !text.includes('redirectUrl=')
  ) {
    return null;
  }
  const m =
    /redirectUrl='([^']+)'/.exec(text) ||
    /redirectUrl="([^"]+)"/.exec(text) ||
    /http-equiv=["']refresh["'][^>]*content=["'][^"']*url=([^"'\s>]+)/i.exec(text) ||
    /content=["'][^"']*url=([^"'\s>]+)["'][^>]*http-equiv=["']refresh["']/i.exec(text);
  if (!m) return null;
  const target = decodeBasicEntities(m[1]).replace(/&amp;/gi, '&');
  return new URL(target, curUrl).href;
}

function alphaGoogleTarget(curUrl) {
  try {
    const u = new URL(curUrl);
    const host = u.hostname.toLowerCase();
    if (!host.includes('google.')) return null;
    for (const key of ['url', 'q']) {
      const value = u.searchParams.get(key);
      if (value && /^https?:\/\//i.test(value.trim())) return value.trim();
    }
  } catch {}
  return null;
}

async function alphaFollow(url, referer, ua, opts) {
  let cur = url;
  let ref = referer;
  let resp = null;
  for (let i = 0; i < 10; i += 1) {
    const googleTarget = alphaGoogleTarget(cur);
    if (googleTarget) {
      ref = cur;
      cur = googleTarget;
      continue;
    }
    resp = await alphaRequest(cur, opts, { ua, referer: ref });
    const loc = resp.headers.get('location');
    if (resp.status >= 300 && resp.status < 400 && loc) {
      ref = cur;
      cur = new URL(loc, cur).href;
      continue;
    }
    if (resp.status === 200) {
      const red = alphaJsRedirect(resp.text, cur);
      if (red) {
        ref = cur;
        cur = red;
        continue;
      }
    }
    return { resp, url: cur };
  }
  return { resp, url: cur };
}

function alphaDecodeToken(value) {
  try {
    let part = String(value || '')
      .split('.')[0]
      .replace(/-/g, '+')
      .replace(/_/g, '/');
    part += '='.repeat((4 - (part.length % 4)) % 4);
    const data = JSON.parse(Buffer.from(part, 'base64').toString('utf8'));
    return data && typeof data === 'object' ? data : {};
  } catch {
    return {};
  }
}

function alphaArmForm(html) {
  for (const m of (html || '').matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = m[1];
    const body = m[2];
    if (!body.includes('arm_step_') && !body.includes('data-arm-wait')) continue;
    const actionM = /action=["']([^"']+)["']/i.exec(attrs);
    if (!actionM) continue;
    let field = null;
    let value = null;
    const inp = /<input\b[^>]*name=["'](arm_step_[^"']+)["'][^>]*value=["']([^"']+)["']/i.exec(body);
    if (inp) {
      field = inp[1];
      value = inp[2];
    } else {
      const inp2 = /<input\b[^>]*value=["']([^"']+)["'][^>]*name=["'](arm_step_[^"']+)["']/i.exec(body);
      if (!inp2) continue;
      field = inp2[2];
      value = inp2[1];
    }
    const btn =
      /<button\b[^>]*data-arm-wait[^>]*>/i.exec(body) ||
      /<button\b[^>]*>/i.exec(body);
    const battrs = btn ? btn[0] : '';
    const attr = (name) => {
      const am = new RegExp(
        name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=["\']([^"\']*)["\']',
        'i',
      ).exec(battrs);
      return am ? am[1] : null;
    };
    const tokenValue = value.includes('&') ? decodeBasicEntities(value) : value;
    return {
      action: decodeBasicEntities(actionM[1]),
      field,
      value: tokenValue,
      wait: attr('data-arm-wait'),
      waitRunning: attr('data-arm-wait-running'),
      newtabRequired: attr('data-arm-newtab-required'),
      startToken: attr('data-arm-start-token'),
      token: alphaDecodeToken(tokenValue),
    };
  }
  return null;
}

function alphaStartUrl(articleUrl, startToken) {
  const u = new URL(articleUrl);
  u.searchParams.delete('arm_newtab');
  u.searchParams.delete('arm_nt');
  u.searchParams.delete('arm_newtab_reset');
  u.searchParams.set('arm_newtab', '1');
  u.searchParams.set('arm_nt', startToken);
  return u.href;
}

function alphaAi3Form(html, pageUrl) {
  for (const m of (html || '').matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = m[1];
    const body = m[2];
    if (
      !/id=["']go-link["']/i.test(attrs) &&
      !/action=["'][^"']*\/links\/go["']/i.test(attrs)
    ) {
      continue;
    }
    const actionM = /action=["']([^"']+)["']/i.exec(attrs);
    const action = decodeBasicEntities(actionM ? actionM[1] : '/links/go');
    const fields = {};
    for (const im of body.matchAll(/<input\b([^>]*)>/gi)) {
      const tag = im[1];
      const nm = /name=["']([^"']+)["']/i.exec(tag);
      if (!nm) continue;
      const vm = /value=["']([^"']*)["']/i.exec(tag);
      fields[nm[1]] = decodeBasicEntities(vm ? vm[1] : '');
    }
    if (!fields._csrfToken && !fields.ad_form_data) continue;
    const timerM = /TIMER_SECONDS\s*=\s*(\d+)/.exec(html || '');
    return {
      action: /^https?:\/\//i.test(action) ? action : new URL(action, pageUrl).href,
      fields,
      csrf: fields._csrfToken || '',
      timer: timerM ? Number(timerM[1]) : 5,
    };
  }
  return null;
}

function alphaFinalError(final) {
  if (!/^https?:\/\//i.test(final || '')) {
    return 'verification returned no destination';
  }
  if (/^https?:\/\/files\.catbox\.moe\//i.test(final) || AD_INVITE_RE.test(final)) {
    return `verification refused an ad/placeholder destination: ${final}`;
  }
  let host = '';
  try {
    host = new URL(final).hostname.toLowerCase();
  } catch {}
  if (
    isAlphaLinksUrl(final) ||
    isSafelinkAliasHost(host) ||
    host === FREESHARE_HOST ||
    host === 'vplink.in' ||
    host.endsWith('.vplink.in') ||
    host === 'remso.xyz' ||
    host.endsWith('.remso.xyz') ||
    host === LINKFORGE_HOST ||
    parseGateSiteTarget(final)
  ) {
    return `verification returned an intermediate page: ${final}`;
  }
  return null;
}

async function resolveAlphaLinksOnce(start, opts) {
  if (!isAlphaLinksUrl(start)) return null;
  jar.clear();
  const trace = [{ hop: 1, url: start }];
  const fail = (message) => ({
    ok: false,
    url: null,
    steps: trace.length,
    trace,
    error: message,
  });

  const clearance = await localClearance(start, opts);
  if (!clearance) {
    return fail(
      'alpha-links Cloudflare challenge could not be cleared (local solver unavailable)',
    );
  }
  const ua = clearance.user_agent || UA;
  const cookies = clearance.cookies || [];
  const cf = cookies.find(
    (c) => c && c.name === 'cf_clearance' && String(c.domain || '').includes('odiadance'),
  );
  if (!cf) {
    return fail('alpha-links Cloudflare clearance returned no cf_clearance cookie');
  }
  jar.set('cf_clearance', String(cf.value || ''));
  const chainOpts = { ...opts, proxy: '' };

  let follow;
  try {
    follow = await alphaFollow(start, '', ua, chainOpts);
  } catch (e) {
    return fail(`alpha-links request failed: ${e.message}`);
  }
  let resp = follow.resp;
  let curUrl = follow.url;
  if (!resp || resp.status !== 200) {
    return fail(
      `alpha-links landing failed at ${curUrl}: HTTP ${resp ? resp.status : 0}`,
    );
  }
  gateSiteAddTrace(trace, curUrl);

  let finalAlphaUrl = null;
  let finalReferer = null;
  for (let stage = 1; stage <= 6; stage += 1) {
    let form = alphaArmForm(resp.text || '');
    if (!form) {
      return fail(`alpha-links: no ARM step form at ${curUrl}`);
    }
    if (
      form.waitRunning !== '1' &&
      form.newtabRequired === '1' &&
      form.startToken
    ) {
      const startUrl = alphaStartUrl(curUrl, form.startToken);
      try {
        follow = await alphaFollow(startUrl, curUrl, ua, chainOpts);
      } catch (e) {
        return fail(`alpha-links start timer failed: ${e.message}`);
      }
      resp = follow.resp;
      curUrl = follow.url;
      if (!resp || resp.status !== 200) {
        return fail(
          `alpha-links start timer failed at ${curUrl}: HTTP ${resp ? resp.status : 0}`,
        );
      }
      const updated = alphaArmForm(resp.text || '');
      if (updated) form = updated;
    }
    const tok = form.token || {};
    let waitMs = 0;
    const now = Date.now() / 1000;
    const nb = Number(tok.not_before || 0);
    if (Number.isFinite(nb) && nb > now && nb - now < 120) {
      waitMs = (nb - now + 2.0) * 1000;
    } else if (form.waitRunning === '1') {
      const remaining = Number(form.wait || 0);
      if (Number.isFinite(remaining) && remaining > 0) {
        waitMs = (remaining + 2.0) * 1000;
      }
    }
    if (opts.autoWait !== false && waitMs > 0) {
      debug(
        'alpha-links: waiting',
        (waitMs / 1000).toFixed(1),
        's for step',
        tok.stage ?? stage,
      );
      await sleep(waitMs);
    }
    const actionUrl = new URL(form.action, curUrl).href;
    const origin = `${new URL(curUrl).protocol}//${new URL(curUrl).host}`;
    let presp;
    try {
      presp = await alphaRequest(actionUrl, chainOpts, {
        ua,
        method: 'POST',
        referer: curUrl,
        extraHeaders: {
          Origin: origin,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ [form.field]: form.value }).toString(),
      });
    } catch (e) {
      return fail(`alpha-links step post failed: ${e.message}`);
    }
    const loc = presp.headers.get('location');
    if (!(presp.status >= 300 && presp.status < 400 && loc)) {
      return fail(`alpha-links step rejected at ${curUrl}: HTTP ${presp.status}`);
    }
    let nextUrl = new URL(loc, actionUrl).href;
    let nextHost = '';
    try {
      nextHost = new URL(nextUrl).hostname.toLowerCase();
    } catch {}
    if (nextHost === 'alpha-links.in' || nextHost.endsWith('.alpha-links.in')) {
      finalAlphaUrl = nextUrl;
      finalReferer = curUrl;
      break;
    }
    try {
      follow = await alphaFollow(nextUrl, curUrl, ua, chainOpts);
    } catch (e) {
      return fail(`alpha-links step redirect failed: ${e.message}`);
    }
    resp = follow.resp;
    curUrl = follow.url;
    if (!resp || resp.status !== 200) {
      return fail(
        `alpha-links step redirect failed at ${curUrl}: HTTP ${resp ? resp.status : 0}`,
      );
    }
    gateSiteAddTrace(trace, curUrl);
  }
  if (!finalAlphaUrl) {
    return fail('alpha-links journey did not return the final shortlink');
  }
  gateSiteAddTrace(trace, finalAlphaUrl);

  const snapshot = new Map();
  for (const [key, value] of jar.entries()) {
    if (
      key === 'cf_clearance' ||
      key === 'aibaba' ||
      key.startsWith('arm_') ||
      key.startsWith('bs_start_')
    ) {
      snapshot.set(key, value);
    }
  }

  const variants = orderedProxyVariants(opts, linkforgeProxyVariants(opts));
  let lastReject = 'no destination returned';
  for (const variant of variants) {
    jar.clear();
    for (const [key, value] of snapshot.entries()) jar.set(key, value);
    jar.set('ab', '2');
    let pageResp;
    try {
      pageResp = await alphaRequest(finalAlphaUrl, variant, {
        ua,
        referer: finalReferer,
      });
    } catch (e) {
      debug('alpha-links final page failed on', variant.proxy || 'direct', e.message);
      continue;
    }
    if (pageResp.status !== 200) {
      debug(
        'alpha-links final page status',
        pageResp.status,
        'on',
        variant.proxy || 'direct',
      );
      continue;
    }
    const go = alphaAi3Form(pageResp.text || '', finalAlphaUrl);
    if (!go) {
      debug('alpha-links final page had no go-link form');
      lastReject = 'final page had no go-link form';
      continue;
    }
    if (opts.autoWait !== false && go.timer > 0) {
      await sleep((go.timer + 1.5) * 1000);
    }
    const parsedFinal = new URL(finalAlphaUrl);
    const origin = `${parsedFinal.protocol}//${parsedFinal.host}`;
    const boundary =
      '----WebKitFormBoundary' +
      Math.random().toString(16).slice(2) +
      Math.random().toString(16).slice(2);
    let body = '';
    for (const [key, value] of Object.entries(go.fields)) {
      body +=
        `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="${key}"\r\n\r\n` +
        `${value}\r\n`;
    }
    body += `--${boundary}--\r\n`;
    let gr;
    try {
      gr = await alphaRequest(go.action, variant, {
        ua,
        method: 'POST',
        referer: finalAlphaUrl,
        accept: 'application/json',
        extraHeaders: {
          'X-Requested-With': 'XMLHttpRequest',
          'X-CSRF-Token': go.csrf,
          Origin: origin,
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
        },
        body,
      });
    } catch (e) {
      debug('alpha-links final post failed on', variant.proxy || 'direct', e.message);
      lastReject = e.message;
      continue;
    }
    let data;
    try {
      data = JSON.parse(gr.text || '');
    } catch {
      debug('alpha-links final returned non-JSON:', gr.status);
      lastReject = `HTTP ${gr.status}`;
      continue;
    }
    if (data && data.status === 'success' && typeof data.url === 'string' && data.url) {
      const final = data.url.trim();
      const err = alphaFinalError(final);
      if (err) {
        debug('alpha-links refused destination:', final.slice(0, 100));
        return fail(`alpha-links ${err}`);
      }
      gateSiteAddTrace(trace, final);
      debug('alpha-links ->', final);
      return {
        ok: true,
        url: final,
        via: 'alpha-links',
        steps: trace.length,
        trace,
      };
    }
    const msg =
      (data && (data.message || data.status)) || `HTTP ${gr.status}`;
    const reason = data ? data.reason : undefined;
    lastReject =
      String(msg) + (reason !== undefined && reason !== null ? ` (reason ${reason})` : '');
    debug('alpha-links final rejected on', variant.proxy || 'direct', lastReject);
  }
  return fail(`alpha-links verification rejected the visit: ${lastReject}`);
}

async function resolveAlphaLinks(start, opts) {
  if (!isAlphaLinksUrl(start)) return null;
  const res = await resolveAlphaLinksOnce(start, opts);
  if (res && res.ok) return res;
  const err = (res && res.error) || '';
  if (
    /step rejected|verification rejected|step redirect failed|request failed|no ARM step form/i.test(
      err,
    )
  ) {
    debug('alpha-links retrying after transient failure:', err.slice(0, 140));
    await sleep(1000);
    const retry = await resolveAlphaLinksOnce(start, opts);
    if (retry) return retry;
  }
  return res;
}

// ---------------------------------------------------------------------------
// fast path (2 requests)
// ---------------------------------------------------------------------------

async function tryFast(start, opts) {
  const trace = [{ hop: 1, url: start }];
  let page;
  try {
    page = await fetchPage(start, '', opts);
  } catch (e) {
    debug('fast hop 1 failed:', e.message);
    return null;
  }
  const pages = [];
  if (page.kind === 'html') pages.push(page.html);
  else if (page.kind === 'redirect') {
    try {
      const r2 = await fetchPage(page.url, start, opts);
      if (r2.kind === 'html') pages.push(r2.html);
    } catch (e) {
      debug('fast hop 1 redirect failed:', e.message);
      return null;
    }
  }
  for (const html of pages) {
    const found = extractFinal(html);
    if (found) return { url: found.url, via: found.via, steps: 1, trace };
    if (isCloudflareChallenge(html) || isAntibot(html)) return null;
    const gate = jsRedirectOf(html);
    if (!gate) continue;
    let gateUrl;
    try {
      gateUrl = new URL(gate, start).href;
      if (new URL(gateUrl).hostname.includes('vplink.in')) continue;
    } catch {
      continue;
    }
    debug('fast gate:', gateUrl);
    trace.push({ hop: 2, url: gateUrl });
    let probe;
    try {
      probe = await fetchPage(start, gateUrl, opts);
    } catch (e) {
      debug('fast probe failed:', e.message);
      return null;
    }
    const probePages = [];
    if (probe.kind === 'html') probePages.push(probe.html);
    else if (probe.kind === 'redirect') {
      try {
        const p2 = await fetchPage(probe.url, gateUrl, opts);
        if (p2.kind === 'html') probePages.push(p2.html);
      } catch (e) {
        debug('fast probe redirect failed:', e.message);
        return null;
      }
    }
    for (const ph of probePages) {
      const found2 = extractFinal(ph);
      if (found2) {
        debug('fast hit via', found2.via, 'len', ph.length);
        return { url: found2.url, via: found2.via, steps: 2, trace };
      }
    }
    debug('fast probe missed (opening:', probePages.length ? isOpeningPage(probePages[0]) : '?', ')');
  }
  return null;
}

// ---------------------------------------------------------------------------
// main resolver
// ---------------------------------------------------------------------------

function aliasOf(input) {
  try {
    return (
      new URL(input.startsWith('http') ? input : `https://${input}`)
        .pathname.split('/')
        .filter(Boolean)
        .pop() || ''
    );
  } catch {
    return '';
  }
}

// ---------------------------------------------------------------------------
// LinkForge (url.shortners.workers.dev) -> freeshare -> remso -> safelink
// ---------------------------------------------------------------------------

function isLinkforgeUrl(input) {
  try {
    const host = new URL(input).hostname.toLowerCase();
    return host === LINKFORGE_HOST || host.endsWith('.shortners.workers.dev');
  } catch {
    return false;
  }
}

class FreeshareBlocked extends Error {}

function isFileWorkerUrl(url) {
  const low = (url || '').toLowerCase();
  return low.startsWith('http') && low.includes('file.') && low.includes('workers.dev');
}

function isSafelinkAliasHost(host) {
  const h = (host || '').toLowerCase();
  return h === 'arolinks.com' || h.endsWith('.arolinks.com');
}

function decodeBasicEntities(text) {
  return String(text || '')
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_m, dec) => String.fromCodePoint(Number(dec)))
    .replace(/&apos;|&#39;|&rsquo;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/&amp;/gi, '&');
}

function isFreeshareBlockPage(page) {
  if (!page || (page.status !== 403 && page.status !== 429)) return false;
  const html = page.kind === 'html' ? page.html || '' : '';
  const text = decodeBasicEntities(html).toLowerCase();
  return text.includes("this link isn't working") || text.includes('this link isn’t working');
}

function isLinkforgeBrowserUrl(u) {
  const low = u.toLowerCase();
  return (
    low.includes(FREESHARE_HOST) ||
    low.includes('remso.xyz') ||
    low.includes('/safe.php') ||
    isFileWorkerUrl(u) ||
    /^https?:\/\/(?:t|telegram)\.me\//.test(low)
  );
}

function isSafelinkFamily(url) {
  const low = (url || '').toLowerCase();
  return low.includes('freeshare') && low.includes('token=');
}

function linkforgeProxyVariants(opts) {
  const variants = [opts];
  const proxy = opts.proxy || '';
  if (proxy.includes('edge-')) {
    for (const edge of ['4', '7', '1']) {
      const alt = proxy.replace(/edge-\d+/, 'edge-' + edge);
      if (alt !== proxy && !variants.some((v) => (v.proxy || '') === alt)) {
        variants.push({ ...opts, proxy: alt });
      }
    }
    if (!variants.some((v) => (v.proxy || '') === '')) {
      variants.push({ ...opts, proxy: '' });
    }
  }
  return variants;
}

function orderedProxyVariants(opts, variants) {
  const ordered = [opts];
  for (const variant of variants || []) {
    if (!ordered.some((v) => (v.proxy || '') === (variant.proxy || ''))) {
      ordered.push(variant);
    }
  }
  return ordered;
}

function findChrome() {
  for (const key of ['CHROME', 'CHROMIUM', 'GOOGLE_CHROME']) {
    const p = process.env[key];
    if (p && fs.existsSync(p)) return p;
  }
  for (const name of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    for (const dir of (process.env.PATH || '').split(path.delimiter)) {
      if (!dir) continue;
      const p = path.join(dir, name);
      try {
        fs.accessSync(p, fs.constants.X_OK);
        return p;
      } catch {}
    }
  }
  const cache = path.join(os.homedir(), '.cache', 'ms-playwright');
  if (fs.existsSync(cache)) {
    const dirs = fs
      .readdirSync(cache)
      .filter((d) => d.startsWith('chromium-'))
      .sort()
      .reverse();
    for (const d of dirs) {
      for (const sub of ['chrome-linux64', 'chrome-linux']) {
        const p = path.join(cache, d, sub, 'chrome');
        if (fs.existsSync(p)) return p;
      }
    }
  }
  return null;
}

async function startXvfb() {
  if (process.env.DISPLAY) return { proc: null, display: process.env.DISPLAY };
  if (process.platform === 'darwin' || process.platform === 'win32') {
    return { proc: null, display: '' };
  }
  const xvfb = (process.env.PATH || '')
    .split(path.delimiter)
    .map((d) => path.join(d, 'Xvfb'))
    .find((p) => fs.existsSync(p));
  if (!xvfb) return { proc: null, display: null };
  for (let n = 90; n < 140; n++) {
    if (fs.existsSync(`/tmp/.X11-unix/X${n}`)) continue;
    const display = `:${n}`;
    const proc = spawn(xvfb, [display, '-screen', '0', '1366x768x24'], {
      stdio: 'ignore',
      detached: true,
    });
    for (let i = 0; i < 50; i++) {
      if (fs.existsSync(`/tmp/.X11-unix/X${n}`)) return { proc, display };
      if (proc.exitCode !== null) break;
      await sleep(100);
    }
    terminateProc(proc);
  }
  return { proc: null, display: null };
}

function terminateProc(proc) {
  if (!proc) return;
  try {
    process.kill(-proc.pid, 'SIGTERM');
  } catch {
    try {
      proc.kill('SIGTERM');
    } catch {}
  }
}

function chromeHistoryUrls(profile) {
  const src = path.join(profile, 'Default', 'History');
  if (!fs.existsSync(src)) return [];
  const tmp = src + '.read';
  try {
    fs.copyFileSync(src, tmp);
    for (const suffix of ['-wal', '-shm']) {
      if (fs.existsSync(src + suffix)) fs.copyFileSync(src + suffix, tmp + suffix);
    }
    const db = new DatabaseSync(tmp);
    try {
      return db
        .prepare('select url from urls order by last_visit_time')
        .all()
        .map((r) => r.url)
        .filter(Boolean);
    } finally {
      db.close();
    }
  } catch (e) {
    debug('history read warn:', e.message);
    return [];
  } finally {
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        fs.unlinkSync(tmp + suffix);
      } catch {}
    }
  }
}

async function devtoolsTargets(port) {
  try {
    const r = await fetch(`http://127.0.0.1:${port}/json`, {
      signal: AbortSignal.timeout(1500),
    });
    return await r.json();
  } catch {
    return [];
  }
}

function xdotool(display, args, timeout = 3000) {
  if (!display) return null;
  const exe = (process.env.PATH || '')
    .split(path.delimiter)
    .filter(Boolean)
    .map((d) => path.join(d, 'xdotool'))
    .find((p) => fs.existsSync(p));
  if (!exe) return null;
  try {
    return execFileSync(exe, args, {
      env: { ...process.env, DISPLAY: display },
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout,
    }).toString();
  } catch {
    return null;
  }
}

function browserWindow(display) {
  for (const query of [
    ['search', '--onlyvisible', '--name', 'Verify'],
    ['search', '--onlyvisible', '--class', 'chrome'],
    ['search', '--onlyvisible', '--class', 'chromium'],
  ]) {
    const out = xdotool(display, query);
    if (!out) continue;
    const ids = out
      .split('\n')
      .map((s) => s.trim())
      .filter((s) => /^\d+$/.test(s));
    if (ids.length) return Number(ids[ids.length - 1]);
  }
  return null;
}

async function clickTurnstile(display, ratio = 0.723) {
  const wid = browserWindow(display);
  if (!wid) return false;
  const out = xdotool(display, ['getwindowgeometry', '--shell', String(wid)]);
  if (!out) return false;
  const geom = {};
  for (const line of out.split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) geom[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  const x = Number(geom.X);
  const y = Number(geom.Y);
  const w = Number(geom.WIDTH);
  const h = Number(geom.HEIGHT);
  if (![x, y, w, h].every(Number.isFinite)) return false;

  // The 300px Turnstile widget is centred; its checkbox label sits at
  // x=9..191, so the clickable centre is 50px left of the viewport centre.
  // Only the vertical position varies with the number of Chrome infobars,
  // so callers try the regular-Chrome and Chrome-for-Testing ratios in turn.
  const tx = x + Math.floor(w / 2) - 50;
  const ty = y + Math.floor(h * ratio);
  const sx = x + Math.floor(w / 3);
  const sy = y + Math.floor(h / 2);
  xdotool(display, ['windowfocus', String(wid)]);
  for (let step = 1; step <= 8; step++) {
    const px = Math.round(sx + ((tx - sx) * step) / 8);
    const py = Math.round(sy + ((ty - sy) * step) / 8);
    xdotool(display, ['mousemove', String(px), String(py)]);
    await sleep(40);
  }
  xdotool(display, ['mousemove', String(tx), String(ty)]);
  await sleep(200);
  xdotool(display, ['mousedown', '1']);
  await sleep(120);
  return xdotool(display, ['mouseup', '1']) !== null;
}

function connectCdp(wsUrl) {
  return new Promise((resolve, reject) => {
    if (typeof WebSocket === 'undefined') {
      reject(new Error('WebSocket unavailable (Node 22+ required)'));
      return;
    }
    const ws = new WebSocket(wsUrl);
    ws.onopen = () => resolve(ws);
    ws.onerror = () => reject(new Error('DevTools websocket error'));
  });
}

let cdpId = 0;
function cdpCall(ws, method, params = {}) {
  const id = ++cdpId;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`CDP ${method} timed out`));
    }, 10000);
    const onMsg = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.id !== id) return;
      cleanup();
      if (msg.error) reject(new Error(`CDP ${method}: ${JSON.stringify(msg.error)}`));
      else resolve(msg.result || {});
    };
    const onClose = () => {
      cleanup();
      reject(new Error('CDP websocket closed'));
    };
    function cleanup() {
      clearTimeout(timer);
      ws.removeEventListener('message', onMsg);
      ws.removeEventListener('close', onClose);
    }
    ws.addEventListener('message', onMsg);
    ws.addEventListener('close', onClose);
    try {
      ws.send(JSON.stringify({ id, method, params }));
    } catch (e) {
      cleanup();
      reject(e);
    }
  });
}

const BROWSER_CLICK_JS = String.raw`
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
`;

function isTelegramUrl(url) {
  return /^https?:\/\/(?:t|telegram)\.me\//i.test(url || '');
}

// Inject a local-solver token into a page's Turnstile form.
// Returns true when submitted, false when a sitekey was found but solving
// failed, and null while the widget has not rendered yet.
async function browserSolvePage(page, opts) {
  const wsUrl = page?.webSocketDebuggerUrl;
  if (!wsUrl) return null;
  let ws = null;
  try {
    ws = await connectCdp(wsUrl);
    await cdpCall(ws, 'Runtime.enable');
    const res = await cdpCall(ws, 'Runtime.evaluate', {
      expression:
        "(() => { const e = document.querySelector('[data-sitekey]'); return e ? {s: e.getAttribute('data-sitekey'), a: e.getAttribute('data-action')} : null; })()",
      returnByValue: true,
    });
    const info = res?.result?.value || {};
    if (!info.s) return null;
    const token = await solveTurnstile(page.url || '', info.s, info.a || null, opts);
    if (!token) return false;
    const expr =
      '(() => { const tok = ' + JSON.stringify(token) + ';' +
      " let el = document.querySelector('input[name=\"cf-turnstile-response\"]');" +
      " if (!el) { el = document.createElement('input'); el.type = 'hidden';" +
      " el.name = 'cf-turnstile-response';" +
      " (document.querySelector('form') || document.body).appendChild(el); }" +
      ' el.value = tok; const f = document.querySelector("form");' +
      ' if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); }' +
      ' return true; })()';
    await cdpCall(ws, 'Runtime.evaluate', { expression: expr, returnByValue: true });
    return true;
  } catch (e) {
    debug('browser solve page warn:', String(e.message).slice(0, 120));
    return false;
  } finally {
    try {
      ws?.close();
    } catch {}
  }
}

export async function browserChain(start, opts = {}) {
  const chrome = findChrome();
  if (!chrome) throw new Error('Chromium not found (install chromium or set CHROME)');
  const { proc: xvfb, display } = await startXvfb();
  if (process.platform === 'linux' && !display) {
    throw new Error('no X display and Xvfb not found');
  }

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'vp-linkforge-'));
  const env = { ...process.env };
  if (display) env.DISPLAY = display;
  // Chrome honors proxy environment variables; the edge proxy breaks
  // Turnstile's challenge frames, so force a direct browser connection.
  for (const key of [
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
  ]) {
    delete env[key];
  }
  debug('linkforge browser:', chrome, 'display', display, 'profile', profile);
  const args = [
    '--no-sandbox',
    '--no-proxy-server',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-features=Translate',
    '--disable-blink-features=AutomationControlled',
    '--disable-background-networking',
    '--disable-sync',
    '--metrics-recording-only',
    '--user-data-dir=' + profile,
    '--window-size=1366,768',
    '--window-position=0,0',
    '--remote-debugging-port=0',
    '--remote-allow-origins=*',
    start,
  ];

  let proc = null;
  let urls = [];
  let telegram = null;
  let adUrl = null;
  let chromeErr = '';
  try {
    proc = spawn(chrome, args, { stdio: ['ignore', 'ignore', 'pipe'], detached: true, env });
    if (proc.stderr) proc.stderr.on('data', (d) => (chromeErr += d.toString()));

    const timeoutMs = Math.max(12000, opts.browserTimeoutMs || 60000);
    const launch = Date.now();
    const deadline = launch + timeoutMs;
    const portFile = path.join(profile, 'DevToolsActivePort');
    let port = null;
    let target = null;
    let nextClick = launch + 20000;
    let clicksDone = 0;
    let lastClick = 0;
    let lastUrl = '';
    const linkforgeFails = new Map();
    const linkforgeDone = new Set();

    while (Date.now() < deadline) {
      if (!port && fs.existsSync(portFile)) {
        try {
          port = Number(fs.readFileSync(portFile, 'utf8').split('\n')[0]);
        } catch {
          port = null;
        }
      }
      let page = null;
      if (port) {
        const targets = await devtoolsTargets(port);
        page = targets.find((t) => t.type === 'page') || null;
        target = targets.find((t) => t.type === 'page' && isLinkforgeBrowserUrl(t.url || '')) || null;
        if (target) break;
      }
      if (proc.exitCode !== null) break;

      const now = Date.now();
      const current = page?.url || '';
      if (current !== lastUrl) {
        lastUrl = current;
        if (isLinkforgeUrl(current)) {
          clicksDone = 0;
          lastClick = 0;
          nextClick = now + 20000;
        }
      }
      if (isLinkforgeUrl(current) && page) {
        // The widget renders a moment after the page loads, so keep probing
        // until the sitekey appears instead of giving up on the first pass;
        // a real solve failure is capped per URL.
        const key = `${page.id || ''}\u0000${current}`;
        if (!linkforgeDone.has(key) && (linkforgeFails.get(key) || 0) < 3) {
          const status = await browserSolvePage(page, opts);
          if (status === true) {
            linkforgeDone.add(key);
            debug('browser: injected LinkForge token');
            await sleep(400);
            continue;
          }
          if (status === false) linkforgeFails.set(key, (linkforgeFails.get(key) || 0) + 1);
        }
      }
      if (display && isLinkforgeUrl(current)) {
        if (lastClick && now - lastClick >= 25000) {
          // The challenge did not complete; reload for a fresh widget.
          debug('turnstile: reloading after a failed check');
          const wid = browserWindow(display);
          if (wid) xdotool(display, ['windowfocus', String(wid), 'key', 'ctrl+r']);
          clicksDone = 0;
          lastClick = 0;
          nextClick = now + 20000;
        } else if (clicksDone < 2 && now >= nextClick) {
          const ratio = clicksDone === 0 ? 0.723 : 0.798;
          debug('turnstile: clicking the checkbox at', ratio);
          await clickTurnstile(display, ratio);
          clicksDone += 1;
          lastClick = now;
          nextClick = now + 5000;
        }
      }
      await sleep(500);
    }

    if (target) {
      const targetUrl = target.url || '';
      if (isTelegramUrl(targetUrl)) {
        if (AD_INVITE_RE.test(targetUrl)) adUrl = adUrl || targetUrl;
        else telegram = targetUrl;
      } else {
        // The finish hand-off happens in a second tab: the ad page opens an
        // article, and clicking its tp98 button bounces iskerts.com ->
        // remso.xyz -> freeshare /finish, which returns the per-code Telegram
        // deep link. Drive every tab, not just the first.
        const sockets = new Map();
        const injected = new Set();
        const lastByTarget = new Map();
        let lastSnapshot = null;
        let lastChange = Date.now();
        let clickedAny = false;
        try {
          const attach = Date.now();
          const clickUntil = Math.min(
            Math.max(attach + 25000, launch + timeoutMs),
            attach + 80000,
          );
          while (Date.now() < clickUntil) {
            const items = port ? await devtoolsTargets(port) : [];
            for (const item of items) {
              const other = item.url || '';
              if (!isTelegramUrl(other)) continue;
              if (AD_INVITE_RE.test(other)) adUrl = adUrl || other;
              else telegram = other;
            }
            if (telegram) break;
            for (const item of items) {
              if (item.type !== 'page') continue;
              const tid = String(item.id || item.webSocketDebuggerUrl || '');
              if (!tid || !item.webSocketDebuggerUrl) continue;
              let ws = sockets.get(tid);
              if (!ws) {
                try {
                  ws = await connectCdp(item.webSocketDebuggerUrl);
                  await cdpCall(ws, 'Runtime.enable');
                  sockets.set(tid, ws);
                } catch (e) {
                  debug('browser tab attach warn:', String(e.message).slice(0, 120));
                  continue;
                }
              }
              const tabUrl = item.url || '';
              let value = null;
              try {
                if (tabUrl.includes('safe.php') && !injected.has(`${tid}\u0000${tabUrl}`)) {
                  const sk = await cdpCall(ws, 'Runtime.evaluate', {
                    expression:
                      "(() => { const e = document.querySelector('[data-sitekey]'); return e ? e.getAttribute('data-sitekey') : null; })()",
                    returnByValue: true,
                  });
                  const sitekey = sk?.result?.value;
                  if (sitekey) {
                    const token = await solveTurnstile(tabUrl, sitekey, null, opts);
                    if (token) {
                      const expr =
                        '(() => { const tok = ' + JSON.stringify(token) + ';' +
                        " let el = document.querySelector('input[name=\"cf-turnstile-response\"]');" +
                        " if (!el) { el = document.createElement('input'); el.type = 'hidden';" +
                        " el.name = 'cf-turnstile-response';" +
                        " (document.querySelector('form') || document.body).appendChild(el); }" +
                        ' el.value = tok; const f = document.querySelector("form");' +
                        ' if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); }' +
                        ' return true; })()';
                      await cdpCall(ws, 'Runtime.evaluate', { expression: expr, returnByValue: true });
                      injected.add(`${tid}\u0000${tabUrl}`);
                      debug('browser tab: injected token', tabUrl.slice(0, 120));
                      continue;
                    }
                  }
                }
                const res = await cdpCall(ws, 'Runtime.evaluate', {
                  expression: BROWSER_CLICK_JS,
                  returnByValue: true,
                  awaitPromise: false,
                });
                value = res?.result?.value || null;
              } catch (e) {
                debug('browser chain eval warn:', String(e.message).slice(0, 120));
                try {
                  ws.close();
                } catch {}
                sockets.delete(tid);
                continue;
              }
              const current = value?.url || tabUrl;
              if (current && lastByTarget.get(tid) !== current) {
                lastByTarget.set(tid, current);
                debug('browser tab:', current);
              }
              if (value?.clicks?.length) {
                if (!tabUrl.includes('/safe.php')) clickedAny = true;
                debug('browser clicks:', value.clicks.join(' | '));
              }
              if (isTelegramUrl(current)) {
                if (AD_INVITE_RE.test(current)) adUrl = adUrl || current;
                else telegram = current;
              }
            }
            if (telegram) break;
            // Some rotating hosts serve an ad-only variant: the tp98 click
            // lands on the t.me invite and no article tab ever opens. Detect
            // that stall and let the caller retry with a fresh host instead of
            // burning the full click window.
            const pageUrls = items.filter((it) => it.type === 'page').map((it) => it.url || '');
            const snapshot = pageUrls.slice().sort().join('\n');
            if (snapshot !== lastSnapshot) {
              lastSnapshot = snapshot;
              lastChange = Date.now();
            }
            const onChain = pageUrls.some(
              (u) =>
                isSafelinkFamily(u) ||
                u.includes('remso.xyz') ||
                u.includes('iskerts.com') ||
                u.includes('/safe.php') ||
                u.includes('freeshare'),
            );
            // A host that never reaches the article chain or the invite stalls
            // after the clicks. Break early instead of burning the full click
            // window; a fresh host is usually better.
            const idle = Date.now() - lastChange;
            if (
              !onChain &&
              ((adUrl && idle > 4000) || (clickedAny && idle > 6000))
            ) {
              debug('browser: dead-end host, retrying with a fresh host');
              break;
            }
            await sleep(1200);
          }
        } finally {
          for (const ws of sockets.values()) {
            try {
              ws.close();
            } catch {}
          }
        }
      }
    }

    if (process.env.VP_DEBUG && chromeErr) debug('chrome stderr:', chromeErr.slice(-1200));
  } finally {
    terminateProc(proc);
    await sleep(600);
    const latest = chromeHistoryUrls(profile);
    if (latest.length) urls = latest;
    try {
      fs.rmSync(profile, { recursive: true, force: true });
    } catch {}
    terminateProc(xvfb);
  }

  for (const url of urls) {
    if (!isTelegramUrl(url)) continue;
    if (AD_INVITE_RE.test(url)) adUrl = adUrl || url;
    else if (!telegram) telegram = url;
  }
  return { telegram, ad_url: adUrl, urls };
}

async function vplinkHandoffDestination(aliasUrl, opts, trace, proxyVariants = null) {
  const variants = orderedProxyVariants(
    opts,
    proxyVariants !== null ? proxyVariants : linkforgeProxyVariants(opts),
  );
  for (let vi = 0; vi < variants.length; vi += 1) {
    const dest = await vplinkHandoffWalk(aliasUrl, variants[vi], trace);
    if (dest) return dest;
    if (vi + 1 < variants.length) {
      debug('vplink handoff: retrying via alternate proxy');
    }
  }
  return null;
}

async function vplinkHandoffWalk(aliasUrl, opts, trace) {
  let cur = aliasUrl;
  let referer = '';
  const seen = new Set();
  for (let hop = 0; hop < 25; hop += 1) {
    const key = `${cur}\n${referer}`;
    if (seen.has(key)) {
      debug('vplink handoff loop at', cur.slice(0, 100));
      return null;
    }
    seen.add(key);
    let page;
    try {
      page = await fetchPage(cur, referer, opts, VPLINK_MOBILE_UA);
    } catch (e) {
      debug('vplink handoff fetch failed:', e.message);
      return null;
    }
    if (page.kind === 'redirect') {
      referer = cur;
      cur = page.url;
      continue;
    }
    if (page.kind !== 'html' || page.status !== 200) {
      debug('vplink handoff status:', page.status, cur.slice(0, 100));
      return null;
    }
    const html = page.html || '';
    const low = html.toLowerCase();
    if (low.includes('vpn detected') || low.includes('just a moment')) {
      debug('vplink handoff blocked on proxy exit at', cur.slice(0, 100));
      return null;
    }
    const gate = jsRedirectOf(html);
    if (gate) {
      referer = cur;
      cur = new URL(gate.replace(/\\\//g, '/'), cur).href;
      continue;
    }
    let host = '';
    try {
      host = new URL(cur).hostname.toLowerCase();
    } catch {}
    if (html.includes('learn_more.php') && host !== 'vplink.in') {
      jar.set('adcadg', 'insurance,online_colleges,study_abroad,finance,loan');
      const hm = html.match(/href=["']([^"']*learn_more\.php[^"']*)["']/i);
      const nxt = hm
        ? new URL(hm[1].replace(/&amp;/gi, '&'), cur).href
        : new URL('/studyinsurances/learn_more.php', cur).href;
      referer = cur;
      cur = nxt;
      continue;
    }
    if ((host === 'vplink.in' || host.endsWith('.vplink.in')) && html.includes('go-link')) {
      let final = firstpAnyUrl(html);
      if (!final) {
        const found = extractFinal(html);
        final = found ? found.url : null;
      }
      if (final) return final;
      debug('vplink final page had no firstp destination (len', html.length, ')');
      return null;
    }
  }
  debug('vplink handoff loop limit at', cur.slice(0, 100));
  return null;
}

async function getFollowing(url, opts, referer = '') {
  let cur = url;
  let ref = referer;
  let page = null;
  for (let i = 0; i < 4; i += 1) {
    page = await fetchPage(cur, ref, opts);
    if (page.kind === 'redirect') {
      ref = cur;
      cur = page.url;
      continue;
    }
    break;
  }
  return { page, url: cur };
}

async function safelinkAliasDestination(
  aliasUrl, opts, trace, initialResp = null, proxyVariants = null
) {
  const variants = orderedProxyVariants(
    opts,
    proxyVariants !== null ? proxyVariants : linkforgeProxyVariants(opts),
  );
  for (let vi = 0; vi < variants.length; vi += 1) {
    const variant = variants[vi];
    let page = vi === 0 && initialResp ? initialResp : null;
    if (!page) {
      try {
        page = (await getFollowing(aliasUrl, variant)).page;
      } catch (e) {
        debug('safelink alias fetch failed:', e.message);
        continue;
      }
    }
    let html = (page.kind === 'html' ? page.html || '' : '').replace(/\\\//g, '/');
    let low = html.toLowerCase();
    if (low.includes('vpn detected') || low.includes('just a moment')) {
      debug('safelink alias blocked on proxy exit');
      continue;
    }
    let dest = firstpAnyUrl(html);
    if (dest) return dest;
    const gate = jsRedirectOf(html);
    if (!gate) continue;
    const gateUrl = new URL(gate, aliasUrl).href;
    let opened;
    try {
      opened = await fetchPage(aliasUrl, gateUrl, variant);
    } catch (e) {
      debug('safelink alias gate fetch failed:', e.message);
      continue;
    }
    if (opened.kind === 'redirect') {
      try {
        opened = (
          await getFollowing(opened.url, variant, aliasUrl)
        ).page;
      } catch (e) {
        debug('safelink alias redirect fetch failed:', e.message);
        continue;
      }
    }
    html = (opened.kind === 'html' ? opened.html || '' : '').replace(/\\\//g, '/');
    dest = firstpAnyUrl(html);
    if (dest) return dest;
    debug('safelink alias open page had no firstp destination (len', html.length, ')');
  }
  return null;
}

async function freeshareFetchWithVariants(url, opts, variants, referer = '') {
  let lastBlocked = null;
  let lastErr = null;
  for (const variant of orderedProxyVariants(opts, variants)) {
    let page;
    try {
      page = await fetchPage(url, referer, variant);
    } catch (e) {
      lastErr = e;
      debug('freeshare variant fetch failed:', e.message);
      continue;
    }
    if (isFreeshareBlockPage(page)) {
      lastBlocked = page;
      debug('freeshare blocked on proxy exit, trying alternate proxy');
      continue;
    }
    return page;
  }
  if (lastBlocked) {
    throw new FreeshareBlocked(
      `freeshare blocked this proxy exit (HTTP ${lastBlocked.status})`,
    );
  }
  if (lastErr) throw lastErr;
  throw new FreeshareBlocked('freeshare blocked this proxy exit');
}

async function finishUntilTelegram(startUrl, opts, trace, proxyVariants = null) {
  const variants = orderedProxyVariants(
    opts,
    proxyVariants !== null ? proxyVariants : linkforgeProxyVariants(opts),
  );
  let cur = startUrl;
  for (let step = 0; step < 8; step += 1) {
    let host = '';
    try {
      host = new URL(cur).hostname.toLowerCase();
    } catch {
      return null;
    }
    if (host === 'vplink.in' || host.endsWith('.vplink.in')) {
      const dest = await vplinkHandoffDestination(cur, opts, trace, variants);
      if (!dest) return null;
      if (/^https?:\/\/files\.catbox\.moe\//i.test(dest) || AD_INVITE_RE.test(dest)) {
        debug('freeshare chain refused an ad/placeholder destination:', dest.slice(0, 100));
        return null;
      }
      cur = dest;
      continue;
    }
    if (isSafelinkAliasHost(host)) {
      trace.push({ hop: trace.length + 1, url: cur });
      const dest = await safelinkAliasDestination(
        cur, opts, trace, null, variants,
      );
      if (!dest) {
        debug('freeshare safelink alias had no firstp destination:', cur.slice(0, 100));
        return null;
      }
      if (/^https?:\/\/files\.catbox\.moe\//i.test(dest) || AD_INVITE_RE.test(dest)) {
        debug('freeshare chain refused an ad/placeholder destination:', dest.slice(0, 100));
        return null;
      }
      cur = dest;
      continue;
    }
    if (host === FREESHARE_HOST && new URL(cur).pathname.replace(/\/$/, '') === '/finish') {
      trace.push({ hop: trace.length + 1, url: cur });
      let page;
      try {
        page = await freeshareFetchWithVariants(cur, opts, variants);
      } catch (e) {
        if (e instanceof FreeshareBlocked) throw e;
        debug('freeshare finish fetch failed:', e.message);
        return null;
      }
      if (page.kind === 'redirect') {
        const nxt = page.url;
        if (/^https?:\/\/files\.catbox\.moe\//i.test(nxt) || AD_INVITE_RE.test(nxt)) {
          debug('freeshare finish refused destination:', nxt.slice(0, 100));
          return null;
        }
        if (isTelegramUrl(nxt)) return nxt;
        cur = nxt;
        continue;
      }
      if (page.kind === 'html' && page.status === 200) {
        const html = page.html || '';
        const m = html.match(/href=["']([^"']*\/finish\?[^"']*recover=1[^"']*)["']/i);
        if (m) {
          const cont = new URL(m[1].replace(/&amp;/gi, '&'), cur).href;
          trace.push({ hop: trace.length + 1, url: cont });
          let r2;
          try {
            r2 = await freeshareFetchWithVariants(cont, opts, variants, cur);
          } catch (e) {
            if (e instanceof FreeshareBlocked) throw e;
            debug('freeshare recover fetch failed:', e.message);
            return null;
          }
          if (r2.kind === 'redirect') {
            const nxt = r2.url;
            if (/^https?:\/\/files\.catbox\.moe\//i.test(nxt) || AD_INVITE_RE.test(nxt)) {
              debug('freeshare recover refused destination:', nxt.slice(0, 100));
              return null;
            }
            if (isTelegramUrl(nxt)) return nxt;
            cur = nxt;
            continue;
          }
          debug(
            'freeshare recover did not redirect:',
            r2.status,
            (r2.html || '').length,
          );
          return null;
        }
        debug('freeshare finish page had no Continue link:', page.status, html.length);
        return null;
      }
      debug('freeshare finish rejected token:', page.status, (page.html || '').length);
      return null;
    }
    if (/^https?:\/\/files\.catbox\.moe\//i.test(cur) || AD_INVITE_RE.test(cur)) return null;
    if (isTelegramUrl(cur)) return cur;
    return null;
  }
  return null;
}

async function resolveFreeshareToken(token, opts, trace, proxyVariants = null) {
  const variants = orderedProxyVariants(
    opts,
    proxyVariants !== null ? proxyVariants : linkforgeProxyVariants(opts),
  );
  const freeshareUrl = `https://${FREESHARE_HOST}/?token=${token}`;
  const page = await fetchPage(freeshareUrl, '', opts);
  if (isFreeshareBlockPage(page)) {
    throw new FreeshareBlocked(
      `freeshare token blocked this proxy exit (HTTP ${page.status})`,
    );
  }
  if (page.kind !== 'redirect') return null;

  let host = '';
  try {
    host = new URL(page.url).hostname.toLowerCase();
  } catch {}
  if (host === 'vplink.in' || host.endsWith('.vplink.in')) {
    trace.push({ hop: trace.length + 1, url: page.url });
    const final = await finishUntilTelegram(page.url, opts, trace, variants);
    if (final) debug('freeshare vplink chain ->', final);
    else debug('freeshare vplink chain did not produce a final destination');
    return final;
  }
  if (host === FREESHARE_HOST) {
    let pathname = '';
    try {
      pathname = new URL(page.url).pathname;
    } catch {}
    if (pathname.includes('/finish')) {
      return finishUntilTelegram(page.url, opts, trace, variants);
    }
  }
  if (isSafelinkAliasHost(host)) {
    trace.push({ hop: trace.length + 1, url: page.url });
    const dest = await safelinkAliasDestination(page.url, opts, trace, null, variants);
    if (!dest) {
      debug('freeshare safelink alias had no firstp destination');
      return null;
    }
    if (/^https?:\/\/files\.catbox\.moe\//i.test(dest) || AD_INVITE_RE.test(dest)) {
      debug('freeshare chain refused an ad/placeholder destination:', dest.slice(0, 100));
      return null;
    }
    const final = await finishUntilTelegram(dest, opts, trace, variants);
    if (final) debug('freeshare safelink chain ->', final);
    else debug('freeshare safelink chain did not produce a final destination');
    return final;
  }

  const remsoUrl = page.url;
  trace.push({ hop: trace.length + 1, url: remsoUrl });
  const remso = await fetchPage(remsoUrl, '', opts);
  const remsoHtml = (remso.kind === 'html' ? remso.html : '').replace(/\\\//g, '/');
  const match = remsoHtml.match(SAFE_URL_RE);
  if (!match) return null;

  const safeUrl = match[0].replace(/&amp;/g, '&');
  trace.push({ hop: trace.length + 1, url: safeUrl });
  try {
    host = new URL(safeUrl).hostname;
  } catch {
    return null;
  }

  // safe.php arms the session; the host root then renders the step page and
  // embeds the final REDIRECT_URL. No button clicks or timers are needed.
  const safePage = await fetchPage(safeUrl, '', opts);
  const rootPage = await fetchPage(`https://${host}/`, safeUrl, opts);
  let html = rootPage.kind === 'html' ? rootPage.html : '';
  let rm = html.match(REDIRECT_URL_RE);
  if (!rm && safePage.kind === 'html') rm = safePage.html.match(REDIRECT_URL_RE);
  if (!rm || !rm[1]) return null;

  const final = rm[1].replace(/\\\//g, '/');
  if (/^https?:\/\/files\.catbox\.moe\//i.test(final)) {
    debug('freeshare/finish returned the catbox placeholder:', final);
    return null;
  }
  trace.push({ hop: trace.length + 1, url: final });
  return final;
}

function linkforgeResult(final, trace, via = 'linkforge', adUrl = null) {
  if (AD_INVITE_RE.test(final)) {
    debug('linkforge ad invite rejected (no per-code destination):', final);
    return {
      ok: false,
      url: null,
      steps: trace.length,
      trace,
      error: 'LinkForge chain ended at an ad-group invite; no per-code destination was found',
      ad_url: final,
    };
  }
  if (
    /^https?:\/\/(?:[^/]+\.)?(?:arolinks\.com|freeshare\.thankyoucloudflare\.workers\.dev|vplink\.in|remso\.xyz)\//i.test(
      final,
    )
  ) {
    debug('linkforge intermediate page rejected:', final);
    return {
      ok: false,
      url: null,
      steps: trace.length,
      trace,
      error: 'LinkForge chain stopped at an intermediate page: ' + final,
    };
  }
  const result = { ok: true, url: final, via, steps: trace.length, trace };
  try {
    const start = new URL(final).searchParams.get('start');
    if (start) result.start = start;
  } catch {}
  if (adUrl && adUrl !== final) result.ad_url = adUrl;
  return result;
}

function resolvrKey(opts) {
  return opts.resolvrKey || process.env.RESOLVR_API_KEY || DEFAULT_RESOLVR_KEY;
}

async function resolvrSolve(url, sitekey, action, opts) {
  const key = resolvrKey(opts);
  if (!key) return null;
  const payload = { type: 'cloudflare_turnstile', url, params: { sitekey } };
  if (action) payload.params.data = { action };
  const headers = { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' };
  let taskId;
  try {
    const res = await fetch(RESOLVR_ENDPOINT, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
    taskId = (await res.json()).task_id;
  } catch (e) {
    debug('resolvr submit failed:', e.message);
    return null;
  }
  if (!taskId) return null;
  const deadline = Date.now() + Math.max(20000, opts.timeoutMs);
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${RESOLVR_ENDPOINT}/${taskId}`, {
        headers: { Authorization: `Bearer ${key}` },
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
      const data = await res.json();
      if (data.status === 'completed') return data.data ? data.data.token : null;
      if (data.status === 'failed' || data.status === 'error') {
        debug('resolvr solve failed:', data.error || data.message);
        return null;
      }
    } catch (e) {
      debug('resolvr poll failed:', e.message);
    }
    await sleep(250);
  }
  debug('resolvr solve timed out');
  return null;
}

// ---------------------------------------------------------------------------
// local Turnstile solver (turnstile_solver.py daemon)
// ---------------------------------------------------------------------------
function antiTurnstileEnabled(opts) {
  if (opts && opts.antiturnstile === false) return false;
  const value = (process.env.ANTITURNSTILE || '').trim().toLowerCase();
  return !['off', '0', 'false', 'no'].includes(value);
}

async function antiTurnstileSolve(url, sitekey, action, opts, cdata = null) {
  if (!antiTurnstileEnabled(opts) || !url || !sitekey) return null;
  const base = (process.env.ANTITURNSTILE_BASE || ANTITURNSTILE_BASE_DEFAULT).replace(/\/+$/, '');
  const key = process.env.ANTITURNSTILE_KEY || ANTITURNSTILE_KEY_DEFAULT;
  const body = { type: 'AntiTurnstile', url, sitekey };
  if (action) body.action = action;
  if (cdata) body.cdata = cdata;
  const timeoutMs = Math.max(10000, Number(opts.antiturnstileTimeoutMs || 90000));
  const started = Date.now();
  let taskId;
  try {
    const res = await fetch(`${base}/createTask`, {
      method: 'POST',
      headers: { 'X-API-Key': key, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(30000),
    });
    const data = await res.json();
    taskId = data.taskId || data.task_id;
  } catch (e) {
    debug('antiturnstile submit failed:', e.message);
    return null;
  }
  if (!taskId) {
    debug('antiturnstile returned no taskId');
    return null;
  }
  debug('antiturnstile task', taskId);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(
        `${base}/getTaskResult?taskId=${encodeURIComponent(taskId)}`,
        { headers: { 'X-API-Key': key }, signal: AbortSignal.timeout(30000) },
      );
      const data = await res.json();
      if (data.status === 'ready') {
        if (data.token) {
          debug(
            'antiturnstile solved solveTime', data.solveTime,
            'proxy', data.proxyUsed,
            'elapsed', ((Date.now() - started) / 1000).toFixed(2),
          );
          return data.token;
        }
        debug('antiturnstile ready without token');
        return null;
      }
      if (data.status === 'failed' || data.status === 'error') {
        debug('antiturnstile solve failed:', data.error || data.message || '');
        return null;
      }
    } catch (e) {
      debug('antiturnstile poll failed:', e.message);
      await sleep(400);
      continue;
    }
    await sleep(120);
  }
  debug('antiturnstile solve timed out');
  return null;
}



const LOCAL_SOLVER_DEFAULT = 'http://127.0.0.1:8787';
const SOLVER_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), 'turnstile_solver.py');

function localSolverUrl() {
  const value = (process.env.TURNSTILE_SOLVER || '').trim();
  if (/^(off|0|false|no)$/i.test(value)) return null;
  return (value || LOCAL_SOLVER_DEFAULT).replace(/\/+$/, '');
}

async function localSolverHealth(base, timeoutMs = 600) {
  try {
    const res = await fetch(`${base}/health`, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return false;
    try {
      const data = await res.json();
      return Boolean(
        data &&
          data.ok === true &&
          data.ready === true &&
          data.clearance === true &&
          typeof data.solves === 'number',
      );
    } catch {
      return false;
    }
  } catch {
    return false;
  }
}

async function portFree(host, port) {
  return await new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', () => resolve(false));
    server.once('listening', () => server.close(() => resolve(true)));
    server.listen(port, host);
  });
}

async function ensureLocalSolver(base) {
  if (!base) return null;
  if (await localSolverHealth(base)) return base;
  let url;
  try {
    url = new URL(base);
  } catch {
    return null;
  }
  if (!['127.0.0.1', 'localhost'].includes(url.hostname)) return null;
  const explicit = Boolean((process.env.TURNSTILE_SOLVER || '').trim());
  const startPort = Number(url.port || '8787');
  const ports = explicit
    ? [startPort]
    : Array.from({ length: 12 }, (_value, index) => startPort + index);
  for (const port of ports) {
    const candidate = `http://${url.hostname}:${port}`;
    if (await localSolverHealth(candidate)) return candidate;
    if (!(await portFree(url.hostname, port))) continue;
    let child;
    try {
      child = spawn(
        process.env.PYTHON || 'python3',
        [SOLVER_PATH, 'serve', '--port', String(port), '--host', url.hostname],
        { detached: true, stdio: 'ignore' },
      );
      child.unref();
    } catch (e) {
      debug('local solver start failed:', e.message);
      if (explicit) return null;
      continue;
    }
    const deadline = Date.now() + 12000;
    while (Date.now() < deadline) {
      if (await localSolverHealth(candidate, 500)) return candidate;
      if (child.exitCode !== null) break;
      await sleep(200);
    }
    if (explicit) return null;
  }
  return null;
}

async function localSolve(url, sitekey, action, opts) {
  const base = await ensureLocalSolver(localSolverUrl());
  if (!base) return null;
  try {
    const res = await fetch(`${base}/solve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, sitekey, action }),
      signal: AbortSignal.timeout(75000),
    });
    const data = await res.json();
    if (data.ok && data.token) {
      debug('turnstile: local solve');
      return data.token;
    }
    debug('local solver returned no token:', data.error);
    return null;
  } catch (e) {
    debug('local solver failed:', e.message);
    return null;
  }
}

async function localClearance(url, opts) {
  if (opts.localSolver === false) {
    debug('alpha-links: local solver disabled');
    return null;
  }
  const base = await ensureLocalSolver(localSolverUrl());
  if (!base) {
    debug('local solver unavailable');
    return null;
  }
  try {
    const res = await fetch(`${base}/clearance`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url,
        timeout: Math.max(45, Number(opts.timeoutMs || 20000) / 1000),
      }),
      signal: AbortSignal.timeout(100000),
    });
    const data = await res.json();
    if (data && data.ok) {
      debug('cloudflare clearance: local solver');
      return data;
    }
    debug('local solver returned no clearance:', data && data.error);
    return null;
  } catch (e) {
    debug('local clearance failed:', e.message);
    return null;
  }
}

async function solveTurnstile(url, sitekey, action, opts, cdata = null) {
  if (antiTurnstileEnabled(opts)) {
    const token = await antiTurnstileSolve(url, sitekey, action, opts, cdata);
    if (token) {
      debug('turnstile: antiturnstile solve');
      return token;
    }
  }
  if (opts.localSolver !== false) {
    let token = await localSolve(url, sitekey, action, opts);
    if (!token) {
      // A warm daemon occasionally fails one challenge (bad page state); one
      // retry is much cheaper than falling back to the paid API.
      debug('turnstile: retrying local solve');
      token = await localSolve(url, sitekey, action, opts);
    }
    if (token) return token;
  }
  if (opts.resolvr !== false) {
    const token = await resolvrSolve(url, sitekey, action, opts);
    if (token) {
      debug('turnstile: resolvr solve');
      return token;
    }
  }
  return null;
}

function formValue(html, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const patterns = [
    new RegExp(`<input[^>]*name=["']${escaped}["'][^>]*value=["']([^"']*)["']`, 'i'),
    new RegExp(`<input[^>]*value=["']([^"']*)["'][^>]*name=["']${escaped}["']`, 'i'),
  ];
  for (const re of patterns) {
    const m = html.match(re);
    if (m) return m[1];
  }
  return null;
}

function tpStep(html) {
  for (const m of html.matchAll(/<form\b[^>]*>/gi)) {
    const tag = m[0];
    if (!/name=["']tp["']/i.test(tag)) continue;
    const action = tag.match(/action=["']([^"']+)["']/i);
    if (!action) continue;
    const field = html.slice(m.index + tag.length).match(TP_INPUT_RE);
    if (field) return { action: action[1], field: field[1], value: field[2] };
  }
  return null;
}

async function remsoGo(pageUrl, html, opts) {
  if (!html.includes('id="go-link"')) return null;
  const data = { _method: 'POST', ab: '2' };
  for (const name of ['_csrfToken', 'ad_form_data', '_Token[fields]', '_Token[unlocked]']) {
    const value = formValue(html, name);
    if (value !== null) data[name] = value;
  }
  try {
    const resp = await postForm(new URL('/links/go', pageUrl).href, data, opts, pageUrl, {
      'X-Requested-With': 'XMLHttpRequest',
      Accept: 'application/json, text/javascript, */*; q=0.01',
    });
    if (resp.kind !== 'html') return null;
    const payload = JSON.parse(resp.html);
    if (!payload.url) debug('remso go-link message:', payload.message);
    return payload.url || null;
  } catch (e) {
    debug('remso go-link failed:', e.message);
    return null;
  }
}

async function resolveLinkforgeApi(start, opts) {
  if (opts.apiFast === false) return { result: null, handoff: null };
  if (
    !antiTurnstileEnabled(opts) &&
    opts.localSolver === false &&
    !(opts.resolvr !== false && resolvrKey(opts))
  ) {
    return { result: null, handoff: null };
  }
  const trace = [{ hop: 1, url: start }];
  let preflight;
  try {
    preflight = await fetchPage(start, '', opts);
  } catch (e) {
    debug('api preflight failed:', e.message);
    return { result: null, handoff: null };
  }
  if (
    preflight.kind === 'html' &&
    (preflight.status === 404 || preflight.html.includes('Link not found'))
  ) {
    return {
      result: {
        ok: false,
        url: null,
        steps: 1,
        trace,
        error: `LinkForge code not found: ${aliasOf(start)}`,
      },
      handoff: null,
    };
  }
  const html = preflight.kind === 'html' ? preflight.html : '';
  const sitekey = html.match(SITEKEY_RE);
  if (!sitekey) {
    debug('api: no Turnstile widget on the LinkForge page');
    return { result: null, handoff: null };
  }
  const action = html.match(SITEACTION_RE);
  const cdata = html.match(SITECDATA_RE);
  const token = await solveTurnstile(
    start, sitekey[1], action ? action[1] : null, opts,
    cdata ? cdata[1] : null,
  );
  if (!token) return { result: null, handoff: null };

  let resp;
  try {
    resp = await postForm(start, { 'cf-turnstile-response': token }, opts, start);
  } catch (e) {
    debug('api post failed:', e.message);
    return { result: null, handoff: null };
  }
  debug('linkforge api post:', resp.status, resp.kind === 'redirect' ? resp.url.slice(0, 120) : '');

  if (resp.kind === 'redirect' && isSafelinkFamily(resp.url)) {
    // This code lands in the freeshare/safelink family, whose Telegram deep
    // link only appears through the browser's finish hand-off. Skip the HTTP
    // crawl (it can only reach an ad invite) and go straight to the browser.
    debug('api: safelink family, deferring to browser');
    return { result: null, handoff: resp.url };
  }

  let adUrl = null;
  let handoff = null;
  let current = start;
  let solves = 1;
  const deadline = Date.now() + 30000;
  for (let i = 0; i < 16; i++) {
    if (Date.now() > deadline) {
      debug('api: chain deadline reached');
      break;
    }
    const pageHtml = (resp.kind === 'html' ? resp.html : '').replace(/\\\//g, '/');

    const redirect = pageHtml.match(REDIRECT_URL_RE);
    if (redirect && redirect[1]) {
      const final = redirect[1];
      if (/^https?:\/\/files\.catbox\.moe\//i.test(final)) {
        debug('api: catbox placeholder');
        return { result: null, handoff: null };
      }
      if (AD_INVITE_RE.test(final)) {
        adUrl = adUrl || final;
      } else {
        trace.push({ hop: trace.length + 1, url: final });
        return { result: linkforgeResult(final, trace, 'linkforge-api', adUrl), handoff: null };
      }
    }

    const telegram = pageHtml.match(TELEGRAM_DEST_RE);
    if (telegram) {
      const found = telegram[0];
      if (AD_INVITE_RE.test(found)) {
        adUrl = adUrl || found;
      } else {
        trace.push({ hop: trace.length + 1, url: found });
        return { result: linkforgeResult(found, trace, 'linkforge-api', adUrl), handoff: null };
      }
    }

    if (resp.kind === 'redirect') {
      const nxt = resp.url;
      if (isTelegramUrl(nxt)) {
        if (AD_INVITE_RE.test(nxt)) {
          adUrl = adUrl || nxt;
          break;
        }
        trace.push({ hop: trace.length + 1, url: nxt });
        return { result: linkforgeResult(nxt, trace, 'linkforge-api', adUrl), handoff: null };
      }
      if (nxt.includes('freeshare') && nxt.includes('/finish')) {
        debug('api: freeshare finish loop');
        break;
      }
      current = nxt;
      handoff = nxt;
      trace.push({ hop: trace.length + 1, url: current });
      try {
        resp = await fetchPage(current, start, opts);
      } catch (e) {
        debug('api fetch failed:', e.message);
        break;
      }
      continue;
    }

    const site = pageHtml.match(SITEKEY_RE);
    if (site && solves < 2) {
      const act = pageHtml.match(SITEACTION_RE);
      const cd = pageHtml.match(SITECDATA_RE);
      const tok = await solveTurnstile(
        current, site[1], act ? act[1] : null, opts,
        cd ? cd[1] : null,
      );
      if (tok) {
        solves += 1;
        let host = '';
        try {
          host = new URL(current).hostname;
        } catch {}
        try {
          resp = await postForm(current, { 'cf-turnstile-response': tok }, opts, current);
          handoff = current;
          if (resp.kind === 'redirect') current = resp.url;
          else if (host) current = `https://${host}/`;
          else break;
          handoff = current;
          trace.push({ hop: trace.length + 1, url: current });
          resp = await fetchPage(current, current, opts);
          continue;
        } catch (e) {
          debug('api safelink post failed:', e.message);
          break;
        }
      }
    }

    const safe = pageHtml.match(SAFE_URL_RE);
    if (safe) {
      const safeUrl = safe[0].replace(/&amp;/g, '&');
      current = safeUrl;
      handoff = safeUrl;
      trace.push({ hop: trace.length + 1, url: current });
      try {
        resp = await fetchPage(current, current, opts);
      } catch (e) {
        debug('api safe.php fetch failed:', e.message);
        break;
      }
      continue;
    }

    const step = tpStep(pageHtml);
    if (step) {
      const actionUrl = new URL(step.action, current).href;
      try {
        resp = await postForm(actionUrl, { [step.field]: step.value }, opts, current);
        current = actionUrl;
        handoff = actionUrl;
        trace.push({ hop: trace.length + 1, url: current });
        continue;
      } catch (e) {
        debug('api step post failed:', e.message);
        break;
      }
    }

    const goUrl = await remsoGo(current, pageHtml, opts);
    if (goUrl) {
      if (AD_INVITE_RE.test(goUrl)) {
        adUrl = adUrl || goUrl;
      } else {
        trace.push({ hop: trace.length + 1, url: goUrl });
        return { result: linkforgeResult(goUrl, trace, 'linkforge-api', adUrl), handoff: null };
      }
    }
    break;
  }

  if (adUrl) {
    // An ad invite is not the destination: the per-code Telegram deep link
    // only appears after the browser's second-tab finish hand-off, so hand
    // the invite back and let the caller drive the browser.
    trace.push({ hop: trace.length + 1, url: adUrl });
    return { result: null, handoff: adUrl };
  }
  return { result: null, handoff };
}

function tryVplinkGate(token, opts, trace) {
  if (opts.localSolver === false && !antiTurnstileEnabled(opts)) return null;
  const proxy = resolveProxy(opts) || '';
  if (!proxy) return null;
  const gateScript = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    'vplink_gate.py',
  );
  const args = [
    gateScript,
    token,
    '--proxy', proxy,
    '--timeout', String(Number(opts.timeoutMs || 20000) / 1000),
  ];
  if (opts.resolvr !== false) {
    const key = opts.resolvrKey || process.env.RESOLVR_API_KEY || DEFAULT_RESOLVR_KEY;
    if (key) args.push('--resolvr', '--resolvr-key', key);
  }
  if (opts.antiturnstile === false) args.push('--no-antiturnstile');
  if (opts.localSolver === false) args.push('--no-local-solver');
  if (process.env.VP_DEBUG) args.push('--debug');
  let res;
  try {
    res = spawnSync('python3', args, {
      encoding: 'utf8',
      timeout: 600000,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'inherit'],
    });
  } catch (e) {
    debug('vplink gate spawn failed:', e.message);
    return null;
  }
  if (res.error || res.status === null && !res.stdout) {
    if (res.error) debug('vplink gate error:', res.error.message);
    return null;
  }
  let data = null;
  try {
    const lines = (res.stdout || '').trim().split(/\r?\n/).filter(Boolean);
    data = JSON.parse(lines[lines.length - 1] || '{}');
  } catch (e) {
    debug('vplink gate returned invalid output:', (res.stdout || '').slice(0, 120));
    return null;
  }
  if (data.ok && data.url) {
    for (const u of data.trace || []) {
      trace.push({ hop: trace.length + 1, url: u });
    }
    return linkforgeResult(data.url, trace, data.via || 'vplink-gate');
  }
  if (data.handled) {
    for (const u of data.trace || []) {
      trace.push({ hop: trace.length + 1, url: u });
    }
    return {
      ok: false,
      url: null,
      steps: trace.length,
      trace,
      error:
        'vplink gate did not return a per-code destination: ' +
        String(data.error || 'unknown error'),
    };
  }
  return null;
}

function tryVplinkDirect(start, opts) {
  const proxy = resolveProxy(opts) || '';
  if (!proxy) return null;
  const gateScript = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    'vplink_gate.py',
  );
  const args = [
    gateScript,
    start,
    '--direct',
    '--proxy', proxy,
    '--timeout', String(Number(opts.timeoutMs || 20000) / 1000),
  ];
  if (opts.resolvr !== false) {
    const key = opts.resolvrKey || process.env.RESOLVR_API_KEY || DEFAULT_RESOLVR_KEY;
    if (key) args.push('--resolvr', '--resolvr-key', key);
  }
  if (opts.antiturnstile === false) args.push('--no-antiturnstile');
  if (opts.localSolver === false) args.push('--no-local-solver');
  if (process.env.VP_DEBUG) args.push('--debug');
  let res;
  try {
    res = spawnSync('python3', args, {
      encoding: 'utf8',
      timeout: 600000,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'inherit'],
    });
  } catch (e) {
    debug('vplink direct gate spawn failed:', e.message);
    return null;
  }
  if (res.error || (res.status === null && !res.stdout)) {
    if (res.error) debug('vplink direct gate error:', res.error.message);
    return null;
  }
  let data = null;
  try {
    const lines = (res.stdout || '').trim().split(/\r?\n/).filter(Boolean);
    data = JSON.parse(lines[lines.length - 1] || '{}');
  } catch (e) {
    debug('vplink direct gate returned invalid output:', (res.stdout || '').slice(0, 120));
    return null;
  }
  const trace = (data.trace && data.trace.length ? data.trace : [start]).map(
    (u, i) => ({ hop: i + 1, url: u }),
  );
  if (data.ok && data.url) {
    const out = {
      ok: true,
      url: data.url,
      via: data.via || 'vplink-gate',
      steps: trace.length,
      trace,
    };
    try {
      const st = new URL(data.url).searchParams.get('start');
      if (st) out.start = st;
    } catch {}
    return out;
  }
  if (data.handled) {
    return {
      ok: false,
      url: null,
      steps: trace.length,
      trace,
      error:
        'vplink gate did not return a per-code destination: ' +
        String(data.error || 'unknown error'),
    };
  }
  return null;
}

async function resolveLinkforge(start, opts) {
  jar.clear();
  const trace = [{ hop: 1, url: start }];

  // The safelink host rotates per visit: some serve the step form the HTTP
  // walker can follow, others a JS timer into a plain blog. Retry once so a
  // second host is tried before paying for the slow browser fallback.
  const attempts = Math.max(1, Number(opts.apiAttempts ?? 2));
  let handoff = null;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const { result: apiResult, handoff: nextHandoff } = await resolveLinkforgeApi(start, opts);
    handoff = nextHandoff;
    if (apiResult) {
      debug('linkforge api result:', apiResult.via, apiResult.url);
      return apiResult;
    }
    if (!handoff) break;
    if (AD_INVITE_RE.test(handoff)) {
      // HTTP can only reach the ad invite; the per-code deep link needs the
      // browser's second-tab finish hand-off, so stop retrying.
      debug('linkforge api: ad invite only, deferring to browser');
      break;
    }
    if (isSafelinkFamily(handoff)) {
      debug('linkforge api: safelink family, deferring to browser');
      break;
    }
    debug(`api attempt ${attempt + 1}/${attempts} dead-ended at`, handoff.slice(0, 140));
  }
  if (handoff) {
    debug('linkforge api handoff:', handoff.slice(0, 140));
  }

  // Resolve the freeshare hand-off over HTTP before paying for the browser.
  // Newer freeshare tokens redirect to arolinks.com safelink aliases whose
  // firstp payload wraps /finish hand-offs; the worker's /finish responses
  // carry the per-code Telegram deep link, so walk them directly.
  const proxyVariants = linkforgeProxyVariants(opts);
  if (handoff && isSafelinkFamily(handoff)) {
    const token = new URL(handoff).searchParams.get('token');
    if (token) {
      const gateResult = tryVplinkGate(token, opts, trace);
      if (gateResult) return gateResult;
      let earlyFinal = null;
      for (let vi = 0; vi < proxyVariants.length; vi += 1) {
        const variant = proxyVariants[vi];
        const earlyTrace = trace.slice();
        try {
          earlyFinal = await resolveFreeshareToken(
            token, variant, earlyTrace, proxyVariants,
          );
        } catch (e) {
          if (e instanceof FreeshareBlocked) {
            debug('freeshare exit blocked:', e.message);
            if (vi + 1 < proxyVariants.length) {
              debug('freeshare: retrying via alternate edge proxy');
              await sleep(400);
            }
            earlyFinal = null;
            continue;
          }
          debug('freeshare early attempt error:', e.message);
          earlyFinal = null;
          continue;
        }
        if (earlyFinal) {
          trace.splice(0, trace.length, ...earlyTrace);
          return linkforgeResult(earlyFinal, trace, 'linkforge');
        }
        if (
          earlyTrace.some(
            (h) => (h.url || '').includes('vplink.in') || (h.url || '').includes('/finish?'),
          )
        ) {
          trace.splice(0, trace.length, ...earlyTrace);
          return {
            ok: false,
            url: null,
            steps: trace.length,
            trace,
            error:
              'freeshare/safelink chain did not return a per-code destination (final /finish rejected the token)',
          };
        }
      }
    }
  }

  // The API walk already fetched and validated the LinkForge page when it
  // produced a hand-off; skip the duplicate preflight in that case.
  if (!handoff) {
    try {
      const preflight = await fetchPage(start, '', opts);
      if (
        preflight.kind === 'html' &&
        (preflight.status === 404 || preflight.html.includes('Link not found'))
      ) {
        return {
          ok: false,
          url: null,
          steps: 1,
          trace,
          error: `LinkForge code not found: ${aliasOf(start)}`,
        };
      }
    } catch (e) {
      return {
        ok: false,
        url: null,
        steps: 1,
        trace,
        error: `LinkForge preflight failed: ${e.message}`,
      };
    }
  }

  let urls = [];
  let telegramUrl = null;
  let adUrl = null;
  // When the HTTP probe already reached the safelink family, start the
  // browser at that freeshare URL: it skips the LinkForge Turnstile entirely
  // and the token re-rotates the safelink host on every load.
  const browserStart = handoff && isSafelinkFamily(handoff) ? handoff : start;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const browser = await browserChain(browserStart, opts);
      urls = browser.urls;
      telegramUrl = browser.telegram;
      adUrl = browser.ad_url;
    } catch (e) {
      return {
        ok: false,
        url: null,
        steps: 1,
        trace,
        error: `LinkForge browser failed: ${e.message}`,
      };
    }
    if (telegramUrl) break;
    if (adUrl) {
      // Ad-only host variant: the tp98 click went straight to the t.me invite
      // and no article tab opened. A fresh visit usually picks a host that
      // serves the article/finish branch, so retry.
      debug('linkforge: ad-only visit, retrying browser', attempt + 1);
      continue;
    }
    if (
      urls.some((u) => (u.includes('freeshare') && u.includes('token=')) || isLinkforgeBrowserUrl(u))
    ) {
      break;
    }
    debug('linkforge: no redirect after browser attempt', attempt + 1);
  }
  debug(
    'linkforge history:',
    urls.map((u) => u.slice(0, 140)),
  );

  if (!adUrl && handoff && AD_INVITE_RE.test(handoff)) adUrl = handoff;

  if (telegramUrl) {
    trace.push({ hop: trace.length + 1, url: telegramUrl });
    return linkforgeResult(telegramUrl, trace, 'linkforge-browser', adUrl);
  }

  let token = null;
  let direct = null;
  for (const u of urls) {
    if (!token && u.includes('freeshare') && u.includes('token=')) {
      token = u.split('token=')[1].split('&')[0];
    }
    if (isTelegramUrl(u)) telegramUrl = u;
    else if (isFileWorkerUrl(u)) direct = u;
  }

  if (token) {
    const gateResult = tryVplinkGate(token, opts, trace);
    if (gateResult) return gateResult;
    // The safelink host rotates per visit and flag some proxy exits; rotate
    // sibling edges while walking the freeshare/safelink hand-off.
    const baseTrace = trace.slice();
    let lastTrace = baseTrace;
    for (let attempt = 0; attempt < 6; attempt++) {
      const attemptTrace = baseTrace.slice();
      const variant = proxyVariants[attempt % proxyVariants.length];
      let blocked = false;
      let final = null;
      try {
        final = await resolveFreeshareToken(
          token, variant, attemptTrace, proxyVariants,
        );
      } catch (e) {
        if (e instanceof FreeshareBlocked) {
          debug('freeshare exit blocked:', e.message);
          blocked = true;
        } else {
          debug('freeshare attempt error:', e.message);
        }
      }
      lastTrace = attemptTrace;
      if (final) {
        trace.splice(0, trace.length, ...attemptTrace);
        return linkforgeResult(final, trace, 'linkforge', adUrl);
      }
      if (
        !blocked &&
        attemptTrace.some(
          (h) => (h.url || '').includes('vplink.in') || (h.url || '').includes('/finish?'),
        )
      ) {
        trace.splice(0, trace.length, ...attemptTrace);
        break;
      }
      debug('freeshare attempt', attempt + 1, 'hit a dead branch');
      if (attempt < 5) await sleep(400);
    }
    trace.splice(0, trace.length, ...lastTrace);
  }

  if (direct) {
    try {
      const page = await fetchPage(direct, '', opts);
      let final = '';
      if (page.kind === 'redirect') final = page.url;
      else if (page.kind === 'html') {
        const m = page.html.replace(/\\\//g, '/').match(TELEGRAM_DEST_RE);
        if (m) final = m[0];
      }
      if (final) {
        trace.push({ hop: trace.length + 1, url: final });
        return linkforgeResult(final, trace, 'linkforge', adUrl);
      }
    } catch (e) {
      debug('file worker fetch warn:', e.message);
    }
  }

  if (telegramUrl) {
    trace.push({ hop: trace.length + 1, url: telegramUrl });
    return linkforgeResult(telegramUrl, trace, 'linkforge', adUrl);
  }

  if (adUrl) {
    trace.push({ hop: trace.length + 1, url: adUrl });
    return linkforgeResult(adUrl, trace, 'linkforge-ad-skip');
  }

  const reason = token
    ? 'freeshare/safelink chain returned no REDIRECT_URL (all hosts dead)'
    : 'LinkForge Turnstile was not solved (no freeshare redirect in browser history)';
  return {
    ok: false,
    url: null,
    steps: 1,
    trace,
    error: `${reason}; install Chromium/Xvfb/xdotool or retry with a visible browser`,
  };
}

// leourl.com serves its five-step unlock to phones only. The flow is:
//
//   GET  /<code>                    landing form (_token + ref)
//   GET  /cl/<code>                 landing fingerprint script (hash + device)
//   POST /<code>                    302 /s/<sid>
//   GET  /s/<sid>                   302 hidden blog step
//   GET  /c/<sid>                   per-step obfuscated iPhone fingerprint
//   POST /s/<sid>                   wait/Turnstile step (iPhone form fields)
//   ... five steps ...
//   POST /s/<sid>                   302 /<code>/ready?u=...&s=...
//
// Both the landing /cl and step /c pages hash an iPhone's native functions, a
// CSS layout, script line number and JSON device string in a per-load script.
// Newer landing scripts add mediaDevices counts, speech voices and a WebGL
// extension hash to the device JSON (12 strings); leourl validates their
// shapes (non-empty device counts, decimal WebGL extension hash), and the
// server rejects the old iOS 18.0 Safari UA string. The first step also needs
// Turnstile. Both
// resolvers use a current iPhone UA, the normal local solver, and a local hash
// of the script so no browser is needed for the fingerprints themselves. The
// device timezone must match the proxy exit country or the landing POST gets a
// VPN verification page.
const LEOURL_UA =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) ' +
  'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 ' +
  'Mobile/15E148 Safari/604.1';
const LEOURL_MAX_STEPS = 12;

function isLeourl(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === 'leourl.com' || host.endsWith('.leourl.com');
  } catch {
    return false;
  }
}

function leourlTrace(trace, url) {
  if (!url) return;
  if (trace.length && trace[trace.length - 1].url === url) return;
  trace.push({ hop: trace.length + 1, url });
}

function leourlText(page, limit = 220) {
  return page
    .replace(/<script\b[\s\S]*?<\/script>|<style\b[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, limit);
}

function decodeEntities(value) {
  return value
    .replace(/&amp;/gi, '&')
    .replace(/&#0*38;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>');
}

function leourlPageError(page, where) {
  const text = page.html || '';
  const low = text.toLowerCase();
  if (
    low.includes('turn off your vpn') ||
    low.includes('turn off vpn') ||
    low.includes('vpn or proxy') ||
    low.includes('vpn detected')
  ) {
    const detail = leourlText(text) || `HTTP ${page.status}`;
    return `leourl VPN/proxy block at ${where}: ${detail}`;
  }
  if (
    page.status === 403 || page.status === 419 || page.status === 429 ||
    low.includes('bot detected') || low.includes('session expired')
  ) {
    const detail = leourlText(text) || `HTTP ${page.status}`;
    if (low.includes('please open the link again')) {
      return `leourl rejected the landing form at ${where} (HTTP ${page.status}, session token or proxy exit flagged; retry with --proxy): ${detail}`;
    }
    if (low.includes('session expired')) {
      return `leourl session expired at ${where} (HTTP ${page.status}; retrying with a fresh session): ${detail}`;
    }
    return `leourl bot check at ${where}: ${detail}`;
  }
  if (/link (?:not found|has expired|is no longer available)/i.test(text)) {
    const detail = leourlText(text) || `HTTP ${page.status}`;
    return `leourl link unavailable at ${where}: ${detail}`;
  }
  return null;
}

function leourlRetryable(error) {
  return /leourl (?:bot check|vpn\/proxy block|rejected the landing form|session expired|request failed)/i.test(error || '');
}

async function leourlFetch(url, referer, opts) {
  const headers = {
    'User-Agent': LEOURL_UA,
    Accept:
      'text/html,application/xhtml+xml,application/xml;q=0.9,' +
      'image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    ...(referer ? { Referer: referer } : {}),
    ...(jar.size ? { Cookie: cookieHeader() } : {}),
  };
  // The edge proxy occasionally drops a connect or stalls on the first
  // attempt; retry transient network errors a couple of times.
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await proxyFetch(url, { headers }, opts);
      saveSetCookie(res.headers);
      const loc = res.headers.get('location');
      if (loc) return { kind: 'redirect', status: res.status, url: new URL(loc, url).href };
      const html = await res.text();
      return { kind: 'html', status: res.status, html, url };
    } catch (e) {
      lastErr = e;
      debug('leourl GET retry', attempt + 1, e.message);
      await sleep(800 * (attempt + 1));
    }
  }
  throw lastErr;
}

async function leourlPost(url, data, referer, origin, opts) {
  const headers = {
    'User-Agent': LEOURL_UA,
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Content-Type': 'application/x-www-form-urlencoded',
    ...(referer ? { Referer: referer } : {}),
    ...(origin ? { Origin: origin } : {}),
    ...(jar.size ? { Cookie: cookieHeader() } : {}),
  };
  const res = await proxyFetch(url, {
    method: 'POST',
    headers,
    body: new URLSearchParams(data).toString(),
  }, opts);
  saveSetCookie(res.headers);
  const loc = res.headers.get('location');
  if (loc) return { kind: 'redirect', status: res.status, url: new URL(loc, url).href };
  const html = await res.text();
  return { kind: 'html', status: res.status, html };
}

async function leourlFollow(url, referer, opts, trace) {
  let cur = url;
  let ref = referer;
  for (let i = 0; i < 8; i++) {
    const page = await leourlFetch(cur, ref, opts);
    if (page.kind === 'redirect') {
      ref = cur;
      cur = page.url;
      leourlTrace(trace, cur);
      continue;
    }
    return { page, url: cur };
  }
  throw new Error('too many leourl redirects at ' + cur);
}

function leourlForm(html) {
  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = match[1];
    const body = match[2];
    if (!/link-step-go/i.test(attrs) && !/leourl\.com\/[se]\//i.test(attrs)) continue;
    const action = attrs.match(/action\s*=\s*["']([^"']+)["']/i);
    const fields = {};
    for (const input of body.matchAll(/<input\b([^>]*)>/gi)) {
      const tag = input[1];
      const name = tag.match(/name\s*=\s*["']([^"']+)["']/i);
      const value = tag.match(/value\s*=\s*["']([^"']*)["']/i);
      if (name) fields[name[1]] = value ? decodeEntities(value[1]) : '';
    }
    return {
      action: action ? decodeEntities(action[1]) : null,
      fields,
    };
  }
  return null;
}

function leourlFinalLink(html) {
  for (const match of html.matchAll(/<a\b([^>]*)>/gi)) {
    const attrs = match[1];
    if (!/\bid\s*=\s*["']?get-link\b/i.test(attrs)) continue;
    const href = attrs.match(/\bhref\s*=\s*["']([^"']+)["']/i);
    if (href) return decodeEntities(href[1]);
  }
  return null;
}

function decodeLeourlScript(script) {
  const match = script.match(
    /function\s+(\w+)\s*\(\s*a\s*\)\s*\{\s*var\s+o\s*=\s*["']\s*["']\s*;\s*for\s*\(\s*var\s+i\s*=\s*0\s*;\s*i\s*<\s*a\.length\s*;\s*i\+\+\s*\)\s*\{\s*o\s*\+=\s*String\.fromCharCode\(\s*a\s*\[\s*i\s*\]\s*([+-])\s*(\d+)\s*\)\s*\}\s*return\s+o\s*\}/,
  );
  if (!match) return script;
  const name = match[1];
  const delta = match[2] === '-' ? -Number(match[3]) : Number(match[3]);
  const pattern = new RegExp(
    name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\(\\s*\\[([0-9,]+)\\]\\s*\\)',
    'g',
  );
  return script.replace(pattern, (_whole, values) => {
    let text = '';
    for (const value of values.split(',')) text += String.fromCharCode(Number(value) + delta);
    return JSON.stringify(text);
  });
}

function splitPlus(expr) {
  const parts = [];
  let cur = '';
  let quote = null;
  let escaped = false;
  let depth = 0;
  for (const ch of expr) {
    if (quote) {
      cur += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
    } else if ('([{'.includes(ch)) {
      depth++;
      cur += ch;
    } else if (')]}'.includes(ch)) {
      depth = Math.max(0, depth - 1);
      cur += ch;
    } else if (ch === '+' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function leourlJsString(expr) {
  expr = expr.trim();
  if (expr.length < 2) return null;
  const quote = expr[0];
  if ((quote !== "'" && quote !== '"') || expr[expr.length - 1] !== quote) return null;
  const body = expr.slice(1, -1);
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i++;
    if (i >= body.length) break;
    const next = body[i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === 'b') out += '\b';
    else if (next === 'f') out += '\f';
    else if (next === 'v') out += '\v';
    else if (next === '0') out += '\0';
    else if (next === 'x') {
      out += String.fromCharCode(parseInt(body.slice(i + 1, i + 3), 16));
      i += 2;
    } else if (next === 'u') {
      out += String.fromCharCode(parseInt(body.slice(i + 1, i + 5), 16));
      i += 4;
    } else if (next === '\n') {
      // line continuation
    } else {
      out += next;
    }
  }
  return out;
}

function leourlLayoutWidths(css) {
  const container = css.find(
    (value) =>
      value.replace(/\s+/g, '').includes('display:flex') &&
      /(?<![-a-z])width:\s*(\d+)px/.test(value),
  );
  if (container === undefined) return null;
  const children = css.filter((value) => value !== container && value.includes('flex:'));
  if (children.length < 2) return null;

  const props = (value) => {
    const out = {};
    for (const part of value.split(';')) {
      const index = part.indexOf(':');
      if (index !== -1) out[part.slice(0, index).trim()] = part.slice(index + 1).trim();
    }
    return out;
  };
  const px = (value) => {
    const match = value.match(/(-?\d+(?:\.\d+)?)px/);
    return match ? Number(match[1]) : 0;
  };
  const firstNumber = (value) => {
    const match = value.match(/-?\d+(?:\.\d+)?/);
    return match ? Math.trunc(Number(match[0])) : 0;
  };
  const leftPadding = (value) => {
    const values = [...value.matchAll(/(-?\d+(?:\.\d+)?)px/g)].map((m) => Number(m[1]));
    if (!values.length) return 0;
    if (values.length === 1 || values.length === 2) return values[values.length - 1];
    if (values.length === 3) return values[1];
    return values[3];
  };

  const base = props(container);
  const first = props(children[0]);
  const second = props(children[1]);
  const width = px(base.width || '');
  const pad = leftPadding(second.padding || '0');
  const growFirst = firstNumber(first.flex || '0');
  const growSecond = firstNumber(second.flex || '0');
  if (growFirst + growSecond === 0) return null;
  const free = width - pad;
  const firstWidth = (free * growFirst) / (growFirst + growSecond);
  const secondWidth = (free * growSecond) / (growFirst + growSecond) + pad;
  return `${Math.floor(firstWidth + 0.5)},${Math.floor(secondWidth + 0.5)}`;
}

const LEOURL_DEVICE_PROFILES = [
  ['390x844', '3', '4', '5', 'Asia/Manila', '-480', 'en-US', 'iPhone', 'Apple GPU'],
  ['390x844', '3', '4', '5', 'Asia/Singapore', '-480', 'en-US', 'iPhone', 'Apple GPU'],
  ['390x844', '3', '4', '5', 'America/Los_Angeles', '480', 'en-US', 'iPhone', 'Apple GPU'],
  ['390x844', '3', '4', '5', 'America/New_York', '300', 'en-US', 'iPhone', 'Apple GPU'],
  ['390x844', '3', '4', '5', 'UTC', '0', 'en-US', 'iPhone', 'Apple GPU'],
];

function leourlDeviceString(profile = null, extended = false) {
  const fields = [...(profile || LEOURL_DEVICE_PROFILES[0])];
  if (extended && fields.length === 9) {
    // Newer fingerprint scripts also hash mediaDevices counts, speech
    // voices and the WebGL extension hash.
    fields.push('2.1.1', '0', '17.1234abcd');
  }
  return JSON.stringify(fields);
}

// Both the landing (/cl/<code>) and step (/c/<sid>) scripts decode a per-load
// string table, hash the browser environment with two imul accumulators and
// append two hidden inputs: the hash and the JSON device string it was
// computed over. The script is rebuilt on every load.
function leourlFingerprintFields(script, device = null) {
  const page = decodeLeourlScript(script);
  const lines = page.split('\n');
  const extended = page.includes('enumerateDevices') && page.includes('speechSynthesis');
  let dev;
  if (device === null || device === undefined) {
    dev = leourlDeviceString(null, extended);
  } else {
    dev = device;
    if (extended) {
      try {
        const fields = JSON.parse(device);
        if (Array.isArray(fields) && fields.length === 9) {
          fields.push('2.1.1', '0', '17.1234abcd');
          dev = JSON.stringify(fields);
        }
      } catch {}
    }
  }

  const pairs = [];
  for (const m of page.matchAll(/\.name\s*=\s*(["'])([^"']+)\1/g)) {
    const tail = page.slice(m.index + m[0].length, m.index + m[0].length + 300);
    const val = tail.match(/\.value\s*=\s*(\w+)/);
    pairs.push([m[2], val ? val[1] : null]);
  }
  if (!pairs.length) {
    for (const m of page.matchAll(
      /setAttribute\(\s*["']name["']\s*,\s*(["'])([^"']+)\1\s*\)/g,
    )) {
      const tail = page.slice(m.index + m[0].length, m.index + m[0].length + 300);
      const val = tail.match(/\.value\s*=\s*(\w+)/);
      if (val) pairs.push([m[2], val[1]]);
    }
  }
  if (!pairs.length) {
    for (const m of page.matchAll(/getElementsByName\(\s*(["'])([^"']+)\1\s*\)/g)) {
      const tail = page.slice(m.index + m[0].length, m.index + m[0].length + 300);
      const val = tail.match(/\.value\s*=\s*(\w+)/);
      if (val) pairs.push([m[2], val[1]]);
    }
  }
  // de-duplicate pair names while preserving order
  const seen = new Set();
  const uniqPairs = [];
  for (const pair of pairs) {
    if (seen.has(pair[0])) continue;
    seen.add(pair[0]);
    uniqPairs.push(pair);
  }
  pairs.splice(0, pairs.length, ...uniqPairs);

  let hashCalls = [];
  let hashVar = null;
  const hm = page.match(
    /(?:(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*)?([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)\s*\+\s*\2\s*\(\s*\3\s*,\s*(\d+)\s*,\s*(\d+)\s*\)/,
  );
  if (hm) {
    hashVar = hm[1] || null;
    const fn = hm[2];
    const concatVarName = hm[3];
    hashCalls = [
      [fn, concatVarName, Number(hm[4]), Number(hm[5])],
      [fn, concatVarName, Number(hm[6]), Number(hm[7])],
    ];
  } else {
    for (const line of lines) {
      const found = [
        ...line.matchAll(/\b(\w+)\s*\(\s*(\w+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)/g),
      ].map((m) => [m[1], m[2], Number(m[3]), Number(m[4])]);
      if (found.length >= 2) {
        hashCalls = found;
        const hm2 = line.match(/\b(?:var\s+)?(\w+)\s*=/);
        if (hm2) hashVar = hm2[1];
        break;
      }
    }
  }
  if (!hashCalls.length) return [];
  const concatVar = hashCalls[0][1];

  const statementRhs = (name) => {
    const boundary = new RegExp(
      '(?:^|[;{}\\n])\\s*(?:\\bvar\\s+)?' +
        name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') +
        '\\s*=',
      'g',
    );
    for (const match of page.matchAll(boundary)) {
      let j = match.index + match[0].length;
      const start = j;
      let quote = null;
      let escaped = false;
      let depth = 0;
      while (j < page.length) {
        const ch = page[j];
        if (quote) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === quote) quote = null;
        } else if (ch === "'" || ch === '"' || ch === '`') {
          quote = ch;
        } else if ('([{'.includes(ch)) {
          depth++;
        } else if (')]}'.includes(ch)) {
          if (depth === 0) break;
          depth--;
        } else if (ch === ';' && depth === 0) {
          break;
        }
        j++;
      }
      const rhs = page.slice(start, j).trim();
      if (rhs.includes('+')) return rhs;
    }
    return null;
  };
  const concatExpr = statementRhs(concatVar);
  if (!concatExpr) return [];

  const values = {};

  const deviceVar = page.match(
    /(?:\bvar\s+)?(\w+)\s*=\s*\w+\s*\[\s*["']JSON["']\s*\]\s*\[\s*["']stringify["']\s*\]\s*\(\s*\[/,
  );
  if (deviceVar) values[deviceVar[1]] = dev;

  const native = page.match(
    /\bvar\s+(\w+)\s*=\s*\w+\s*\[\s*["']Function["']\s*\]\s*\[\s*["']prototype["']\s*\]\s*\[\s*["']toString["']\s*\]\s*\[\s*["']call["']\s*\]\s*\(([^;]+)\);/,
  );
  if (native) {
    const arg = native[2];
    let props = [...arg.matchAll(/\[\s*["']([^"']+)["']\s*\]/g)].map((m) => m[1]);
    if (!props.length) props = [...arg.matchAll(/\.(\w+)/g)].map((m) => m[1]);
    if (props.length) {
      values[native[1]] = `function ${props[props.length - 1]}() {\n    [native code]\n}`;
    }
  }

  const nullAssign = page.match(/\bvar\s+(\w+)\s*=\s*null\s*,\s*(\w+)\s*=\s*(\d+)/);
  if (nullAssign) {
    const message = page.match(
      /catch\s*\(\s*\w+\s*\)\s*\{\s*(\w+)\s*=\s*String\(\s*\w+\s*\[\s*["']message["']\s*\]\s*\)/,
    );
    if (message) {
      values[message[1]] = `null is not an object (evaluating '${nullAssign[1]}[${nullAssign[2]}]')`;
    }
  }

  for (const m of page.matchAll(
    /\bvar\s+(\w+)\s*=\s*String\(\s*\w+\s*\[\s*["']CSS["']\s*\]\s*\[\s*["']supports["']\s*\]\s*\(([^;]*)\)\s*\);/g,
  )) {
    const args = [...m[2].matchAll(/["']([^"']*)["']/g)].map((x) => x[1]);
    values[m[1]] =
      args[0] === '-webkit-touch-callout' && args[1] === 'none' ? 'true' : 'false';
  }

  for (const m of page.matchAll(/\bvar\s+(\w+)\s*=\s*([^;]*maxTouchPoints[^;]*);/g)) {
    if (m[1] in values || /JSON|stringify/.test(m[2])) continue;
    let bits = '';
    for (let term of splitPlus(m[2])) {
      term = term.trim();
      const literal = leourlJsString(term);
      if (literal !== null) {
        bits += literal;
      } else if (term.includes('maxTouchPoints')) {
        const negative = /[=!]==?\s*0\b|<\s*1\b/.test(term);
        bits += negative ? '0' : '1';
      } else if (term.includes('userAgentData') || term.includes('webdriver')) {
        bits += '0';
      }
    }
    values[m[1]] = bits;
  }

  const css = [...page.matchAll(/style\.cssText\s*=\s*(["'])(.*?)\1\s*;/g)].map((m) => m[2]);
  const widths = leourlLayoutWidths(css);
  if (widths) {
    for (const line of lines) {
      const found = line.match(/\bvar\s+(\w+)\s*=\s*[^;]*offsetWidth[^;]*;/);
      if (found) {
        values[found[1]] = widths;
        break;
      }
    }
  }

  let errorLine = null;
  for (let i = 0; i < lines.length; i++) {
    if (/new\s+(?:\w+\s*\[\s*["']Error["']\s*\]|\w+\s*\.\s*Error|Error)\s*\(/.test(lines[i])) {
      errorLine = i + 1;
      break;
    }
  }
  if (errorLine !== null) {
    for (const line of lines) {
      const found = line.match(
        /\bvar\s+(\w+)\s*=\s*String\(\s*\w+\s*\[\s*["']line["']\s*\]\s*\)/,
      );
      if (found) {
        values[found[1]] = String(errorLine);
        break;
      }
    }
  }

  let text = '';
  for (let part of splitPlus(concatExpr)) {
    part = part.trim();
    const literal = leourlJsString(part);
    if (literal !== null) {
      text += literal;
    } else if (part in values) {
      text += values[part];
    } else if (/^-?\d+(?:\.\d+)?$/.test(part)) {
      text += String(Math.trunc(Number(part)));
    } else if (part.includes('maxTouchPoints')) {
      text += '1';
    } else if (part.includes('userAgentData') || part.includes('webdriver')) {
      text += '0';
    } else {
      return [];
    }
  }

  const hashTerm = (value, seed, prime) => {
    let result = seed >>> 0;
    for (let i = 0; i < value.length; i++) {
      result = Math.imul(result ^ value.charCodeAt(i), prime) >>> 0;
    }
    return result.toString(16);
  };
  const digest = hashCalls.map(([, , seed, prime]) => hashTerm(text, seed, prime)).join('');

  const out = [];
  for (const [name, valVar] of pairs) {
    if (!name) continue;
    if (!valVar || valVar === hashVar) out.push({ name, value: digest });
    else if (valVar in values) out.push({ name, value: values[valVar] });
    else if (/^-?\d+(?:\.\d+)?$/.test(valVar)) {
      out.push({ name, value: String(Math.trunc(Number(valVar))) });
    } else return [];
  }
  return out;
}

function leourlFingerprint(script, device = null) {
  const fields = leourlFingerprintFields(script, device);
  if (!fields.length) return { field: null, value: null };
  return { field: fields[0].name, value: fields[0].value };
}

async function resolveLeourl(start, opts) {
  let last = null;
  const variants = [opts];
  if (opts.proxy && opts.proxy.includes('edge-')) {
    for (const edge of ['1', '7', '4']) {
      const altProxy = opts.proxy.replace(/edge-\d+/, 'edge-' + edge);
      if (altProxy !== opts.proxy && !variants.some((v) => v.proxy === altProxy)) {
        variants.push({ ...opts, proxy: altProxy });
      }
    }
  }
  const hasAlts = variants.length > 1;
  for (let vi = 0; vi < variants.length; vi++) {
    const variant = variants[vi];
    if (vi > 0) {
      debug('leourl: retrying via alternate edge proxy');
      await sleep(1000);
    }
    for (let pi = 0; pi < LEOURL_DEVICE_PROFILES.length; pi++) {
      const device = leourlDeviceString(LEOURL_DEVICE_PROFILES[pi]);
      let result = await resolveLeourlOnce(start, variant, device);
      if (result.ok) return result;
      last = result;
      const err = result.error || '';
      if (!leourlRetryable(err)) return result;
      if (/vpn\/proxy block/i.test(err)) {
        if (pi + 1 < LEOURL_DEVICE_PROFILES.length) {
          debug(
            'leourl: VPN/proxy check, retrying with timezone',
            LEOURL_DEVICE_PROFILES[pi + 1][4],
          );
        }
        continue;
      }
      if (hasAlts) {
        // Edge-3 can be flagged at a late step (bot check); switching to a
        // clean sibling edge is faster than retrying the same one.
        debug('leourl: transient block, switching edge proxy');
        break;
      }
      // No alternate edge was configured; retry once with a fresh session.
      debug('leourl: transient block, retrying with a fresh session');
      await sleep(1000);
      result = await resolveLeourlOnce(start, variant, device);
      if (result.ok) return result;
      last = result;
      const retryErr = result.error || '';
      if (!leourlRetryable(retryErr)) return result;
      if (/vpn\/proxy block/i.test(retryErr)) continue;
      break;
    }
  }
  return last || { ok: false, url: null, steps: 0, trace: [], error: 'leourl failed' };
}

async function resolveLeourlOnce(start, opts, device = null) {
  if (!device) device = leourlDeviceString();
  const trace = [{ hop: 1, url: start }];
  const fail = (message) => ({ ok: false, url: null, steps: trace.length, trace, error: message });
  const result = (final) => {
    if (/^https?:\/\/files\.catbox\.moe\//i.test(final)) {
      return fail('leourl returned the catbox placeholder: ' + final);
    }
    const out = { ok: true, url: final, via: 'leourl-web', steps: trace.length, trace };
    try {
      const payload = new URL(final).searchParams.get('start');
      if (payload) out.start = payload;
    } catch {}
    return out;
  };

  jar.clear();
  try {
    const landing = await leourlFetch(start, '', opts);
    let error = leourlPageError(landing, start);
    if (error) return fail(error);
    const token = formValue(landing.html || '', '_token');
    const ref = formValue(landing.html || '', 'ref') || '';
    if (!token) {
      return fail(
        'leourl landing page had no unlock form at ' +
          start +
          (landing.html ? ': ' + leourlText(landing.html) : ''),
      );
    }

    const landingData = { _token: token, ref };
    const clMatch = (landing.html || '').match(
      /<script\b[^>]*\bsrc\s*=\s*["']([^"']*\/cl\/[^"']+)["']/i,
    );
    if (clMatch) {
      const clUrl = new URL(clMatch[1].replace(/\\\//g, '/'), start).href;
      const cl = await leourlFetch(clUrl, start, opts);
      if (cl.status !== 200) {
        return fail(`leourl landing fingerprint script failed: HTTP ${cl.status}`);
      }
      const fpFields = leourlFingerprintFields(cl.html || '', device);
      if (!fpFields.length) {
        return fail('leourl landing fingerprint script could not be parsed');
      }
      for (const f of fpFields) landingData[f.name] = f.value;
    }

    const posted = await leourlPost(
      start,
      landingData,
      start,
      new URL(start).origin,
      opts,
    );
    if (posted.kind !== 'redirect') {
      error = leourlPageError(posted, start);
      return fail(error || `leourl landing POST failed: HTTP ${posted.status}`);
    }
    const shareUrl = posted.url;
    const sidMatch = shareUrl.match(/\/s\/([^/?#]+)/);
    if (!sidMatch) {
      return fail('leourl landing POST did not return a share session: ' + shareUrl);
    }
    const sid = sidMatch[1];
    leourlTrace(trace, shareUrl);

    let { page, url: current } = await leourlFollow(shareUrl, start, opts, trace);
    let finalDwellDone = false;

    for (let step = 0; step < LEOURL_MAX_STEPS; step++) {
      let body = page.html || '';
      error = leourlPageError(page, current);
      if (error) return fail(error);
      let final = leourlFinalLink(body);
      if (final) {
        final = new URL(final, current).href;
        leourlTrace(trace, final);
        return result(final);
      }

      let form = leourlForm(body);
      if (!form) {
        return fail(
          'leourl step page had no unlock form at ' +
            current +
            (body ? ': ' + leourlText(body) : ''),
        );
      }
      let fields = { ...form.fields };
      if (
        String(fields.step || '') === '5' &&
        !finalDwellDone &&
        opts.autoWait !== false
      ) {
        // The final "Get link" step needs the video dwell time on top of
        // the visible 11s countdown; posting early gets the generic
        // "We couldn't verify your visit" page.
        finalDwellDone = true;
        debug('leourl final step dwell: waiting 27.0 s');
        await sleep(27000);
        ({ page, url: current } = await leourlFollow(shareUrl, start, opts, trace));
        body = page.html || '';
        error = leourlPageError(page, current);
        if (error) return fail(error);
        let finalAfter = leourlFinalLink(body);
        if (finalAfter) {
          finalAfter = new URL(finalAfter, current).href;
          leourlTrace(trace, finalAfter);
          return result(finalAfter);
        }
        form = leourlForm(body);
        if (!form) {
          return fail(
            'leourl final step page had no unlock form at ' +
              current +
              (body ? ': ' + leourlText(body) : ''),
          );
        }
        fields = { ...form.fields };
      }

      const script = await leourlFetch(`https://leourl.com/c/${sid}`, current, opts);
      if (script.status !== 200) {
        return fail(`leourl fingerprint script failed: HTTP ${script.status}`);
      }
      const fpFields = leourlFingerprintFields(script.html || '', device);
      if (!fpFields.length) {
        return fail('leourl fingerprint script could not be parsed');
      }

      const data = { ...fields, d: 'ios' };
      for (const f of fpFields) data[f.name] = f.value;

      if ('human' in fields || 'cf-turnstile-response' in fields) {
        const sitekey = body.match(SITEKEY_RE);
        if (!sitekey) return fail('leourl step 1 page had no Turnstile sitekey');
        const turnstile = await solveTurnstile(current, sitekey[1], null, opts);
        if (!turnstile) {
          return fail(
            'leourl step 1 needs Turnstile; the local solver and resolvr API both failed',
          );
        }
        data.human = '1';
        data['cf-turnstile-response'] = turnstile;
      } else {
        const stamp = fields.ps || '';
        let timestamp = Math.floor(Date.now() / 1000);
        if (stamp.includes('.')) {
          const parsed = Number(stamp.split('.')[0]);
          if (Number.isFinite(parsed)) timestamp = parsed;
        }
        const leftMatch = body.match(/var\s+left\s*=\s*(\d+)/);
        const left = leftMatch ? Number(leftMatch[1]) : 5;
        // The countdown starts when leourl signs `ps`, not when the page
        // reaches us. Wait from that server timestamp so page and proxy
        // latency does not get counted twice; keep a small margin for the
        // POST's trip back to leourl.
        const target = timestamp + left + 0.6;
        const delay = Math.max(0, target - Date.now() / 1000);
        debug('leourl wait:', delay.toFixed(1), 's');
        await sleep(delay * 1000);
      }

      const action = new URL(form.action || current, current).href;
      const stepPage = await leourlPost(action, data, current, new URL(current).origin, opts);
      error = leourlPageError(stepPage, current);
      if (error) return fail(error);
      if (stepPage.kind === 'redirect') {
        if (/[?&]e=/.test(stepPage.url)) {
          return fail('leourl rejected the step form: ' + stepPage.url);
        }
        leourlTrace(trace, stepPage.url);
        ({ page, url: current } = await leourlFollow(stepPage.url, current, opts, trace));
        continue;
      }

      final = leourlFinalLink(stepPage.html || '');
      if (final) {
        final = new URL(final, current).href;
        leourlTrace(trace, final);
        return result(final);
      }
      return fail(
        'leourl step returned no redirect at ' +
          current +
          (stepPage.html ? ': ' + leourlText(stepPage.html) : ''),
      );
    }

    return fail(`leourl exceeded ${LEOURL_MAX_STEPS} steps`);
  } catch (e) {
    return fail(`leourl request failed: ${e.message}`);
  }
}

// ---------------------------------------------------------------------------
// linksflys.com: a three-step WordPress unlock, then an AdLinkFly ad page
// ---------------------------------------------------------------------------
//
// https://blog.linksflys.com/<code>
//   -> 302 https://<partner>/?sid=<original>&plan=N   (sets AppSession,
//      ref<code> and partner cookies)
//   -> HTML: window.location.href = "https://www.google.com/url?...&url=partner"
//   -> partner root; its Continue click JS sets user_step=1 and navigates to
//      a plain article; mirror the click (cookie + GET) to get step 2/3
//   -> counted step 2/3, Continue click sets user_step=2 -> step 3/3
//   -> step 3/3, Continue click deletes user_step and redirects back to
//      https://blog.linksflys.com/<code>
//   -> linksflys ad page: countdown from app_vars.counter_value, then
//      POST /links/go with the #go-link hidden inputs (CSRF token +
//      ad_form_data) returns {"status":"success","url":"https://t.me/..."}.
const LINKSFLYS_HOSTS = new Set(['linksflys.com', 'blog.linksflys.com']);
const LINKSFLYS_MAX_STEPS = 8;

function isLinksflys(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return LINKSFLYS_HOSTS.has(host) || host.endsWith('.linksflys.com');
  } catch {
    return false;
  }
}

function linksflysTrace(trace, url) {
  if (!url) return;
  if (trace.length && trace[trace.length - 1].url === url) return;
  trace.push({ hop: trace.length + 1, url });
}

function linksflysJump(html, current) {
  // Google's /url interstitial has a `location.replace("about:blank")` that
  // only fires for `/.*?gsc=1`; the real destination is the `redirectUrl=`
  // passed to google.navigateTo. Prefer that, then the ordinary location
  // assignments and a meta refresh.
  const cands = [];
  for (const re of [
    /redirectUrl\s*=\s*["']([^"']+)["']/gi,
    /(?:window|document|top)\.location(?:\.href)?\s*=\s*["']([^"']+)["']/gi,
    /location\.(?:assign|replace)\(\s*["']([^"']+)["']/gi,
  ]) {
    for (const m of html.matchAll(re)) cands.push(m[1].replace(/\\\//g, '/').trim());
  }
  const meta = html.match(
    /<meta[^>]*http-equiv=["']refresh["'][^>]*content=["'][^"';]*;\s*url=([^"'>\s]+)/i,
  );
  if (meta) cands.push(meta[1].replace(/\\\//g, '/'));
  for (const c of cands) {
    if (!c) continue;
    const low = c.toLowerCase();
    if (low.startsWith('about:') || low.startsWith('javascript:')) continue;
    let nxt;
    try {
      nxt = new URL(c, current).href;
    } catch {
      continue;
    }
    try {
      const host = new URL(nxt).hostname.toLowerCase();
      if (LINKSFLYS_HOSTS.has(host) && host !== 'blog.linksflys.com') continue;
    } catch {}
    return nxt;
  }
  return null;
}

function linksflysContinueTarget(html) {
  let m = html.match(
    /setCookiee\(\s*["']user_step["']\s*,\s*["'](\d+)["']\s*,\s*\d+\s*\)\s*;\s*window\.location\.href\s*=\s*["']([^"']+)["']/i,
  );
  if (!m) {
    m = html.match(
      /setCookiee\(\s*["']user_step["']\s*,\s*["'](\d+)["'][^;]*;[^;]*window\.location\.href\s*=\s*["']([^"']+)["']/i,
    );
  }
  if (!m) return null;
  return { step: m[1], target: m[2].replace(/\\\//g, '/') };
}

function linksflysStep(html) {
  let m = html.match(/You are currently on step\s*<[^>]*>\s*(\d+)\s*\/\s*(\d+)\s*</i);
  if (!m) m = html.match(/You are currently on step\s+(\d+)\s*\/\s*(\d+)/i);
  if (!m) return null;
  const dur = html.match(/var\s+countdownDuration\s*=\s*(\d+)/);
  return {
    cur: Number(m[1]),
    total: Number(m[2]),
    duration: dur ? Number(dur[1]) : 0,
    next: linksflysJump(html, ''),
  };
}

function linksflysAdForm(html) {
  const form = html.match(
    /<form[^>]*id=["']go-link["'][^>]*action=["']([^"']+)["'][^>]*>([\s\S]*?)<\/form>/i,
  );
  if (!form) return null;
  const fields = [];
  for (const tag of form[2].match(/<input[^>]*>/gi) || []) {
    const nm = tag.match(/name=["']([^"']+)["']/i);
    const val = tag.match(/value=["']([^"']*)["']/i);
    if (nm) fields.push([nm[1], val ? val[1] : '']);
  }
  if (!fields.length) return null;
  return { action: form[1], fields };
}

function linksflysCounter(html) {
  let m = html.match(/counter_value["']?\s*[:=]\s*["']?(\d+)/);
  if (m) return Number(m[1]);
  m = html.match(/<span[^>]*id=["']timer["'][^>]*>\s*(\d+)/i);
  return m ? Number(m[1]) : 5;
}

async function linksflysFetch(url, referer, opts) {
  let lastErr = null;
  for (let attempt = 0; attempt <= opts.retry5xx + 1; attempt++) {
    try {
      const headers = {
        'User-Agent': UA,
        Accept:
          'text/html,application/xhtml+xml,application/xml;q=0.9,' +
          'image/avif,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        ...(referer ? { Referer: referer } : {}),
        ...(jar.size ? { Cookie: cookieHeader() } : {}),
      };
      const res = await proxyFetch(url, { headers }, opts);
      saveSetCookie(res.headers);
      const loc = res.headers.get('location');
      if (loc) return { kind: 'redirect', status: res.status, url: new URL(loc, url).href };
      const html = await res.text();
      return { kind: 'html', status: res.status, html, url };
    } catch (e) {
      lastErr = e;
      await sleep(800 * (attempt + 1));
    }
  }
  throw lastErr || new Error('fetch failed: ' + url);
}

async function linksflysPost(url, data, referer, origin, opts) {
  const headers = {
    'User-Agent': UA,
    Accept: 'application/json, text/javascript, */*; q=0.01',
    'Accept-Language': 'en-US,en;q=0.9',
    'Content-Type': 'application/x-www-form-urlencoded',
    ...(referer ? { Referer: referer } : {}),
    ...(origin ? { Origin: origin } : {}),
    'X-Requested-With': 'XMLHttpRequest',
    ...(jar.size ? { Cookie: cookieHeader() } : {}),
  };
  const res = await proxyFetch(url, {
    method: 'POST',
    headers,
    body: new URLSearchParams(data).toString(),
  }, opts);
  saveSetCookie(res.headers);
  const loc = res.headers.get('location');
  if (loc) return { kind: 'redirect', status: res.status, url: new URL(loc, url).href };
  const html = await res.text();
  return { kind: 'html', status: res.status, html };
}

async function resolveLinksflys(start, opts) {
  const trace = [{ hop: 1, url: start }];
  const fail = (message) => ({ ok: false, url: null, steps: trace.length, trace, error: message });
  const result = (final, via = 'linksflys-web') => {
    if (/^https?:\/\/files\.catbox\.moe\//i.test(final)) {
      return fail('linksflys returned the catbox placeholder: ' + final);
    }
    const out = { ok: true, url: final, via, steps: trace.length, trace };
    try {
      const payload = new URL(final).searchParams.get('start');
      if (payload) out.start = payload;
    } catch {}
    return out;
  };

  jar.clear();
  try {
    let page = await linksflysFetch(start, '', opts);
    for (let i = 0; i < 4 && page.kind === 'redirect'; i++) {
      linksflysTrace(trace, page.url);
      page = await linksflysFetch(page.url, page.url, opts);
    }
    if (page.kind === 'redirect') linksflysTrace(trace, page.url);

    const startHost = new URL(start).hostname.toLowerCase();

    // Phase 1: partner landing -> google.com/url -> partner root -> click
    // its Continue script so user_step is seeded before the article loads.
    for (let i = 0; i < LINKSFLYS_MAX_STEPS; i++) {
      if (page.kind !== 'html') break;
      const html = page.html;
      if (isAntibot(html)) return fail('linksflys antibot page at ' + start);
      if (isCloudflareChallenge(html)) return fail('linksflys Cloudflare challenge at ' + start);
      if (linksflysStep(html) || linksflysAdForm(html)) break;
      const curUrl = page.url || start;
      // The partner root carries both the click script (setCookiee +
      // window.location.href to the same article) and that script's
      // redirect. Prefer the click: seed user_step *before* requesting the
      // article so the partner counts it.
      const cont = linksflysContinueTarget(html);
      if (cont) {
        let target;
        try { target = new URL(cont.target, curUrl).href; } catch { target = null; }
        if (target && /^https?:\/\//i.test(target)) {
          jar.set('user_step', cont.step);
          linksflysTrace(trace, target);
          page = await linksflysFetch(target, curUrl, opts);
          continue;
        }
      }
      const nxt = linksflysJump(html, curUrl);
      if (nxt) {
        linksflysTrace(trace, nxt);
        page = await linksflysFetch(nxt, curUrl, opts);
        continue;
      }
      // Partner root without a client redirect: follow its first article.
      let cur;
      try { cur = new URL(curUrl); } catch { break; }
      const base = `${cur.protocol}//${cur.host}`;
      let article = null;
      for (const m of html.matchAll(/href=["']([^"']+)["']/gi)) {
        const u = new URL(m[1], base + '/');
        if (u.hostname.toLowerCase() !== startHost) continue;
        const path = u.pathname.replace(/^\/+|\/+$/g, '');
        if (!path || path.includes('/')) continue;
        const low = path.toLowerCase();
        if (['wp-', 'admin', 'feed', 'comments', 'page', 'category', 'author',
             'contact', 'privacy', 'terms', 'disclaimer', 'random-post']
          .some((k) => low.startsWith(k))) continue;
        article = u.href;
        break;
      }
      if (!article) break;
      // The root page's click JS is only injected on some sessions; seed
      // user_step=1 and request the article so the partner counts it.
      jar.set('user_step', '1');
      linksflysTrace(trace, article);
      page = await linksflysFetch(article, curUrl, opts);
    }

    // Phase 2: walk the counted steps until linksflys' ad page comes back.
    let stepsDone = 0;
    let ad = null;
    let fresh = false;
    const seenInPhase = new Set();
    while (stepsDone < LINKSFLYS_MAX_STEPS) {
      if (page.kind !== 'html') return fail('linksflys redirect loop at ' + page.url);
      const html = page.html;
      ad = linksflysAdForm(html);
      if (ad) break;
      const step = linksflysStep(html);
      if (!step) {
        // The partner may bounce back to linksflys' landing URL (302 to the
        // partner with a fresh session) instead of the ad page; follow it
        // once, then redo the partner pass.
        const here = page.url || '';
        const landing = /blog\.linksflys\.com\//i.test(here) && !fresh;
        if (landing) {
          fresh = true;
          jar.clear();
          page = await linksflysFetch(start, '', opts);
          for (let r = 0; r < 6 && page.kind === 'redirect'; r++) {
            linksflysTrace(trace, page.url);
            page = await linksflysFetch(page.url, page.url, opts);
          }
          // redo the partner navigation inline
          let pass = 0;
          while (pass < LINKSFLYS_MAX_STEPS && page.kind === 'html') {
            const h = page.html;
            if (linksflysStep(h) || linksflysAdForm(h)) break;
            const cont = linksflysContinueTarget(h);
            if (cont) {
              let target;
              try { target = new URL(cont.target, page.url || start).href; } catch { break; }
              jar.set('user_step', cont.step);
              linksflysTrace(trace, target);
              page = await linksflysFetch(target, page.url || start, opts);
              pass++;
              continue;
            }
            const nxt = linksflysJump(h, page.url || start);
            if (nxt) {
              linksflysTrace(trace, nxt);
              page = await linksflysFetch(nxt, page.url || start, opts);
              pass++;
              continue;
            }
            break;
          }
          continue;
        }
        return fail('linksflys page had no unlock step' + (page.url ? ' at ' + page.url : ''));
      }
      if (!step.next) step.next = linksflysJump(html, page.url || start);
      debug('linksflys step', step.cur + '/' + step.total, 'wait', step.duration,
            's ->', step.next);
      if (opts.autoWait !== false && step.duration > 0) await sleep((step.duration + 0.4) * 1000);
      if (!step.next) return fail('linksflys step page had no redirect');
      if (isLinksflys(step.next)) jar.delete('user_step');
      else jar.set('user_step', String(step.cur));
      linksflysTrace(trace, step.next);
      page = await linksflysFetch(step.next, page.url || start, opts);
      // linksflys' landing path can 302 again; follow redirects and the
      // partner's own JS/Continue hops until the ad page appears.
      let hop = 0;
      while (hop < 12 && page.kind === 'redirect') {
        linksflysTrace(trace, page.url);
        page = await linksflysFetch(page.url, start, opts);
        hop++;
      }
      if (page.kind === 'html' && !linksflysAdForm(page.html) && !linksflysStep(page.html)) {
        const h2 = page.html;
        const c2 = linksflysContinueTarget(h2);
        if (c2) {
          let target;
          try { target = new URL(c2.target, page.url || start).href; } catch { target = null; }
          if (target) {
            jar.set('user_step', c2.step);
            linksflysTrace(trace, target);
            page = await linksflysFetch(target, page.url || start, opts);
            hop++;
          }
        } else {
          const n2 = linksflysJump(h2, page.url || start);
          if (n2) {
            linksflysTrace(trace, n2);
            page = await linksflysFetch(n2, page.url || start, opts);
            hop++;
          }
        }
      }
      stepsDone++;
    }

    if (!ad || page.kind !== 'html') {
      return fail('linksflys final page had no go form' +
        (page.url ? ' at ' + page.url : ''));
    }
    const html = page.html;
    const ref = page.url || start;
    let counter = linksflysCounter(html);
    debug('linksflys ad countdown:', counter, 's');
    if (opts.autoWait !== false && counter > 0) await sleep((counter + 0.6) * 1000);

    let actionUrl = new URL(ad.action, ref).href;
    let data = Object.fromEntries(ad.fields);
    let final = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const posted = await linksflysPost(actionUrl, data, ref, new URL(ref).origin, opts);
      const body = posted.html || '';
      try {
        const payload = JSON.parse(body);
        final = payload && payload.url ? payload.url : null;
        if (!final) debug('linksflys go link:', payload && payload.message);
      } catch {
        const m = body.match(/https?:\/\/[^\s"'<>]+/);
        final = m ? m[0].replace(/\\\//g, '/') : null;
      }
      if (final) break;
      if (attempt < 2) {
        page = await linksflysFetch(start, ref, opts);
        if (page.kind !== 'html') return fail('linksflys ad page did not reload');
        ad = linksflysAdForm(page.html);
        if (!ad) return fail('linksflys ad page reloaded without a go form');
        actionUrl = new URL(ad.action, page.url || start).href;
        data = Object.fromEntries(ad.fields);
        counter = linksflysCounter(page.html);
        debug('linksflys ad reloaded, countdown:', counter, 's');
        if (opts.autoWait !== false && counter > 0) await sleep((counter + 0.6) * 1000);
      }
    }
    if (!final) return fail('linksflys go link returned no destination');
    linksflysTrace(trace, final);
    return result(final);
  } catch (e) {
    return fail(`linksflys request failed: ${e.message}`);
  }
}

async function resolveVplinkImpl(inputUrl, options = {}) {
  const opts = { ...DEFAULTS, ...options };
  const start = inputUrl.startsWith('http') ? inputUrl : `https://${inputUrl}`;

  const alpha = await resolveAlphaLinks(start, opts);
  if (alpha) return alpha;

  const bypasser = await resolveBypasser(start, opts);
  if (bypasser) {
    if (bypasser.failed) {
      return {
        ok: false,
        url: null,
        steps: (bypasser.trace || []).length,
        trace: bypasser.trace || [],
        error: bypasser.error,
      };
    }
    return {
      ok: true,
      url: bypasser.url,
      via: bypasser.via,
      steps: bypasser.steps,
      trace: bypasser.trace,
    };
  }

  const gateSite = await resolveGateSite(start, opts);
  if (gateSite) {
    if (gateSite.failed) {
      return {
        ok: false,
        url: null,
        steps: (gateSite.trace || []).length,
        trace: gateSite.trace || [],
        error: gateSite.error,
      };
    }
    return {
      ok: true,
      url: gateSite.url,
      via: gateSite.via,
      steps: gateSite.steps,
      trace: gateSite.trace,
    };
  }

  const onrender = await tryOnrender(start, opts);
  if (onrender) {
    if (onrender.expired) {
      return {
        ok: false,
        url: null,
        steps: 0,
        trace: onrender.trace,
        error: onrender.error,
      };
    }
    return {
      ok: true,
      url: onrender.url,
      via: onrender.via,
      steps: onrender.steps,
      trace: onrender.trace,
    };
  }

  if (isLeourl(start)) {
    return resolveLeourl(start, opts);
  }

  if (isLinksflys(start)) {
    return resolveLinksflys(start, opts);
  }

  if (isLinkforgeUrl(start)) {
    return resolveLinkforge(start, opts);
  }

  try {
    const earlyHost = new URL(start).hostname.toLowerCase();
    if (isSafelinkAliasHost(earlyHost) && resolveProxy(opts)) {
      const direct = tryVplinkDirect(start, opts);
      if (direct) return direct;
      jar.clear();
    }
  } catch {}

  if (opts.fast !== false) {
    let fast = null;
    const variants = linkforgeProxyVariants(opts);
    for (let vi = 0; vi < variants.length; vi += 1) {
      if (vi) jar.clear();
      fast = await tryFast(start, variants[vi]);
      if (fast) break;
      debug('fast path missed on proxy variant', vi + 1);
    }
    if (fast) {
      return { ok: true, url: fast.url, via: fast.via, steps: fast.steps, trace: fast.trace };
    }
    debug('fast path missed; falling back to full chain');
    jar.clear();
  }

  try {
    const directHost = new URL(start).hostname.toLowerCase();
    if (directHost === 'vplink.in' || directHost.endsWith('.vplink.in')) {
      const direct = tryVplinkDirect(start, opts);
      if (direct) return direct;
      jar.clear();
    }
  } catch {}

  const alias = aliasOf(start);
  const trace = [];
  const seen = new Map();
  let cur = start;
  let referer = '';
  let blogs = 0;

  for (let hop = 1; hop <= opts.maxHops; hop++) {
    debug(`hop ${hop}: ${cur}`);
    trace.push({ hop, url: cur });
    const count = (seen.get(cur) || 0) + 1;
    seen.set(cur, count);

    if (count >= 4) {
      const found = await probeVplink(start, cur, opts);
      if (found) return { ok: true, url: found.url, via: found.via, steps: hop, trace };
      return { ok: false, url: null, steps: hop, trace, error: 'loop detected at ' + cur };
    }

    let page;
    try {
      page = await fetchPage(cur, referer, opts);
    } catch (e) {
      return { ok: false, url: null, steps: hop, trace, error: e.message };
    }

    if (page.kind === 'redirect') {
      referer = cur;
      cur = page.url;
      continue;
    }

    const html = page.html;

    // 0. destination on any page (vplink open page, nested base64, etc.)
    const found = extractFinal(html);
    if (found) return { ok: true, url: found.url, via: found.via, steps: hop, trace };

    // 1. antibot page
    if (isAntibot(html)) {
      const solved = solveAntibot(html, cur);
      if (!solved) {
        return { ok: false, url: null, steps: hop, trace, error: 'antibot unsolved: ' + cur };
      }
      referer = cur;
      cur = solved;
      continue;
    }

    if (isCloudflareChallenge(html)) {
      return {
        ok: false,
        url: null,
        steps: hop,
        trace,
        error: 'Cloudflare challenge at ' + cur + ' (use a browser once to get cf_clearance)',
      };
    }

    const tp = tpSnp2Of(html);
    const lm = learnMoreOf(html);
    const b7 = btn7Of(html);

    // 2. blog gate: wait the countdown, probe vplink, emulate Continue, then
    //    follow learn_more.php (never follow its href without deleting the
    //    click cookie, or the server branches into the endless gate2 loop).
    if (tp || lm || b7) {
      blogs++;
      const isStep2 = !tp && !lm && !!b7;
      const waitS = opts.autoWait
        ? computeWait(html, isStep2 ? opts.step2WaitS : opts.blog1WaitS, (n) => jar.has(n))
        : 0;
      if (waitS > 0) {
        debug(`waiting ~${waitS}s for gate timer`);
        await sleep(waitS * 1000);
      }

      const probed = await probeVplink(start, cur, opts);
      if (probed) {
        return { ok: true, url: probed.url, via: probed.via, steps: hop, trace };
      }

      emulateContinueClick(html);

      let lmUrl = lm;
      if (!lmUrl && b7 && !/^javascript:/i.test(b7)) {
        lmUrl = b7;
      }
      if (!lmUrl) {
        const u = new URL(cur);
        const seg = u.pathname.split('/').filter(Boolean)[0] || '';
        lmUrl = `${u.origin}/${seg ? seg + '/' : ''}learn_more.php`;
      }
      referer = cur;
      cur = new URL(lmUrl, cur).href;
      continue;
    }

    // 3. ordinary JS redirect / landing page
    const jl = jsRedirectOf(html);
    if (jl) {
      referer = cur;
      cur = new URL(jl, cur).href;
      continue;
    }

    // 4. still-locked vplink page: follow its only anchor
    if (isOpeningPage(html)) {
      const a = html.match(/<a\s+[^>]*href=["']([^"']+)["']/i)?.[1];
      if (a) {
        referer = cur;
        cur = new URL(a, cur).href;
        continue;
      }
    }

    // 5. /links/go form (Turnstile-protected)
    const viaGo = await tryGoForm(cur, html, referer, opts);
    if (viaGo) return { ok: true, url: viaGo, via: 'links/go', steps: hop, trace };

    const expired = expiredSharePage(html);
    if (expired) {
      return {
        ok: false,
        url: null,
        steps: hop,
        trace,
        error: `share link expired at ${cur}: ${expired}`,
      };
    }

    return {
      ok: false,
      url: null,
      steps: hop,
      trace,
      error: 'dead end at ' + cur + ' (len ' + html.length + ')',
    };
  }

  return {
    ok: false,
    url: null,
    steps: opts.maxHops,
    trace,
    error: 'max hops reached',
  };
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const GET_ID_RE = /^get-\d+$/;
const START_URL_RE = /^(https?:\/\/(?:t|telegram)\.me\/[^?\s]+)\?start=(pt8ojq_[A-Za-z0-9_-]+)$/i;

function decodeGetId(payload) {
  const core = payload.endsWith('_') ? payload.slice(0, -1) : payload;
  if (!core) return null;
  // A base64 length of 4n+1 is impossible; Node silently drops the trailing
  // character instead of failing, which would hide the corruption.
  if (core.length % 4 === 1) return null;
  try {
    const norm = core.replace(/-/g, '+').replace(/_/g, '/');
    const dec = Buffer.from(norm, 'base64').toString('utf8');
    return GET_ID_RE.test(dec) ? dec : null;
  } catch {
    return null;
  }
}

// Clean codes carry `?start=pt8ojq_<base64(get-<digits>)>_`. A corrupted
// second-step token can arrive with a doubled campaign prefix and one extra
// base64 character (`pt8ojq_pt8ojq_...a_`), which decodes to `get-...k`
// instead of `get-...`. The bot then recycles the shortlink instead of
// sending the file.
//
// Only rewrite when the payload fails the `get-<digits>` check and dropping
// its last character makes it pass. Valid tokens (including a legitimately
// doubled prefix) are returned byte-for-byte unchanged.
function normalizeFinal(url) {
  const m = START_URL_RE.exec(url);
  if (!m) return url;
  const base = m[1];
  const start = m[2];
  const payload = start.startsWith('pt8ojq_pt8ojq_')
    ? start.slice('pt8ojq_pt8ojq_'.length)
    : start.slice('pt8ojq_'.length);
  if (decodeGetId(payload)) return url;
  const core = payload.endsWith('_') ? payload.slice(0, -1) : payload;
  if (core && decodeGetId(core.slice(0, -1))) {
    const repaired = 'pt8ojq_' + core.slice(0, -1) + '_';
    return `${base}?start=${repaired}`;
  }
  return url;
}

export async function resolveVplink(inputUrl, options = {}) {
  const result = await resolveVplinkImpl(inputUrl, options);
  if (result && result.ok && result.url) {
    // A vplink `firstp` can point at an onrender /g/<id>, which is a 302 to the
    // bot deep link; follow it so the caller gets the real destination.
    const followed = await followOnrender(result.url, { ...DEFAULTS, ...options });
    if (followed && followed.url) {
      result.url = followed.url;
      result.via = followed.via;
    } else if (followed && followed.expired) {
      result.ok = false;
      result.url = null;
      result.error = followed.error;
      if (followed.trace) result.trace = followed.trace;
      return result;
    }
    const oldUrl = result.url || '';
    const completion = bypasserCompletion(oldUrl);
    if (completion) {
      const trace = result.trace || [];
      gateSiteAddTrace(trace, oldUrl);
      gateSiteAddTrace(trace, completion);
      result.url = completion;
      result.via = 'bypasser';
      result.trace = trace;
      result.steps = trace.length;
    }
    result.url = normalizeFinal(result.url);
    try {
      const start = new URL(result.url).searchParams.get('start');
      if (start && result.start === undefined) result.start = start;
    } catch {}
  }
  return result;
}

function parseArgs(argv) {
  const urls = [];
  const opts = { json: false, verbose: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--verbose' || a === '-v') opts.verbose = true;
    else if (a === '--debug') process.env.VP_DEBUG = '1';
    else if (a === '--max-hops') opts.maxHops = parseInt(argv[++i], 10);
    else if (a === '--timeout') opts.timeoutMs = parseInt(argv[++i], 10) * 1000;
    else if (a === '--browser-timeout') opts.browserTimeoutMs = parseFloat(argv[++i]) * 1000;
    else if (a === '--slow') opts.fast = false;
    else if (a === '--proxy') opts.proxy = argv[++i] ?? '';
    else if (a === '--resolvr-key') opts.resolvrKey = argv[++i];
    else if (a === '--no-resolvr') opts.resolvr = false;
    else if (a === '--no-local-solver') opts.localSolver = false;
    else if (a === '--no-antiturnstile') opts.antiturnstile = false;
    else if (a === '--version') opts.version = true;
    else if (a === '--help' || a === '-h') opts.help = true;
    else if (!a.startsWith('-')) urls.push(a);
  }
  return { urls, opts };
}

async function main() {
  const { urls, opts } = parseArgs(process.argv.slice(2));
  if (opts.version) {
    console.log(VERSION);
    return;
  }
  if (opts.help || urls.length === 0) {
    console.log(`resolve-vplink ${VERSION}

Usage:
  node resolve-vplink.mjs <vplink-url> [<vplink-url> ...] [options]

Options:
  --json          print JSON
  --verbose, -v   print hop trace
  --debug         print internal debug lines
  --max-hops N    default ${DEFAULTS.maxHops}
  --timeout N     per-request timeout in seconds (default ${DEFAULTS.timeoutMs / 1000})
  --browser-timeout N
                  seconds to wait for LinkForge Turnstile (default ${DEFAULTS.browserTimeoutMs / 1000})
  --slow          disable the 2-request fast path
  --proxy URL     override the built-in edge proxy ('' goes direct)
  --resolvr-key K resolvr API key for the Turnstile fallback (default: RESOLVR_API_KEY or built-in)
  --no-resolvr    skip the paid resolvr API (the local solver and browser still work)
  --no-local-solver
                  skip the local warm-browser Turnstile solver
  --no-antiturnstile
                  skip the primary AntiTurnstile gateway solver

Proxy:
  The built-in edge proxy is used by default (VPLINK rejects datacenter IPs).
  Use --proxy to point at another proxy, or --proxy '' to go direct.

Example:
  node resolve-vplink.mjs https://vplink.in/HceiF --json`);
    process.exit(urls.length === 0 ? 1 : 0);
  }

  // Node reads NODE_USE_ENV_PROXY only at startup, so restart once with the
  // proxy installed. Library callers must set these variables before starting
  // Node instead (the CLI sentinel stops a second restart).
  if (!process.env.VP_PROXY_APPLIED) {
    const env = proxyEnv(resolveProxy({ ...DEFAULTS, ...opts }));
    const child = spawn(process.execPath, process.argv.slice(1), {
      stdio: 'inherit',
      env,
    });
    child.on('exit', (code, signal) => process.exit(signal ? 1 : code ?? 1));
    return;
  }

  const results = [];
  for (const url of urls) {
    jar.clear();
    const started = Date.now();
    let res = await resolveVplink(url, opts);
    if (
      res && !res.ok &&
      /VPN Detected/i.test(res.error || '') &&
      isLinksflys(url) &&
      opts.proxy && opts.proxy.includes('edge-3') &&
      !process.env.VP_LINKSFLYS_ALT
    ) {
      // The partner flags some bringyour edge exits; retry once through the
      // sibling edge-4 by re-execing with the alternate proxy.
      debug('linksflys: VPN Detected, retrying via edge-4');
      const altOpts = { ...opts, proxy: opts.proxy.replace('edge-3', 'edge-4') };
      const args = [...process.argv.slice(1)];
      const pi = args.indexOf('--proxy');
      if (pi !== -1 && pi + 1 < args.length) args[pi + 1] = altOpts.proxy;
      else args.push('--proxy', altOpts.proxy);
      const child = spawn(process.execPath, args, {
        stdio: ['ignore', 'pipe', 'inherit'],
        env: { ...process.env, VP_PROXY_APPLIED: '', VP_LINKSFLYS_ALT: '1' },
      });
      let out = '';
      child.stdout.on('data', (d) => { out += d; });
      const code = await new Promise((resolve) => child.on('exit', (c) => resolve(c ?? 1)));
      if (out) process.stdout.write(out);
      process.exit(code);
    }
    const duration = ((Date.now() - started) / 1000).toFixed(1) + 's';
    results.push({ input: url, ...res, duration });
  }

  if (opts.json) {
    console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
  } else {
    for (const r of results) {
      if (r.ok) {
        console.log(r.url);
        if (opts.verbose) console.log(`  via ${r.via}, ${r.steps} hops, ${r.duration}`);
      } else {
        console.error(`failed: ${r.input}: ${r.error || 'unknown error'}`);
        if (opts.verbose) {
          for (const t of r.trace || []) console.error(`  ${t.hop}: ${t.url}`);
        }
      }
    }
  }

  process.exit(results.every((r) => r.ok) ? 0 : 1);
}

if (process.argv[1] && /resolve-vplink\.mjs$/.test(process.argv[1])) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
