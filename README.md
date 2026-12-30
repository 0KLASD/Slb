# vplink.in resolver

Resolves a VPLINK "safelink" such as `https://vplink.in/HceiF` to its real
destination — in the observed case a Telegram bot deep link.

## Fast path (default)

Two HTTP requests, typically 2–5 seconds:

1. `GET https://vplink.in/<code>` — establishes the session (`AppSession` /
   `ref<code>` cookies); its JS redirect also discloses the partner gate URL,
   e.g. `pipefitter.in/studyinsurances/studyeducations/?...`.
2. `GET https://vplink.in/<code>` again with `Referer: <gate URL>` — VPLINK
   immediately serves its "link almost ready" page, which embeds:

   ```js
   var firstp = {
       url: "https://luresult.in/universitiestudy/?eduuniversty=<base64>"
   };
   ```

   `<base64>` decodes to the real destination:

   ```
   https://telegram.me/Sukuna_12_bot?start=BQADAQADwhcAAlK6uERC4xnzlTuF2RYE
   ```

The article, its 30s+ countdown, `learn_more.php`, and the Cloudflare/Turnstile
protected `/links/go` endpoint are all unnecessary when VPLINK serves the open
page right away. If the alias is still inside VPLINK's newer session cooldown
(direct links such as `https://vplink.in/2ce1U3` return the "Please Wait..
Opening Link" page for roughly two minutes), the fast path misses and both
resolvers fall through to the shared gate helper below. If the default edge
exit shows `VPN Detected`, the fast path retries the sibling bringyour edges
with a fresh jar before falling back.

Boundary conditions (tested):

- Fresh session without the first vplink hit → still the "Please Wait" page.
- Second hit without the gate `Referer` → still the "Please Wait" page.
- So both the initial hit and the gate URL as `Referer` are required.

### onrender.com links

`https://<app>.onrender.com/s/<id>` 302s to an ad safelink (e.g.
`arolinks.com`) and sets a per-link cookie (`g<id[:8]>`, HttpOnly, 30 min).
The ad page embeds the onrender app's own `/g/<id>` URL, which answers with a
direct 302:

```
GET https://proliliy123.onrender.com/s/d396bf689f7280c6
→ 302 https://arolinks.com/...        (sets gd396bf68=...)
GET https://proliliy123.onrender.com/g/d396bf689f7280c6
→ 302 https://t.me/Waguri_Sensai_Bot?start=vtd396bf689f7280c6
```

Both resolvers visit `/s/<id>` first, then `/g/<id>` with the cookie that
`/s/` set, so they send the same state a browser would and finish in two
requests (~2–3s) without touching the ad chain. A vplink `firstp` that points
at `/g/<id>` is followed the same way, so the code resolves to the bot deep
link rather than the intermediate onrender URL.

A dead id returns a small script-free "Link expired" page from both endpoints,
so the resolver reports `share link expired at <url>: <page message>` instead
of a generic `dead end`, and does not hand out a bot link that cannot work.

The bot on the other end is explicitly anti-bypass: a `vt<id>` token opened
outside a real browser session that completed the shortener gets a
"bypass detected, solve it again" reply instead of the file. There is no file
URL to extract — the bot delivers the file inside Telegram after the check.
For these links the only working path is to open the `/s/<id>` URL in a normal
browser and complete the shortener yourself; resolving it and opening the
extracted `t.me` link is exactly what the bot flags.

### gate-site-*.vercel.app links

`https://gate-site-xi.vercel.app/access/<token>` is a two-stage verification
page backed by an onrender API (default
`https://proliliy123.onrender.com`; the page's `BOTS` map / `?b=pt` can select
an alternate bot host):

```
GET  /access/<token>                         Secure Access page
GET  <api>/gate/hop/<token>                  {"ok":true,"short":"https://arolinks.com/<code>"}
GET  https://arolinks.com/<code>             Opening Link gate + firstp payload
GET  https://arolinks.com/<code> (Referer gate)  firstp decodes to /verify/<token>
GET  https://gate-site-xi.vercel.app/verify/<token>
GET  <api>/gate/start/<token>                {"ok":true,"nonce":"...","wait":3}
POST <api>/gate/done/<token>  (text/plain)   {"nonce":"..."}
                                             → {"ok":true,"url":"https://t.me/..."}
```

Both resolvers read the gate page to discover the API host, call `/gate/hop`,
resolve the returned safelink alias through the shared `firstp` decoder (using
the same edge-rotation fallback as LinkForge), then start the verify countdown,
wait the server-provided `wait` time plus a 2s countdown margin (retrying up to
twice with a fresh nonce and wider margins if the API answers "Too fast") and
POST the nonce to `/gate/done`. The
alias can be an `arolinks.com` or `vplink.in` page; the VPLINK walker rotates
sibling edges and skips exits showing `VPN Detected` or stalling on the opening
page. A `/verify/<token>` URL works directly too. API rejections (for example an expired
token), missing nonces, and intermediate/Catbox/ad destinations are reported as
failures with the hop trace; `via` is `gate-site` and the final Telegram
`start` payload is included in JSON output.

### bypasser.culturedalliance.workers.dev links

`https://bypasser.culturedalliance.workers.dev/g/<code>` is a GateLink math
entry gate backed by a `vplink.in` safelink:

```
GET  /g/<code>                          math question + signed ct token
POST /g/<code>/verify  (ct, answer)     302 -> https://vplink.in/<alias>
GET  https://vplink.in/<alias>          normal VPLINK open page -> firstp
                                             -> https://.../c/<signed payload>
                                             payload.d = Telegram deep link
```

The hidden `ct` payload contains the expected answer and a JS proof-of-work
(`pow`); the page script computes `js_proof` as the FNV-1a 32-bit hex hash of
`pow`, and the form also requires a short dwell before submission. Both
resolvers solve the answer/proof, wait out the gate timing, submit the form,
and run the resulting vplink alias through the normal fast/chain resolver.

The destination is a single-use GateLink completion URL `/c/<token>`. Once the
shortener gate has matured (~118s), GET `/c/<token>` returns the Step 2 page
with a signed `ut` token and a 5s countdown, then POST
`/c/<token>/unlock` with `{"ut": ...}` returns `{"destination": "..."}` — the
per-code Telegram deep link. Older signed `/c/<base64>.<sig>` completion
payloads are still decoded locally into their `d` Telegram URL. Requests keep
the same bypasser connection/IP alive during the wait; the intermediate
completion page is never returned as success. Direct `/c/<payload>` inputs are
also handled.

### alpha-links.in links

`https://alpha-links.in/<code>` is a multi-stage Alpha Links / ARM journey:

```
GET  /<code>                                307 odiadance.com/aialpha.php?zzop=<code>
Cloudflare Turnstile interstitial           solved by local solver /clearance
  → JS redirect (google.com/url)            article page
GET  article?arm_newtab=1&arm_nt=<token>    starts 15s server-side timer
POST article  (arm_step_... hidden token)   next article page
... 3 journey stops ...                     final page redirects to
GET  https://ai3.alpha-links.in/<code>      (with Referer + journey cookies)
POST /links/go  (multipart, X-CSRF-Token)   → {"status":"success","url":"https://t.me/..."}
```

The Cloudflare interstitial uses an interactive Turnstile whose clearance cookie
is bound to the browser IP and User-Agent. The local solver daemon therefore
exposes `/clearance`: it clears the challenge in its stealth browser and returns
`cf_clearance` plus the exact User-Agent. Both resolvers then walk the odiadance
ARM journey over direct HTTP using that cookie, waiting on each step's signed
`not_before` timestamp and posting the hidden `arm_step_*` token. The final
Alpha Links page requires a fresh session with the `ab=2` cookie, the journey
cookies, and the previous article as `Referer`; the `/links/go` form is posted
as `multipart/form-data` after its 5-second timer. If the site answers with
`google_required` on one proxy exit, the resolver retries the final page with a
fresh AI3 session through the sibling bringyour edges/direct fallback.
Intermediate/placeholder/ad destinations are rejected; a rejected visit is
reported as a failure with the hop trace. `via` is `alpha-links` and the
Telegram `start` payload is included in JSON output.

### leourl.com links

`https://leourl.com/<code>` shows desktop browsers a "phones only" page, but
the iPhone flow is now walked by both resolvers:

```
GET  /<code>                     landing form (_token + ref)
GET  /cl/<code>                  landing fingerprint script (hash + device JSON)
POST /<code>                     302 /s/<sid>
GET  /s/<sid>                    302 hidden partner blog (e.g. hiddenchronicles.com)
GET  /c/<sid>                    per-step obfuscated iPhone fingerprint script
POST /s/<sid>                    wait step (first step also solves Turnstile)
... five steps ...
POST /s/<sid>                    302 /<code>/ready?u=...&s=...
GET  /<code>/ready?u=...&s=...   200 page whose #get-link href is the destination
```

Every request uses a current iPhone Safari UA (iOS 18.6; leourl rejects the
older iOS 18.0 Safari UA on the landing POST). Both the landing `/cl/<code>`
and the step `/c/<sid>` scripts change on every load and hash the source of a
native function, a deliberate null-dereference error message,
`CSS.supports('-webkit-touch-callout','none')`, a two-child flexbox layout, the
script's own line number, iPhone flags (`maxTouchPoints`, `userAgentData`,
`webdriver`) and a JSON device profile. Newer landing scripts add
`mediaDevices.enumerateDevices()` counts, the `speechSynthesis` voice count and
a WebGL extension-list hash, making the device JSON 12 strings. leourl now
validates the shape of those extra fields too: the media-device counts may not
be all zero and the WebGL extension hash must look like `<count>.<hex>` (the
old `0.0.0` / `n` placeholders are rejected with the VPN page). The resolvers
use non-zero `2.1.1` device counts and a decimal WebGL hash in the extended
profile. The scripts can be obfuscated with pipes, commas or semicolons between
fields. Each script appends two hidden inputs to the form: the hash and the
device JSON it was computed over. The resolvers decode the per-load string
table and recompute both fields locally, so no WebKit process is needed. The
first step's Turnstile
is solved by the same local warm-browser solver (or the resolvr API fallback)
used for LinkForge.

`leourl` compares the submitted device timezone with the proxy exit IP and
rejects mismatches with its landing verification page (`We couldn't verify your
visit` / `Turn off VPN. Try again`, previously `Turn off your VPN or proxy`).
The default device profile uses `Asia/Manila` (the built-in edge proxy exits
rotate between the Philippines and Singapore, both UTC+8); if a VPN/proxy block
is seen, the resolver tries `Asia/Singapore`, `America/Los_Angeles`,
`America/New_York` and `UTC` profiles in turn.

The page's countdowns are real and enforced server-side — posting early is
bounced with `?e=wait` — and the final step 5 ("Get link") also requires the
short video dwell time on top of the visible 11-second countdown. Posting step
5 early returns the generic `We couldn't verify your visit` page, so the
resolvers wait 27 seconds after reaching step 5, refresh the step page (which
now shows remaining `w=0`) and then submit it with a fresh fingerprint. A
successful unlock therefore takes roughly 70–120 seconds. For the earlier steps
the resolver waits only the remaining time measured from the signed `ps`
timestamp, not a fresh countdown from page arrival. Direct datacenter IPs get
`Bot detected`; the built-in edge proxy is required. If a proxy exit is flagged
mid-flow the resolver switches to the sibling `edge-1`, `edge-7` and `edge-4`
proxies (a flagged edge often fails at the final step with `Bot detected`).
`via` is `leourl-web`; the final page can be a Telegram bot deep link, and its
`start` payload is included in JSON output.

### linksflys.com links

`https://blog.linksflys.com/<code>` (Linksflys, an AdLinkFly campaign) 302s to
a rotating WordPress partner with `?sid=<original>&plan=N`, which sets
`AppSession`, `ref<code>`, `alias`, `plan` and a `PHPSESSID` cookie:

```
GET  /<code>                     302 https://<partner>/?sid=...&plan=10
GET  /?sid=...                   200 HTML: JS redirect to google.com/url
GET  google.com/url?...          200 HTML: redirectUrl='https://<partner>/'
GET  https://<partner>/          partner root; Continue click JS sets
                                 user_step=1 and opens a plain article
GET  <plain article> + user_step=1
                                 200 step 2/3 countdown + Continue click
GET  <article B>   + user_step=2 200 step 3/3 countdown + Continue click
GET  https://blog.linksflys.com/<code>  (user_step cleared)
                                 200 AdLinkFly ad page, 5s countdown
POST /links/go   (#go-link CSRF + ad_form_data)
                                 200 {"status":"success","url":"https://t.me/..."}
```

The partner rotates the article and the linksflys page timer is short, so
both resolvers mirror the browser's cookie jar and client-side hops, wait
each countdown, and POST the ad form (reloading it if its token went stale).
`via` is `linksflys-web`; the destination is returned byte-for-byte (the
catbox placeholder is rejected) and its Telegram `start` payload is included
in JSON output.

### LinkForge links

`https://url.shortners.workers.dev/<code>` (LinkForge) hides the target behind
a Cloudflare Turnstile. The resolution chain is:

```
url.shortners.workers.dev/<code>     Turnstile "Verify you are human"
  └─ freeshare.thankyoucloudflare.workers.dev/?token=...
       ├─ remso.xyz/<code>  (or safe.php on a rotating host)
       │    └─ "Get Link" / safelink step pages
       │         └─ https://telegram.me/<bot>?start=<payload>
       ├─ vplink.in/<code>  (newer rotation partner)
       │    └─ freeshare /finish?t=T1  → "Almost there" Continue
       │         └─ vplink.in/<alias2>
       │              └─ freeshare /finish?t=T2
       │                   └─ https://telegram.me/<bot>?start=<per-code payload>
       └─ arolinks.com/<code>  (VPLINK-style safelink alias)
            │  Opening Link gate → reload alias with gate as Referer
            │  → open page firstp base64 payload
            └─ freeshare /finish?t=T1 → recover=1 Continue
                 └─ arolinks.com/<alias2> (firstp again)
                      └─ freeshare /finish?t=T2
                           └─ https://telegram.me/<bot>?start=<per-code payload>
```

Newer freeshare tokens redirect to `vplink.in/<code>` or an `arolinks.com/<code>`
safelink alias instead of `remso.xyz`. For the arolinks/firstp-only shortcut,
the first hit is an "Opening Link" JS gate; reloading the alias with that gate
as `Referer` returns the open page whose `firstp` base64 payload wraps the next
freeshare `/finish` URL. The resolver reads that payload (skipping the
`luresult.in` ad article), follows the `recover=1` Continue hand-off through the
second alias, and accepts only a per-code Telegram deep link from the final
`/finish` redirect. Catbox placeholder redirects, ad-group invites, and
intermediate safelink URLs are rejected rather than returned as success; if the
final `/finish` rejects the token (for example the worker currently returns a
403 `Something went wrong` page), the resolver reports that failure with the
chain trace.

Some freeshare links (including `url.shortners.workers.dev/eRvlf2`) require the
full VPLINK `/links/go` gate, not the `firstp` shortcut: the shortcut only
returns `/finish`'s "Almost there" recovery page because the alias gate token
was never activated. Both resolvers call the shared `vplink_gate.py` helper for
this flow. It pins every request to one bringyour exit IP and:

1. opens the `vplink.in/<alias>` session (walking the freeshare root rotation
   first for LinkForge tokens), primes the gate cookies (`refrer` scoped to
   `/links/go` and `gt`) with the partner's derived `learn_more.php` Referer,
   waits out the alias-session cooldown (~118s measured from the first alias
   request) while keeping the pinned edge connection alive, then requests the
   alias with that gate `Referer` to get the open page. Direct
   `vplink.in/<code>` links use this same gate session after the fast path
   misses, and `arolinks.com/<code>` aliases (for example from new bypasser
   chains) use the exact same pinned cooldown + `/links/go` gate on their own
   domain;
2. solves the page's Turnstile action/cData with the **AntiTurnstile gateway
   first** (these widget parameters stay stable for the alias session), then
   reloads the open page for a fresh signed `arolinks_sec_token` and waits out
   the page/server freshness delay (~16s) before submitting. If the gateway is
   disabled (`--no-antiturnstile`) or fails, the existing local-browser and
   Resolvr fallbacks remain available; Resolvr is capped at 2 attempts and is
   skipped with `--no-resolvr`. Before posting, the gate solves Cloudflare's
   `/links/go` managed challenge locally with
   `proofofbots/cloudflare-challenge-solver` (no browser), re-pins the session
   to the solver's exit address and installs the matching `cf_clearance` and
   Chrome User-Agent/header set. This clearance step is skipped with
   `--no-local-solver`;
3. submits the form to `/links/go` with `Content-Type:
   application/x-www-form-urlencoded; charset=UTF-8`, `_csrfToken`,
   `ad_form_data`, `arolinks_sec_token`, and the fresh
   `cf-turnstile-response` token, sending the same `ab=2` and `PHPREFS=full`
   cookies the page JS sets before submitting;
4. follows the returned `redirect.php?tok=...` (using the trailing-slash
   `/redirect.php/` route to avoid Cloudflare's literal-path WAF challenge) to
   the freeshare `/finish?t=...` hand-off, waits briefly for the finish token
   to mature, and requests `/finish` with the same pinned exit and freeshare
   cookies. If `/finish` returns the "Almost there" recovery page, the helper
   follows its `recover=1` link; a recovered `vplink.in/<alias>` goes back
   through the same gate with its own cooldown. A final 302 to
   `t.me` / `telegram.me` / `telegram.dog` `<bot>?start=<payload>` hand-off is
   the only success result.

Long cooldown/solver waits print labeled progress lines to stderr (for both
CLIs and libraries), while `--json` keeps stdout as clean JSON. The Node helper
allows up to 10 minutes for a multi-alias gate chain. The no-browser clearance
step uses the `cloudflare-challenge-solver` Python package (v1.2+ recommended;
run `python3 -m cloudflare_challenge_solver update` if its cached binary is
older); if it is unavailable, the gate continues with the browser/Resolvr
fallback path.

The pinned helper is invoked by both Python (`import vplink_gate`) and Node
(`tryVplinkGate` spawns `python3 vplink_gate.py`), so CLI and library results
and traces match. If the token belongs to the legacy arolinks/remso flow (the
root settles on a non-`vplink.in` destination), the helper returns "not handled"
and the existing resolver chain runs unchanged. If the gate itself fails after
being reached, the resolver reports the failure and gate trace instead of
falling back to the shortcut. Provider exits that return the freeshare root 403
`This link isn't working` page are skipped while sibling edges/rounds are
probed; `--proxy ''` and `--no-local-solver` keep the legacy direct flow.

Bringyour exit IPs rotate per edge and host: one edge can be blocked at the
freeshare root with a 403 `This link isn't working` page while another works,
and arolinks can flag a different exit with `VPN Detected`. Both resolvers
therefore rotate the sibling bringyour edges (`edge-4`, `edge-7`, `edge-1`)
and, if all edges are blocked, fall back to a direct connection per request;
the same shared cookie session carries across hosts and proxies. `--proxy ''`
still goes direct without trying the built-in edges or siblings. The Node
client honors the per-request proxy directly instead of relying on Node's
startup-only environment proxy.

Turnstile is solved by the **AntiTurnstile gateway** first (primary,
`ANTITURNSTILE=off` or `--no-antiturnstile` disables it), then the **local
warm-browser solver**, then the paid **resolvr API**, then a full browser
session. The local solver (`turnstile_solver.py`) keeps one stealth Chromium
warm and solves the widget in ~2s for free; the gateway and local tokens are
POSTed with the widget's `data-cdata` value (required by LinkForge). The
resolver POSTs the token and walks the rest of the chain
over plain HTTP — follow the hand-off, solve the safelink widget the same way,
then read the step page's `REDIRECT_URL` or submit its `tpForm`. Direct codes
resolve in ~5–9s. Codes that land in the freeshare/vplink family walk their
`/finish` tokens over plain HTTP (reading the mobile VPLINK `firstp` payload),
so they finish in roughly 10–25s without the browser; legacy remso/safelink
hosts still fall back to the browser starting at the freeshare URL (skipping a
second LinkForge solve). A host that serves an ad-only or stalled variant is
detected and retried with a fresh host. A blocked edge or expired token is
reported as an ordinary failed result with `ok: false` and the full hop trace,
never as an intermediate `arolinks.com` / freeshare `/finish` URL.

The final answer is the bot deep link, including its per-code start payload:

```
https://telegram.me/<bot>?start=<payload>
```

JSON output also exposes the payload as `start`. Ad-group invites are never
returned as the final destination; when the chain ends at an invite (or the
final freeshare `/finish` rejects its token), resolution fails instead of
substituting a fixed campaign link.

If the local solver is unavailable, the resolver uses the **resolvr API**
(`cloudflare_turnstile`, ~1.5s on a residential IP, $0.001/solve). The built-in
key can be overridden with `RESOLVR_API_KEY` or `--resolvr-key`;
`--no-local-solver` skips the local solver and `--no-resolvr` skips the API
(`TURNSTILE_SOLVER=off` disables the local solver too).

If both fast paths are disabled or fail, the resolver falls back to a real
Chromium. Chrome sets `navigator.webdriver = true` whenever it is started with
`--remote-debugging-port`. Turnstile detects that and either leaves the widget
stuck on "Checking your Browser…" or fails the check with "Verification
failed" (`Error: 600010`). The resolver launches Chromium with
`--disable-blink-features=AutomationControlled`, which keeps
`navigator.webdriver` false even with the debug port open, so the challenge can
auto-pass and CDP can be attached immediately. In practice it passes in
~10–25s without interaction. If it does not, the resolver clicks the Turnstile
checkbox through a real X11 event (`xdotool`) after 20s and reloads/retries if
the widget errors. The LinkForge verify page and the safelink `safe.php` page
also accept a local-solver token injected over CDP, which usually skips the
click entirely. Once past verification, it drives **every** tab over CDP: the
ad page opens an article tab whose `tp98` button bounces `iskerts.com` →
`remso.xyz`, the remso timer submits `#go-link` itself, and the resulting
`freeshare/finish?t=...` redirect yields the per-code Telegram deep link. Some
codes also redirect straight to a `file.*.workers.dev/?start=...` hand-off URL
before Telegram; both routes are captured.

When a visit is served the rotating ad invite instead, the resolver reports
that it could not find a per-code destination and keeps the skipped invite in
`ad_url`. Safelink `t.me/+...` invites are always rejected: they point at a
"Big Billion Sale" group, not the promised content.

Local solver requirements on headless Linux: `pip install patchright`, a
Chromium binary (set `CHROME=/path/to/chrome`, or one from
`~/.cache/ms-playwright` is detected), and `Xvfb` (started automatically when
`DISPLAY` is unset). `xdotool` is optional and only used for the click fallback
if the widget does not auto-pass. The resolvr API path needs none of these.

The resolver starts the solver daemon on demand and reuses it across runs. If
the default `127.0.0.1:8787` port is occupied by another service, both
resolvers probe consecutive local ports until they find a healthy daemon or a
free port, so no manual environment setup is required. After 15 idle minutes
the daemon closes its browser and its listener, so the port is free and the
next run starts a fresh daemon; `/health` reports `ok:false` while it retires,
so a half-dead daemon is never treated as usable. Run it yourself for lower
first-call latency:

```bash
python3 turnstile_solver.py serve            # 127.0.0.1:8787, retires after 15 idle min
python3 turnstile_solver.py status           # health + solve count
python3 turnstile_solver.py solve --url https://url.shortners.workers.dev/<code> \
    --sitekey 0x4AAAAAAE_2pzs-c85pWRiu --action redirect   # print one token
```

`TURNSTILE_SOLVER=http://127.0.0.1:9000` points the resolvers at another
instance; `TURNSTILE_SOLVER=off` disables it. The daemon also exposes
`POST /clearance` (used by alpha-links) to clear an interactive Cloudflare
challenge and return the resulting cookies and browser User-Agent. The browser
is launched with
`--no-proxy-server` (an HTTP proxy breaks Turnstile's challenge frames); only
the plain HTTP requests use the proxy. The
`--disable-blink-features=AutomationControlled` launch flag is required:
without it `navigator.webdriver` is true and Turnstile refuses the challenge.
If the challenge still fails, the IP is likely flagged; retry later or use a
residential network. Tokens are single-use: the solver aborts the page's own
token POST so the resolver's POST is the one that consumes it.

## Browser chain (slow fallback)

```
vplink.in/<code>                     "Please Wait.. Opening Link"
  └─ JS redirect ──> partner blog    e.g. pipefitter.in/studyinsurances/studyeducations/?...
       └─ JS redirect ──> article    rotating WordPress article with countdown + "Continue"
            └─ learn_more.php        branches on the user_eiop cookie
                 └─ second gate/article
                      └─ vplink "open" page with firstp → base64 destination
```

If the fast path ever misses, the resolver falls back to this chain (waits the
page's own countdown, emulates the Continue click that deletes `user_eiop`).
`--slow` forces it. The fallback takes roughly 40–80 seconds; the fast path
does not.

`/links/go` is not used: the same destination is already present as base64 in
`firstp`, so no captcha is ever solved.

The `firstp` target is the site's real per-code destination, not a decoy. Some
codes point at an anti-bypass bot whose own greeting says "bypass detected";
that message comes from the bot, and the URL is still the correct answer for the
code.

Second-step links (the bot's own "download" button) normally carry
`start=pt8ojq_<base64(get-<digits>)>_`. A corrupted token can arrive with the
campaign prefix doubled and one extra base64 character
(`start=pt8ojq_pt8ojq_<id>a_`), which decodes to `get-<digits>k`; the bot then
recycles the shortlink instead of sending the file. The resolver only rewrites
that case: it collapses the doubled prefix and drops the one extra character
when, and only when, that turns the payload into a valid `get-<digits>` id.
Clean tokens are returned byte-for-byte unchanged.

Direct access from a datacenter IP shows "VPN Detected". Use the provided
bringyour.com proxy.

## Usage (Node)

Requires Node 24+ (native `node:sqlite` and WebSocket). No dependencies.
The same edge proxy as the Python resolver is built in, so no environment
variables are needed:

```bash
node resolve-vplink.mjs https://vplink.in/HceiF
```

Use `--proxy 'https://host:7143'` for a different proxy, or `--proxy ''` to go
direct. Page requests go through a small built-in HTTP(S)/CONNECT proxy client
that accepts the proxy per request, so the CLI needs no manual environment
setup and can rotate bringyour edges per host. Library callers can pass
`proxy` in the options object; `HTTPS_PROXY`/`NODE_USE_ENV_PROXY` remain
supported for the other fetch paths.

Human output:

```
https://telegram.me/Sukuna_12_bot?start=BQADAQADwhcAAlK6uERC4xnzlTuF2RYE
```

JSON (`--json`) includes `input`, `ok`, `url`, `via`, `steps`, `duration`, the
hop `trace`, and `start` when the destination carries a Telegram start payload.

Options: `--json`, `--verbose`, `--debug`, `--max-hops N`,
`--timeout SECONDS`, `--proxy URL`, `--slow`, `--browser-timeout SECONDS`,
`--resolvr-key KEY`, `--no-local-solver`, `--no-antiturnstile`, `--no-resolvr`.

## Usage (Python)

`resolve_vplink.py` is the same resolver in Python. It needs `requests`
(`pip install requests`). The edge proxy is built in; `--proxy URL` overrides
it. Run it with no arguments to get a prompt:

```bash
python3 resolve_vplink.py
# vplink URL: https://vplink.in/HceiF
```

Or pass the URL directly:

```bash
python3 resolve_vplink.py https://vplink.in/HceiF
```

Same options: `--json`, `--verbose`, `--debug`, `--max-hops N`,
`--timeout SECONDS`, `--proxy URL`, `--slow`, `--browser-timeout SECONDS`,
`--resolvr-key KEY`, `--no-local-solver`, `--no-antiturnstile`, `--no-resolvr`.

## Library use

```js
import { resolveVplink } from './resolve-vplink.mjs';

const res = await resolveVplink('https://vplink.in/HceiF', { maxHops: 60 });
if (res.ok) console.log(res.url, res.via, res.start);
```

```python
from resolve_vplink import resolve_vplink

res = resolve_vplink('https://vplink.in/HceiF', {'max_hops': 60})
if res['ok']:
    print(res['url'], res['via'], res.get('start'))
```

Note: each resolver keeps a single cross-host cookie jar, matching the ad
chain's behavior. Both versions have the edge proxy built in (override with
`--proxy`); LinkForge requests rotate sibling bringyour edges and fall back to
direct per host when the worker flags an exit, while the Node CLI still keeps
its startup proxy setup for the remaining fetch paths. The Python port does not
include the JS-VM antibot solver for the rare `entiredust.in` route; it exits
with a clear error there. The main vplink/pipefitter chain is fully supported
by both.
