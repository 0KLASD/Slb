package resolver

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"slbhybrid/internal/httpx"
)

var onrenderRe = regexp.MustCompile(`(?i)^(https?://([^/]+\.onrender\.com))/(?:s|g)/([^/?#]+)/?$`)
var bypasserRe = regexp.MustCompile(`(?i)^https?://bypasser\.culturedalliance\.workers\.dev/([gc])/([^/?#]+)/?`)
var gateSiteRe = regexp.MustCompile(`(?i)^(https?://(gate-site[^/]*\.vercel\.app))/(access|verify)/([^/?#]+)/?$`)
var inputTagRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
var mathQRe = regexp.MustCompile(`(?is)class=["'][^"']*\bmath-q\b[^"']*["'][^>]*>(.*?)</`)
var mathExprRe = regexp.MustCompile(`(-?\d+)\s*([+\-*x×÷/])\s*(-?\d+)`)
var botsRe = regexp.MustCompile(`(?s)const\s+BOTS\s*=\s*(\{[\s\S]*?\})\s*;`)
var botsDefaultRe = regexp.MustCompile(`(?s)BOTS\[[^\]]*\]\s*\|\|\s*["'](https?://[^"']+)["']`)
var utRe = regexp.MustCompile(`(?is)name=["']ut["'][^>]*value=["']([^"']+)["']|value=["']([^"']+)["'][^>]*name=["']ut["']`)
var waitRe = regexp.MustCompile(`(?is)(?:total|counter|waitSec)\s*[:=]\s*(\d+(?:\.\d+)?)`)

func (r *Resolver) resolveOnrender(start string, trace []TraceEntry) (Result, bool) {
	m := onrenderRe.FindStringSubmatch(start)
	if len(m) < 4 {
		return Result{}, false
	}
	host, code := m[2], m[3]
	sURL := fmt.Sprintf("https://%s/s/%s", host, code)
	gURL := fmt.Sprintf("https://%s/g/%s", host, code)
	addTrace(&trace, sURL)
	client := r.DefaultClient()
	sPage, err := r.FetchPage(client, sURL, "")
	if err != nil {
		return Result{}, false
	}
	if sPage.Kind == "html" {
		if msg := ExpiredSharePage(sPage.Body); msg != "" {
			return failResult(fmt.Sprintf("share link expired at %s: %s", sURL, msg), trace), true
		}
		return Result{}, false
	}
	addTrace(&trace, gURL)
	page, err := r.FetchPage(client, gURL, sURL)
	if err != nil {
		return Result{}, false
	}
	if page.Kind == "redirect" && IsCandidateFinalURL(page.URL) {
		r.Debugf("onrender /g hit: %s", page.URL)
		return okResult(page.URL, "onrender-g", trace), true
	}
	if page.Kind == "html" {
		if msg := ExpiredSharePage(page.Body); msg != "" {
			return failResult(fmt.Sprintf("share link expired at %s: %s", gURL, msg), trace), true
		}
	}
	return Result{}, false
}

func (r *Resolver) bypasserGate(html string) (string, string, string, bool) {
	if r.Rust != nil {
		resp, err := r.Rust.Call("bypasser_gate", map[string]any{"html": html})
		if err == nil {
			ct, _ := resp["ct"].(string)
			answer, _ := resp["answer"].(string)
			proof, _ := resp["proof"].(string)
			if ct != "" && answer != "" && proof != "" {
				return ct, answer, proof, true
			}
		} else {
			r.Debugf("rust bypasser_gate: %v", err)
		}
	}
	ct := ""
	for _, inp := range inputTagRe.FindAllString(html, -1) {
		a := attrsOf(inp)
		if strings.ToLower(a["name"]) == "ct" {
			ct = a["value"]
			break
		}
	}
	if ct == "" {
		return "", "", "", false
	}
	part := strings.SplitN(ct, ".", 2)[0]
	var data map[string]any
	_ = json.Unmarshal([]byte(decodeBase64Loose(part)), &data)
	answer := ""
	if a, ok := data["ans"]; ok {
		switch v := a.(type) {
		case float64:
			answer = fmt.Sprintf("%.0f", v)
		default:
			answer = fmt.Sprintf("%v", v)
		}
	}
	if answer == "" {
		if mm := mathQRe.FindStringSubmatch(html); len(mm) > 1 {
			q := htmlUnescape(tagRe.ReplaceAllString(mm[1], " "))
			if em := mathExprRe.FindStringSubmatch(q); len(em) > 3 {
				var a, b int
				_, _ = fmt.Sscanf(em[1], "%d", &a)
				_, _ = fmt.Sscanf(em[3], "%d", &b)
				switch em[2] {
				case "+":
					answer = fmt.Sprintf("%d", a+b)
				case "-":
					answer = fmt.Sprintf("%d", a-b)
				case "*", "x", "×":
					answer = fmt.Sprintf("%d", a*b)
				case "/", "÷":
					if b != 0 {
						answer = fmt.Sprintf("%v", float64(a)/float64(b))
					}
				}
			}
		}
	}
	proof := ""
	if p, ok := data["pow"].(string); ok && p != "" {
		proof = fnvProof(p)
	}
	if answer == "" || proof == "" {
		return "", "", "", false
	}
	return ct, answer, proof, true
}

func fnvProof(s string) string {
	h := uint32(2166136261)
	for _, r := range s {
		if r <= 0xFFFF {
			h ^= uint32(r)
			h *= 16777619
		} else {
			r -= 0x10000
			h ^= uint32(0xD800 + (r >> 10))
			h *= 16777619
			h ^= uint32(0xDC00 + (r & 0x3FF))
			h *= 16777619
		}
	}
	return fmt.Sprintf("%x", h)
}

func (r *Resolver) bypasserCompletion(urlStr string) (string, string, bool) {
	if r.Rust != nil {
		resp, err := r.Rust.Call("bypasser_completion", map[string]any{"url": urlStr})
		if err == nil {
			kind, _ := resp["kind"].(string)
			dest, _ := resp["destination"].(string)
			token, _ := resp["token"].(string)
			if kind == "decoded" && dest != "" {
				return "decoded", dest, true
			}
			if kind == "token" && token != "" {
				return "token", token, true
			}
		}
	}
	m := bypasserRe.FindStringSubmatch(urlStr)
	if len(m) < 3 || strings.ToLower(m[1]) != "c" {
		return "", "", false
	}
	part := m[2]
	if strings.Contains(part, ".") {
		p0 := strings.SplitN(part, ".", 2)[0]
		var data map[string]any
		_ = json.Unmarshal([]byte(decodeBase64Loose(p0)), &data)
		dest, _ := data["d"].(string)
		if strings.HasPrefix(dest, "http") && isTelegramURL(dest) && !isAdInvite(dest) && !isCatbox(dest) {
			return "decoded", dest, true
		}
		return "", "", false
	}
	return "token", part, true
}

func (r *Resolver) redeemCompletion(client *httpx.Client, compURL string, trace []TraceEntry) (Result, error) {
	page, err := r.FetchPage(client, compURL, "")
	if err != nil {
		return Result{}, err
	}
	if page.Kind == "redirect" && IsCandidateFinalURL(page.URL) {
		addTrace(&trace, page.URL)
		return okResult(page.URL, "bypasser", trace), nil
	}
	if page.Status != 200 {
		return Result{}, fmt.Errorf("bypasser completion rejected (HTTP %d)", page.Status)
	}
	m := utRe.FindStringSubmatch(page.Body)
	if len(m) < 2 {
		if len(m) > 2 && m[2] != "" {
			m = []string{"", m[2]}
		} else {
			return Result{}, fmt.Errorf("bypasser completion page had no unlock token")
		}
	}
	ut := m[1]
	if wait := waitRe.FindStringSubmatch(page.Body); len(wait) > 1 {
		var secs float64
		_, _ = fmt.Sscanf(wait[1], "%f", &secs)
		if secs > 0 && secs < 60 {
			if secs > 5 {
				r.Progress("bypasser: waiting %ds for unlock timer...", int(secs))
			}
			time.Sleep(time.Duration(secs*float64(time.Second)) + 2*time.Second)
		}
	}
	unlockURL := strings.TrimRight(compURL, "/") + "/unlock"
	addTrace(&trace, unlockURL)
	payload, _ := json.Marshal(map[string]string{"ut": ut})
	resp, err := client.Do("POST", unlockURL, map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json, text/plain, */*",
		"Referer":      compURL,
		"Origin":       "https://" + BypasserHost,
		"User-Agent":   UA,
	}, payload)
	if err != nil {
		return Result{}, err
	}
	if resp.Status != 200 {
		return Result{}, fmt.Errorf("bypasser unlock rejected (HTTP %d)", resp.Status)
	}
	var data map[string]any
	_ = json.Unmarshal(resp.Body, &data)
	dest, _ := data["destination"].(string)
	if dest == "" {
		return Result{}, fmt.Errorf("bypasser unlock returned no destination")
	}
	if err := r.validateDestination(dest); err != nil {
		return Result{}, fmt.Errorf("bypasser unlock %v", err)
	}
	addTrace(&trace, dest)
	r.Debugf("bypasser -> %s", dest)
	return okResult(dest, "bypasser", trace), nil
}

func (r *Resolver) resolveBypasser(start string, trace []TraceEntry) (Result, bool) {
	m := bypasserRe.FindStringSubmatch(start)
	if len(m) < 3 {
		return Result{}, false
	}
	client := r.DefaultClient()
	kind := strings.ToLower(m[1])
	if kind == "c" {
		ck, val, ok := r.bypasserCompletion(start)
		if !ok {
			return failResult("bypasser completion payload was invalid or expired", trace), true
		}
		if ck == "decoded" {
			addTrace(&trace, val)
			return okResult(val, "bypasser", trace), true
		}
		res, err := r.redeemCompletion(client, start, trace)
		if err != nil {
			return failResult(err.Error(), trace), true
		}
		return res, true
	}
	gateStarted := time.Now()
	page, err := r.FetchPage(client, start, "")
	if err != nil || page.Status != 200 {
		msg := "bypasser gate fetch failed"
		if err != nil {
			msg = fmt.Sprintf("bypasser gate fetch failed: %v", err)
		} else {
			msg = fmt.Sprintf("bypasser gate HTTP %d", page.Status)
		}
		return failResult(msg, trace), true
	}
	ct, answer, proof, ok := r.bypasserGate(page.Body)
	if !ok {
		return failResult("bypasser gate math/proof could not be solved", trace), true
	}
	verifyURL := resolveURL(start, "/g/"+m[2]+"/verify")
	addTrace(&trace, verifyURL)
	form := url.Values{"ct": {ct}, "js_proof": {proof}, "answer": {answer}}
	if r.Opts.AutoWait {
		if remain := 4500*time.Millisecond - time.Since(gateStarted); remain > 0 {
			time.Sleep(remain)
		}
	}
	postStarted := time.Now()
	resp, err := client.PostForm(verifyURL, form, start, map[string]string{"User-Agent": UA})
	if err != nil {
		return failResult(fmt.Sprintf("bypasser verify failed: %v", err), trace), true
	}
	if resp.Status < 300 || resp.Status >= 400 || resp.Location() == "" {
		return failResult(fmt.Sprintf("bypasser verification rejected (HTTP %d)", resp.Status), trace), true
	}
	nxt := resolveURL(verifyURL, resp.Location())
	addTrace(&trace, nxt)
	if isTelegramURL(nxt) {
		return okResult(nxt, "bypasser", trace), true
	}
	nested := r.resolveInner(nxt)
	if !nested.OK || nested.URL == nil {
		for _, t := range nested.Trace {
			addTrace(&trace, t.URL)
		}
		return failResult("bypasser chain failed at "+nxt+": "+nested.Error, trace), true
	}
	for _, t := range nested.Trace {
		addTrace(&trace, t.URL)
	}
	final := *nested.URL
	addTrace(&trace, final)
	if ck2, val, ok2 := r.bypasserCompletion(final); ok2 {
		if ck2 == "decoded" {
			addTrace(&trace, val)
			return okResult(val, "bypasser", trace), true
		}
		targetWait := postStarted.Add(118 * time.Second)
		if rem := time.Until(targetWait); rem > 0 {
			if rem > 5*time.Second {
				r.Progress("bypasser: waiting %ds for completion gate...", int(rem.Seconds()))
			}
			time.Sleep(rem)
		}
		res, err := r.redeemCompletion(client, final, trace)
		if err != nil {
			return failResult(err.Error(), trace), true
		}
		return res, true
	}
	return okResult(final, "bypasser", trace), true
}

func (r *Resolver) validateDestination(dest string) error {
	if !strings.HasPrefix(dest, "http://") && !strings.HasPrefix(dest, "https://") {
		return fmt.Errorf("returned no destination")
	}
	if isCatbox(dest) || isAdInvite(dest) {
		return fmt.Errorf("refused an ad/placeholder destination: %s", dest)
	}
	if r.Rust != nil {
		resp, err := r.Rust.Call("validate_destination", map[string]any{"url": dest})
		if err == nil {
			if valid, _ := resp["valid"].(bool); !valid {
				reason, _ := resp["reason"].(string)
				return fmt.Errorf("%s", reason)
			}
			return nil
		}
	}
	pu, _ := url.Parse(dest)
	h := ""
	if pu != nil {
		h = strings.ToLower(pu.Hostname())
	}
	if strings.Contains(h, VplinkHost) || strings.Contains(h, BypasserHost) ||
		strings.Contains(h, FreeshareHost) || strings.Contains(h, "arolinks.com") ||
		strings.Contains(h, "remso.xyz") || strings.Contains(h, LinkforgeHost) {
		return fmt.Errorf("returned an intermediate page: %s", dest)
	}
	return nil
}

func gateSiteTarget(rawURL string) (base, mode, token string, ok bool) {
	m := gateSiteRe.FindStringSubmatch(rawURL)
	if len(m) < 4 {
		return "", "", "", false
	}
	u, _ := url.Parse(rawURL)
	tok, _ := url.PathUnescape(m[3])
	return m[1], strings.ToLower(m[2]), tok, u != nil
}

func gateSiteAPI(html, pageURL string) string {
	api := "https://proliliy123.onrender.com"
	if m := botsDefaultRe.FindStringSubmatch(html); len(m) > 1 {
		api = m[1]
	}
	bots := map[string]string{}
	if m := botsRe.FindStringSubmatch(html); len(m) > 1 {
		var raw map[string]any
		if json.Unmarshal([]byte(m[1]), &raw) == nil {
			for k, v := range raw {
				if s, ok := v.(string); ok {
					bots[k] = s
				}
			}
		}
	}
	if pu, err := url.Parse(pageURL); err == nil {
		if b := pu.Query().Get("b"); b != "" {
			if v := bots[b]; v != "" {
				api = v
			}
		}
	}
	return strings.TrimRight(api, "/")
}

func (r *Resolver) gateSiteAliasDestination(rawURL string) string {
	if f := r.tryFast(rawURL); f != nil {
		return f.URL
	}
	pu, _ := url.Parse(rawURL)
	if pu != nil && strings.Contains(strings.ToLower(pu.Hostname()), VplinkHost) {
		trace := []TraceEntry{}
		res := r.resolveVplinkDirect(rawURL, trace)
		if res.OK && res.URL != nil {
			return *res.URL
		}
	}
	return ""
}

func (r *Resolver) verifyGateSite(base, token, verifyURL string, trace []TraceEntry) (Result, error) {
	client := r.DefaultClient()
	api := ""
	if _, _, _, ok := gateSiteTarget(verifyURL); !ok || !strings.Contains(verifyURL, "/verify/") {
		return Result{}, fmt.Errorf("invalid gate-site verify URL")
	}
	page, err := r.FetchPage(client, verifyURL, "")
	if err != nil {
		return Result{}, fmt.Errorf("gate-site verify page failed: %v", err)
	}
	html := page.Body
	if !strings.Contains(html, "/gate/start/") && !strings.Contains(html, "const BOTS") && !strings.Contains(html, "Secure Access") {
		return Result{}, fmt.Errorf("gate-site verify page changed at %s", verifyURL)
	}
	api = gateSiteAPI(html, verifyURL)
	startURL := api + "/gate/start/" + url.PathEscape(token)
	doneURL := api + "/gate/done/" + url.PathEscape(token)
	addTrace(&trace, startURL)
	var final string
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.Get(startURL, verifyURL)
		if err != nil {
			return Result{}, fmt.Errorf("gate-site start failed: %v", err)
		}
		var data map[string]any
		_ = json.Unmarshal(resp.Body, &data)
		ok, _ := data["ok"].(bool)
		if !ok {
			msg, _ := data["msg"].(string)
			return Result{}, fmt.Errorf("gate-site start rejected: %s", msg)
		}
		nonce, _ := data["nonce"].(string)
		if nonce == "" {
			return Result{}, fmt.Errorf("gate-site start returned no nonce")
		}
		wait := 0.0
		if w, ok := data["wait"].(float64); ok {
			wait = w
		}
		if r.Opts.AutoWait {
			time.Sleep(time.Duration(wait+2+float64(attempt*3)) * time.Second)
		}
		addTrace(&trace, doneURL)
		body, _ := json.Marshal(map[string]string{"nonce": nonce})
		dresp, err := client.Do("POST", doneURL, map[string]string{
			"Content-Type": "text/plain", "Referer": verifyURL, "Origin": base, "User-Agent": UA,
		}, body)
		if err != nil {
			return Result{}, fmt.Errorf("gate-site verification failed: %v", err)
		}
		var done map[string]any
		_ = json.Unmarshal(dresp.Body, &done)
		if ok, _ := done["ok"].(bool); ok {
			final, _ = done["url"].(string)
			break
		}
		msg, _ := done["msg"].(string)
		if attempt < 2 && strings.Contains(strings.ToLower(msg), "too fast") {
			r.Debugf("gate-site countdown too fast; retrying %d", attempt+2)
			continue
		}
		return Result{}, fmt.Errorf("gate-site verification rejected: %s", msg)
	}
	if final == "" {
		return Result{}, fmt.Errorf("gate-site verification returned no destination")
	}
	if err := r.validateDestination(final); err != nil {
		return Result{}, fmt.Errorf("gate-site verification %v", err)
	}
	addTrace(&trace, final)
	return okResult(final, "gate-site", trace), nil
}

func (r *Resolver) resolveGateSite(start string, trace []TraceEntry) (Result, bool) {
	base, mode, token, ok := gateSiteTarget(start)
	if !ok {
		return Result{}, false
	}
	if mode == "verify" {
		res, err := r.verifyGateSite(base, token, start, trace)
		if err != nil {
			return failResult(err.Error(), trace), true
		}
		return res, true
	}
	client := r.DefaultClient()
	landing, err := r.FetchPage(client, start, "")
	if err != nil {
		return failResult(fmt.Sprintf("gate-site fetch failed: %v", err), trace), true
	}
	html := landing.Body
	if !strings.Contains(html, "/gate/hop/") && !strings.Contains(html, "const BOTS") && !strings.Contains(html, "Secure Access") {
		return Result{}, false
	}
	api := gateSiteAPI(html, start)
	hopURL := api + "/gate/hop/" + url.PathEscape(token)
	addTrace(&trace, hopURL)
	resp, err := client.Get(hopURL, start)
	if err != nil {
		return failResult(fmt.Sprintf("gate-site hop failed: %v", err), trace), true
	}
	var data map[string]any
	_ = json.Unmarshal(resp.Body, &data)
	if ok, _ := data["ok"].(bool); !ok {
		msg, _ := data["msg"].(string)
		return failResult("gate-site hop rejected: "+msg, trace), true
	}
	short, _ := data["short"].(string)
	if !strings.HasPrefix(short, "http") {
		return failResult("gate-site hop returned no destination", trace), true
	}
	addTrace(&trace, short)
	cur := short
	for i := 0; i < 5; i++ {
		if isTelegramURL(cur) {
			return okResult(cur, "gate-site", trace), true
		}
		if b, m, tok, ok := gateSiteTarget(cur); ok && m == "verify" {
			res, err := r.verifyGateSite(b, tok, cur, trace)
			if err != nil {
				return failResult(err.Error(), trace), true
			}
			return res, true
		}
		host := ""
		if pu, err := url.Parse(cur); err == nil {
			host = strings.ToLower(pu.Hostname())
		}
		if strings.Contains(host, "arolinks.com") || strings.Contains(host, VplinkHost) || strings.Contains(host, LinkforgeHost) {
			dest := r.gateSiteAliasDestination(cur)
			if dest == "" {
				return failResult("gate-site alias failed at "+cur, trace), true
			}
			if err := r.validateDestination(dest); err != nil {
				return failResult("gate-site chain "+err.Error(), trace), true
			}
			addTrace(&trace, dest)
			cur = dest
			continue
		}
		return failResult("gate-site hop ended at unexpected destination: "+cur, trace), true
	}
	return failResult("gate-site hop loop limit", trace), true
}
