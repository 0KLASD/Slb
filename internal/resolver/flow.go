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

var (
	sitekeyRe       = regexp.MustCompile(`(?i)data-sitekey=["']([^"']+)["']`)
	siteActionRe    = regexp.MustCompile(`(?i)data-action=["']([^"']+)["']`)
	safeURLRe       = regexp.MustCompile(`(?i)https?://[^"'\s<>\\]+?/safe\.php\?[^"'\s<>\\]+`)
	redirectURLRe   = regexp.MustCompile(`(?i)REDIRECT_URL\s*=\s*['"]([^'"]+)['"]`)
	telegramDestRe  = regexp.MustCompile(`(?i)https?://(?:t|telegram)\.me/(?:\+[A-Za-z0-9_-]+|[A-Za-z0-9_]{4,}\?start=[A-Za-z0-9_-]+)`)
	continueFinish  = regexp.MustCompile(`(?i)href=["']([^"']*/finish\?[^"']*recover=1[^"']*)["']`)
	tpFormRe        = regexp.MustCompile(`(?is)<form\b[^>]*name=["']tp["'][^>]*action=["']([^"']+)["'][^>]*>`)
	tpInputRe       = regexp.MustCompile(`(?is)<input[^>]*name=["'](newwpsafelink\d*)["'][^>]*value=["']([^"']+)["']`)
	goFormRe        = regexp.MustCompile(`(?is)<form[^>]*action=["']([^"']*/links/go[^"']*)["'][^>]*>([\s\S]*?)</form>`)
	openingAnchorRe = regexp.MustCompile(`(?i)<a\s+[^>]*href=["']([^"']+)["']`)
	formActionRe    = regexp.MustCompile(`(?i)<form\b[^>]*action=["']([^"']+)["']`)
	deleteCookieRe  = regexp.MustCompile(`(?i)removeCookie\w*\(\s*["']([A-Za-z0-9_-]+)["']\s*\)`)
	waitCookieRe    = regexp.MustCompile(`document\.cookie\.includes\(\s*['"]([^'"]+)['"]\s*\)\s*\?\s*(\d+)\s*:\s*(\d+)`)
	setIntervalRe   = regexp.MustCompile(`setInterval\(\s*timer\s*,\s*(\d+)\s*\)`)
	learnMoreRe     = regexp.MustCompile(`(?i)href=["']([^"']*learn_more\.php[^"']*)["']`)
	btn7Re1         = regexp.MustCompile(`(?i)<a[^>]*id=["']btn7["'][^>]*href=["']([^"']+)["']`)
	btn7Re2         = regexp.MustCompile(`(?i)<a[^>]*href=["']([^"']+)["'][^>]*id=["']btn7["']`)
	tpSnpRe         = regexp.MustCompile(`(?i)<a[^>]*href=["']([^"']+)["'][^>]*>\s*<button[^>]*id=["']tp-snp\d*["']`)
	inputTagRe2     = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	varNonceRe      = regexp.MustCompile(`(?is)var\s+nonce\s*=\s*["']([^"']+)["']`)
	varUTRe         = regexp.MustCompile(`(?is)var\s+ut\s*=\s*["']([^"']+)["']`)
	varTotalRe      = regexp.MustCompile(`(?is)var\s+total\s*=\s*(\d+)`)
)

func (r *Resolver) resolveImpl(input string, depth int) Result {
	if depth > 4 {
		return failResult("nested resolution depth limit", nil)
	}
	start := input
	if !strings.HasPrefix(start, "http://") && !strings.HasPrefix(start, "https://") {
		start = "https://" + start
	}
	if depth == 0 {
		r.Jar.Reset()
	}

	// bypasser
	if bypasserRe.MatchString(start) {
		tr := []TraceEntry{{Hop: 1, URL: start}}
		if res, ok := r.resolveBypasser(start, tr); ok {
			return r.finalize(res, depth)
		}
	}

	// gate-site
	if _, _, _, ok := gateSiteTarget(start); ok {
		tr := []TraceEntry{{Hop: 1, URL: start}}
		if res, handled := r.resolveGateSite(start, tr); handled {
			return r.finalize(res, depth)
		}
	}

	// onrender /s|g
	if onrenderRe.MatchString(start) {
		tr := []TraceEntry{}
		if res, handled := r.resolveOnrender(start, tr); handled {
			return r.finalize(res, depth)
		}
		r.Jar.Reset()
	}

	// linkforge
	if pu, err := url.Parse(start); err == nil {
		h := strings.ToLower(pu.Hostname())
		if h == LinkforgeHost || strings.HasSuffix(h, ".shortners.workers.dev") {
			return r.finalize(r.resolveLinkforge(start), depth)
		}
		if isSafelinkAliasHost(h) && r.Opts.Proxy != "" {
			res := r.resolveVplinkDirect(start, []TraceEntry{})
			return r.finalize(res, depth)
		}
	}

	if r.Opts.Fast {
		variants := r.fastProxyVariants()
		for vi, variant := range variants {
			if vi > 0 {
				r.Jar.Reset()
			}
			prevProxy := r.Opts.Proxy
			r.Opts.Proxy = variant
			fast := r.tryFast(start)
			r.Opts.Proxy = prevProxy
			if fast != nil {
				tr := makeTrace(start, fast)
				return r.finalize(okResult(fast.URL, fast.Via, tr), depth)
			}
			r.Debugf("fast path missed on proxy variant %d", vi+1)
		}
		r.Debugf("fast path missed; falling back to full chain")
		r.Jar.Reset()
	}

	host := ""
	if pu, err := url.Parse(start); err == nil {
		host = strings.ToLower(pu.Hostname())
	}
	if host == VplinkHost || strings.HasSuffix(host, "."+VplinkHost) {
		if r.Opts.Proxy != "" {
			res := r.resolveVplinkDirect(start, []TraceEntry{})
			if res.OK {
				return r.finalize(res, depth)
			}
			r.Jar.Reset()
		}
	}

	return r.finalize(r.resolveSlow(start, depth), depth)
}

func makeTrace(start string, fast *FoundFinal) []TraceEntry {
	tr := []TraceEntry{{Hop: 1, URL: start}}
	addTrace(&tr, fast.URL)
	return tr
}

func (r *Resolver) resolveInner(u string) Result {
	return r.resolveImpl(u, 1)
}

func (r *Resolver) fastProxyVariants() []string {
	base := r.Opts.Proxy
	if base == "" {
		return []string{""}
	}
	out := []string{base}
	re := regexp.MustCompile(`edge-(\d+)`)
	if re.MatchString(base) {
		for _, edge := range []string{"4", "7", "1"} {
			alt := re.ReplaceAllString(base, "edge-"+edge)
			if alt != base {
				dup := false
				for _, x := range out {
					if x == alt {
						dup = true
					}
				}
				if !dup {
					out = append(out, alt)
				}
			}
		}
	}
	return out
}

func (r *Resolver) freeshareProxyVariants() []string {
	base := r.Opts.Proxy
	if base == "" {
		return []string{""}
	}
	out := []string{base}
	re := regexp.MustCompile(`edge-(\d+)`)
	if re.MatchString(base) {
		for _, edge := range []string{"4", "7", "1"} {
			alt := re.ReplaceAllString(base, "edge-"+edge)
			dup := false
			for _, x := range out {
				if x == alt {
					dup = true
				}
			}
			if !dup {
				out = append(out, alt)
			}
		}
		dup := false
		for _, x := range out {
			if x == "" {
				dup = true
			}
		}
		if !dup {
			out = append(out, "")
		}
	}
	return out
}

func (r *Resolver) finalize(res Result, depth int) Result {
	if !res.OK || res.URL == nil {
		if res.Trace == nil {
			res.Trace = []TraceEntry{}
		}
		res.Steps = len(res.Trace)
		return res
	}
	u := *res.URL
	if onrenderRe.MatchString(u) && depth < 4 {
		tr := []TraceEntry{}
		if followed, handled := r.resolveOnrender(u, tr); handled {
			if followed.OK && followed.URL != nil {
				u = *followed.URL
				res.Via = followed.Via
				res.URL = &u
			} else {
				return followed
			}
		}
	}
	if kind, val, ok := r.bypasserCompletion(u); ok && kind == "decoded" {
		addTrace(&res.Trace, val)
		u = val
		res.Via = "bypasser"
	}
	// normalize malformed Telegram payload through the Rust helper.
	if r.Rust != nil {
		if resp, err := r.Rust.Call("normalize_telegram", map[string]any{"url": u}); err == nil {
			if nu, _ := resp["url"].(string); nu != "" {
				u = nu
			}
		}
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return failResult("returned no destination", res.Trace)
	}
	if isCatbox(u) || isAdInvite(u) {
		return failResult("refused an ad/placeholder destination: "+u, res.Trace)
	}
	if !isBypasserCompletionURL(u) {
		if err := r.validateDestination(u); err != nil {
			return failResult(err.Error(), res.Trace)
		}
	}
	res.URL = &u
	res.Start = extractStart(u)
	res.Steps = len(res.Trace)
	return res
}

func (r *Resolver) tryFast(start string) *FoundFinal {
	client := r.DefaultClient()
	page, err := r.FetchPage(client, start, "")
	if err != nil {
		r.Debugf("fast hop 1 failed: %v", err)
		return nil
	}
	pages := []string{}
	if page.Kind == "html" {
		pages = append(pages, page.Body)
	} else if page.Kind == "redirect" {
		p2, err := r.FetchPage(client, page.URL, start)
		if err != nil {
			r.Debugf("fast hop 1 redirect failed: %v", err)
			return nil
		}
		if p2.Kind == "html" {
			pages = append(pages, p2.Body)
		}
	}
	for _, h := range pages {
		if f := r.ExtractFinal(h); f != nil {
			return f
		}
		if IsAntibot(h) || IsCloudflareChallenge(h) {
			return nil
		}
		gate := JSRedirectOf(h)
		if gate == "" {
			continue
		}
		gateURL := resolveURL(start, gate)
		if pu, err := url.Parse(gateURL); err == nil && strings.Contains(strings.ToLower(pu.Hostname()), VplinkHost) {
			continue
		}
		r.Debugf("fast gate: %s", gateURL)
		probe, err := r.FetchPage(client, start, gateURL)
		if err != nil {
			r.Debugf("fast probe failed: %v", err)
			return nil
		}
		probePages := []string{}
		if probe.Kind == "html" {
			probePages = append(probePages, probe.Body)
		} else if probe.Kind == "redirect" {
			p2, err := r.FetchPage(client, probe.URL, gateURL)
			if err != nil {
				r.Debugf("fast probe redirect failed: %v", err)
				return nil
			}
			if p2.Kind == "html" {
				probePages = append(probePages, p2.Body)
			}
		}
		for _, ph := range probePages {
			if f := r.ExtractFinal(ph); f != nil {
				r.Debugf("fast hit via %s len %d", f.Via, len(ph))
				return f
			}
			if via := r.tryGoForm(start, ph, gateURL, client); via != "" {
				return &FoundFinal{URL: via, Via: "links/go"}
			}
		}
		if len(probePages) > 0 {
			r.Debugf("fast probe missed (opening: %v)", IsOpeningPage(probePages[0]))
		}
	}
	return nil
}

func (r *Resolver) tryGoForm(pageURL, html, referer string, client *httpx.Client) string {
	m := goFormRe.FindStringSubmatch(html)
	if len(m) < 3 {
		return ""
	}
	fields := map[string]string{}
	for _, inp := range inputTagRe2.FindAllString(m[2], -1) {
		a := attrsOf(inp)
		if name := a["name"]; name != "" {
			fields[name] = a["value"]
		}
	}
	vals := url.Values{}
	for k, v := range fields {
		vals.Set(k, v)
	}
	action := resolveURL(pageURL, htmlUnescape(m[1]))
	reqHeaders := map[string]string{
		"User-Agent":       UA,
		"Referer":          referer,
		"Origin":           originOf(pageURL),
		"X-Requested-With": "XMLHttpRequest",
		"Content-Type":     "application/x-www-form-urlencoded; charset=UTF-8",
		"Accept":           "application/json, text/javascript, */*; q=0.01",
	}
	resp, err := client.Do("POST", action, reqHeaders, []byte(vals.Encode()))
	if err != nil {
		r.Debugf("links/go warn: %v", err)
		return ""
	}
	var j map[string]any
	if json.Unmarshal(resp.Body, &j) == nil {
		if u, _ := j["url"].(string); u != "" && IsCandidateFinalURL(u) {
			return u
		}
	}
	if u := GetLinkOf(resp.Text()); u != "" {
		return u
	}
	return ""
}

func originOf(rawURL string) string {
	pu, err := url.Parse(rawURL)
	if err != nil {
		return "https://" + VplinkHost
	}
	return pu.Scheme + "://" + pu.Host
}

func (r *Resolver) computeWait(h string, fallback float64) float64 {
	if m := waitCookieRe.FindStringSubmatch(h); len(m) > 4 {
		iv := setIntervalRe.FindStringSubmatch(h)
		if len(iv) > 1 {
			cname := strings.Split(m[1], "=")[0]
			has := false
			for _, c := range r.Jar.Cookies {
				if c.Name == cname {
					has = true
					break
				}
			}
			count := 0
			fmt.Sscanf(m[3], "%d", &count)
			if has {
				fmt.Sscanf(m[2], "%d", &count)
			}
			var ms float64
			fmt.Sscanf(iv[1], "%f", &ms)
			total := float64(count)*ms/1000.0 + 5
			if total > 0 {
				if total < fallback {
					total = fallback
				}
				if total > 90 {
					total = 90
				}
				return total
			}
		}
	}
	return fallback
}

func (r *Resolver) emulateContinue(h string) {
	names := []string{}
	for _, m := range deleteCookieRe.FindAllStringSubmatch(h, -1) {
		if len(m) > 1 {
			names = append(names, m[1])
		}
	}
	if len(names) == 0 {
		names = []string{"user_eiop"}
	}
	for _, n := range names {
		r.Jar.Pop(n)
	}
}

func (r *Resolver) probeVplink(startURL, referer string, trace *[]TraceEntry) *FoundFinal {
	client := r.DefaultClient()
	page, err := r.FetchPage(client, startURL, referer)
	if err != nil {
		r.Debugf("probe warn: %v", err)
		return nil
	}
	pages := []string{}
	if page.Kind == "html" {
		pages = append(pages, page.Body)
	} else if page.Kind == "redirect" {
		p2, err := r.FetchPage(client, page.URL, referer)
		if err == nil && p2.Kind == "html" {
			pages = append(pages, p2.Body)
		}
	}
	for _, h := range pages {
		if f := r.ExtractFinal(h); f != nil {
			return f
		}
		if via := r.tryGoForm(startURL, h, referer, client); via != "" {
			return &FoundFinal{URL: via, Via: "links/go"}
		}
	}
	return nil
}

func (r *Resolver) resolveSlow(start string, depth int) Result {
	trace := []TraceEntry{}
	seen := map[string]int{}
	cur, referer := start, ""
	client := r.DefaultClient()
	for hop := 1; hop <= r.Opts.MaxHops; hop++ {
		r.Debugf("hop %d: %s", hop, cur)
		addTrace(&trace, cur)
		seen[cur]++
		if seen[cur] >= 4 {
			if found := r.probeVplink(start, cur, &trace); found != nil {
				return okResult(found.URL, found.Via, trace)
			}
			return failResult("loop detected at "+cur, trace)
		}
		page, err := r.FetchPage(client, cur, referer)
		if err != nil {
			return failResult(err.Error(), trace)
		}
		if page.Kind == "redirect" {
			referer, cur = cur, page.URL
			continue
		}
		html := page.Body
		if f := r.ExtractFinal(html); f != nil {
			return okResult(f.URL, f.Via, trace)
		}
		if IsAntibot(html) {
			return failResult("antibot unsolved: "+cur, trace)
		}
		if IsCloudflareChallenge(html) {
			return failResult("Cloudflare challenge at "+cur, trace)
		}
		tp := regexp.MustCompile(`<a[^>]*href=["']([^"']+)["'][^>]*>\s*<button[^>]*id=["']tp-snp\d*["']`).FindStringSubmatch(html)
		lm := learnMoreRe.FindStringSubmatch(html)
		b7 := btn7Re1.FindStringSubmatch(html)
		if len(b7) < 2 {
			b7 = btn7Re2.FindStringSubmatch(html)
		}
		if len(tp) > 1 || len(lm) > 1 || len(b7) > 1 {
			fallback := 20.0
			if len(tp) < 2 && len(lm) < 2 && len(b7) > 1 {
				fallback = 35.0
			}
			if r.Opts.AutoWait {
				waitS := r.computeWait(html, fallback)
				if waitS > 0 {
					r.Debugf("waiting ~%.0fs for gate timer", waitS)
					time.Sleep(time.Duration(waitS * float64(time.Second)))
				}
			}
			if found := r.probeVplink(start, cur, &trace); found != nil {
				return okResult(found.URL, found.Via, trace)
			}
			r.emulateContinue(html)
			lmURL := ""
			if len(lm) > 1 {
				lmURL = lm[1]
			} else {
				pu, _ := url.Parse(cur)
				seg := ""
				if pu != nil {
					trim := strings.Trim(pu.Path, "/")
					if trim != "" {
						seg = strings.Split(trim, "/")[0]
					}
				}
				if pu != nil {
					if seg != "" {
						lmURL = pu.Scheme + "://" + pu.Host + "/" + seg + "/learn_more.php"
					} else {
						lmURL = pu.Scheme + "://" + pu.Host + "/learn_more.php"
					}
				}
			}
			referer, cur = cur, resolveURL(cur, lmURL)
			continue
		}
		if jl := JSRedirectOf(html); jl != "" {
			referer, cur = cur, resolveURL(cur, jl)
			continue
		}
		if IsOpeningPage(html) {
			if a := openingAnchorRe.FindStringSubmatch(html); len(a) > 1 {
				referer, cur = cur, resolveURL(cur, a[1])
				continue
			}
		}
		if via := r.tryGoForm(cur, html, referer, client); via != "" {
			return okResult(via, "links/go", trace)
		}
		if msg := ExpiredSharePage(html); msg != "" {
			return failResult(fmt.Sprintf("share link expired at %s: %s", cur, msg), trace)
		}
		return failResult(fmt.Sprintf("dead end at %s (len %d)", cur, len(html)), trace)
	}
	return failResult("max hops reached", trace)
}

// firstpDestinationAny mirrors _firstp_destination_any, preserving worker URLs
// that the normal candidate filter intentionally rejects.
func (r *Resolver) firstpDestinationAny(html string) string {
	if r.Rust != nil {
		if resp, err := r.Rust.Call("firstp_decode", map[string]any{"html": html}); err == nil {
			if dest, _ := resp["destination"].(string); dest != "" && strings.HasPrefix(strings.ToLower(dest), "http") {
				return dest
			}
		}
	}
	return r.FirstpDecode(html)
}

var _ = httpx.DefaultUA

func (r *Resolver) Resolve(input string) Result {
	return r.resolveImpl(input, 0)
}
