package resolver

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"slbhybrid/internal/httpx"
)

func (r *Resolver) clientFor(proxy string) *httpx.Client {
	return httpx.NewClient(proxy, r.Opts.Timeout, r.Jar)
}

func isSafelinkFamily(u string) bool {
	return strings.Contains(u, "freeshare") && strings.Contains(u, "token=")
}

func isSafelinkAliasHost(host string) bool {
	host = strings.ToLower(host)
	return host == "arolinks.com" || strings.HasSuffix(host, ".arolinks.com")
}

func hostOf(u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return strings.ToLower(pu.Hostname())
}

func pathOf(u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return pu.Path
}

func queryOf(u, key string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return pu.Query().Get(key)
}

func (r *Resolver) linkforgeResult(final string, trace []TraceEntry, via, adURL string) Result {
	if isAdInvite(final) {
		return failResult("LinkForge chain ended at an ad-group invite; no per-code destination was found", trace)
	}
	if !strings.HasPrefix(final, "http://") && !strings.HasPrefix(final, "https://") {
		return failResult("LinkForge returned no destination", trace)
	}
	res := okResult(final, via, trace)
	if adURL != "" && adURL != final {
		res.AdURL = adURL
	}
	return res
}

func (r *Resolver) resolveLinkforge(start string) Result {
	trace := []TraceEntry{{Hop: 1, URL: start}}
	apiRes, handoff := r.resolveLinkforgeAPI(start, &trace)
	if apiRes != nil {
		return *apiRes
	}
	if handoff != "" {
		r.Debugf("linkforge api handoff: %s", handoff[:minInt(len(handoff), 140)])
	}
	var token string
	if handoff != "" && (isSafelinkFamily(handoff) || strings.Contains(handoff, "freeshare")) {
		token = queryOf(handoff, "token")
	}
	if token != "" {
		if gateRes, handled := r.tryVplinkGate(token, &trace); handled {
			return gateRes
		}
		variants := r.freeshareProxyVariants()
		for _, variant := range variants {
			earlyTrace := append([]TraceEntry{}, trace...)
			final, err := r.resolveFreeshareToken(token, variant, &earlyTrace, variants)
			if err != nil {
				r.Debugf("freeshare early attempt error: %v", err)
				continue
			}
			if final != "" {
				return r.linkforgeResult(final, earlyTrace, "linkforge", "")
			}
			hitFinish := false
			for _, t := range earlyTrace {
				if strings.Contains(t.URL, VplinkHost) || strings.Contains(t.URL, "/finish?") {
					hitFinish = true
					break
				}
			}
			if hitFinish {
				return failResult("freeshare/safelink chain did not return a per-code destination (final /finish rejected the token)", earlyTrace)
			}
		}
	}
	if handoff == "" {
		client := r.DefaultClient()
		preflight, err := client.Get(start, "")
		if err != nil {
			return failResult(fmt.Sprintf("LinkForge preflight failed: %v", err), trace)
		}
		html := preflight.Text()
		if preflight.Status == 404 || strings.Contains(html, "Link not found") {
			return failResult("LinkForge code not found: "+lastPathPart(start), trace)
		}
		// A plain redirect straight into freeshare can be resolved without a browser.
		if loc := preflight.Location(); loc != "" && preflight.Status >= 300 && preflight.Status < 400 {
			locURL := resolveURL(start, loc)
			if tok := queryOf(locURL, "token"); tok != "" {
				if gateRes, handled := r.tryVplinkGate(tok, &trace); handled {
					return gateRes
				}
				final, err := r.resolveFreeshareToken(tok, r.Opts.Proxy, &trace, r.freeshareProxyVariants())
				if err == nil && final != "" {
					return r.linkforgeResult(final, trace, "linkforge", "")
				}
			}
		}
	}
	if handoff != "" && isAdInvite(handoff) {
		addTrace(&trace, handoff)
		return r.linkforgeResult(handoff, trace, "linkforge-ad-skip", handoff)
	}
	return failResult("LinkForge Turnstile was not solved (no freeshare redirect in browser history)", trace)
}

func lastPathPart(u string) string {
	p := strings.TrimRight(pathOf(u), "/")
	parts := strings.Split(p, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return ""
}

func (r *Resolver) solveTurnstileChain(pageURL, sitekey, action, cdata string) string {
	if token := r.solveAntiTurnstile(pageURL, sitekey, action, cdata); token != "" {
		return token
	}
	if r.Opts.Resolvr {
		if token := r.solveResolvr(pageURL, sitekey, action); token != "" {
			return token
		}
	}
	return ""
}

func (r *Resolver) resolveLinkforgeAPI(start string, trace *[]TraceEntry) (*Result, string) {
	if !r.Opts.AntiTurnstile && !r.Opts.Resolvr {
		return nil, ""
	}
	client := r.DefaultClient()
	preflight, err := client.Get(start, "")
	if err != nil {
		r.Debugf("api preflight failed: %v", err)
		return nil, ""
	}
	html := preflight.Text()
	if preflight.Status == 404 || strings.Contains(html, "Link not found") {
		res := failResult("LinkForge code not found: "+lastPathPart(start), *trace)
		return &res, ""
	}
	sm := sitekeyRe.FindStringSubmatch(html)
	if len(sm) < 2 {
		r.Debugf("api: no Turnstile widget on the LinkForge page")
		return nil, ""
	}
	action := ""
	if am := siteActionRe.FindStringSubmatch(html); len(am) > 1 {
		action = am[1]
	}
	cdata := ""
	if cm := siteCdataRe.FindStringSubmatch(html); len(cm) > 1 {
		cdata = cm[1]
	}
	token := r.solveTurnstileChain(start, sm[1], action, cdata)
	if token == "" {
		return nil, ""
	}
	form := url.Values{"cf-turnstile-response": {token}}
	resp, err := client.PostForm(start, form, start, map[string]string{
		"Origin":           originOf(start),
		"X-Requested-With": "XMLHttpRequest",
		"Accept-Language":  "en-US,en;q=0.9",
		"sec-fetch-site":   "same-origin",
		"sec-fetch-mode":   "navigate",
		"sec-fetch-dest":   "document",
	})
	if err != nil {
		r.Debugf("api post failed: %v", err)
		return nil, ""
	}
	r.Debugf("linkforge api post: %d %s", resp.Status, resp.Location())

	location := resp.Location()
	if resp.Status >= 300 && resp.Status < 400 && location != "" {
		loc := resolveURL(start, location)
		if isSafelinkFamily(loc) {
			r.Debugf("api: safelink family, deferring to browser")
			return nil, loc
		}
	}

	adURL := ""
	handoff := ""
	current := start
	solves := 1
	deadline := time.Now().Add(30 * time.Second)
	for i := 0; i < 16; i++ {
		if time.Now().After(deadline) {
			r.Debugf("api: chain deadline reached")
			break
		}
		body := strings.ReplaceAll(resp.Text(), `\/`, `/`)
		if m := redirectURLRe.FindStringSubmatch(body); len(m) > 1 && m[1] != "" {
			final := m[1]
			if isCatbox(final) {
				r.Debugf("api: catbox placeholder")
				return nil, ""
			}
			if isAdInvite(final) {
				if adURL == "" {
					adURL = final
				}
			} else {
				addTrace(trace, final)
				res := r.linkforgeResult(final, *trace, "linkforge-api", adURL)
				return &res, ""
			}
		}
		if m := telegramDestRe.FindString(body); m != "" {
			if isAdInvite(m) {
				if adURL == "" {
					adURL = m
				}
			} else {
				addTrace(trace, m)
				res := r.linkforgeResult(m, *trace, "linkforge-api", adURL)
				return &res, ""
			}
		}
		location = resp.Location()
		if resp.Status >= 300 && resp.Status < 400 && location != "" {
			nxt := resolveURL(current, location)
			if isTelegramURL(nxt) {
				if isAdInvite(nxt) {
					if adURL == "" {
						adURL = nxt
					}
					break
				}
				addTrace(trace, nxt)
				res := r.linkforgeResult(nxt, *trace, "linkforge-api", adURL)
				return &res, ""
			}
			if strings.Contains(nxt, "freeshare") && strings.Contains(nxt, "/finish") {
				r.Debugf("api: freeshare finish loop")
				break
			}
			current = nxt
			handoff = nxt
			addTrace(trace, current)
			resp, err = r.DefaultClient().Get(current, start)
			if err != nil {
				r.Debugf("api fetch failed: %v", err)
				break
			}
			continue
		}
		if sm := sitekeyRe.FindStringSubmatch(body); len(sm) > 1 && solves < 2 {
			action = ""
			if am := siteActionRe.FindStringSubmatch(body); len(am) > 1 {
				action = am[1]
			}
			cd := ""
			if cm := siteCdataRe.FindStringSubmatch(body); len(cm) > 1 {
				cd = cm[1]
			}
			tok := r.solveTurnstileChain(current, sm[1], action, cd)
			if tok != "" {
				solves++
				host := hostOf(current)
				form := url.Values{"cf-turnstile-response": {tok}}
				resp, err = r.DefaultClient().PostForm(current, form, current, map[string]string{"Origin": originOf(current)})
				if err != nil {
					r.Debugf("api safelink post failed: %v", err)
					break
				}
				handoff = current
				if resp.Status >= 300 && resp.Status < 400 && resp.Location() != "" {
					current = resolveURL(current, resp.Location())
				} else if host != "" {
					current = "https://" + host + "/"
				} else {
					break
				}
				handoff = current
				addTrace(trace, current)
				resp, err = r.DefaultClient().Get(current, current)
				if err != nil {
					break
				}
				continue
			}
		}
		if safe := safeURLRe.FindString(body); safe != "" {
			safeURL := strings.ReplaceAll(safe, "&amp;", "&")
			current = safeURL
			handoff = safeURL
			addTrace(trace, current)
			resp, err = r.DefaultClient().Get(current, current)
			if err != nil {
				r.Debugf("api safe.php fetch failed: %v", err)
				break
			}
			continue
		}
		if actionURL, field, value, ok := tpStep(body); ok {
			actionURL = resolveURL(current, actionURL)
			vals := url.Values{field: {value}}
			resp, err = r.DefaultClient().PostForm(actionURL, vals, current, nil)
			if err != nil {
				r.Debugf("api step post failed: %v", err)
				break
			}
			current = actionURL
			handoff = actionURL
			addTrace(trace, current)
			continue
		}
		if goURL := r.remsoGo(current, body); goURL != "" {
			if isAdInvite(goURL) {
				if adURL == "" {
					adURL = goURL
				}
			} else {
				addTrace(trace, goURL)
				res := r.linkforgeResult(goURL, *trace, "linkforge-api", adURL)
				return &res, ""
			}
		}
		break
	}
	if adURL != "" {
		addTrace(trace, adURL)
		return nil, adURL
	}
	return nil, handoff
}

func tpStep(html string) (action, field, value string, ok bool) {
	loc := tpFormRe.FindStringSubmatchIndex(html)
	if loc == nil {
		return "", "", "", false
	}
	m := tpFormRe.FindStringSubmatch(html)
	if len(m) < 2 {
		return "", "", "", false
	}
	tail := html[loc[1]:]
	im := tpInputRe.FindStringSubmatch(tail)
	if len(im) < 3 {
		return "", "", "", false
	}
	return htmlUnescape(m[1]), im[1], im[2], true
}

func (r *Resolver) remsoGo(pageURL, html string) string {
	if !strings.Contains(html, `id="go-link"`) && !strings.Contains(html, `id='go-link'`) {
		return ""
	}
	vals := url.Values{"_method": {"POST"}, "ab": {"2"}}
	for _, name := range []string{"_csrfToken", "ad_form_data", "_Token[fields]", "_Token[unlocked]"} {
		if v := formValue(html, name); v != "" {
			vals.Set(name, v)
		}
	}
	action := resolveURL(pageURL, "/links/go")
	headers := map[string]string{
		"User-Agent":       UA,
		"Referer":          pageURL,
		"Origin":           originOf(pageURL),
		"X-Requested-With": "XMLHttpRequest",
		"Content-Type":     "application/x-www-form-urlencoded; charset=UTF-8",
		"Accept":           "application/json, text/javascript, */*; q=0.01",
	}
	resp, err := r.DefaultClient().Do("POST", action, headers, []byte(vals.Encode()))
	if err != nil {
		r.Debugf("remso go-link failed: %v", err)
		return ""
	}
	var payload map[string]any
	if json.Unmarshal(resp.Body, &payload) == nil {
		if u, _ := payload["url"].(string); u != "" {
			return u
		}
	}
	return ""
}

func formValue(html, name string) string {
	for _, inp := range inputTagRe2.FindAllString(html, -1) {
		a := attrsOf(inp)
		if a["name"] == name {
			return a["value"]
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// freeshare / safelink hand-off chain
// ---------------------------------------------------------------------------

type freeshareBlockedError struct{ msg string }

func (e *freeshareBlockedError) Error() string { return e.msg }

func isFreeshareBlock(resp *httpx.Response) bool {
	if resp == nil || (resp.Status != 403 && resp.Status != 429) {
		return false
	}
	text := strings.ToLower(strings.ReplaceAll(htmlUnescape(resp.Text()), "&#39;", "'"))
	return strings.Contains(text, "this link isn't working")
}

func (r *Resolver) freeshareGetWithVariants(rawURL string, variants []string, referer string) (*httpx.Response, error) {
	var lastBlocked *httpx.Response
	var lastErr error
	if len(variants) == 0 {
		variants = []string{r.Opts.Proxy}
	}
	for _, variant := range variants {
		h := map[string]string{
			"User-Agent": UA,
			"Accept":     "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		}
		if referer != "" {
			h["Referer"] = referer
		}
		resp, err := r.clientFor(variant).Do("GET", rawURL, h, nil)
		if err != nil {
			lastErr = err
			continue
		}
		if isFreeshareBlock(resp) {
			lastBlocked = resp
			continue
		}
		return resp, nil
	}
	if lastBlocked != nil {
		return nil, &freeshareBlockedError{msg: fmt.Sprintf("freeshare blocked this proxy exit (HTTP %d)", lastBlocked.Status)}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, &freeshareBlockedError{msg: "freeshare blocked this proxy exit"}
}

func (r *Resolver) getFollowingVariant(rawURL, proxy, referer string) (*httpx.Response, string, error) {
	cur := rawURL
	ref := referer
	client := r.clientFor(proxy)
	var resp *httpx.Response
	var err error
	for i := 0; i < 10; i++ {
		h := map[string]string{
			"User-Agent": UA,
			"Accept":     "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		}
		if ref != "" {
			h["Referer"] = ref
		}
		resp, err = client.Do("GET", cur, h, nil)
		if err != nil {
			return nil, cur, err
		}
		if resp.Status >= 300 && resp.Status < 400 && resp.Location() != "" {
			nxt := resolveURL(cur, resp.Location())
			ref, cur = cur, nxt
			continue
		}
		return resp, cur, nil
	}
	return resp, cur, nil
}

func (r *Resolver) resolveFreeshareToken(token, proxy string, trace *[]TraceEntry, variants []string) (string, error) {
	if len(variants) == 0 {
		variants = append([]string{proxy}, r.freeshareProxyVariants()...)
	}
	client := r.clientFor(proxy)
	freeshareURL := "https://" + FreeshareHost + "/?token=" + token
	h := map[string]string{
		"User-Agent":      UA,
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "en-US,en;q=0.9",
		"Referer":         "https://url.shortners.workers.dev/",
	}
	resp, err := client.Do("GET", freeshareURL, h, nil)
	if err != nil {
		return "", err
	}
	if isFreeshareBlock(resp) {
		return "", &freeshareBlockedError{msg: fmt.Sprintf("freeshare token blocked this proxy exit (HTTP %d)", resp.Status)}
	}
	loc := resp.Location()
	if resp.Status < 300 || resp.Status >= 400 || loc == "" {
		r.Debugf("freeshare token miss: %d %d", resp.Status, len(resp.Body))
		return "", nil
	}
	locURL := resolveURL(freeshareURL, loc)
	locHost := hostOf(locURL)
	if locHost == VplinkHost || strings.HasSuffix(locHost, "."+VplinkHost) {
		addTrace(trace, locURL)
		final := r.finishUntilTelegram(locURL, proxy, trace, variants)
		if final != "" {
			r.Debugf("freeshare vplink chain -> %s", final)
		}
		return final, nil
	}
	if locHost == FreeshareHost && strings.Contains(pathOf(locURL), "/finish") {
		return r.finishUntilTelegram(locURL, proxy, trace, variants), nil
	}
	if isSafelinkAliasHost(locHost) {
		addTrace(trace, locURL)
		dest := r.safelinkAliasDestination(locURL, proxy, variants)
		if dest == "" {
			return "", nil
		}
		if isCatbox(dest) || isAdInvite(dest) {
			return "", nil
		}
		final := r.finishUntilTelegram(dest, proxy, trace, variants)
		return final, nil
	}
	addTrace(trace, locURL)
	resp, _, err = r.getFollowingVariant(locURL, proxy, "")
	if err != nil {
		return "", err
	}
	html := strings.ReplaceAll(resp.Text(), `\/`, `/`)
	safe := safeURLRe.FindString(html)
	if safe == "" {
		r.Debugf("remso page had no safe.php URL (len %d)", len(html))
		return "", nil
	}
	safeURL := strings.ReplaceAll(safe, "&amp;", "&")
	addTrace(trace, safeURL)
	host := hostOf(safeURL)
	if host == "" {
		return "", nil
	}
	_, safeFinal, err := r.getFollowingVariant(safeURL, proxy, "")
	if err != nil {
		return "", err
	}
	host = hostOf(safeFinal)
	if host == "" {
		host = hostOf(safeURL)
	}
	resp, _, err = r.getFollowingVariant("https://"+host+"/", proxy, safeFinal)
	if err != nil {
		return "", err
	}
	html = resp.Text()
	m := redirectURLRe.FindStringSubmatch(html)
	if len(m) < 2 {
		resp2, _, err2 := r.getFollowingVariant(safeURL, proxy, "")
		if err2 == nil {
			m = redirectURLRe.FindStringSubmatch(resp2.Text())
		}
	}
	if len(m) < 2 {
		r.Debugf("safelink page had no REDIRECT_URL (len %d)", len(html))
		return "", nil
	}
	final := strings.ReplaceAll(m[1], `\/`, `/`)
	if isCatbox(final) {
		r.Debugf("freeshare/finish returned the catbox placeholder: %s", final)
		return "", nil
	}
	addTrace(trace, final)
	return final, nil
}

func (r *Resolver) finishUntilTelegram(startURL, proxy string, trace *[]TraceEntry, variants []string) string {
	cur := startURL
	for i := 0; i < 8; i++ {
		host := hostOf(cur)
		if host == VplinkHost || strings.HasSuffix(host, "."+VplinkHost) {
			dest := r.vplinkHandoffDestination(cur, variants)
			if dest == "" {
				return ""
			}
			if isCatbox(dest) || isAdInvite(dest) {
				return ""
			}
			cur = dest
			continue
		}
		if isSafelinkAliasHost(host) {
			addTrace(trace, cur)
			dest := r.safelinkAliasDestination(cur, proxy, variants)
			if dest == "" || isCatbox(dest) || isAdInvite(dest) {
				return ""
			}
			cur = dest
			continue
		}
		if host == FreeshareHost && strings.TrimRight(pathOf(cur), "/") == "/finish" {
			addTrace(trace, cur)
			resp, err := r.freeshareGetWithVariants(cur, variants, "")
			if err != nil {
				return ""
			}
			if resp.Status >= 300 && resp.Status < 400 && resp.Location() != "" {
				nxt := resolveURL(cur, resp.Location())
				if isCatbox(nxt) || isAdInvite(nxt) {
					return ""
				}
				if isTelegramURL(nxt) {
					return nxt
				}
				cur = nxt
				continue
			}
			html := resp.Text()
			if resp.Status == 200 {
				m := continueFinish.FindStringSubmatch(html)
				if len(m) > 1 {
					cont := resolveURL(cur, strings.ReplaceAll(htmlUnescape(m[1]), "&amp;", "&"))
					addTrace(trace, cont)
					r2, err := r.freeshareGetWithVariants(cont, variants, cur)
					if err != nil {
						return ""
					}
					if r2.Status >= 300 && r2.Status < 400 && r2.Location() != "" {
						nxt := resolveURL(cont, r2.Location())
						if isCatbox(nxt) || isAdInvite(nxt) {
							return ""
						}
						if isTelegramURL(nxt) {
							return nxt
						}
						cur = nxt
						continue
					}
				}
				return ""
			}
			return ""
		}
		if isCatbox(cur) || isAdInvite(cur) {
			return ""
		}
		if isTelegramURL(cur) {
			return cur
		}
		return ""
	}
	return ""
}

func (r *Resolver) vplinkHandoffDestination(aliasURL string, variants []string) string {
	if len(variants) == 0 {
		variants = r.freeshareProxyVariants()
	}
	for _, variant := range variants {
		if dest := r.vplinkHandoffWalk(aliasURL, variant); dest != "" {
			return dest
		}
	}
	return ""
}

func (r *Resolver) vplinkHandoffWalk(aliasURL, proxy string) string {
	client := r.clientFor(proxy)
	cur, referer := aliasURL, ""
	seen := map[string]bool{}
	for i := 0; i < 25; i++ {
		key := cur + "\n" + referer
		if seen[key] {
			return ""
		}
		seen[key] = true
		h := map[string]string{
			"User-Agent":      MobileUA,
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.9",
		}
		if referer != "" {
			h["Referer"] = referer
		}
		resp, err := client.Do("GET", cur, h, nil)
		if err != nil {
			r.Debugf("vplink handoff fetch failed: %v", err)
			return ""
		}
		if resp.Status >= 300 && resp.Status < 400 && resp.Location() != "" {
			referer, cur = cur, resolveURL(cur, resp.Location())
			continue
		}
		if resp.Status != 200 {
			return ""
		}
		html := resp.Text()
		low := strings.ToLower(html)
		if strings.Contains(low, "vpn detected") || strings.Contains(low, "just a moment") {
			return ""
		}
		if gate := JSRedirectOf(html); gate != "" {
			referer, cur = cur, resolveURL(cur, strings.ReplaceAll(gate, `\/`, `/`))
			continue
		}
		host := hostOf(cur)
		if strings.Contains(html, "learn_more.php") && host != VplinkHost {
			r.Jar.AddSetCookies(host, []string{"adcadg=insurance,online_colleges,study_abroad,finance,loan; path=/"})
			nxt := ""
			if m := learnMoreRe.FindStringSubmatch(html); len(m) > 1 {
				nxt = resolveURL(cur, strings.ReplaceAll(htmlUnescape(m[1]), "&amp;", "&"))
			} else {
				nxt = resolveURL(cur, "/studyinsurances/learn_more.php")
			}
			referer, cur = cur, nxt
			continue
		}
		if (host == VplinkHost || strings.HasSuffix(host, "."+VplinkHost)) && strings.Contains(html, "go-link") {
			if final := r.firstpDestinationAny(html); final != "" {
				return final
			}
			if f := r.ExtractFinal(html); f != nil {
				return f.URL
			}
			return ""
		}
	}
	return ""
}

func (r *Resolver) safelinkAliasDestination(aliasURL, baseProxy string, variants []string) string {
	if len(variants) == 0 {
		variants = r.freeshareProxyVariants()
	}
	for _, variant := range variants {
		resp, _, err := r.getFollowingVariant(aliasURL, variant, "")
		if err != nil {
			continue
		}
		html := strings.ReplaceAll(resp.Text(), `\/`, `/`)
		low := strings.ToLower(html)
		if strings.Contains(low, "vpn detected") || strings.Contains(low, "just a moment") {
			continue
		}
		if dest := r.firstpDestinationAny(html); dest != "" {
			return dest
		}
		gate := JSRedirectOf(html)
		if gate == "" {
			continue
		}
		gateURL := resolveURL(aliasURL, gate)
		opened, loc, err := r.getFollowingVariant(aliasURL, variant, gateURL)
		if err != nil {
			continue
		}
		if loc != aliasURL {
			opened, _, err = r.getFollowingVariant(loc, variant, aliasURL)
			if err != nil {
				continue
			}
		}
		if dest := r.firstpDestinationAny(opened.Text()); dest != "" {
			return dest
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// freeshare token -> pinned VPLINK gate entry
// ---------------------------------------------------------------------------

func (r *Resolver) tryVplinkGate(token string, trace *[]TraceEntry) (Result, bool) {
	if r.Opts.Proxy == "" {
		return Result{}, false
	}
	deadline := time.Now().Add(540 * time.Second)
	rootURL := "https://" + FreeshareHost + "/?token=" + token
	rootHeaders := map[string]string{
		"User-Agent":      UA,
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "en-US,en;q=0.9",
		"Referer":         "https://url.shortners.workers.dev/",
	}
	variants := r.ProxyVariants()
	gateAttempted := false
	lastError := "vplink gate failed"
	var gateTrace []TraceEntry
	for round := 0; round < 2; round++ {
		if time.Now().After(deadline) {
			break
		}
		for _, variant := range variants {
			if time.Now().After(deadline) {
				break
			}
			edge, err := httpx.NewEdgeProxy(variant, r.Opts.Timeout)
			if err != nil {
				continue
			}
			seenIP := map[string]bool{}
			for probe := 0; probe < 2; probe++ {
				ip, err := edge.ProbeIP(VplinkHost, 15*time.Second)
				if err != nil || ip == "" || seenIP[ip] {
					continue
				}
				seenIP[ip] = true
				cli := httpx.NewPinnedClient(edge, ip)
				attemptTrace := []TraceEntry{}
				st, err := cli.Request("GET", rootURL, rootHeaders, nil)
				if err != nil {
					lastError = err.Error()
					cli.Close()
					continue
				}
				r.Debugf("freeshare root %s %d %s", ip, st.Status, st.Location())
				if st.Status < 300 || st.Status >= 400 {
					if st.Status == 403 {
						lastError = "freeshare root blocked this exit (HTTP 403)"
					} else {
						lastError = fmt.Sprintf("freeshare root HTTP %d", st.Status)
					}
					cli.Close()
					continue
				}
				loc := resolveURL(rootURL, st.Location())
				host := hostOf(loc)
				rotations := 0
				for !(host == VplinkHost || strings.HasSuffix(host, "."+VplinkHost)) && rotations < 4 {
					r.Jar.RemovePrefix("tg_gate_")
					st2, err2 := cli.Request("GET", rootURL, rootHeaders, nil)
					if err2 != nil {
						loc = ""
						break
					}
					if st2.Status < 300 || st2.Status >= 400 {
						loc = ""
						break
					}
					loc = resolveURL(rootURL, st2.Location())
					host = hostOf(loc)
					rotations++
				}
				if host == VplinkHost || strings.HasSuffix(host, "."+VplinkHost) {
					gateAttempted = true
					addTrace(&attemptTrace, loc)
					g := &gateSession{
						cli: cli, targetIP: ip, aliasURL: loc, deadline: deadline,
						proxyURL: variant,
					}
					res, gerr := r.resolveGateSession(g, attemptTrace)
					if gerr == nil {
						cli.Close()
						for _, t := range res.Trace {
							addTrace(trace, t.URL)
						}
						res.Trace = append([]TraceEntry{}, *trace...)
						res.Steps = len(res.Trace)
						return res, true
					}
					lastError = gerr.Error()
					gateTrace = attemptTrace
					r.Debugf("vplink gate failed %s: %v", ip, gerr)
					cli.Close()
					continue
				}
				if loc != "" {
					r.Debugf("freeshare legacy destination %s", loc[:minInt(len(loc), 100)])
					cli.Close()
					if !gateAttempted {
						return Result{}, false
					}
					continue
				}
				cli.Close()
			}
		}
		if round < 1 {
			time.Sleep(5 * time.Second)
		}
	}
	if gateAttempted {
		for _, t := range gateTrace {
			addTrace(trace, t.URL)
		}
		return failResult("vplink gate did not return a per-code destination: "+lastError, *trace), true
	}
	return Result{}, false
}
