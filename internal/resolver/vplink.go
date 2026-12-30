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

type GatePage struct {
	ActionURL string
	Fields    map[string]string
	Arotok    string
	Payload   map[string]any
	Waitsec   int
	Sitekey   string
	Action    string
	Cdata     string
}

var (
	formRe     = regexp.MustCompile(`(?is)<form\b[^>]*id=["']go-link["'][^>]*action=["']([^"']+)["'][^>]*>([\s\S]*?)</form>`)
	formRe2    = regexp.MustCompile(`(?is)<form\b[^>]*action=["']([^"']*)["'][^>]*id=["']go-link["'][^>]*>([\s\S]*?)</form>`)
	inputRe    = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrRe     = regexp.MustCompile(`(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	aroSetupRe = regexp.MustCompile(`(?is)AroShield\.setup\(\{([\s\S]*?)\}\)`)
	aroTokenRe = regexp.MustCompile(`(?is)token:\s*["']([^"']+)["']`)
	waitSecRe  = regexp.MustCompile(`(?is)waitSec:\s*(\d+)`)
	siteCfgRe  = regexp.MustCompile(`(?is)sitekey:\s*"([^"]+)"[\s\S]*?action:\s*"([^"]+)"[\s\S]*?cData:\s*"([^"]+)"`)
	metaRe     = regexp.MustCompile(`(?is)(?:window\.location\.href|document\.location\.href|window\.location|location\.href)\s*=\s*["']([^"']+)["']`)
	linksGoRe  = regexp.MustCompile(`(?is)"url"\s*:\s*"([^"]*)"`)
)

func attrsOf(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		if len(m) < 4 {
			continue
		}
		k := strings.ToLower(m[1])
		v := m[2]
		if v == "" && m[3] != "" {
			v = m[3]
		}
		out[k] = htmlUnescape(v)
	}
	return out
}

func htmlUnescape(s string) string {
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&quot;", `"`)
	s = strings.ReplaceAll(s, "&#039;", "'")
	s = strings.ReplaceAll(s, "&#39;", "'")
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")
	return s
}

func parseGatePage(h string) *GatePage {
	m := formRe.FindStringSubmatch(h)
	if len(m) < 3 {
		m = formRe2.FindStringSubmatch(h)
	}
	if len(m) < 3 {
		return nil
	}
	fields := map[string]string{}
	for _, inp := range inputRe.FindAllString(m[2], -1) {
		a := attrsOf(inp)
		if name := a["name"]; name != "" {
			fields[name] = a["value"]
		}
	}
	sm := aroSetupRe.FindStringSubmatch(h)
	if len(sm) < 2 {
		return nil
	}
	am := aroTokenRe.FindStringSubmatch(sm[1])
	cm := siteCfgRe.FindStringSubmatch(h)
	if len(am) < 2 || len(cm) < 4 {
		return nil
	}
	tok := am[1]
	payload := map[string]any{}
	if p0 := strings.SplitN(tok, ".", 2)[0]; p0 != "" {
		if raw := decodeBase64Loose(p0); raw != "" {
			_ = json.Unmarshal([]byte(raw), &payload)
		}
	}
	waitsec := 7
	if wm := waitSecRe.FindStringSubmatch(sm[1]); len(wm) > 1 {
		var n int
		_, _ = fmt.Sscanf(wm[1], "%d", &n)
		if n > 0 {
			waitsec = n
		}
	}
	_, _ = url.Parse(m[1])
	return &GatePage{
		ActionURL: m[1], Fields: fields, Arotok: tok, Payload: payload,
		Waitsec: waitsec, Sitekey: cm[1], Action: cm[2], Cdata: cm[3],
	}
}

func payloadStr(p map[string]any, key string) string {
	if v, ok := p[key].(string); ok {
		return v
	}
	return ""
}

func payloadFloat(p map[string]any, key string) float64 {
	switch v := p[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	}
	return 0
}

type gateSession struct {
	cli       *httpx.PinnedClient
	targetIP  string
	aliasURL  string
	proxyURL  string
	host      string
	ua        string
	clearance *ClearanceData
	tAlias    time.Time
	deadline  time.Time
	depth     int
}

func (g *gateSession) gateHost() string {
	if g.host != "" {
		return g.host
	}
	return VplinkHost
}

func (g *gateSession) userAgent() string {
	if g.ua != "" {
		return g.ua
	}
	return UA
}

func (r *Resolver) openAliasPage(g *gateSession) (*GatePage, string, string, error) {
	alias := g.aliasURL
	host := g.gateHost()
	headers := map[string]string{"User-Agent": g.userAgent(), "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9"}
	st, err := g.cli.Request("GET", alias, headers, nil)
	if err != nil {
		return nil, "", "", err
	}
	g.tAlias = time.Now()
	r.Debugf("gate alias %s %d %d", alias, st.Status, len(st.Body))
	if st.Status != 200 {
		return nil, "", "", fmt.Errorf("vplink alias HTTP %d", st.Status)
	}
	low := strings.ToLower(st.Text())
	if strings.Contains(low, "vpn detected") || strings.Contains(low, "just a moment") {
		return nil, "", "", fmt.Errorf("vplink gate blocked on this edge exit")
	}
	if strings.Contains(st.Text(), "go-link") {
		if p := parseGatePage(st.Text()); p != nil {
			return p, alias, "https://vplink.in/", nil
		}
	}
	m := metaRe.FindStringSubmatch(st.Text())
	if len(m) < 2 {
		return nil, "", "", fmt.Errorf("vplink opening page had no gate redirect")
	}
	gateURL := resolveURL(alias, strings.ReplaceAll(m[1], `\/`, `/`))
	pu, _ := url.Parse(gateURL)
	seg := ""
	if pu != nil {
		parts := strings.Split(strings.Trim(pu.Path, "/"), "/")
		if len(parts) > 0 {
			seg = parts[0]
		}
	}
	learnPath := "/learn_more.php"
	if seg != "" {
		learnPath = "/" + seg + "/learn_more.php"
	}
	learnURL := fmt.Sprintf("%s://%s%s", pu.Scheme, pu.Host, learnPath)
	if host != VplinkHost {
		learnURL = gateURL
	}
	// Prime refrer/gt gate cookies exactly as the partner learn_more hop does.
	primeHeaders := map[string]string{"User-Agent": g.userAgent(), "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9", "Referer": learnURL}
	_, _ = g.cli.Request("GET", alias, primeHeaders, nil)
	r.Debugf("gate referer primed %s", learnURL)
	remaining := g.tAlias.Add(time.Duration(r.Opts.CooldownSeconds * float64(time.Second))).Sub(time.Now())
	if remaining > 5*time.Second {
		r.Progress("vplink: waiting %ds for alias cooldown...", int(remaining.Seconds()))
	}
	target := time.Now().Add(maxDuration(0, remaining))
	for {
		left := time.Until(target)
		if left <= 0 {
			break
		}
		if time.Now().After(g.deadline) {
			return nil, "", "", fmt.Errorf("vplink gate deadline reached")
		}
		step := 20 * time.Second
		if left < step {
			step = left
		}
		time.Sleep(step)
		if time.Now().After(target) {
			break
		}
		_, _ = g.cli.Request("GET", "https://"+host+"/cdn-cgi/speculation", map[string]string{"User-Agent": g.userAgent(), "Accept": "text/event-stream"}, nil)
	}
	for attempt := 0; attempt < 12; attempt++ {
		if time.Now().After(g.deadline) {
			return nil, "", "", fmt.Errorf("vplink gate deadline reached")
		}
		st2, err := g.cli.Request("GET", alias, map[string]string{
			"User-Agent": g.userAgent(), "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.9", "Referer": learnURL,
		}, nil)
		if err != nil {
			r.Debugf("gate open fetch error attempt %d: %v", attempt+1, err)
			time.Sleep(2 * time.Second)
			continue
		}
		r.Debugf("gate open fetch %d %d attempt %d age %.1f", st2.Status, len(st2.Body), attempt+1, time.Since(g.tAlias).Seconds())
		if st2.Status == 200 {
			low2 := strings.ToLower(st2.Text())
			if strings.Contains(low2, "vpn detected") || strings.Contains(low2, "just a moment") {
				return nil, "", "", fmt.Errorf("vplink open page blocked on this edge exit")
			}
			if strings.Contains(st2.Text(), "go-link") {
				if p := parseGatePage(st2.Text()); p != nil {
					return p, alias, learnURL, nil
				}
			}
		}
		time.Sleep(2 * time.Second)
		_, _ = g.cli.Request("GET", "https://"+host+"/cdn-cgi/speculation", map[string]string{"User-Agent": g.userAgent(), "Accept": "text/event-stream"}, nil)
	}
	return nil, "", "", fmt.Errorf("vplink open page was not ready")
}

func (r *Resolver) resolveVplinkDirect(start string, trace []TraceEntry) Result {
	addTrace(&trace, start)
	host := hostOf(start)
	if host == "" {
		host = VplinkHost
	}
	deadline := time.Now().Add(540 * time.Second)
	for _, variant := range r.ProxyVariants() {
		if time.Now().After(deadline) {
			return failResult("vplink direct gate deadline reached", trace)
		}
		edge, err := httpx.NewEdgeProxy(variant, r.Opts.Timeout)
		if err != nil {
			continue
		}
		ip, err := edge.ProbeIP(host, 15*time.Second)
		if err != nil || ip == "" {
			continue
		}
		r.Debugf("edge exit %s", ip)
		cli := httpx.NewPinnedClient(edge, ip)
		g := &gateSession{cli: cli, targetIP: ip, aliasURL: start, proxyURL: variant, host: host, deadline: deadline}
		res, err := r.resolveGateSession(g, trace)
		cli.Close()
		if err == nil {
			return res
		}
		r.Debugf("direct gate failed %s: %v", ip, err)
		trace = trace[:len(trace)-1]
		addTrace(&trace, start)
	}
	return failResult("vplink direct gate failed", trace)
}

func (r *Resolver) resolveGateSession(g *gateSession, trace []TraceEntry) (Result, error) {
	if time.Now().After(g.deadline) {
		return Result{}, fmt.Errorf("vplink gate deadline reached")
	}
	host := g.gateHost()
	if g.depth == 0 && r.Opts.LocalSolver && g.clearance == nil {
		if clr := r.solveCloudflareClearance(g.proxyURL, host); clr != nil {
			if clr.ExitIP != g.targetIP {
				r.Debugf("gate clearance exit %s re-pinning from %s", clr.ExitIP, g.targetIP)
				g.cli.Close()
				g.cli.TargetIP = clr.ExitIP
				g.targetIP = clr.ExitIP
			}
			g.ua = clr.UserAgent
			g.clearance = clr
		}
	}
	page, openURL, openRef, err := r.openAliasPage(g)
	if err != nil {
		return Result{}, err
	}
	r.Debugf("gate open %s age %.1f", openURL, time.Since(g.tAlias).Seconds())
	if payloadStr(page.Payload, "ip") != g.targetIP {
		return Result{}, fmt.Errorf("session exit mismatch: token IP %s != pinned %s", payloadStr(page.Payload, "ip"), g.targetIP)
	}
	attempts := 0
	maxAttempts := 4
	if r.Opts.Resolvr {
		maxAttempts = 2
	}
	var token string
	var finalPage *GatePage
	solvePage := page
	usedAnti := false
	for attempts < maxAttempts {
		r.Progress("vplink: solving verification (attempt %d/%d)...", attempts+1, maxAttempts)
		solved := r.solveAntiTurnstile(openURL, solvePage.Sitekey, solvePage.Action, solvePage.Cdata)
		usedAnti = solved != ""
		if solved == "" && r.Opts.Resolvr {
			solved = r.solveResolvr(openURL, solvePage.Sitekey, solvePage.Action)
		}
		attempts++
		if solved == "" {
			r.Debugf("turnstile attempt %d failed", attempts)
			st, err := g.cli.Request("GET", openURL, map[string]string{"User-Agent": g.userAgent(), "Accept": "text/html", "Referer": openRef}, nil)
			if err == nil && st.Status == 200 {
				if np := parseGatePage(st.Text()); np != nil && payloadStr(np.Payload, "ip") == g.targetIP {
					solvePage = np
				}
			}
			continue
		}
		st, err := g.cli.Request("GET", openURL, map[string]string{"User-Agent": g.userAgent(), "Accept": "text/html", "Referer": openRef}, nil)
		if err != nil || st.Status != 200 {
			continue
		}
		fresh := parseGatePage(st.Text())
		if fresh == nil {
			continue
		}
		if payloadStr(fresh.Payload, "ip") != g.targetIP {
			return Result{}, fmt.Errorf("fresh token IP does not match pinned edge exit")
		}
		if fresh.Sitekey != solvePage.Sitekey || fresh.Action != solvePage.Action || fresh.Cdata != solvePage.Cdata {
			r.Debugf("captcha params changed; re-solving")
			solvePage = fresh
			continue
		}
		token = solved
		finalPage = fresh
		break
	}
	if token == "" || finalPage == nil {
		return Result{}, fmt.Errorf("VPLINK Turnstile was not solved")
	}
	postGo := func(tokenVal string, pageVal *GatePage) (*httpx.Response, error) {
		tokTs := payloadFloat(pageVal.Payload, "ts")
		if tokTs == 0 {
			tokTs = float64(time.Now().Unix())
		}
		releaseAt := time.Unix(int64(tokTs), 0).Add(time.Duration(r.Opts.TokenMinAge * float64(time.Second)))
		rem := time.Until(releaseAt)
		r.Debugf("release wait %.1f session age %.1f token age %.1f", rem.Seconds(), time.Since(g.tAlias).Seconds(), time.Since(time.Unix(int64(tokTs), 0)).Seconds())
		if rem > 0 {
			if rem > 5*time.Second {
				r.Progress("vplink: waiting %ds for gate timer...", int(rem.Seconds()))
			}
			time.Sleep(rem)
		}
		if g.clearance != nil {
			for _, c := range g.clearance.Cookies {
				name, _ := c["name"].(string)
				val, _ := c["value"].(string)
				if name != "" {
					g.cli.Jar.AddSetCookies(host, []string{name + "=" + val + "; path=/"})
				}
			}
		}
		g.cli.Jar.AddSetCookies(host, []string{"ab=2; path=/", "PHPREFS=full; path=/"})
		r.Debugf("post cookies %d", len(g.cli.Jar.Cookies))
		vals := url.Values{}
		for k, v := range pageVal.Fields {
			vals.Set(k, v)
		}
		vals.Set("_method", "POST")
		vals.Set("arolinks_sec_token", pageVal.Arotok)
		vals.Set("cf-turnstile-response", tokenVal)
		headers := map[string]string{}
		if g.clearance != nil {
			for k, v := range g.clearance.Headers {
				kl := strings.ToLower(k)
				switch kl {
				case "cookie", "host", "content-length", "accept-encoding", "accept", "referer", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "upgrade-insecure-requests":
					continue
				}
				headers[kl] = v
			}
		}
		headers["user-agent"] = g.userAgent()
		headers["accept"] = "application/json, text/javascript, */*; q=0.01"
		if headers["accept-language"] == "" {
			headers["accept-language"] = "en-US,en;q=0.9"
		}
		headers["content-type"] = "application/x-www-form-urlencoded; charset=UTF-8"
		headers["x-requested-with"] = "XMLHttpRequest"
		headers["origin"] = "https://" + host
		headers["referer"] = openURL
		if headers["sec-ch-ua"] == "" {
			headers["sec-ch-ua"] = `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`
		}
		if headers["sec-ch-ua-mobile"] == "" {
			headers["sec-ch-ua-mobile"] = "?0"
		}
		if headers["sec-ch-ua-platform"] == "" {
			headers["sec-ch-ua-platform"] = `"Linux"`
		}
		headers["sec-fetch-site"] = "same-origin"
		headers["sec-fetch-mode"] = "cors"
		headers["sec-fetch-dest"] = "empty"
		headers["dnt"] = "1"
		return g.cli.Request("POST", "https://"+host+"/links/go", headers, []byte(vals.Encode()))
	}
	resp, err := postGo(token, finalPage)
	if err != nil {
		return Result{}, err
	}
	if usedAnti && resp.Status == 403 && (strings.Contains(strings.ToLower(resp.Text()), "just a moment") || strings.Contains(strings.ToLower(httpx.HeaderGet(resp.Headers, "cf-mitigated")), "challenge")) {
		r.Debugf("links/go challenged; trying AntiCloudflare clearance")
		cookieToken := r.solveAntiCloudflare("https://"+host+"/links/go", g.proxyURL)
		if cookieToken != "" {
			rawCookies := []string{}
			for _, part := range strings.Split(cookieToken, ";") {
				part = strings.TrimSpace(part)
				if strings.Contains(part, "=") {
					rawCookies = append(rawCookies, part+"; path=/")
				}
			}
			g.cli.Jar.AddSetCookies(VplinkHost, rawCookies)
			resp, err = postGo(token, finalPage)
			if err != nil {
				return Result{}, err
			}
		}
	}
	if resp.Status != 200 {
		return Result{}, fmt.Errorf("vplink links/go HTTP %d", resp.Status)
	}
	var payload map[string]any
	_ = json.Unmarshal(resp.Body, &payload)
	red, _ := payload["url"].(string)
	if !strings.HasPrefix(red, "http") && !strings.HasPrefix(red, "/") {
		return Result{}, fmt.Errorf("vplink links/go did not return a destination URL")
	}
	redAbs := resolveURL(openURL, red)
	if isTelegramURL(redAbs) || isBypasserCompletionURL(redAbs) {
		addTrace(&trace, redAbs)
		return okResult(redAbs, "vplink-gate", trace), nil
	}
	if !strings.Contains(red, "redirect.php") {
		return Result{}, fmt.Errorf("vplink links/go returned no redirect token")
	}
	rp, _ := url.Parse(redAbs)
	if rp != nil && rp.Path == "/redirect.php" {
		rp.Path = "/redirect.php/"
	}
	redirectURL := rp.String()
	rresp, err := g.cli.Request("GET", redirectURL, map[string]string{"User-Agent": g.userAgent(), "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Referer": openURL}, nil)
	if err != nil {
		return Result{}, err
	}
	loc := rresp.Location()
	r.Debugf("redirect.php %d %s", rresp.Status, loc)
	if rresp.Status < 300 || rresp.Status >= 400 || loc == "" {
		return Result{}, fmt.Errorf("vplink redirect.php HTTP %d without Location", rresp.Status)
	}
	finish := resolveURL(redirectURL, loc)
	if isTelegramURL(finish) || isBypasserCompletionURL(finish) {
		addTrace(&trace, finish)
		return okResult(finish, "vplink-gate", trace), nil
	}
	if !strings.Contains(finish, "freeshare") && !strings.Contains(finish, "telegram") && !strings.Contains(finish, "t.me") {
		return Result{}, fmt.Errorf("vplink redirect landed on an unexpected host")
	}
	addTrace(&trace, finish)
	time.Sleep(8 * time.Second)
	fresp, err := g.cli.Request("GET", finish, map[string]string{
		"User-Agent": g.userAgent(),
		"Accept":     "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8",
		"Referer":    "https://vplink.in/",
	}, nil)
	if err != nil {
		return Result{}, err
	}
	r.Debugf("finish %d %s %d", fresp.Status, fresp.Location(), len(fresp.Body))
	if fresp.Status >= 300 && fresp.Status < 400 && fresp.Location() != "" {
		final := resolveURL(finish, fresp.Location())
		if isTelegramURL(final) || isBypasserCompletionURL(final) {
			addTrace(&trace, final)
			return okResult(final, "vplink-gate", trace), nil
		}
		if fhostIsVplink(final) && g.depth < 4 {
			addTrace(&trace, final)
			ng := &gateSession{cli: g.cli, targetIP: g.targetIP, aliasURL: final, proxyURL: g.proxyURL, host: g.host, ua: g.ua, clearance: g.clearance, deadline: g.deadline, depth: g.depth + 1}
			return r.resolveGateSession(ng, trace)
		}
		return Result{}, fmt.Errorf("finish redirected to %s", final)
	}
	if fresp.Status == 200 && strings.Contains(fresp.Text(), "Almost there") && g.depth < 4 {
		recoverRe := regexp.MustCompile(`(?is)href=["']([^"']*/finish\?[^"']*recover=1[^"']*)["']`)
		rm := recoverRe.FindStringSubmatch(fresp.Text())
		if len(rm) > 1 {
			cont := resolveURL(finish, strings.ReplaceAll(htmlUnescape(rm[1]), "&amp;", "&"))
			r2, err := g.cli.Request("GET", cont, map[string]string{"User-Agent": g.userAgent(), "Referer": finish}, nil)
			if err == nil {
				r2loc := r2.Location()
				r.Debugf("finish recover %d %s", r2.Status, r2loc)
				if r2.Status >= 300 && r2.Status < 400 && r2loc != "" {
					nxt := resolveURL(cont, r2loc)
					if isTelegramURL(nxt) || isBypasserCompletionURL(nxt) {
						addTrace(&trace, nxt)
						return okResult(nxt, "vplink-gate", trace), nil
					}
					if fhostIsVplink(nxt) {
						addTrace(&trace, nxt)
						ng := &gateSession{cli: g.cli, targetIP: g.targetIP, aliasURL: nxt, proxyURL: g.proxyURL, host: g.host, ua: g.ua, clearance: g.clearance, deadline: g.deadline, depth: g.depth + 1}
						return r.resolveGateSession(ng, trace)
					}
				}
			}
		}
		return Result{}, fmt.Errorf("freeshare recover did not reach Telegram or a vplink alias")
	}
	return Result{}, fmt.Errorf("freeshare finish rejected the token (HTTP %d, %d bytes)", fresp.Status, len(fresp.Body))
}

func isBypasserCompletionURL(u string) bool {
	pu, err := url.Parse(u)
	if err != nil || strings.ToLower(pu.Hostname()) != BypasserHost {
		return false
	}
	if !strings.HasPrefix(pu.Path, "/c/") {
		return false
	}
	rest := strings.TrimPrefix(pu.Path, "/c/")
	rest = strings.TrimSuffix(rest, "/")
	return rest != "" && !strings.Contains(rest, "/")
}

func fhostIsVplink(u string) bool {
	pu, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := strings.ToLower(pu.Hostname())
	return h == VplinkHost || strings.HasSuffix(h, "."+VplinkHost)
}

func resolveURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
