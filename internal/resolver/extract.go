package resolver

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"time"

	"slbhybrid/internal/httpx"
)

var (
	jsRedirectRe = regexp.MustCompile(`(?is)(?:window|document)\.location(?:\.href)?\s*=\s*["']([^"']+)["']`)
	jsAssignRe   = regexp.MustCompile(`(?is)location\.(?:assign|replace)\(\s*["']([^"']+)["']`)
	titleRe      = regexp.MustCompile(`(?is)<title>([^<]*)</title>`)
	expiredTitle = regexp.MustCompile(`(?is)<title>\s*(?:link )?expired\s*</title>`)
	paraRe       = regexp.MustCompile(`(?is)<p[^>]*>(.*?)</p>`)
	tagRe        = regexp.MustCompile(`(?s)<[^>]+>`)
	firstpURLRe  = regexp.MustCompile(`(?is)var\s+firstp\s*=\s*\{[\s\S]*?\burl\s*:\s*["']([^"']+)["']`)
	firstpAsgnRe = regexp.MustCompile(`(?is)firstp\.url\s*=\s*["']([^"']+)["']`)
	base64Re     = regexp.MustCompile(`aHR0cHM6Ly9[A-Za-z0-9+/=_-]+|aHR0cDovL[A-Za-z0-9+/=_-]+`)
	siteCdataRe  = regexp.MustCompile(`(?i)data-cdata=["']([^"']+)["']`)
	getLinkRes   = []*regexp.Regexp{
		regexp.MustCompile(`(?is)<a[^>]*class=["'][^"']*(?:get-link|gt-link)[^"']*["'][^>]*href=["']([^"']+)["']`),
		regexp.MustCompile(`(?is)<a[^>]*href=["']([^"']+)["'][^>]*class=["'][^"']*(?:get-link|gt-link)[^"']*["']`),
		regexp.MustCompile(`(?is)id=["'](?:get-link|gt-link)["'][^>]*href=["']([^"']+)["']`),
		regexp.MustCompile(`(?is)href=["']([^"']+)["'][^>]*id=["'](?:get-link|gt-link)["']`),
	}
	fallbackLinkRe = regexp.MustCompile(`(?is)<a[^>]*>([^<]{0,60})</a>`)
	hrefRe         = regexp.MustCompile(`(?is)href=["']([^"']+)["']`)
	jsCookieRe     = regexp.MustCompile(`(?is)document\.cookie\s*=\s*["']([^"']+)["']`)
)

var gateHosts = []string{
	"vplink.in", "pipefitter.in", "entiredust.in", "krishitalk.com", "luresult.in",
	"google.", "facebook.", "doubleclick.", "cloudflare", "gstatic.", "googletag",
	"t.me/+", "w3.org", "gravatar.",
}
var gateURLMarkers = []string{
	"learn_more.php", "studydegree", "studyeducations", "insurcnscesstudiiss", "uiso=",
	"degreehubs=", "eduuniversty=", "/wp-", "wp-json", "wp-comments", "/feed", "#respond",
}

func IsCandidateFinalURL(u string) bool {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return false
	}
	pu, err := url.Parse(u)
	if err != nil || pu.Hostname() == "" {
		return false
	}
	host := strings.ToLower(pu.Hostname())
	if host == "files.catbox.moe" {
		return false
	}
	lowU := strings.ToLower(u)
	if strings.HasPrefix(lowU, "https://t.me/+") || strings.HasPrefix(lowU, "http://t.me/+") ||
		strings.HasPrefix(lowU, "https://telegram.me/+") || strings.HasPrefix(lowU, "http://telegram.me/+") {
		return false
	}
	for _, g := range gateHosts {
		if strings.Contains(host, g) || strings.Contains(u, g) {
			return false
		}
	}
	low := strings.ToLower(u)
	for _, m := range gateURLMarkers {
		if strings.Contains(low, m) {
			return false
		}
	}
	return true
}

func JSRedirectOf(h string) string {
	if m := jsRedirectRe.FindStringSubmatch(h); len(m) > 1 {
		return strings.ReplaceAll(m[1], `\/`, `/`)
	}
	if m := jsAssignRe.FindStringSubmatch(h); len(m) > 1 {
		return strings.ReplaceAll(m[1], `\/`, `/`)
	}
	return ""
}

func IsAntibot(h string) bool {
	return strings.Contains(h, "wsidchk") || strings.Contains(h, "Please wait while your request is being verified")
}

func IsCloudflareChallenge(h string) bool {
	m := titleRe.FindStringSubmatch(h)
	title := ""
	if len(m) > 1 {
		title = strings.ToLower(m[1])
	}
	wall := strings.Contains(title, "just a moment") || strings.Contains(title, "attention required") ||
		strings.Contains(title, "verifying you are human") || strings.Contains(title, "verifikasi anda manusia")
	if !wall {
		return false
	}
	low := strings.ToLower(h)
	return strings.Contains(low, "challenge-platform") || strings.Contains(low, "cf_chl_") ||
		strings.Contains(low, "__cf$cv$params") || strings.Contains(low, "cf_clearance") ||
		strings.Contains(low, "cloudflare")
}

func IsOpeningPage(h string) bool {
	return strings.Contains(h, "Please Wait") && strings.Contains(h, "Opening Link")
}

func ExpiredSharePage(h string) string {
	if len(h) > 4096 || strings.Contains(strings.ToLower(h), "<script") {
		return ""
	}
	if !expiredTitle.MatchString(h) {
		return ""
	}
	text := ""
	if m := paraRe.FindStringSubmatch(h); len(m) > 1 {
		text = strings.TrimSpace(html.UnescapeString(tagRe.ReplaceAllString(m[1], "")))
	}
	if text == "" {
		text = "link expired"
	}
	return text
}

func (r *Resolver) FirstpDecode(h string) string {
	if r.Rust != nil {
		if v := r.rustString("firstp_decode", map[string]any{"html": h}, "destination"); v != "" {
			return v
		}
	}
	m := firstpURLRe.FindStringSubmatch(h)
	if len(m) < 2 {
		m = firstpAsgnRe.FindStringSubmatch(h)
	}
	if len(m) < 2 {
		return ""
	}
	raw := strings.ReplaceAll(html.UnescapeString(m[1]), `\/`, `/`)
	if pu, err := url.Parse(raw); err == nil {
		for _, vals := range pu.Query() {
			for _, v := range vals {
				if len(v) >= 16 {
					if dec := decodeBase64Loose(v); strings.HasPrefix(strings.ToLower(dec), "http") {
						return dec
					}
				}
			}
		}
	}
	return raw
}

func FirstpFinalOf(h string) string {
	dest := ""
	// Use regex directly so this helper works without Rust.
	m := firstpURLRe.FindStringSubmatch(h)
	if len(m) < 2 {
		m = firstpAsgnRe.FindStringSubmatch(h)
	}
	if len(m) < 2 {
		return ""
	}
	raw := strings.ReplaceAll(html.UnescapeString(m[1]), `\/`, `/`)
	if pu, err := url.Parse(raw); err == nil {
		for _, vals := range pu.Query() {
			for _, v := range vals {
				if len(v) >= 16 {
					if dec := decodeBase64Loose(v); dec != "" && strings.HasPrefix(strings.ToLower(dec), "http") {
						dest = dec
					}
				}
			}
		}
	}
	if dest == "" {
		dest = raw
	}
	if IsCandidateFinalURL(dest) {
		return dest
	}
	return ""
}

func GetLinkOf(h string) string {
	for _, re := range getLinkRes {
		for _, m := range re.FindAllStringSubmatch(h, -1) {
			if len(m) > 1 && IsCandidateFinalURL(m[1]) {
				return m[1]
			}
		}
	}
	return ""
}

func FallbackGetLink(h string) string {
	for _, m := range fallbackLinkRe.FindAllStringSubmatch(h, -1) {
		if len(m) < 2 {
			continue
		}
		text := strings.TrimSpace(m[1])
		low := strings.ToLower(text)
		if !strings.Contains(low, "get link") && !strings.Contains(low, "lanjut") &&
			!strings.Contains(low, "download") && !strings.Contains(low, "continue") {
			continue
		}
		hm := hrefRe.FindStringSubmatch(m[0])
		if len(hm) > 1 && IsCandidateFinalURL(hm[1]) {
			return hm[1]
		}
	}
	return ""
}

func Base64FinalOf(h string) string {
	for _, s := range base64Re.FindAllString(h, -1) {
		dec := decodeBase64Loose(s)
		if dec != "" && IsCandidateFinalURL(dec) {
			return dec
		}
	}
	return ""
}

type FoundFinal struct {
	URL string
	Via string
}

func (r *Resolver) ExtractFinal(h string) *FoundFinal {
	if u := GetLinkOf(h); u != "" {
		return &FoundFinal{URL: u, Via: "get-link"}
	}
	if u := FirstpFinalOf(h); u != "" {
		return &FoundFinal{URL: u, Via: "firstp"}
	}
	if r.Rust != nil && strings.Contains(h, "firstp") {
		if u := r.rustString("firstp_decode", map[string]any{"html": h}, "destination"); u != "" && IsCandidateFinalURL(u) {
			return &FoundFinal{URL: u, Via: "firstp"}
		}
	}
	if u := Base64FinalOf(h); u != "" {
		return &FoundFinal{URL: u, Via: "base64"}
	}
	if u := FallbackGetLink(h); u != "" {
		return &FoundFinal{URL: u, Via: "fallback"}
	}
	return nil
}

func (r *Resolver) StoreJSCookies(h, host string) {
	for _, m := range jsCookieRe.FindAllStringSubmatch(h, -1) {
		if len(m) < 2 {
			continue
		}
		part := strings.TrimSpace(strings.Split(m[1], ";")[0])
		if strings.Contains(part, "=") && !strings.Contains(part, "expires=") {
			r.Jar.AddSetCookies(host, []string{part + "; path=/"})
		}
	}
}

type Page struct {
	Kind    string // html or redirect
	Status  int
	URL     string
	Headers map[string]string
	Body    string
}

func (r *Resolver) FetchPage(client *httpx.Client, rawURL, referer string) (*Page, error) {
	headers := map[string]string{}
	if referer != "" {
		headers["Referer"] = referer
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.Get(rawURL, referer)
		if err != nil {
			lastErr = err
			time.Sleep(800 * time.Millisecond)
			continue
		}
		if loc := resp.Location(); loc != "" && resp.Status >= 300 && resp.Status < 400 {
			base, _ := url.Parse(rawURL)
			ref, _ := url.Parse(loc)
			return &Page{Kind: "redirect", Status: resp.Status, URL: base.ResolveReference(ref).String(), Headers: resp.Headers}, nil
		}
		if (resp.Status >= 500 || len(resp.Body) == 0) && attempt < 2 {
			time.Sleep(time.Duration(1200*(attempt+1)) * time.Millisecond)
			continue
		}
		host := ""
		if pu, err := url.Parse(rawURL); err == nil {
			host = pu.Hostname()
		}
		body := resp.Text()
		r.StoreJSCookies(body, host)
		return &Page{Kind: "html", Status: resp.Status, URL: rawURL, Headers: resp.Headers, Body: body}, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("fetch failed: %s", rawURL)
	}
	return nil, lastErr
}
