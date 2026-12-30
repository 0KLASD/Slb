package resolver

import "testing"

func TestParseGatePageAndFinalExtraction(t *testing.T) {
	html := `<!doctype html><html><head><title>VPLINK</title></head><body>
<form id="go-link" action="/links/go" method="post">
<input name="_method" value="POST"><input name="_csrfToken" value="csrf123">
<input name="ad_form_data" value="YWJj">
</form>
<script>
AroShield.setup({token: "eyJsaWQiOjEsImlwIjoiMS4yLjMuNCIsInVhIjoieCIsInRzIjoxfQ==.sig", waitSec: 10});
var cfg = {sitekey: "0xAAA", action: "ip_1-2-3-4", cData: "cdata1"};
</script></body></html>`
	p := parseGatePage(html)
	if p == nil {
		t.Fatal("expected gate page")
	}
	if p.Sitekey != "0xAAA" || p.Action != "ip_1-2-3-4" || p.Cdata != "cdata1" {
		t.Fatalf("bad captcha config: %+v", p)
	}
	if payloadStr(p.Payload, "ip") != "1.2.3.4" {
		t.Fatalf("bad payload: %+v", p.Payload)
	}
	if p.Fields["_csrfToken"] != "csrf123" || p.Fields["ad_form_data"] != "YWJj" {
		t.Fatalf("bad fields: %+v", p.Fields)
	}
}

func TestExtractFinalRejectsGateHosts(t *testing.T) {
	if IsCandidateFinalURL("https://vplink.in/redirect.php?tok=x") {
		t.Fatal("vplink should not be a final URL")
	}
	if IsCandidateFinalURL("https://files.catbox.moe/x") {
		t.Fatal("catbox should not be a final URL")
	}
	if !IsCandidateFinalURL("https://t.me/Fubuki_xRobot?start=abc") {
		t.Fatal("telegram deep link should be a final URL")
	}
	if u := GetLinkOf(`<a class="get-link" href="https://t.me/Bot?start=abc">Get</a>`); u != "https://t.me/Bot?start=abc" {
		t.Fatalf("get link failed: %q", u)
	}
}

func TestFirstpDecode(t *testing.T) {
	html := `var firstp = { url: "https://luresult.in/x?eduuniversty=aHR0cHM6Ly90Lm1lL0JvdD9zdGFydD1hYmM=" };`
	r := &Resolver{}
	if got := r.FirstpDecode(html); got != "https://t.me/Bot?start=abc" {
		t.Fatalf("firstp decode: %q", got)
	}
}
