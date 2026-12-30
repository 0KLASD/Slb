package resolver

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"slbhybrid/internal/httpx"
	"slbhybrid/internal/rustcore"
)

const HardcodedProxy = "https://06h5ts26v2vaci8rqktj38l42i3tp6a9vcaaskri2i37sm3cmdnk8rdpf0.by-us-fmt-5-edge-3.bringyour.com:7143"

const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
const MobileUA = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"

const (
	VplinkHost    = "vplink.in"
	FreeshareHost = "freeshare.thankyoucloudflare.workers.dev"
	BypasserHost  = "bypasser.culturedalliance.workers.dev"
	LinkforgeHost = "url.shortners.workers.dev"
)

type Options struct {
	MaxHops          int
	Timeout          time.Duration
	Proxy            string
	Fast             bool
	AutoWait         bool
	AntiTurnstile    bool
	AntiBase         string
	AntiKey          string
	LocalSolver      bool
	Resolvr          bool
	ResolvrKey       string
	Debug            bool
	Verbose          bool
	NoCooldown       bool
	CooldownSeconds  float64
	TokenMinAge      float64
	SkipFastVariants bool
}

func DefaultOptions() Options {
	return Options{
		MaxHops:         60,
		Timeout:         20 * time.Second,
		Proxy:           HardcodedProxy,
		Fast:            true,
		AutoWait:        true,
		AntiTurnstile:   true,
		AntiBase:        "http://45.134.38.215:8977",
		AntiKey:         "5JWJjLTg1w9Tz_BvfnI2Lpe_Nl3Y5SZH",
		LocalSolver:     true,
		Resolvr:         true,
		ResolvrKey:      "",
		CooldownSeconds: 118.0,
		TokenMinAge:     16.0,
	}
}

type TraceEntry struct {
	Hop int    `json:"hop"`
	URL string `json:"url"`
}

type Result struct {
	Input    string       `json:"input,omitempty"`
	OK       bool         `json:"ok"`
	URL      *string      `json:"url"`
	Via      string       `json:"via,omitempty"`
	Steps    int          `json:"steps"`
	Trace    []TraceEntry `json:"trace"`
	Error    string       `json:"error,omitempty"`
	Start    string       `json:"start,omitempty"`
	AdURL    string       `json:"ad_url,omitempty"`
	Duration string       `json:"duration,omitempty"`
}

type Resolver struct {
	Opts   Options
	Rust   *rustcore.Client
	Jar    *httpx.CookieStore
	Out    io.Writer
	ErrOut io.Writer
}

func New(opts Options, rust *rustcore.Client) *Resolver {
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	if opts.MaxHops <= 0 {
		opts.MaxHops = 60
	}
	if opts.CooldownSeconds <= 0 {
		opts.CooldownSeconds = 118.0
	}
	if opts.TokenMinAge <= 0 {
		opts.TokenMinAge = 16.0
	}
	if opts.AntiBase == "" {
		opts.AntiBase = "http://45.134.38.215:8977"
	}
	if opts.AntiKey == "" {
		opts.AntiKey = "5JWJjLTg1w9Tz_BvfnI2Lpe_Nl3Y5SZH"
	}
	return &Resolver{
		Opts: opts, Rust: rust, Jar: &httpx.CookieStore{},
		Out: os.Stdout, ErrOut: os.Stderr,
	}
}

func (r *Resolver) Debugf(format string, args ...any) {
	if r.Opts.Debug {
		fmt.Fprintf(r.ErrOut, "[vp] "+format+"\n", args...)
	}
}

func (r *Resolver) Progress(format string, args ...any) {
	fmt.Fprintf(r.ErrOut, "[vp] "+format+"\n", args...)
}

func (r *Resolver) ClientFor(proxy string) *httpx.Client {
	return httpx.NewClient(proxy, r.Opts.Timeout, r.Jar)
}

func (r *Resolver) DefaultClient() *httpx.Client {
	return r.ClientFor(r.Opts.Proxy)
}

func (r *Resolver) ProxyVariants() []string {
	base := r.Opts.Proxy
	if base == "" {
		return []string{""}
	}
	out := []string{base}
	re := regexp.MustCompile(`edge-(\d+)`)
	if re.MatchString(base) {
		for _, edge := range []string{"4", "7", "1", "0"} {
			alt := re.ReplaceAllString(base, "edge-"+edge)
			found := false
			for _, x := range out {
				if x == alt {
					found = true
					break
				}
			}
			if !found {
				out = append(out, alt)
			}
		}
	}
	return out
}

func addTraceAll(trace *[]TraceEntry, urls ...string) {
	for _, u := range urls {
		addTrace(trace, u)
	}
}

func addTrace(trace *[]TraceEntry, u string) {
	if u == "" {
		return
	}
	if n := len(*trace); n > 0 && (*trace)[n-1].URL == u {
		return
	}
	*trace = append(*trace, TraceEntry{Hop: len(*trace) + 1, URL: u})
}

func okResult(u, via string, trace []TraceEntry) Result {
	uu := u
	res := Result{OK: true, URL: &uu, Via: via, Steps: len(trace), Trace: trace}
	res.Start = extractStart(u)
	return res
}

func failResult(msg string, trace []TraceEntry) Result {
	if trace == nil {
		trace = []TraceEntry{}
	}
	return Result{OK: false, URL: nil, Steps: len(trace), Trace: trace, Error: msg}
}

func extractStart(u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return pu.Query().Get("start")
}

var telegramRe = regexp.MustCompile(`(?i)^https?://(?:t|telegram)\.(?:me|dog)/`)
var adInviteRe = regexp.MustCompile(`(?i)^https?://(?:t|telegram)\.me/\+`)
var catboxRe = regexp.MustCompile(`(?i)^https?://files\.catbox\.moe/`)

func isTelegramURL(u string) bool { return telegramRe.MatchString(u) }
func isAdInvite(u string) bool    { return adInviteRe.MatchString(u) }
func isCatbox(u string) bool      { return catboxRe.MatchString(u) }

func decodeBase64Loose(s string) string {
	norm := strings.ReplaceAll(strings.ReplaceAll(s, "-", "+"), "_", "/")
	for len(norm)%4 != 0 {
		norm += "="
	}
	dec, err := base64.StdEncoding.DecodeString(norm)
	if err != nil {
		return ""
	}
	return string(dec)
}

func (r *Resolver) rustString(op string, args map[string]any, key string) string {
	if r.Rust == nil {
		return ""
	}
	resp, err := r.Rust.Call(op, args)
	if err != nil {
		r.Debugf("rust-core %s failed: %v", op, err)
		return ""
	}
	if s, ok := resp[key].(string); ok {
		return s
	}
	return ""
}

// JSON shortcut used by debug/helping handlers.
func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
