package httpx

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

type CookieEntry struct {
	Name   string
	Domain string
	Path   string
	Value  string
}

type CookieStore struct {
	Cookies []CookieEntry
}

func (j *CookieStore) AddSetCookies(host string, raw []string) {
	host = strings.ToLower(host)
	for _, sc := range raw {
		parts := strings.Split(sc, ";")
		if len(parts) == 0 || !strings.Contains(parts[0], "=") {
			continue
		}
		kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		name, val := strings.TrimSpace(kv[0]), kv[1]
		domain := host
		path := "/"
		deleteIt := false
		for _, p := range parts[1:] {
			p = strings.TrimSpace(p)
			lower := strings.ToLower(p)
			if strings.HasPrefix(lower, "domain=") {
				domain = strings.TrimPrefix(strings.ToLower(p), "domain=")
				domain = strings.TrimLeft(domain, ".")
			} else if strings.HasPrefix(lower, "path=") {
				path = strings.TrimSpace(p[len("path="):])
				if path == "" {
					path = "/"
				}
			} else if lower == "max-age=0" || strings.Contains(val, "1970") {
				deleteIt = true
			}
		}
		if deleteIt {
			filtered := j.Cookies[:0]
			for _, c := range j.Cookies {
				if !(c.Name == name && c.Domain == domain && c.Path == path) {
					filtered = append(filtered, c)
				}
			}
			j.Cookies = filtered
			continue
		}
		filtered := j.Cookies[:0]
		for _, c := range j.Cookies {
			if !(c.Name == name && c.Domain == domain && c.Path == path) {
				filtered = append(filtered, c)
			}
		}
		j.Cookies = filtered
		j.Cookies = append(j.Cookies, CookieEntry{Name: name, Domain: domain, Path: path, Value: val})
	}
}

func (j *CookieStore) Header(host, path string) string {
	host = strings.ToLower(host)
	if path == "" {
		path = "/"
	}
	out := []string{}
	for _, c := range j.Cookies {
		if (host == c.Domain || strings.HasSuffix(host, "."+c.Domain)) && strings.HasPrefix(path, c.Path) {
			out = append(out, c.Name+"="+c.Value)
		}
	}
	return strings.Join(out, "; ")
}

func (j *CookieStore) Reset() {
	j.Cookies = nil
}

func (j *CookieStore) RemovePrefix(prefix string) {
	filtered := j.Cookies[:0]
	for _, c := range j.Cookies {
		if !strings.HasPrefix(c.Name, prefix) {
			filtered = append(filtered, c)
		}
	}
	j.Cookies = filtered
}

func (j *CookieStore) Pop(name string) {
	filtered := j.Cookies[:0]
	for _, c := range j.Cookies {
		if c.Name != name {
			filtered = append(filtered, c)
		}
	}
	j.Cookies = filtered
}

func HeaderGet(h map[string]string, key string) string {
	kl := strings.ToLower(key)
	for k, v := range h {
		if strings.ToLower(k) == kl {
			return v
		}
	}
	return ""
}

type Response struct {
	Status     int
	Headers    map[string]string
	SetCookies []string
	Body       []byte
	URL        string
}

func (r *Response) Text() string     { return string(r.Body) }
func (r *Response) Location() string { return HeaderGet(r.Headers, "location") }

// ---------------------------------------------------------------------------
// Edge proxy + raw pinned HTTP/1.1 stream
// ---------------------------------------------------------------------------

type EdgeProxy struct {
	URL      string
	Scheme   string
	Host     string
	Port     string
	Username string
	Password string
	Timeout  time.Duration
}

func NewEdgeProxy(raw string, timeout time.Duration) (*EdgeProxy, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid edge proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &EdgeProxy{
		URL: raw, Scheme: scheme, Host: u.Hostname(), Port: port,
		Username: user, Password: pass, Timeout: timeout,
	}, nil
}

type Stream struct {
	conn net.Conn
	r    *bufio.Reader
	host string
}

func (p *EdgeProxy) openRawTunnel(targetHost string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = p.Timeout
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(p.Host, p.Port), timeout)
	if err != nil {
		return nil, err
	}
	outer := conn
	if p.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: p.Host})
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = tc.SetDeadline(time.Time{})
		outer = tc
	}
	connectHost := targetHost
	if strings.HasSuffix(targetHost, "brunhild.challenges.cloudflare.com") {
		connectHost = "104.18.94.41"
	}
	auth := ""
	if p.Username != "" || p.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
		auth = "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	req := fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n%s\r\n", connectHost, connectHost, auth)
	_ = outer.SetDeadline(time.Now().Add(timeout))
	if _, err := outer.Write([]byte(req)); err != nil {
		_ = outer.Close()
		return nil, err
	}
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 1024)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, err := outer.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			_ = outer.Close()
			return nil, err
		}
	}
	_ = outer.SetDeadline(time.Time{})
	first := strings.SplitN(string(buf), "\r\n", 2)[0]
	if !strings.Contains(first, " 200") {
		_ = outer.Close()
		return nil, errors.New("edge CONNECT failed: " + first)
	}
	return outer, nil
}

func (p *EdgeProxy) dialTarget(host string, timeout time.Duration) (*Stream, error) {
	raw, err := p.openRawTunnel(host, timeout)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, &tls.Config{ServerName: host})
	if timeout <= 0 {
		timeout = p.Timeout
	}
	_ = tc.SetDeadline(time.Now().Add(timeout))
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = tc.SetDeadline(time.Time{})
	return &Stream{conn: tc, r: bufio.NewReader(tc), host: host}, nil
}

func (s *Stream) Close() {
	if s != nil && s.conn != nil {
		_ = s.conn.Close()
	}
}

func (s *Stream) readResponse(method string) (*Response, error) {
	head, err := s.r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	lines := []string{strings.TrimRight(head, "\r\n")}
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		lines = append(lines, line)
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return nil, fmt.Errorf("bad response status line: %q", lines[0])
	}
	status := 0
	_, _ = fmt.Sscanf(parts[1], "%d", &status)
	hdrs := map[string]string{}
	setCookies := []string{}
	for _, line := range lines[1:] {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.TrimSpace(line[idx+1:])
		if k == "set-cookie" {
			setCookies = append(setCookies, v)
		} else {
			hdrs[k] = v
		}
	}
	var body []byte
	if method == "HEAD" || status == 204 || status == 304 {
		body = nil
	} else if strings.Contains(strings.ToLower(hdrs["transfer-encoding"]), "chunked") {
		body = []byte{}
		for {
			line, err := s.r.ReadString('\n')
			if err != nil {
				return nil, err
			}
			sizeStr := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
			var size int
			_, err = fmt.Sscanf(sizeStr, "%x", &size)
			if err != nil {
				return nil, err
			}
			if size == 0 {
				for {
					tail, err := s.r.ReadString('\n')
					if err != nil {
						return nil, err
					}
					if strings.TrimRight(tail, "\r\n") == "" {
						break
					}
				}
				break
			}
			chunk := make([]byte, size)
			if _, err := io.ReadFull(s.r, chunk); err != nil {
				return nil, err
			}
			body = append(body, chunk...)
			if _, err := s.r.ReadString('\n'); err != nil {
				return nil, err
			}
		}
	} else if cl := hdrs["content-length"]; cl != "" {
		var n int
		_, _ = fmt.Sscanf(cl, "%d", &n)
		body = make([]byte, n)
		if _, err := io.ReadFull(s.r, body); err != nil {
			return nil, err
		}
	} else {
		body, _ = io.ReadAll(s.r)
	}
	return &Response{Status: status, Headers: hdrs, SetCookies: setCookies, Body: body}, nil
}

func (s *Stream) Request(method, rawURL string, headers map[string]string, body []byte) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	hdrs := map[string]string{}
	for k, v := range headers {
		hdrs[strings.ToLower(k)] = v
	}
	ua := hdrs["user-agent"]
	if ua == "" {
		ua = DefaultUA
	}
	accept := hdrs["accept"]
	if accept == "" {
		accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	}
	lang := hdrs["accept-language"]
	if lang == "" {
		lang = "en-US,en;q=0.9"
	}
	lines := []string{
		fmt.Sprintf("%s %s HTTP/1.1", method, path),
		"Host: " + host,
		"User-Agent: " + ua,
		"Accept: " + accept,
		"Accept-Language: " + lang,
		"Accept-Encoding: identity",
		"Connection: keep-alive",
	}
	skip := map[string]bool{"host": true, "user-agent": true, "accept": true, "accept-language": true, "accept-encoding": true, "connection": true, "cookie": true, "content-length": true}
	for k, v := range hdrs {
		if !skip[k] {
			lines = append(lines, k+": "+v)
		}
	}
	if cookie := hdrs["cookie"]; cookie != "" {
		lines = append(lines, "Cookie: "+cookie)
	}
	if len(body) > 0 {
		lines = append(lines, fmt.Sprintf("Content-Length: %d", len(body)))
	}
	raw := strings.Join(lines, "\r\n") + "\r\n\r\n"
	_ = s.conn.SetDeadline(time.Now().Add(25 * time.Second))
	if _, err := s.conn.Write(append([]byte(raw), body...)); err != nil {
		return nil, err
	}
	resp, err := s.readResponse(method)
	if err != nil {
		return nil, err
	}
	_ = s.conn.SetDeadline(time.Time{})
	resp.URL = rawURL
	return resp, nil
}

func (p *EdgeProxy) ProbeIP(host string, timeout time.Duration) (string, error) {
	st, err := p.dialTarget(host, timeout)
	if err != nil {
		return "", err
	}
	defer st.Close()
	resp, err := st.Request("GET", "https://"+host+"/cdn-cgi/trace", map[string]string{"User-Agent": DefaultUA, "Accept": "*/*"}, nil)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(resp.Body), "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ip=")), nil
		}
	}
	return "", errors.New("no ip in trace")
}

func (p *EdgeProxy) OpenPinned(host, targetIP string, maxTries int, timeout time.Duration) (*Stream, error) {
	if maxTries <= 0 {
		maxTries = 12
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var lastErr error
	for i := 0; i < maxTries; i++ {
		st, err := p.dialTarget(host, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := st.Request("GET", "https://"+host+"/cdn-cgi/trace", map[string]string{"User-Agent": DefaultUA, "Accept": "*/*"}, nil)
		if err != nil {
			st.Close()
			lastErr = err
			continue
		}
		ip := ""
		for _, line := range strings.Split(string(resp.Body), "\n") {
			if strings.HasPrefix(line, "ip=") {
				ip = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			}
		}
		if ip == targetIP {
			return st, nil
		}
		st.Close()
		lastErr = fmt.Errorf("pinned exit got %s want %s", ip, targetIP)
	}
	if lastErr == nil {
		lastErr = errors.New("could not pin edge exit")
	}
	return nil, lastErr
}

type PinnedClient struct {
	Proxy    *EdgeProxy
	TargetIP string
	Conns    map[string]*Stream
	Jar      *CookieStore
	Timeout  time.Duration
}

func NewPinnedClient(proxy *EdgeProxy, targetIP string) *PinnedClient {
	return &PinnedClient{
		Proxy: proxy, TargetIP: targetIP, Conns: map[string]*Stream{},
		Jar: &CookieStore{}, Timeout: proxy.Timeout,
	}
}

func (c *PinnedClient) Ensure(host string) (*Stream, error) {
	if st := c.Conns[host]; st != nil {
		return st, nil
	}
	st, err := c.Proxy.OpenPinned(host, c.TargetIP, 12, 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.Conns[host] = st
	return st, nil
}

func (c *PinnedClient) Close() {
	for _, st := range c.Conns {
		st.Close()
	}
	c.Conns = map[string]*Stream{}
}

func (c *PinnedClient) Request(method, rawURL string, headers map[string]string, body []byte) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	hdr := map[string]string{}
	for k, v := range headers {
		hdr[strings.ToLower(k)] = v
	}
	if hdr["user-agent"] == "" {
		hdr["user-agent"] = DefaultUA
	}
	if hdr["accept"] == "" {
		hdr["accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	}
	if hdr["accept-language"] == "" {
		hdr["accept-language"] = "en-US,en;q=0.9"
	}
	cookie := c.Jar.Header(host, u.Path)
	if cookie != "" {
		hdr["cookie"] = cookie
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		st, err := c.Ensure(host)
		if err != nil {
			lastErr = err
			time.Sleep(300 * time.Millisecond)
			continue
		}
		resp, err := st.Request(method, rawURL, hdr, body)
		if err != nil {
			st.Close()
			delete(c.Conns, host)
			lastErr = err
			time.Sleep(300 * time.Millisecond)
			continue
		}
		c.Jar.AddSetCookies(host, resp.SetCookies)
		if strings.ToLower(resp.Headers["connection"]) == "close" {
			st.Close()
			delete(c.Conns, host)
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("pinned request failed")
	}
	return nil, lastErr
}

func (c *PinnedClient) Get(rawURL, referer string) (*Response, error) {
	h := map[string]string{}
	if referer != "" {
		h["Referer"] = referer
	}
	return c.Request("GET", rawURL, h, nil)
}

// ---------------------------------------------------------------------------
// Standard proxy-aware HTTP client with the shared cookie store
// ---------------------------------------------------------------------------

type Client struct {
	HTTP    *http.Client
	Jar     *CookieStore
	Timeout time.Duration
}

func NewClient(proxyURL string, timeout time.Duration, jar *CookieStore) *Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	if jar == nil {
		jar = &CookieStore{}
	}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{HTTP: hc, Jar: jar, Timeout: timeout}
}

func (c *Client) Do(method, rawURL string, headers map[string]string, body []byte) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	if headers == nil {
		headers = map[string]string{}
	}
	ua := HeaderGet(headers, "User-Agent")
	if ua == "" {
		ua = DefaultUA
	}
	req.Header.Set("User-Agent", ua)
	if HeaderGet(headers, "Accept") == "" {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
	if HeaderGet(headers, "Accept-Language") == "" {
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cookie := c.Jar.Header(u.Hostname(), u.Path); cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	hdrs := map[string]string{}
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		if len(vals) > 0 {
			hdrs[strings.ToLower(k)] = vals[0]
		}
	}
	setc := resp.Header.Values("Set-Cookie")
	c.Jar.AddSetCookies(u.Hostname(), setc)
	return &Response{Status: resp.StatusCode, Headers: hdrs, SetCookies: setc, Body: data, URL: rawURL}, nil
}

func (c *Client) Get(rawURL, referer string) (*Response, error) {
	h := map[string]string{}
	if referer != "" {
		h["Referer"] = referer
	}
	return c.Do("GET", rawURL, h, nil)
}

func (c *Client) PostForm(rawURL string, data url.Values, referer string, extra map[string]string) (*Response, error) {
	h := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
		"Accept":       "application/json, text/javascript, */*; q=0.01",
	}
	if referer != "" {
		h["Referer"] = referer
	}
	for k, v := range extra {
		h[k] = v
	}
	return c.Do("POST", rawURL, h, []byte(data.Encode()))
}
