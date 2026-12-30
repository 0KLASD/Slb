package resolver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func (r *Resolver) antiBase() string {
	if v := os.Getenv("ANTITURNSTILE_BASE"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimRight(r.Opts.AntiBase, "/")
}

func (r *Resolver) antiKey() string {
	if v := os.Getenv("ANTITURNSTILE_KEY"); v != "" {
		return v
	}
	if r.Opts.AntiKey != "" {
		return r.Opts.AntiKey
	}
	return "5JWJjLTg1w9Tz_BvfnI2Lpe_Nl3Y5SZH"
}

func (r *Resolver) gatewayClient() *http.Client {
	return &http.Client{Timeout: 35 * time.Second}
}

func (r *Resolver) solveAntiTurnstile(pageURL, sitekey, action, cdata string) string {
	if !r.Opts.AntiTurnstile || pageURL == "" || sitekey == "" {
		return ""
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("ANTITURNSTILE"))); v == "off" || v == "0" || v == "false" || v == "no" {
		return ""
	}
	base := r.antiBase()
	key := r.antiKey()
	body := map[string]any{
		"type": "AntiTurnstile", "url": pageURL, "sitekey": sitekey,
	}
	if action != "" {
		body["action"] = action
	}
	if cdata != "" {
		body["cdata"] = cdata
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", base+"/createTask", bytes.NewReader(raw))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	started := time.Now()
	resp, err := r.gatewayClient().Do(req)
	if err != nil {
		r.Debugf("antiturnstile submit failed: %v", err)
		return ""
	}
	dataBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var created map[string]any
	_ = json.Unmarshal(dataBytes, &created)
	taskID, _ := created["taskId"].(string)
	if taskID == "" {
		r.Debugf("antiturnstile returned no taskId: %s", string(dataBytes)[:minInt(len(dataBytes), 120)])
		return ""
	}
	r.Debugf("antiturnstile task %s", taskID)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		pollReq, _ := http.NewRequest("GET", base+"/getTaskResult?taskId="+taskID, nil)
		pollReq.Header.Set("X-API-Key", key)
		presp, err := r.gatewayClient().Do(pollReq)
		if err != nil {
			r.Debugf("antiturnstile poll failed: %v", err)
			time.Sleep(400 * time.Millisecond)
			continue
		}
		pbytes, _ := io.ReadAll(presp.Body)
		presp.Body.Close()
		var polled map[string]any
		_ = json.Unmarshal(pbytes, &polled)
		status, _ := polled["status"].(string)
		if status == "ready" {
			token, _ := polled["token"].(string)
			if token != "" {
				r.Debugf("antiturnstile solved elapsed %.2fs solveTime=%v proxy=%v", time.Since(started).Seconds(), polled["solveTime"], polled["proxyUsed"])
				return token
			}
			return ""
		}
		if status == "failed" || status == "error" {
			r.Debugf("antiturnstile solve failed: %v", polled["error"])
			return ""
		}
		time.Sleep(120 * time.Millisecond)
	}
	r.Debugf("antiturnstile solve timed out")
	return ""
}

func (r *Resolver) solveAntiCloudflare(pageURL, proxy string) string {
	if !r.Opts.AntiTurnstile || pageURL == "" {
		return ""
	}
	base := r.antiBase()
	key := r.antiKey()
	body := map[string]any{"type": "AntiCloudflare", "url": pageURL}
	if proxy != "" {
		body["proxy"] = proxy
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", base+"/createTask", bytes.NewReader(raw))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	started := time.Now()
	resp, err := r.gatewayClient().Do(req)
	if err != nil {
		r.Debugf("anticloudflare submit failed: %v", err)
		return ""
	}
	dataBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var created map[string]any
	_ = json.Unmarshal(dataBytes, &created)
	taskID, _ := created["taskId"].(string)
	if taskID == "" {
		return ""
	}
	r.Debugf("anticloudflare task %s", taskID)
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		pollReq, _ := http.NewRequest("GET", base+"/getTaskResult?taskId="+taskID, nil)
		pollReq.Header.Set("X-API-Key", key)
		presp, err := r.gatewayClient().Do(pollReq)
		if err != nil {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		pbytes, _ := io.ReadAll(presp.Body)
		presp.Body.Close()
		var polled map[string]any
		_ = json.Unmarshal(pbytes, &polled)
		status, _ := polled["status"].(string)
		if status == "ready" {
			token, _ := polled["token"].(string)
			if token != "" {
				r.Debugf("anticloudflare solved elapsed %.2fs solveTime=%v proxy=%v", time.Since(started).Seconds(), polled["solveTime"], polled["proxyUsed"])
				return token
			}
			return ""
		}
		if status == "failed" || status == "error" {
			r.Debugf("anticloudflare failed: %v", polled["error"])
			return ""
		}
		time.Sleep(150 * time.Millisecond)
	}
	return ""
}

func (r *Resolver) solveResolvr(pageURL, sitekey, action string) string {
	key := r.Opts.ResolvrKey
	if key == "" {
		key = os.Getenv("RESOLVR_API_KEY")
	}
	if key == "" {
		key = "sk_live_329898accddb7b28a072ad1de3efa122"
	}
	if key == "" || !r.Opts.Resolvr {
		return ""
	}
	payload := map[string]any{"type": "cloudflare_turnstile", "url": pageURL, "params": map[string]any{"sitekey": sitekey}}
	if action != "" {
		payload["params"].(map[string]any)["data"] = map[string]any{"action": action}
	}
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", "https://api.resolvr.com/v1/task", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.gatewayClient().Do(req)
	if err != nil {
		return ""
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var created map[string]any
	_ = json.Unmarshal(b, &created)
	tid, _ := created["task_id"].(string)
	if tid == "" {
		return ""
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		preq, _ := http.NewRequest("GET", "https://api.resolvr.com/v1/task/"+tid, nil)
		preq.Header.Set("Authorization", "Bearer "+key)
		pr, err := r.gatewayClient().Do(preq)
		if err != nil {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		pb, _ := io.ReadAll(pr.Body)
		pr.Body.Close()
		var polled map[string]any
		_ = json.Unmarshal(pb, &polled)
		status, _ := polled["status"].(string)
		if status == "completed" {
			if data, ok := polled["data"].(map[string]any); ok {
				tok, _ := data["token"].(string)
				return tok
			}
		}
		if status == "failed" || status == "error" {
			return ""
		}
		time.Sleep(250 * time.Millisecond)
	}
	return ""
}

type ClearanceData struct {
	Cookies   []map[string]any
	Headers   map[string]string
	UserAgent string
	ExitIP    string
}

func findHelperBinary(name string) string {
	if v := os.Getenv("CF_SOLVE_BIN"); name == "cf-solve" && v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, p := range []string{filepath.Join(dir, name), filepath.Join(dir, "..", name)} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func (r *Resolver) solveCloudflareClearance(proxyURL, host string) *ClearanceData {
	if !r.Opts.LocalSolver || proxyURL == "" {
		return nil
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("CLOUDFLARE_SOLVER"))); v == "off" || v == "0" || v == "false" || v == "no" {
		return nil
	}
	if host == "" {
		host = VplinkHost
	}
	bin := findHelperBinary("cf-solve")
	if bin == "" {
		r.Debugf("cf-solve helper not found (set CF_SOLVE_BIN for local Cloudflare clearance)")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "https://"+host+"/links/go", "--proxy", proxyURL, "--wait", "35", "--clearance-only", "--json")
	out, err := cmd.Output()
	if err != nil {
		r.Debugf("cloudflare clearance solve failed: %v", err)
		return nil
	}
	var data map[string]any
	if err := json.Unmarshal(out, &data); err != nil {
		r.Debugf("cloudflare clearance output invalid JSON: %v", err)
		return nil
	}
	cleared, _ := data["cleared"].(bool)
	if !cleared {
		r.Debugf("cloudflare clearance not cleared: %v", data["verdict"])
		return nil
	}
	clr := &ClearanceData{Headers: map[string]string{}}
	for _, c := range toMapList(data["cookies"]) {
		name, _ := c["name"].(string)
		if name == "cf_clearance" {
			clr.Cookies = append(clr.Cookies, c)
		}
	}
	if len(clr.Cookies) == 0 {
		r.Debugf("cloudflare clearance had no cf_clearance cookie")
		return nil
	}
	for _, pair := range toAnyList(data["headers"]) {
		items, _ := pair.([]any)
		if len(items) >= 2 {
			k := strings.ToLower(fmt.Sprintf("%v", items[0]))
			if k != "cookie" && k != "host" && k != "content-length" {
				clr.Headers[k] = fmt.Sprintf("%v", items[1])
			}
		}
	}
	clr.UserAgent, _ = data["user_agent"].(string)
	if clr.UserAgent == "" {
		clr.UserAgent = clr.Headers["user-agent"]
	}
	if clr.UserAgent == "" {
		clr.UserAgent = UA
	}
	if v, _ := data["exit_address"].(string); v != "" {
		clr.ExitIP = v
	}
	if m, ok := data["exit"].(map[string]any); ok {
		if v, _ := m["address"].(string); v != "" && clr.ExitIP == "" {
			clr.ExitIP = v
		}
	}
	if clr.ExitIP == "" {
		r.Debugf("cloudflare clearance had no exit address")
		return nil
	}
	r.Debugf("cloudflare clearance solved exit %s ua %s", clr.ExitIP, clr.UserAgent[:minInt(len(clr.UserAgent), 48)])
	return clr
}

func toMapList(v any) []map[string]any {
	arr, _ := v.([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func toAnyList(v any) []any {
	arr, _ := v.([]any)
	return arr
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = fmt.Sprintf
