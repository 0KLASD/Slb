package rustcore

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

type Client struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  interface{ Write([]byte) (int, error) }
	stdout *bufio.Reader
}

func findBinary() (string, error) {
	candidates := []string{}
	if v := os.Getenv("RUST_CORE"); v != "" {
		candidates = append(candidates, v)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "rust-core"),
			filepath.Join(dir, "..", "rust-core"),
		)
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(cwd, "rust-core", "target", "release", "rust-core"),
			filepath.Join(cwd, "rust-core", "target", "debug", "rust-core"),
			filepath.Join(cwd, "rust-core"),
		)
	}
	candidates = append(candidates, "/tmp/opencode/slb-go-rust/rust-core/target/release/rust-core")
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("rust-core binary not found (set RUST_CORE or run build.sh)")
}

func Start() (*Client, error) {
	bin, err := findBinary()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &Client{cmd: cmd, stdin: in, stdout: bufio.NewReader(out)}
	if _, err := c.Call("ping", nil); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) Call(op string, args map[string]any) (map[string]any, error) {
	if c == nil {
		return nil, fmt.Errorf("rust-core unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	req := map[string]any{"op": op}
	for k, v := range args {
		req[k] = v
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := c.stdin.Write(b); err != nil {
		return nil, err
	}
	line, err := c.stdout.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp map[string]any
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("rust-core invalid response: %w", err)
	}
	if ok, _ := resp["ok"].(bool); !ok {
		return resp, fmt.Errorf("rust-core %s: %v", op, resp["error"])
	}
	return resp, nil
}

func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.stdin != nil {
		if f, ok := c.stdin.(interface{ Close() error }); ok {
			_ = f.Close()
		}
	}
	if c.cmd != nil {
		_ = c.cmd.Wait()
	}
}
