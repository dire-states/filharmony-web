package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dire-states/filharmony-common/assembly"
	"github.com/dire-states/filharmony-common/control"
)

// post calls a tool with the given headers; "" leaves one out.
func post(t *testing.T, url, tool, body, contentType, token string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+"/api/call/"+tool, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-Fil-Miner", "1")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestContentTypeAndBodyLimit(t *testing.T) {
	srv, _ := newTestServer(t)
	for ct, want := range map[string]int{
		"application/json":                  http.StatusOK,
		"application/json; charset=utf-8":   http.StatusOK,
		"Application/JSON;charset=UTF-8":    http.StatusOK,
		"":                                  http.StatusForbidden,
		"text/plain":                        http.StatusForbidden,
		"application/x-www-form-urlencoded": http.StatusForbidden,
		"application/json; charset":         http.StatusForbidden, // malformed
	} {
		if code, out := post(t, srv.URL, "sector_create", "{}", ct, ""); code != want {
			t.Errorf("Content-Type %q: %d %v, want %d", ct, code, out, want)
		}
	}

	// A body over the limit is refused, not cut and run.
	big := `{"reason":"` + strings.Repeat("x", maxBody) + `"}`
	code, out := post(t, srv.URL, "sector_create", big, "application/json", "")
	if code != http.StatusRequestEntityTooLarge || out["error"] == nil {
		t.Fatalf("oversized body: %d %v", code, out)
	}
	fits := `{"reason":"` + strings.Repeat("x", maxBody-100) + `"}`
	if code, out := post(t, srv.URL, "sector_create", fits, "application/json", ""); code == http.StatusRequestEntityTooLarge {
		t.Fatalf("body under the limit: %d %v", code, out)
	}
}

func TestTokenAuth(t *testing.T) {
	a, err := assembly.New(&assembly.Config{}, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(a, Options{Listen: "192.0.2.1:8642", Token: "s3cret-token"}))
	defer srv.Close()
	get := func(path, auth string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// The page holds no secret and asks for the token itself.
	if code, body := get("/", ""); code != http.StatusOK || strings.Contains(body, "s3cret-token") {
		t.Fatalf("page without token: %d", code)
	}
	for auth, want := range map[string]int{
		"":                     http.StatusUnauthorized,
		"Bearer wrong":         http.StatusUnauthorized,
		"Bearer s3cret-token2": http.StatusUnauthorized,
		"Bearer s3cret-toke":   http.StatusUnauthorized,
		"s3cret-token":         http.StatusUnauthorized,
		"Basic s3cret-token":   http.StatusUnauthorized,
		"Bearer s3cret-token":  http.StatusOK,
	} {
		code, body := get("/api/meta", auth)
		if code != want {
			t.Errorf("meta with Authorization %q: %d, want %d", auth, code, want)
		}
		if strings.Contains(body, "s3cret-token") {
			t.Errorf("meta with Authorization %q returns the token", auth)
		}
		if code == http.StatusUnauthorized && strings.Contains(body, "tools") {
			t.Errorf("meta with Authorization %q: refused, but with content: %s", auth, body)
		}
	}
	if code, _ := post(t, srv.URL, "system_status", "{}", "application/json", ""); code != http.StatusUnauthorized {
		t.Fatalf("call without token: %d", code)
	}
	if code, _ := post(t, srv.URL, "system_status", "{}", "application/json", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("call with a wrong token: %d", code)
	}
	if code, out := post(t, srv.URL, "system_status", "{}", "application/json", "s3cret-token"); code != http.StatusOK {
		t.Fatalf("call with the token: %d %v", code, out)
	}
	// The token does not replace the other defences.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/call/system_status", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer s3cret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("call with the token but no X-Fil-Miner: %d", resp.StatusCode)
	}
	for _, c := range []struct{ host, origin string }{{"evil.example:8642", ""}, {"", "http://evil.example"}} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
		req.Header.Set("Authorization", "Bearer s3cret-token")
		if c.host != "" {
			req.Host = c.host
		}
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("token, Host %q, Origin %q: %d", c.host, c.origin, resp.StatusCode)
		}
	}
}

func TestCheckListen(t *testing.T) {
	for listen, loop := range map[string]bool{
		"127.0.0.1:8642": true, "localhost:8642": true, "[::1]:8642": true,
		":8642": false, "0.0.0.0:8642": false, "192.168.1.40:8642": false, "[::]:8642": false, "miner.lan:8642": false, "8642": false,
	} {
		if err := Check(listen, ""); (err == nil) != loop {
			t.Errorf("Check(%q) without token: %v", listen, err)
		}
		if err := Check(listen, "tok"); err != nil {
			t.Errorf("Check(%q) with token: %v", listen, err)
		}
	}
	// Run refuses before it listens.
	a, _ := assembly.New(&assembly.Config{}, "")
	if err := Run(context.Background(), a, Options{Listen: "0.0.0.0:0"}); err == nil || !strings.Contains(err.Error(), "token_file") {
		t.Fatalf("Run on every interface without token: %v", err)
	}
}

func TestSecurityHeaders(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/", "/api/meta", "/nothing"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for k, want := range map[string]string{
			"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
		} {
			if got := resp.Header.Get(k); got != want {
				t.Errorf("%s: %s = %q", path, k, got)
			}
		}
		got := resp.Header.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "connect-src 'self'", "base-uri 'none'", "form-action 'none'"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: policy %q lacks %s", path, got, want)
			}
		}
		if strings.Contains(got, "unsafe") {
			t.Errorf("%s: policy %q", path, got)
		}
	}

	// The policy names the page's script and style by hash, so both must be
	// what is served; and it allows no other inline code, so there is none.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	html, policy := string(b), resp.Header.Get("Content-Security-Policy")
	for _, tag := range []string{"script", "style"} {
		parts := strings.Split(html, "<"+tag+">")
		if len(parts) != 2 {
			t.Fatalf("%d <%s> elements", len(parts)-1, tag)
		}
		sum := sha256.Sum256([]byte(strings.SplitN(parts[1], "</"+tag+">", 2)[0]))
		if want := tag + "-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(policy, want) {
			t.Errorf("policy %q lacks %s", policy, want)
		}
	}
	for _, re := range []string{`<script[^>]`, `<style[^>]`, `\sstyle\s*=`, `\son[a-z]+\s*=\s*["']`, `javascript:`, `<link\b`, `<img\b`, `<iframe\b`} {
		if m := regexp.MustCompile(`(?i)` + re).FindString(html); m != "" {
			t.Errorf("the page has %q, which its policy forbids", m)
		}
	}
	if !strings.Contains(html, "EXPERIMENTAL — private test network, not audited") {
		t.Error("the page has no experimental strip")
	}
}

type waitInput struct {
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

func TestDeadlineByKind(t *testing.T) {
	s := control.NewServer("sealer", "a", "0.1.0", "tok")
	control.Add(s, "job_status", "", "", control.Read, func(context.Context, control.NoInput) (any, error) { return nil, nil })
	control.Add(s, "job_wait", "", "", control.Read, func(context.Context, waitInput) (any, error) { return nil, nil })
	control.Add(s, "sector_run", "", "", control.Local, func(context.Context, control.NoInput) (any, error) { return nil, nil })
	control.Add(s, "sector_precommit", "", "", control.Spends, func(context.Context, control.NoInput) (any, error) { return nil, nil })
	for _, ct := range s.Tools() {
		want := callTimeout
		if ct.Name == "job_status" {
			want = readTimeout
		}
		if got := deadline(assembly.Tool{Name: ct.Name, Kind: ct.Kind, InputSchema: ct.InputSchema}); got != want {
			t.Errorf("%s: deadline %s, want %s", ct.Name, got, want)
		}
	}
	if got := deadline(assembly.Tool{Kind: control.Read}); got != readTimeout {
		t.Errorf("read tool without schema: %s", got)
	}
}

// A daemon that takes the connection and never answers a call costs that
// call a timely error, and nothing else.
func TestHungDaemon(t *testing.T) {
	defer func(r, c time.Duration) { readTimeout, callTimeout = r, c }(readTimeout, callTimeout)
	readTimeout, callTimeout = 300*time.Millisecond, 600*time.Millisecond

	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tools" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"name":"status","title":"Status","desc":"","kind":"read","input_schema":{"type":"object"}},
				{"name":"pause","title":"Pause","desc":"","kind":"local","destructive":true,"input_schema":{"type":"object"}}]`))
			return
		}
		<-release // never answers
	}))
	defer hung.Close()
	defer close(release)

	s := control.NewServer("sealer", "a", "0.1.0", "tok")
	control.Add(s, "sector_list", "List sectors", "", control.Read, func(context.Context, control.NoInput) (any, error) {
		return []map[string]any{{"number": 1}}, nil
	})
	tf := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tf, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, l) }()
	a, err := assembly.New(&assembly.Config{
		WdPoSt:  &assembly.Endpoint{URL: hung.URL, TokenFile: tf},
		Sealers: []assembly.Endpoint{{Name: "a", URL: "http://" + l.Addr().String(), TokenFile: tf}},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	a.Refresh(ctx)
	srv := httptest.NewServer(Handler(a, Options{}))
	defer srv.Close()

	type answer struct {
		code int
		out  map[string]any
		took time.Duration
	}
	ask := func(tool string) chan answer {
		ch := make(chan answer, 1)
		go func() {
			start := time.Now()
			code, out := post(t, srv.URL, tool, "{}", "application/json", "")
			ch <- answer{code, out, time.Since(start)}
		}()
		return ch
	}
	status, pause := ask("wdpost_status"), ask("wdpost_pause")
	time.Sleep(50 * time.Millisecond) // both are out and stuck
	// Meanwhile the others answer.
	if got := <-ask("sector_list"); got.code != http.StatusOK || got.took > 250*time.Millisecond {
		t.Fatalf("sector_list while wdpost hangs: %d %v after %s", got.code, got.out, got.took)
	}
	if got := <-ask("miner_info"); got.took > 250*time.Millisecond { // no node configured: a quick error
		t.Fatalf("miner_info while wdpost hangs: %d %v after %s", got.code, got.out, got.took)
	}

	got := <-status
	if got.code != http.StatusGatewayTimeout || got.out["timeout"] != true || got.took < readTimeout || got.took > readTimeout+250*time.Millisecond {
		t.Fatalf("wdpost_status: %d %v after %s", got.code, got.out, got.took)
	}
	if msg, _ := got.out["error"].(string); !strings.Contains(msg, "no answer from wdpost_status within 300ms") || strings.Contains(msg, "may still be running") {
		t.Fatalf("wdpost_status: %q", msg)
	}
	// A tool that changes something gets the long deadline, and the error
	// says that it may have run.
	got = <-pause
	if got.code != http.StatusGatewayTimeout || got.took < callTimeout || got.took > callTimeout+250*time.Millisecond {
		t.Fatalf("wdpost_pause: %d %v after %s", got.code, got.out, got.took)
	}
	if msg, _ := got.out["error"].(string); !strings.Contains(msg, "within 600ms") || !strings.Contains(msg, "may still be running") {
		t.Fatalf("wdpost_pause: %q", msg)
	}
}

// The server's read timeout covers reading a request, not the time its tool
// takes: a call that outlasts it is still answered.
func TestLongCallOutlastsReadTimeout(t *testing.T) {
	defer func(d time.Duration) { bodyTimeout = d }(bodyTimeout)
	bodyTimeout = 150 * time.Millisecond

	s := control.NewServer("sealer", "a", "0.1.0", "tok")
	control.Add(s, "sector_precommit", "Pre-commit", "", control.Spends, func(ctx context.Context, _ control.NoInput) (any, error) {
		select {
		case <-time.After(600 * time.Millisecond):
			return map[string]string{"status": "included"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	tf := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tf, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	dl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, dl) }()
	a, err := assembly.New(&assembly.Config{Sealers: []assembly.Endpoint{{Name: "a", URL: "http://" + dl.Addr().String(), TokenFile: tf}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	a.Refresh(ctx)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := server(Handler(a, Options{}))
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	if srv.ReadTimeout != bodyTimeout || srv.ReadHeaderTimeout == 0 || srv.IdleTimeout == 0 || srv.WriteTimeout != 0 {
		t.Fatalf("server timeouts: %+v", srv)
	}
	code, out := post(t, "http://"+l.Addr().String(), "sector_precommit", "{}", "application/json", "")
	if code != http.StatusOK {
		t.Fatalf("a call longer than the read timeout: %d %v", code, out)
	}
}
