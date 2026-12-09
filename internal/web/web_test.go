package web

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dire-states/filharmony-common/assembly"
	"github.com/dire-states/filharmony-common/control"
)

func newTestServer(t *testing.T) (*httptest.Server, func()) {
	t.Helper()
	s := control.NewServer("sealer", "a", "0.1.0", "tok")
	control.Add(s, "sector_create", "Create sector", "", control.Local, func(context.Context, control.NoInput) (any, error) {
		return map[string]int{"number": 0}, nil
	})
	control.Add(s, "sector_remove", "Remove sector", "", control.Local, func(context.Context, control.NoInput) (any, error) {
		return map[string]bool{"removed": true}, nil
	})
	control.Add(s, "sector_precommit", "Pre-commit sector", "", control.Spends, func(context.Context, control.NoInput) (any, error) {
		return map[string]string{"status": "included"}, nil
	})
	s.MarkDestructive("sector_remove")
	tf := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tf, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.Serve(ctx, l) }()
	t.Cleanup(cancel)
	a, err := assembly.New(&assembly.Config{Sealers: []assembly.Endpoint{{Name: "a", URL: "http://" + l.Addr().String(), TokenFile: tf}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	a.Refresh(ctx)
	srv := httptest.NewServer(Handler(a, Options{Listen: "127.0.0.1:8642", Hosts: []string{"miner.lan"}}))
	t.Cleanup(srv.Close)
	return srv, cancel
}

func call(t *testing.T, srv *httptest.Server, tool, body string, header bool) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/call/"+tool, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if header {
		req.Header.Set("X-Fil-Miner", "1")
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

func TestWeb(t *testing.T) {
	srv, stopSealer := newTestServer(t)

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "<title>filharmony</title>") {
		t.Fatal("page not served")
	}

	resp, err = http.Get(srv.URL + "/api/meta")
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		Tools   []assembly.Tool `json:"tools"`
		Sealers []string        `json:"sealers"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	names := map[string]bool{}
	for _, tl := range meta.Tools {
		names[tl.Name] = true
	}
	if !names["system_status"] || !names["sector_create"] || len(meta.Sealers) != 1 {
		t.Fatalf("meta: %+v", meta)
	}
	// What the page's confirm dialog goes by reaches it.
	for _, tl := range meta.Tools {
		want := map[string]struct {
			kind        control.Kind
			destructive bool
		}{
			"system_status": {control.Read, false}, "sector_create": {control.Local, false},
			"sector_remove": {control.Local, true}, "sector_precommit": {control.Spends, false},
		}
		if w, ok := want[tl.Name]; ok && (tl.Kind != w.kind || tl.Destructive != w.destructive) {
			t.Fatalf("meta: %s is %s, destructive %v", tl.Name, tl.Kind, tl.Destructive)
		}
	}

	if code, _ := call(t, srv, "sector_create", "{}", false); code != http.StatusForbidden {
		t.Fatalf("without header: %d", code)
	}
	if code, out := call(t, srv, "sector_create", "{}", true); code != http.StatusOK || out["result"].(map[string]any)["number"] != 0.0 {
		t.Fatalf("sector_create: %d %v", code, out)
	}
	if code, _ := call(t, srv, "rm_rf", "{}", true); code != http.StatusNotFound {
		t.Fatalf("unknown tool: %d", code)
	}

	stopSealer()
	code, out := call(t, srv, "sector_create", "{}", true)
	if code != http.StatusUnprocessableEntity || out["unreachable"] != "sealer a" {
		t.Fatalf("sealer down: %d %v", code, out)
	}
}

// A site that points a name of its own at the server (DNS rebinding) is, for
// the browser, the page's own origin and can set every header. Its requests
// still carry that name as Host, and are refused.
func TestForeignHostAndOriginRefused(t *testing.T) {
	srv, _ := newTestServer(t)
	post := func(host, origin string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/call/system_status", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Fil-Miner", "1")
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	own := strings.TrimPrefix(srv.URL, "http://")
	for _, c := range []struct {
		host, origin string
		want         int
	}{
		{"", "", http.StatusOK},
		{"", srv.URL, http.StatusOK},
		{"localhost:8642", "http://localhost:8642", http.StatusOK},
		{"192.168.1.40:8642", "", http.StatusOK},
		{"[::1]:8642", "", http.StatusOK},
		{"miner.lan:8642", "http://miner.lan:8642", http.StatusOK},
		{"evil.example:8642", "http://evil.example:8642", http.StatusForbidden},
		{"evil.example", "", http.StatusForbidden},
		{"", "http://evil.example", http.StatusForbidden},
		{own, "null", http.StatusForbidden},
	} {
		if got := post(c.host, c.origin); got != c.want {
			t.Errorf("Host %q Origin %q: %d, want %d", c.host, c.origin, got, c.want)
		}
	}
	// The page and its metadata are covered too.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
	req.Host = "evil.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("meta under a foreign host: %d", resp.StatusCode)
	}
}
