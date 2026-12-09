// Package web serves a page that shows and controls a miner assembly. Like
// the MCP front end it holds no miner state and forwards every tool through
// common/assembly, so it can be restarted at any time. Whoever can use its API
// controls the miner, including spending FIL: without a token it listens on
// this machine only, and anywhere else every API request must carry the token.
//
//	GET  /                 the page
//	GET  /api/meta         the tools, the sealers, the network and where the page listens
//	POST /api/call/{tool}  call a tool; the reply is {"result": ...} or {"error": "..."}
package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dire-states/filharmony-common/assembly"
	"github.com/dire-states/filharmony-common/control"
)

// Version is this front end's version.
const Version = "0.1.0-experimental"

// Experimental is logged once at start.
const Experimental = "experimental software: built for a private test network, not audited; do not use on mainnet"

//go:embed index.html
var page []byte

// RefreshEvery is how often the daemons are asked for their tools.
var RefreshEvery = time.Minute

// Deadlines of a forwarded call, so that a daemon that accepts the connection
// and never answers costs one panel of the page one error, not the page.
var (
	// readTimeout is for tools of kind read, which a healthy daemon answers
	// at once (the slowest, the chain views, make a few node requests).
	readTimeout = 15 * time.Second
	// chainTimeout is for the front end's own read tools, which ask the
	// node: a few requests for most, one per deadline for the chain views of
	// a miner with many sectors. It is the node client's own limit.
	chainTimeout = 2 * time.Minute
	// callTimeout is for the others, and for a read tool that waits by
	// design (job_wait, see waits). A tool that sends a message waits for it
	// to land for its daemon's [wait] timeout, 10 minutes by default; the
	// rest answer quickly. Half an hour leaves room for a longer [wait]
	// timeout. A call cut off here is not undone: a pushed message stays
	// pushed, and the page says to look before running the tool again.
	callTimeout = 30 * time.Minute
)

// Limits of the HTTP server. There is no WriteTimeout: tool calls may take
// callTimeout, so each request sets its own write deadline (see within).
var (
	readHeaderTimeout = 10 * time.Second
	bodyTimeout       = 30 * time.Second // for the whole request; bodies are at most maxBody
	idleTimeout       = 2 * time.Minute
	writeSlack        = 30 * time.Second // to write the reply, after the handler's own time
)

const maxBody = 1 << 20

// waits reports whether a tool waits for something by design: it takes a
// timeout_seconds argument.
func waits(t assembly.Tool) bool {
	return t.InputSchema != nil && t.InputSchema.Properties["timeout_seconds"] != nil
}

func deadline(t assembly.Tool) time.Duration {
	switch {
	case t.Kind != control.Read || waits(t):
		return callTimeout
	case t.Component == "local":
		return chainTimeout
	}
	return readTimeout
}

// Options are what the handler needs besides the assembly.
type Options struct {
	// Listen is shown on the page.
	Listen string
	// Hosts are the names the page may be opened under (see sameSite).
	Hosts []string
	// Token, if set, is the bearer token every /api request must carry.
	Token string
}

// Check refuses a listen address that other machines can reach when there is
// no token: the tools spend FIL.
func Check(listen, token string) error {
	if token == "" && !loopback(listen) {
		return fmt.Errorf("listen = %q is reachable from other machines; set token_file, or listen on 127.0.0.1", listen)
	}
	return nil
}

// loopback reports whether a listen address is only reachable from this
// machine.
func loopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sameSite refuses requests that a page on another site makes a viewer's
// browser send. Such a site can point a name of its own at this server (DNS
// rebinding) and is then, for the browser, the same origin as the page, free
// to set any header. But the browser still sends that name as Host. So Host
// must be an IP address, localhost, or one of hosts (the names the page is
// really opened under), and a request that names its Origin must come from
// the page itself.
func sameSite(hosts []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !knownHost(r.Host, hosts) {
			reply(w, http.StatusForbidden, map[string]string{"error": "this page is not served under the host name " + hostOnly(r.Host) + "; open it by IP address, or add the name to hosts in web.toml"})
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || u.Host != r.Host {
				reply(w, http.StatusForbidden, map[string]string{"error": "request from another origin"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func knownHost(hostport string, hosts []string) bool {
	h := hostOnly(hostport)
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil || strings.EqualFold(h, "localhost") {
		return true
	}
	return slices.ContainsFunc(hosts, func(x string) bool { return strings.EqualFold(x, h) })
}

// csp allows the page its one inline script and one inline style, by hash,
// requests to this server, and nothing else: no other script, no style
// attribute, no image, no frame, no form target.
var csp = "default-src 'none'; script-src " + inlineHash("script") + "; style-src " + inlineHash("style") +
	"; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// inlineHash is the CSP source for the page's only <tag> element.
func inlineHash(tag string) string {
	_, rest, ok := bytes.Cut(page, []byte("<"+tag+">"))
	body, _, ok2 := bytes.Cut(rest, []byte("</"+tag+">"))
	if !ok || !ok2 || bytes.Contains(rest[len(body):], []byte("<"+tag)) {
		panic("index.html: want exactly one <" + tag + "> element, without attributes")
	}
	sum := sha256.Sum256(body)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// secure sets the headers that keep the page from being framed, sniffed or
// made to load anything from elsewhere.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// authorized requires the bearer token on the API, if there is one. The page
// itself holds no secret and is served without: it asks for the token.
func authorized(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			reply(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// within gives a request d for its handler and then writeSlack to write the
// reply, in place of a WriteTimeout for all.
func within(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d + writeSlack))
}

// Handler serves the page and the API for a.
func Handler(a *assembly.Assembly, o Options) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		within(w, 0)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("GET /api/meta", func(w http.ResponseWriter, _ *http.Request) {
		within(w, 0)
		reply(w, http.StatusOK, map[string]any{
			"tools": a.Tools(), "sealers": a.Sealers(), "network": a.Network(), "listen": o.Listen, "version": Version,
			// The page gives up a little after the server does.
			"read_timeout_s": readTimeout.Seconds(), "chain_timeout_s": chainTimeout.Seconds(), "call_timeout_s": callTimeout.Seconds(),
		})
	})
	mux.HandleFunc("POST /api/call/{tool}", func(w http.ResponseWriter, r *http.Request) {
		// A page on another site can't set this header or a JSON content type
		// without a CORS preflight, which is never answered, so it can't make
		// a viewer's browser drive the miner. sameSite covers the site that
		// gets around this by posing as our origin.
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); r.Header.Get("X-Fil-Miner") != "1" || err != nil || mt != "application/json" {
			reply(w, http.StatusForbidden, map[string]string{"error": "missing X-Fil-Miner header or JSON content type"})
			return
		}
		name := r.PathValue("tool")
		tools := a.Tools()
		i := slices.IndexFunc(tools, func(t assembly.Tool) bool { return t.Name == name })
		if i < 0 {
			reply(w, http.StatusNotFound, map[string]string{"error": "unknown tool " + name})
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				reply(w, http.StatusRequestEntityTooLarge, map[string]string{"error": fmt.Sprintf("arguments over %d bytes", maxBody)})
				return
			}
			reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		d := deadline(tools[i])
		within(w, d)
		ctx, cancel := context.WithTimeout(r.Context(), d)
		defer cancel()
		out, err := a.Call(ctx, name, raw)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
				msg := fmt.Sprintf("no answer from %s within %s", name, d)
				if tools[i].Kind != control.Read {
					msg += "; it may still be running or have run: look at the status before running it again"
				}
				reply(w, http.StatusGatewayTimeout, map[string]any{"error": msg, "timeout": true})
				return
			}
			body := map[string]any{"error": err.Error()}
			if u, ok := errors.AsType[*control.UnreachableError](err); ok {
				body["unreachable"] = u.Component
			}
			reply(w, http.StatusUnprocessableEntity, body)
			return
		}
		reply(w, http.StatusOK, map[string]any{"result": out})
	})
	return sameSite(o.Hosts, secure(authorized(o.Token, mux)))
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// server is the HTTP server for h, with its limits.
func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: bodyTimeout, IdleTimeout: idleTimeout}
}

// Run serves the page on o.Listen until ctx ends, rediscovering tools
// periodically.
func Run(ctx context.Context, a *assembly.Assembly, o Options) error {
	if err := Check(o.Listen, o.Token); err != nil {
		return err
	}
	l, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return err
	}
	a.Refresh(ctx)
	go func() {
		t := time.NewTicker(RefreshEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.Refresh(ctx)
			}
		}
	}()
	o.Listen = l.Addr().String()
	srv := server(Handler(a, o))
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	auth := "no token: anyone on this machine who can reach it controls the miner"
	if o.Token != "" {
		auth = "token required"
	}
	log.Printf("web UI on http://%s (%s)", l.Addr(), auth)
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
