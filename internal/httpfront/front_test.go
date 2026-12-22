// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package httpfront

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const fakeGateEnv = "HTTPFRONT_TEST_FAKE_GATE"

// TestMain lets the test binary stand in for archytan-mcp-gate: started
// with fakeGateEnv set, it speaks newline-delimited JSON-RPC on stdio.
func TestMain(m *testing.M) {
	if os.Getenv(fakeGateEnv) == "1" {
		fakeGate()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeGate answers initialize and tools/call. A call to "chatty" sends a
// log notification first; "hang" never answers; "probe" reports which
// request ids were cancelled. Anything it receives that is not a request
// is recorded and reported by "probe" too.
func fakeGate() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	var cancelled []json.RawMessage
	var others []string
	out := func(v any) {
		b, _ := json.Marshal(v)
		os.Stdout.Write(append(b, '\n'))
	}
	for in.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				RequestID json.RawMessage `json:"requestId"`
			} `json:"params"`
		}
		if json.Unmarshal(in.Bytes(), &m) != nil {
			continue
		}
		if len(m.ID) == 0 {
			if m.Method == "notifications/cancelled" {
				cancelled = append(cancelled, m.Params.RequestID)
			} else {
				others = append(others, m.Method)
			}
			continue
		}
		switch m.Method {
		case "initialize":
			out(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{
				"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "fake-gate", "version": "0"}}})
		case "tools/call":
			switch m.Params.Name {
			case "hang":
			case "chatty":
				out(map[string]any{"jsonrpc": "2.0", "method": "notifications/message", "params": map[string]any{"level": "info", "data": "working"}})
				out(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "done"}}}})
			case "probe":
				out(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"cancelled": cancelled, "others": others}})
			default:
				out(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "ran " + m.Params.Name}}}})
			}
		default:
			out(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "no such method"}})
		}
	}
}

const testPass = "correct horse battery staple"

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	front  *Server
	client *http.Client
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeGateEnv, "1")
	h := &harness{t: t}
	// The public URL must be known before the listener exists, so start
	// it unstarted, read its address, then start.
	h.srv = httptest.NewUnstartedServer(nil)
	pub := "http://" + h.srv.Listener.Addr().String()
	h.front, err = New(Options{
		PublicURL:   pub,
		Passphrase:  []byte(testPass),
		GateArgv:    []string{exe, "-test.run=^$"},
		MaxSessions: 3,
		CallTimeout: 3 * time.Second,
		Logf:        t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Config.Handler = h.front
	h.srv.Start()
	t.Cleanup(func() { h.srv.Close(); h.front.Close() })
	h.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return h
}

func (h *harness) url(p string) string { return h.srv.URL + p }

func pkce() (verifier, challenge string) {
	verifier = randomToken() + "abcdefghij"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

var formIDRe = regexp.MustCompile(`name="form_id" value="([^"]+)"`)

func (h *harness) register(redirect string) string {
	h.t.Helper()
	body := fmt.Sprintf(`{"redirect_uris":[%q],"client_name":"Test <b>client</b>"}`, redirect)
	resp, err := h.client.Post(h.url("/register"), "application/json", strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("register: %d %s", resp.StatusCode, b)
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.ClientID
}

func (h *harness) startAuthorize(clientID, redirect, challenge string) (*http.Response, string) {
	h.t.Helper()
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"st-1"}}
	resp, err := h.client.Get(h.url("/authorize?" + q.Encode()))
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := formIDRe.FindSubmatch(b)
	if m == nil {
		return resp, string(b)
	}
	return resp, string(m[1])
}

func (h *harness) answer(formID, pass, decision string) *http.Response {
	h.t.Helper()
	resp, err := h.client.PostForm(h.url("/authorize"), url.Values{"form_id": {formID}, "passphrase": {pass}, "decision": {decision}})
	if err != nil {
		h.t.Fatal(err)
	}
	return resp
}

func (h *harness) tokenReq(v url.Values) (int, map[string]any) {
	h.t.Helper()
	resp, err := h.client.PostForm(h.url("/token"), v)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// signIn runs the whole OAuth flow and returns the client id, access
// token and refresh token.
func (h *harness) signIn() (clientID, access, refresh string) {
	h.t.Helper()
	redirect := "https://client.example/callback"
	clientID = h.register(redirect)
	verifier, challenge := pkce()
	resp, formID := h.startAuthorize(clientID, redirect, challenge)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("authorize: %d", resp.StatusCode)
	}
	got := h.answer(formID, testPass, "allow")
	got.Body.Close()
	if got.StatusCode != http.StatusFound {
		h.t.Fatalf("consent: %d", got.StatusCode)
	}
	loc, _ := url.Parse(got.Header.Get("Location"))
	if loc.Query().Get("state") != "st-1" || loc.Query().Get("iss") != h.srv.URL {
		h.t.Fatalf("redirect lost state or iss: %s", loc)
	}
	status, tok := h.tokenReq(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {redirect}, "client_id": {clientID}, "code_verifier": {verifier}})
	if status != http.StatusOK {
		h.t.Fatalf("token: %d %v", status, tok)
	}
	return clientID, tok["access_token"].(string), tok["refresh_token"].(string)
}

type mcpResp struct {
	status  int
	session string
	header  http.Header
	body    string
}

func (h *harness) mcp(method, token, session, accept, body string, extra ...string) mcpResp {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.url("/mcp"), strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if session != "" {
		req.Header.Set(sessionHeader, session)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return mcpResp{resp.StatusCode, resp.Header.Get(sessionHeader), resp.Header, string(b)}
}

const initMsg = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`

func call(id int, name string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, id, name)
}

func TestMCPWithoutTokenPointsAtMetadata(t *testing.T) {
	h := newHarness(t)
	r := h.mcp("POST", "", "", "application/json", initMsg)
	if r.status != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", r.status)
	}
	if !strings.Contains(r.header.Get("WWW-Authenticate"), `resource_metadata="`+h.srv.URL+`/.well-known/oauth-protected-resource"`) {
		t.Fatalf("WWW-Authenticate = %q", r.header.Get("WWW-Authenticate"))
	}
	if r := h.mcp("POST", "not-a-token", "", "application/json", initMsg); r.status != http.StatusUnauthorized {
		t.Fatalf("made-up token: status %d, want 401", r.status)
	}
	resp, _ := h.client.Get(h.url("/.well-known/oauth-protected-resource"))
	var meta map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	if meta["resource"] != h.srv.URL+"/mcp" {
		t.Fatalf("resource metadata: %v", meta)
	}
}

func TestSessionLifecycleJSONAndStream(t *testing.T) {
	h := newHarness(t)
	_, tok, _ := h.signIn()

	r := h.mcp("POST", tok, "", "application/json", initMsg)
	if r.status != http.StatusOK || r.session == "" || !strings.Contains(r.body, "fake-gate") {
		t.Fatalf("initialize: %d session=%q %s", r.status, r.session, r.body)
	}
	sid := r.session

	if r := h.mcp("POST", tok, sid, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); r.status != http.StatusAccepted {
		t.Fatalf("notification: %d %s", r.status, r.body)
	}
	if r := h.mcp("POST", tok, sid, "application/json", call(2, "read_email")); r.status != http.StatusOK || !strings.Contains(r.body, "ran read_email") {
		t.Fatalf("json call: %d %s", r.status, r.body)
	}
	r = h.mcp("POST", tok, sid, "application/json, text/event-stream", call(3, "chatty"))
	if r.status != http.StatusOK || !strings.HasPrefix(r.header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream call: %d %q", r.status, r.header.Get("Content-Type"))
	}
	iLog, iDone := strings.Index(r.body, "notifications/message"), strings.Index(r.body, `"id":3`)
	if iLog < 0 || iDone < 0 || iLog > iDone {
		t.Fatalf("stream should carry the notification, then the answer:\n%s", r.body)
	}

	// The gate saw the notification the client sent.
	if r := h.mcp("POST", tok, sid, "application/json", call(4, "probe")); !strings.Contains(r.body, "notifications/initialized") {
		t.Fatalf("probe: %s", r.body)
	}

	if r := h.mcp("DELETE", tok, sid, "", ""); r.status != http.StatusNoContent {
		t.Fatalf("delete: %d", r.status)
	}
	if r := h.mcp("POST", tok, sid, "application/json", call(5, "x")); r.status != http.StatusNotFound {
		t.Fatalf("after delete: %d, want 404", r.status)
	}
}

func TestRefusesAmbiguousOrMalformedMessages(t *testing.T) {
	h := newHarness(t)
	_, tok, _ := h.signIn()
	sid := h.mcp("POST", tok, "", "application/json", initMsg).session
	cases := map[string]string{
		"repeated key":       `{"jsonrpc":"2.0","id":7,"method":"tools/call","method":"tools/list","params":{}}`,
		"case-variant key":   `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_email","Name":"delete_email"}}`,
		"unpaired surrogate": `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read\ud800"}}`,
		"batch":              `[` + call(7, "x") + `]`,
		"not json":           `{"jsonrpc":"2.0",`,
		"not jsonrpc 2.0":    `{"jsonrpc":"1.0","id":7,"method":"x"}`,
	}
	for name, body := range cases {
		if r := h.mcp("POST", tok, sid, "application/json", body); r.status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (%s)", name, r.status, r.body)
		}
	}
	// None of them reached the gate.
	r := h.mcp("POST", tok, sid, "application/json", call(8, "probe"))
	if strings.Contains(r.body, "delete_email") || strings.Contains(r.body, "tools/list") {
		t.Fatalf("a refused message reached the gate: %s", r.body)
	}
	if r := h.mcp("POST", tok, sid, "application/json", call(9, "x"), "Origin", "https://evil.example"); r.status != http.StatusForbidden {
		t.Fatalf("foreign Origin: %d, want 403", r.status)
	}
	if r := h.mcp("POST", tok, "", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); r.status != http.StatusBadRequest {
		t.Fatalf("notification without a session: %d, want 400", r.status)
	}
}

func TestSessionBelongsToItsSignIn(t *testing.T) {
	h := newHarness(t)
	_, tokA, _ := h.signIn()
	_, tokB, _ := h.signIn()
	sid := h.mcp("POST", tokA, "", "application/json", initMsg).session
	if r := h.mcp("POST", tokB, sid, "application/json", call(2, "x")); r.status != http.StatusNotFound {
		t.Fatalf("another sign-in's token used the session: %d", r.status)
	}
}

func TestCancelsOnTimeoutAndCapsSessions(t *testing.T) {
	h := newHarness(t)
	_, tok, _ := h.signIn()
	sid := h.mcp("POST", tok, "", "application/json", initMsg).session
	if r := h.mcp("POST", tok, sid, "application/json", call(2, "hang")); r.status != http.StatusGatewayTimeout {
		t.Fatalf("hang: %d, want 504", r.status)
	}
	r := h.mcp("POST", tok, sid, "application/json", call(3, "probe"))
	if !strings.Contains(r.body, `"cancelled":[2]`) {
		t.Fatalf("the gate was not told the call was cancelled: %s", r.body)
	}
	// MaxSessions is 3: one open, two more fit, the next is refused.
	for i := 0; i < 2; i++ {
		if r := h.mcp("POST", tok, "", "application/json", initMsg); r.status != http.StatusOK {
			t.Fatalf("session %d: %d", i+2, r.status)
		}
	}
	if r := h.mcp("POST", tok, "", "application/json", initMsg); r.status != http.StatusServiceUnavailable {
		t.Fatalf("over the cap: %d, want 503", r.status)
	}
}

func TestDuplicateInFlightIDRefused(t *testing.T) {
	h := newHarness(t)
	_, tok, _ := h.signIn()
	sid := h.mcp("POST", tok, "", "application/json", initMsg).session
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); h.mcp("POST", tok, sid, "application/json", call(5, "hang")) }()
	// Wait until the first request is registered before sending the second.
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.front.mu.Lock()
		ss := h.front.sessions[sid]
		h.front.mu.Unlock()
		ss.mu.Lock()
		_, waiting := ss.waiters["5"]
		ss.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first request never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r := h.mcp("POST", tok, sid, "application/json", call(5, "x"))
	if r.status != http.StatusBadRequest || !strings.Contains(r.body, "already in flight") {
		t.Fatalf("second request with an in-flight id: %d %s", r.status, r.body)
	}
	wg.Wait()
}

func TestOAuthRefusals(t *testing.T) {
	h := newHarness(t)
	redirect := "https://client.example/cb"

	// Registration rules.
	for _, bad := range []string{`{"redirect_uris":[]}`, `{"redirect_uris":["http://client.example/cb"]}`,
		`{"redirect_uris":["https://client.example/cb#frag"]}`, `{"redirect_uris":["https://c.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`} {
		resp, _ := h.client.Post(h.url("/register"), "application/json", strings.NewReader(bad))
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("register %s: %d, want 400", bad, resp.StatusCode)
		}
	}
	if h.register("http://127.0.0.1:9999/cb") == "" {
		t.Fatal("a loopback http redirect should register")
	}

	clientID := h.register(redirect)
	verifier, challenge := pkce()

	// An unregistered redirect gets an error page, never a redirect.
	resp, _ := h.startAuthorize(clientID, "https://evil.example/cb", challenge)
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("unregistered redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// No PKCE: the error goes back to the client.
	resp, _ = h.startAuthorize(clientID, redirect, "short")
	if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "error=invalid_request") {
		t.Fatalf("missing PKCE: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// The client name is shown escaped.
	_, page := h.startAuthorize(clientID, redirect, challenge)
	_ = page
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"s"}}
	r2, _ := h.client.Get(h.url("/authorize?" + q.Encode()))
	b, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if strings.Contains(string(b), "<b>client</b>") || r2.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("consent page must escape the client name and refuse framing")
	}

	// Deny goes back as access_denied, and the form is spent.
	_, formID := h.startAuthorize(clientID, redirect, challenge)
	d := h.answer(formID, "", "deny")
	d.Body.Close()
	if !strings.Contains(d.Header.Get("Location"), "error=access_denied") {
		t.Fatalf("deny: %q", d.Header.Get("Location"))
	}
	if again := h.answer(formID, testPass, "allow"); again.StatusCode != http.StatusBadRequest {
		t.Fatalf("a spent form was accepted: %d", again.StatusCode)
	}

	// A good code with the wrong verifier is refused, and spent.
	_, formID = h.startAuthorize(clientID, redirect, challenge)
	ok := h.answer(formID, testPass, "allow")
	ok.Body.Close()
	loc, _ := url.Parse(ok.Header.Get("Location"))
	code := loc.Query().Get("code")
	other, _ := pkce()
	if st, out := h.tokenReq(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"client_id": {clientID}, "code_verifier": {other}}); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", st, out)
	}
	if st, _ := h.tokenReq(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"client_id": {clientID}, "code_verifier": {verifier}}); st != http.StatusBadRequest {
		t.Fatalf("a code was usable after a failed exchange: %d", st)
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	h := newHarness(t)
	clientID, access, refresh := h.signIn()
	st, out := h.tokenReq(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if st != http.StatusOK {
		t.Fatalf("refresh: %d %v", st, out)
	}
	newAccess := out["access_token"].(string)
	sid := h.mcp("POST", newAccess, "", "application/json", initMsg).session
	if sid == "" {
		t.Fatal("the refreshed token should open a session")
	}
	// The old access token still works until it expires.
	if r := h.mcp("POST", access, sid, "application/json", call(2, "x")); r.status != http.StatusOK {
		t.Fatalf("old access token, same sign-in: %d", r.status)
	}
	// Using the rotated refresh token again signs the whole sign-in out.
	if st, _ := h.tokenReq(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}}); st != http.StatusBadRequest {
		t.Fatalf("reused refresh token: %d, want 400", st)
	}
	if r := h.mcp("POST", newAccess, sid, "application/json", call(3, "x")); r.status != http.StatusUnauthorized {
		t.Fatalf("after reuse, the sign-in should be revoked: %d", r.status)
	}
}

func TestWrongPassphraseLocksOut(t *testing.T) {
	h := newHarness(t)
	redirect := "https://client.example/cb"
	clientID := h.register(redirect)
	_, challenge := pkce()
	_, formID := h.startAuthorize(clientID, redirect, challenge)
	for i := 0; i < maxFailures; i++ {
		resp := h.answer(formID, "wrong passphrase, long enough", "allow")
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, resp.StatusCode)
		}
		m := formIDRe.FindSubmatch(b)
		if m == nil {
			t.Fatalf("attempt %d: no fresh form", i+1)
		}
		formID = string(m[1])
	}
	resp := h.answer(formID, testPass, "allow")
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("right passphrase during lockout: %d, want 429", resp.StatusCode)
	}
}

func TestNewRefusesUnsafeOptions(t *testing.T) {
	base := Options{PublicURL: "https://mcp.example.com", Passphrase: []byte(testPass), GateArgv: []string{"x"}}
	for name, mut := range map[string]func(*Options){
		"plain http to a public host": func(o *Options) { o.PublicURL = "http://mcp.example.com" },
		"a path":                      func(o *Options) { o.PublicURL = "https://mcp.example.com/gate" },
		"short passphrase":            func(o *Options) { o.Passphrase = []byte("short") },
		"no gate command":             func(o *Options) { o.GateArgv = nil },
	} {
		o := base
		mut(&o)
		if s, err := New(o); err == nil {
			s.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	s, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}
