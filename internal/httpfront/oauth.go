// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package httpfront

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The authorization server is deliberately small. It serves one owner: the
// person who holds the passphrase. An MCP client registers itself (RFC
// 7591), sends the owner to /authorize, and the owner types the passphrase
// to let that client connect. The client then holds a bearer token for
// this front, and only for it: the agent's Archytan Lite credential stays
// in the MCP gate's environment on this machine and never reaches the
// client.
//
// Everything lives in memory. A restart signs every client out, which the
// owner fixes by signing in again; nothing on disk can leak a token.

const (
	accessTTL      = time.Hour
	refreshTTL     = 30 * 24 * time.Hour
	codeTTL        = time.Minute
	pendingTTL     = 10 * time.Minute
	maxClients     = 64
	maxPending     = 64
	maxCodes       = 64
	maxFamilies    = 64
	maxFailures    = 5
	lockoutPeriod  = 15 * time.Minute
	minPassphrase  = 16
	maxFormBytes   = 16 << 10
	maxRegistBytes = 16 << 10
)

type tokenHash [32]byte

func hashToken(s string) tokenHash { return sha256.Sum256([]byte(s)) }

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("httpfront: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

type oauthClient struct {
	id           string
	name         string
	redirectURIs []string
	created      time.Time
}

type pendingAuth struct {
	clientID  string
	redirect  string
	challenge string
	state     string
	expires   time.Time
}

type codeGrant struct {
	clientID  string
	redirect  string
	challenge string
	expires   time.Time
}

type tokenRecord struct {
	family   string
	clientID string
	expires  time.Time
}

// family is one sign-in: the access and refresh tokens that descend from
// one approval share it, and so do the MCP sessions opened with them.
type family struct {
	clientID string
	created  time.Time
}

type authServer struct {
	issuer     string // https://host, no trailing slash
	resource   string // issuer + "/mcp"
	passphrase tokenHash
	now        func() time.Time
	logf       func(string, ...any)

	mu          sync.Mutex
	clients     map[string]*oauthClient
	pending     map[string]*pendingAuth
	codes       map[tokenHash]*codeGrant
	access      map[tokenHash]*tokenRecord
	refresh     map[tokenHash]*tokenRecord
	spent       map[tokenHash]string // rotated refresh tokens -> family
	families    map[string]*family
	failures    int
	lockedUntil time.Time
}

func newAuthServer(issuer string, passphrase []byte, now func() time.Time, logf func(string, ...any)) *authServer {
	return &authServer{
		issuer:     issuer,
		resource:   issuer + "/mcp",
		passphrase: sha256.Sum256(passphrase),
		now:        now,
		logf:       logf,
		clients:    map[string]*oauthClient{},
		pending:    map[string]*pendingAuth{},
		codes:      map[tokenHash]*codeGrant{},
		access:     map[tokenHash]*tokenRecord{},
		refresh:    map[tokenHash]*tokenRecord{},
		spent:      map[tokenHash]string{},
		families:   map[string]*family{},
	}
}

// authenticate returns the family of a valid bearer token, or "".
func (a *authServer) authenticate(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.access[hashToken(tok)]
	if !ok {
		return ""
	}
	if !a.now().Before(rec.expires) {
		delete(a.access, hashToken(tok))
		return ""
	}
	if _, ok := a.families[rec.family]; !ok {
		return ""
	}
	return rec.family
}

// familyAlive reports whether a sign-in has not been revoked.
func (a *authServer) familyAlive(f string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.families[f]
	return ok
}

func (a *authServer) challengeHeader() string {
	return `Bearer resource_metadata="` + a.issuer + `/.well-known/oauth-protected-resource"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func (a *authServer) protectedResource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 a.resource,
		"authorization_servers":    []string{a.issuer},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "Archytan Lite MCP gate",
	})
}

func (a *authServer) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         a.issuer,
		"authorization_endpoint":                         a.issuer + "/authorize",
		"token_endpoint":                                 a.issuer + "/token",
		"registration_endpoint":                          a.issuer + "/register",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"authorization_response_iss_parameter_supported": true,
	})
}

// validRedirect accepts an absolute https URL, or http to a loopback host
// (for a client on the same machine), with no fragment and no userinfo.
func validRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return isLoopbackHost(u.Hostname())
	}
	return false
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (a *authServer) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "send the registration as application/json")
		return
	}
	var req struct {
		RedirectURIs            []string `json:"redirect_uris"`
		ClientName              string   `json:"client_name"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRegistBytes))
	if err != nil || json.Unmarshal(body, &req) != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "the registration is not valid JSON")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 8 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "give between one and eight redirect_uris")
		return
	}
	for _, u := range req.RedirectURIs {
		if !validRedirect(u) {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "each redirect_uri must be https, or http to localhost")
			return
		}
	}
	if req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "only public clients (token_endpoint_auth_method none) are supported")
		return
	}
	name := strings.TrimSpace(req.ClientName)
	if len(name) > 100 {
		name = name[:100]
	}
	if name == "" {
		name = "an unnamed MCP client"
	}
	c := &oauthClient{id: randomToken(), name: name, redirectURIs: req.RedirectURIs, created: a.now()}
	a.mu.Lock()
	if len(a.clients) >= maxClients {
		var oldest *oauthClient
		for _, x := range a.clients {
			if oldest == nil || x.created.Before(oldest.created) {
				oldest = x
			}
		}
		delete(a.clients, oldest.id)
	}
	a.clients[c.id] = c
	a.mu.Unlock()
	a.logf("registered OAuth client %q", name)
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  c.id,
		"client_id_issued_at":        c.created.Unix(),
		"client_name":                c.name,
		"redirect_uris":              c.redirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	})
}

var consentPage = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect to the Archytan Lite MCP gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5}
input[type=password]{width:100%;padding:.5rem;font-size:1rem;box-sizing:border-box}button{padding:.5rem 1rem;font-size:1rem;margin-right:.5rem}
.err{color:#b00020}.host{font-family:monospace}</style></head><body>
<h1>Connect {{.Client}}?</h1>
<p>It asks to call this MCP gate's tools for you. Every call still goes to Archytan Lite, which decides it and can hold it for your approval.</p>
<p>After you allow it, your browser goes back to <span class="host">{{.Host}}</span>.</p>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<form method="post" action="/authorize">
<input type="hidden" name="form_id" value="{{.FormID}}">
<p><label>Owner passphrase<br><input type="password" name="passphrase" autocomplete="current-password" autofocus></label></p>
<p><button type="submit" name="decision" value="allow">Allow</button><button type="submit" name="decision" value="deny">Deny</button></p>
</form></body></html>`))

var messagePage = template.Must(template.New("message").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Archytan Lite MCP gate</title></head>
<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem"><p>{{.}}</p></body></html>`))

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
}

func showMessage(w http.ResponseWriter, status int, text string) {
	pageHeaders(w)
	w.WriteHeader(status)
	_ = messagePage.Execute(w, text)
}

func redirectWith(w http.ResponseWriter, r *http.Request, target string, params url.Values) {
	u, err := url.Parse(target)
	if err != nil {
		showMessage(w, http.StatusBadRequest, "The client's redirect address is not valid.")
		return
	}
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (a *authServer) authorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.authorizeStart(w, r)
	case http.MethodPost:
		a.authorizeAnswer(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *authServer) authorizeStart(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID, redirect := q.Get("client_id"), q.Get("redirect_uri")
	a.mu.Lock()
	c := a.clients[clientID]
	a.mu.Unlock()
	if c == nil {
		showMessage(w, http.StatusBadRequest, "This client is not registered here. Ask it to connect again.")
		return
	}
	known := false
	for _, u := range c.redirectURIs {
		if u == redirect {
			known = true
		}
	}
	if !known {
		// Never redirect to an address the client did not register.
		showMessage(w, http.StatusBadRequest, "The client asked to return to an address it did not register.")
		return
	}
	state := q.Get("state")
	fail := func(code, desc string) {
		redirectWith(w, r, redirect, url.Values{"error": {code}, "error_description": {desc}, "state": {state}, "iss": {a.issuer}})
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	challenge := q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || !validPKCEValue(challenge) {
		fail("invalid_request", "PKCE with code_challenge_method S256 is required")
		return
	}
	if res := q.Get("resource"); res != "" && res != a.resource {
		fail("invalid_target", "this server only issues tokens for "+a.resource)
		return
	}
	formID := randomToken()
	a.mu.Lock()
	a.sweepLocked()
	if len(a.pending) >= maxPending {
		a.mu.Unlock()
		showMessage(w, http.StatusServiceUnavailable, "Too many sign-ins are waiting. Try again in a few minutes.")
		return
	}
	a.pending[formID] = &pendingAuth{clientID: clientID, redirect: redirect, challenge: challenge, state: state, expires: a.now().Add(pendingTTL)}
	a.mu.Unlock()
	a.renderConsent(w, http.StatusOK, c.name, redirect, formID, "")
}

func (a *authServer) renderConsent(w http.ResponseWriter, status int, client, redirect, formID, errText string) {
	host := redirect
	if u, err := url.Parse(redirect); err == nil {
		host = u.Host
	}
	pageHeaders(w)
	w.WriteHeader(status)
	_ = consentPage.Execute(w, map[string]string{"Client": client, "Host": host, "FormID": formID, "Error": errText})
}

func (a *authServer) authorizeAnswer(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		showMessage(w, http.StatusBadRequest, "The form could not be read.")
		return
	}
	formID := r.PostForm.Get("form_id")
	a.mu.Lock()
	p := a.pending[formID]
	delete(a.pending, formID) // single use, whatever the answer
	var c *oauthClient
	if p != nil {
		c = a.clients[p.clientID]
	}
	locked := a.now().Before(a.lockedUntil)
	a.mu.Unlock()
	if p == nil || c == nil || !a.now().Before(p.expires) {
		showMessage(w, http.StatusBadRequest, "This sign-in has expired. Start again from the app.")
		return
	}
	if r.PostForm.Get("decision") != "allow" {
		a.logf("owner denied OAuth client %q", c.name)
		redirectWith(w, r, p.redirect, url.Values{"error": {"access_denied"}, "state": {p.state}, "iss": {a.issuer}})
		return
	}
	if locked {
		showMessage(w, http.StatusTooManyRequests, "Too many wrong passphrases. Sign-in is locked for a while; try again later.")
		return
	}
	given := sha256.Sum256([]byte(r.PostForm.Get("passphrase")))
	if subtle.ConstantTimeCompare(given[:], a.passphrase[:]) != 1 {
		a.mu.Lock()
		a.failures++
		if a.failures >= maxFailures {
			a.failures = 0
			a.lockedUntil = a.now().Add(lockoutPeriod)
			a.logf("sign-in locked for %s after %d wrong passphrases", lockoutPeriod, maxFailures)
		}
		// A fresh form for another try; the old one is spent.
		next := randomToken()
		p.expires = a.now().Add(pendingTTL)
		a.pending[next] = p
		a.mu.Unlock()
		a.renderConsent(w, http.StatusUnauthorized, c.name, p.redirect, next, "That passphrase is not right.")
		return
	}
	code := randomToken()
	a.mu.Lock()
	a.failures = 0
	a.sweepLocked()
	if len(a.codes) >= maxCodes {
		a.mu.Unlock()
		showMessage(w, http.StatusServiceUnavailable, "Too many sign-ins are in progress. Try again in a minute.")
		return
	}
	a.codes[hashToken(code)] = &codeGrant{clientID: p.clientID, redirect: p.redirect, challenge: p.challenge, expires: a.now().Add(codeTTL)}
	a.mu.Unlock()
	a.logf("owner allowed OAuth client %q", c.name)
	redirectWith(w, r, p.redirect, url.Values{"code": {code}, "state": {p.state}, "iss": {a.issuer}})
}

// validPKCEValue checks a code_verifier or code_challenge: 43 to 128
// characters from RFC 7636's unreserved set.
func validPKCEValue(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

func (a *authServer) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "send the request as application/x-www-form-urlencoded")
		return
	}
	f := r.PostForm
	if res := f.Get("resource"); res != "" && res != a.resource {
		oauthError(w, http.StatusBadRequest, "invalid_target", "this server only issues tokens for "+a.resource)
		return
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		a.exchangeCode(w, f)
	case "refresh_token":
		a.exchangeRefresh(w, f)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

func (a *authServer) exchangeCode(w http.ResponseWriter, f url.Values) {
	h := hashToken(f.Get("code"))
	a.mu.Lock()
	g := a.codes[h]
	delete(a.codes, h) // a code is spent by its first use, right or wrong
	a.mu.Unlock()
	if g == nil || !a.now().Before(g.expires) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "the code is unknown, used or expired")
		return
	}
	if f.Get("client_id") != g.clientID || f.Get("redirect_uri") != g.redirect {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "the code was issued to another client or redirect_uri")
		return
	}
	verifier := f.Get("code_verifier")
	if !validPKCEValue(verifier) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code_verifier is missing or malformed")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(want), []byte(g.challenge)) != 1 {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match the code_challenge")
		return
	}
	a.mu.Lock()
	if len(a.families) >= maxFamilies {
		var oldestID string
		var oldest *family
		for id, x := range a.families {
			if oldest == nil || x.created.Before(oldest.created) {
				oldestID, oldest = id, x
			}
		}
		a.revokeFamilyLocked(oldestID)
	}
	fam := randomToken()
	a.families[fam] = &family{clientID: g.clientID, created: a.now()}
	resp := a.issueLocked(fam, g.clientID)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (a *authServer) exchangeRefresh(w http.ResponseWriter, f url.Values) {
	h := hashToken(f.Get("refresh_token"))
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.refresh[h]
	if rec == nil {
		if fam, reused := a.spent[h]; reused {
			// A refresh token used twice means two holders. Sign them both out.
			a.revokeFamilyLocked(fam)
			a.logf("a rotated refresh token was used again; signed that client out")
		}
		oauthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is unknown, used or expired")
		return
	}
	delete(a.refresh, h)
	if !a.now().Before(rec.expires) || f.Get("client_id") != rec.clientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is expired or belongs to another client")
		return
	}
	if _, ok := a.families[rec.family]; !ok {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "this sign-in was revoked")
		return
	}
	if len(a.spent) > 4096 {
		a.spent = map[tokenHash]string{}
	}
	a.spent[h] = rec.family
	writeJSON(w, http.StatusOK, a.issueLocked(rec.family, rec.clientID))
}

func (a *authServer) issueLocked(fam, clientID string) map[string]any {
	acc, ref := randomToken(), randomToken()
	now := a.now()
	a.access[hashToken(acc)] = &tokenRecord{family: fam, clientID: clientID, expires: now.Add(accessTTL)}
	a.refresh[hashToken(ref)] = &tokenRecord{family: fam, clientID: clientID, expires: now.Add(refreshTTL)}
	a.sweepLocked()
	return map[string]any{
		"access_token":  acc,
		"token_type":    "Bearer",
		"expires_in":    int(accessTTL / time.Second),
		"refresh_token": ref,
	}
}

func (a *authServer) revokeFamilyLocked(fam string) {
	delete(a.families, fam)
	for h, r := range a.access {
		if r.family == fam {
			delete(a.access, h)
		}
	}
	for h, r := range a.refresh {
		if r.family == fam {
			delete(a.refresh, h)
		}
	}
}

// sweepLocked drops what has expired.
func (a *authServer) sweepLocked() {
	now := a.now()
	for k, p := range a.pending {
		if !now.Before(p.expires) {
			delete(a.pending, k)
		}
	}
	for k, c := range a.codes {
		if !now.Before(c.expires) {
			delete(a.codes, k)
		}
	}
	for k, t := range a.access {
		if !now.Before(t.expires) {
			delete(a.access, k)
		}
	}
	for k, t := range a.refresh {
		if !now.Before(t.expires) {
			delete(a.refresh, k)
		}
	}
}

var errShortPassphrase = errors.New("the owner passphrase must be at least 16 characters")
