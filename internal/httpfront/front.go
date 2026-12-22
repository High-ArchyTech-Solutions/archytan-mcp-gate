// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

// Package httpfront serves the MCP gate over MCP's Streamable HTTP
// transport, for agents that only reach tools over the network, such as a
// hosted assistant whose connectors run in its provider's cloud.
//
// It is a transport, not a second gate. Each MCP session it opens starts
// its own archytan-mcp-gate process, which starts the tool server, and
// every message goes through that process exactly as it would from a host
// on the same machine: the authorization, the receipt checks, the
// single-use capability and the holds all happen there. The front adds
// what a network listener needs: OAuth sign-in so only its owner can
// connect a client, session handling, and a refusal of any message that
// could be read two ways, so it never routes by a reading the gate would
// refuse.
package httpfront

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/mcpgate"
)

// Options configures a Server.
type Options struct {
	// PublicURL is the address clients use, such as https://mcp.example.com.
	// It must be https, unless its host is loopback (for local testing),
	// and have no path, query or fragment.
	PublicURL string
	// Passphrase is the owner's sign-in passphrase, at least 16 characters.
	Passphrase []byte
	// GateArgv starts one archytan-mcp-gate per session, such as
	// ["archytan-mcp-gate", "--config", "/etc/archytan/mcp-gate.json"]. It
	// inherits this process's environment, which carries the gate's
	// ARCHYTAN_MCP_GATE_* settings.
	GateArgv []string
	// MaxSessions caps the gate processes running at once. Default 8.
	MaxSessions int
	// CallTimeout is the longest one request waits for its answer. It must
	// cover ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS. Default 65 minutes.
	CallTimeout time.Duration
	// IdleTimeout closes a session with nothing in flight after this long.
	// Default 30 minutes.
	IdleTimeout time.Duration
	// AllowedOrigins lists browser origins that may call /mcp. A request
	// that carries any other Origin is refused (DNS rebinding). Requests
	// without an Origin, as server-to-server clients send, are not affected.
	AllowedOrigins []string
	Logf           func(string, ...any)
	// Now is for tests. Default time.Now.
	Now func() time.Time
}

// Server is the HTTP handler.
type Server struct {
	opts   Options
	auth   *authServer
	mux    *http.ServeMux
	logf   func(string, ...any)
	origin map[string]bool

	mu       sync.Mutex
	sessions map[string]*session
	closed   bool
	stop     chan struct{}
}

const (
	keepaliveEvery = 15 * time.Second
	maxBodyBytes   = mcpgate.MaxMessageBytes
	sessionHeader  = "Mcp-Session-Id"
	unsolicitedCap = 64
)

// New validates opts and returns a Server. Call Close to stop every
// session's gate process.
func New(opts Options) (*Server, error) {
	u, err := url.Parse(opts.PublicURL)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, errors.New("public URL must be an absolute URL such as https://mcp.example.com")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("public URL must have no path, query, fragment or userinfo")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
	default:
		return nil, errors.New("public URL must be https (http is accepted only for a loopback host, for testing)")
	}
	if len([]rune(string(opts.Passphrase))) < minPassphrase {
		return nil, errShortPassphrase
	}
	if len(opts.GateArgv) == 0 {
		return nil, errors.New("no MCP gate command given")
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = 8
	}
	if opts.CallTimeout <= 0 {
		opts.CallTimeout = 65 * time.Minute
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Minute
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	issuer := u.Scheme + "://" + u.Host
	s := &Server{
		opts:     opts,
		auth:     newAuthServer(issuer, opts.Passphrase, opts.Now, opts.Logf),
		mux:      http.NewServeMux(),
		logf:     opts.Logf,
		origin:   map[string]bool{},
		sessions: map[string]*session{},
		stop:     make(chan struct{}),
	}
	for _, o := range opts.AllowedOrigins {
		s.origin[strings.TrimRight(o, "/")] = true
	}
	s.mux.HandleFunc("/.well-known/oauth-protected-resource", s.auth.protectedResource)
	s.mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.auth.protectedResource)
	s.mux.HandleFunc("/.well-known/oauth-authorization-server", s.auth.metadata)
	s.mux.HandleFunc("/register", s.auth.register)
	s.mux.HandleFunc("/authorize", s.auth.authorize)
	s.mux.HandleFunc("/token", s.auth.token)
	s.mux.HandleFunc("/mcp", s.serveMCP)
	go s.reapIdle()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// Close ends every session and stops its gate process.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stop)
	all := make([]*session, 0, len(s.sessions))
	for id, ss := range s.sessions {
		all = append(all, ss)
		delete(s.sessions, id)
	}
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, ss := range all {
		wg.Add(1)
		go func(ss *session) { defer wg.Done(); ss.close() }(ss)
	}
	wg.Wait()
}

func (s *Server) reapIdle() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		now := s.opts.Now()
		var idle []*session
		s.mu.Lock()
		for id, ss := range s.sessions {
			if ss.idleSince(now) > s.opts.IdleTimeout || !s.auth.familyAlive(ss.family) {
				idle = append(idle, ss)
				delete(s.sessions, id)
			}
		}
		s.mu.Unlock()
		for _, ss := range idle {
			s.logf("closing idle session %s", ss.short())
			go ss.close()
		}
	}
}

// rpcEnvelope is what the front reads of a message to route it. The rest
// is the gate's to read.
type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
}

func (e *rpcEnvelope) hasID() bool { return len(e.ID) > 0 && string(e.ID) != "null" }

func rpcError(id json.RawMessage, code int, text string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": text},
	})
	return out
}

func writeRPC(w http.ResponseWriter, status int, msg []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(msg)
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	if o := r.Header.Get("Origin"); o != "" && !s.origin[strings.TrimRight(o, "/")] {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	fam := s.auth.authenticate(r)
	if fam == "" {
		w.Header().Set("WWW-Authenticate", s.auth.challengeHeader())
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.post(w, r, fam)
	case http.MethodGet:
		s.listen(w, r, fam)
	case http.MethodDelete:
		ss := s.lookup(r, fam)
		if ss == nil {
			http.Error(w, "unknown session", http.StatusNotFound)
			return
		}
		s.drop(ss)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// lookup returns the request's session, if it names one this sign-in
// opened.
func (s *Server) lookup(r *http.Request, fam string) *session {
	id := r.Header.Get(sessionHeader)
	if id == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.sessions[id]
	if ss == nil || ss.family != fam || ss.isDone() {
		return nil
	}
	return ss
}

func (s *Server) drop(ss *session) {
	s.mu.Lock()
	if s.sessions[ss.id] == ss {
		delete(s.sessions, ss.id)
	}
	s.mu.Unlock()
	go ss.close()
}

// readMessage reads and checks one JSON-RPC message from the body. It
// returns the message compacted onto one line, ready for the gate's
// newline-delimited stdin.
func readMessage(w http.ResponseWriter, r *http.Request) ([]byte, *rpcEnvelope, error) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		return nil, nil, errors.New("send the message as application/json")
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(time.Minute))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, nil, errors.New("the body could not be read or is too large")
	}
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return nil, nil, errors.New("batches are not accepted; send one message per request")
	}
	if !json.Valid(body) {
		return nil, nil, errors.New("the body is not valid JSON")
	}
	var line bytes.Buffer
	if err := json.Compact(&line, body); err != nil {
		return nil, nil, errors.New("the body is not valid JSON")
	}
	if err := mcpgate.CheckMessage(line.Bytes()); err != nil {
		return nil, nil, fmt.Errorf("refused: a message with %v can be read two ways", err)
	}
	var env rpcEnvelope
	if err := json.Unmarshal(line.Bytes(), &env); err != nil || env.JSONRPC != "2.0" {
		return nil, nil, errors.New("not a JSON-RPC 2.0 message")
	}
	if env.hasID() {
		var c bytes.Buffer
		_ = json.Compact(&c, env.ID)
		env.ID = c.Bytes()
	}
	return line.Bytes(), &env, nil
}

func wantsStream(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		if mt, _, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && mt == "text/event-stream" {
			return true
		}
	}
	return false
}

func (s *Server) post(w http.ResponseWriter, r *http.Request, fam string) {
	line, env, err := readMessage(w, r)
	if err != nil {
		writeRPC(w, http.StatusBadRequest, rpcError(nil, -32600, err.Error()))
		return
	}
	isRequest := env.Method != "" && env.hasID()

	var ss *session
	if r.Header.Get(sessionHeader) != "" {
		if ss = s.lookup(r, fam); ss == nil {
			// The spec's signal to start a new session.
			writeRPC(w, http.StatusNotFound, rpcError(env.ID, -32001, "unknown or closed session; start a new one"))
			return
		}
	} else {
		if !isRequest {
			writeRPC(w, http.StatusBadRequest, rpcError(nil, -32600, "no session: only a request can open one"))
			return
		}
		if ss, err = s.open(fam); err != nil {
			writeRPC(w, http.StatusServiceUnavailable, rpcError(env.ID, -32603, err.Error()))
			return
		}
		w.Header().Set(sessionHeader, ss.id)
	}

	if !isRequest {
		// A notification, or the client's answer to a server request.
		if err := ss.send(line); err != nil {
			writeRPC(w, http.StatusBadGateway, rpcError(nil, -32603, "the gate process has stopped"))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	wt, err := ss.await(env.ID)
	if err != nil {
		writeRPC(w, http.StatusBadRequest, rpcError(env.ID, -32600, err.Error()))
		return
	}
	defer ss.release(env.ID, wt)
	if err := ss.send(line); err != nil {
		writeRPC(w, http.StatusBadGateway, rpcError(env.ID, -32603, "the gate process has stopped"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.CallTimeout)
	defer cancel()
	if wantsStream(r) {
		s.streamAnswer(ctx, w, r, ss, env, wt)
		return
	}
	select {
	case msg := <-wt:
		writeRPC(w, http.StatusOK, msg)
	case <-ss.done:
		writeRPC(w, http.StatusBadGateway, rpcError(env.ID, -32603, "the gate process stopped before answering"))
	case <-ctx.Done():
		ss.cancel(env.ID, ctx.Err())
		if r.Context().Err() == nil {
			writeRPC(w, http.StatusGatewayTimeout, rpcError(env.ID, -32603, "no answer in time; the request was cancelled"))
		}
	}
}

// streamAnswer answers one request as an SSE stream: whatever the gate
// sends the client meanwhile (progress, log messages, its own requests),
// then the answer, then the stream ends. Comments keep idle proxies from
// closing it while a held action waits for a person.
func (s *Server) streamAnswer(ctx context.Context, w http.ResponseWriter, r *http.Request, ss *session, env *rpcEnvelope, wt chan []byte) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeRPC(w, http.StatusInternalServerError, rpcError(env.ID, -32603, "streaming unsupported"))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	tick := time.NewTicker(keepaliveEvery)
	defer tick.Stop()
	for {
		select {
		case msg := <-wt:
			// What the gate sent before the answer is queued already;
			// deliver it first, so the client sees the gate's order.
			for drained := false; !drained; {
				select {
				case m := <-ss.unsolicited:
					writeEvent(w, m)
				default:
					drained = true
				}
			}
			writeEvent(w, msg)
			flusher.Flush()
			return
		case msg := <-ss.unsolicited:
			writeEvent(w, msg)
			flusher.Flush()
		case <-tick.C:
			_, _ = io.WriteString(w, ": keepalive\n\n")
			flusher.Flush()
		case <-ss.done:
			writeEvent(w, rpcError(env.ID, -32603, "the gate process stopped before answering"))
			flusher.Flush()
			return
		case <-ctx.Done():
			ss.cancel(env.ID, ctx.Err())
			if r.Context().Err() == nil {
				writeEvent(w, rpcError(env.ID, -32603, "no answer in time; the request was cancelled"))
				flusher.Flush()
			}
			return
		}
	}
}

func writeEvent(w io.Writer, msg []byte) {
	// A compacted JSON message holds no raw newline, so one data line.
	_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
}

// listen serves GET /mcp: a stream of what the gate sends the client
// outside any request.
func (s *Server) listen(w http.ResponseWriter, r *http.Request, fam string) {
	ss := s.lookup(r, fam)
	if ss == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	if !wantsStream(r) {
		http.Error(w, "accept text/event-stream", http.StatusNotAcceptable)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ss.touch(1)
	defer ss.touch(-1)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	tick := time.NewTicker(keepaliveEvery)
	defer tick.Stop()
	for {
		select {
		case msg := <-ss.unsolicited:
			writeEvent(w, msg)
			flusher.Flush()
		case <-tick.C:
			_, _ = io.WriteString(w, ": keepalive\n\n")
			flusher.Flush()
		case <-ss.done:
			return
		case <-r.Context().Done():
			return
		case <-s.stop:
			return
		}
	}
}

func (s *Server) open(fam string) (*session, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("shutting down")
	}
	if len(s.sessions) >= s.opts.MaxSessions {
		s.mu.Unlock()
		return nil, errors.New("too many open sessions; close one or wait for idle ones to end")
	}
	s.mu.Unlock()
	ss, err := startSession(s.opts.GateArgv, fam, s.opts.Now, s.logf)
	if err != nil {
		s.logf("start the MCP gate: %v", err)
		return nil, errors.New("could not start the MCP gate")
	}
	s.mu.Lock()
	if s.closed || len(s.sessions) >= s.opts.MaxSessions {
		s.mu.Unlock()
		go ss.close()
		return nil, errors.New("too many open sessions")
	}
	s.sessions[ss.id] = ss
	s.mu.Unlock()
	s.logf("opened session %s (gate pid %d)", ss.short(), ss.cmd.Process.Pid)
	return ss, nil
}

// session is one MCP session and the archytan-mcp-gate process behind it.
type session struct {
	id     string
	family string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	logf   func(string, ...any)
	now    func() time.Time

	writeMu     sync.Mutex
	done        chan struct{} // the gate's stdout has ended
	waited      chan struct{} // cmd.Wait has returned
	unsolicited chan []byte
	closeOnce   sync.Once

	mu       sync.Mutex
	waiters  map[string]chan []byte
	inflight int
	lastUsed time.Time
}

func startSession(argv []string, fam string, now func() time.Time, logf func(string, ...any)) (*session, error) {
	cmd, stdin, stdout, err := mcpgate.StartServer(argv)
	if err != nil {
		return nil, err
	}
	ss := &session{
		id:          randomToken(),
		family:      fam,
		cmd:         cmd,
		stdin:       stdin,
		logf:        logf,
		now:         now,
		done:        make(chan struct{}),
		waited:      make(chan struct{}),
		unsolicited: make(chan []byte, unsolicitedCap),
		waiters:     map[string]chan []byte{},
		lastUsed:    now(),
	}
	go func() { _ = cmd.Wait(); close(ss.waited) }()
	go ss.readGate(stdout)
	return ss, nil
}

func (ss *session) short() string { return ss.id[:8] }

func (ss *session) isDone() bool {
	select {
	case <-ss.done:
		return true
	default:
		return false
	}
}

func (ss *session) touch(delta int) {
	ss.mu.Lock()
	ss.inflight += delta
	ss.lastUsed = ss.now()
	ss.mu.Unlock()
}

func (ss *session) idleSince(now time.Time) time.Duration {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.inflight > 0 {
		return 0
	}
	return now.Sub(ss.lastUsed)
}

func (ss *session) send(line []byte) error {
	ss.writeMu.Lock()
	defer ss.writeMu.Unlock()
	if ss.isDone() {
		return errors.New("gate stopped")
	}
	buf := make([]byte, 0, len(line)+1)
	buf = append(append(buf, line...), '\n')
	_, err := ss.stdin.Write(buf)
	return err
}

// await registers a waiter for the answer to request id.
func (ss *session) await(id json.RawMessage) (chan []byte, error) {
	key := string(id)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if _, dup := ss.waiters[key]; dup {
		return nil, errors.New("a request with this id is already in flight in this session")
	}
	ch := make(chan []byte, 1)
	ss.waiters[key] = ch
	ss.inflight++
	ss.lastUsed = ss.now()
	return ch, nil
}

func (ss *session) release(id json.RawMessage, ch chan []byte) {
	key := string(id)
	ss.mu.Lock()
	if ss.waiters[key] == ch {
		delete(ss.waiters, key)
	}
	ss.inflight--
	ss.lastUsed = ss.now()
	ss.mu.Unlock()
}

// cancel tells the gate the client stopped waiting, as a host would.
func (ss *session) cancel(id json.RawMessage, why error) {
	reason := "the client stopped waiting"
	if errors.Is(why, context.DeadlineExceeded) {
		reason = "no answer in time"
	}
	msg, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/cancelled",
		"params":  map[string]any{"requestId": id, "reason": reason},
	})
	_ = ss.send(msg)
}

func (ss *session) readGate(stdout io.ReadCloser) {
	defer close(ss.done)
	defer stdout.Close()
	br := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, err := readLine(br, mcpgate.MaxMessageBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				ss.logf("session %s: gate stream: %v", ss.short(), err)
			}
			return
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var env rpcEnvelope
		if json.Unmarshal(line, &env) == nil && env.Method == "" && env.hasID() {
			var c bytes.Buffer
			_ = json.Compact(&c, env.ID)
			ss.mu.Lock()
			ch := ss.waiters[c.String()]
			delete(ss.waiters, c.String())
			ss.mu.Unlock()
			if ch != nil {
				ch <- line
				continue
			}
		}
		select {
		case ss.unsolicited <- line:
		default:
			ss.logf("session %s: no client stream is reading; dropped a message from the gate", ss.short())
		}
	}
}

func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf)+len(chunk) > max {
			return nil, mcpgate.ErrMessageTooLarge
		}
		buf = append(buf, chunk...)
		switch {
		case err == nil:
			return bytes.TrimRight(buf, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return bytes.TrimRight(buf, "\r\n"), nil
		default:
			return nil, err
		}
	}
}

// close ends the gate process: its stdin closes, which ends the tool
// server's too, and anything still running after a grace period is
// stopped.
func (ss *session) close() {
	ss.closeOnce.Do(func() {
		ss.writeMu.Lock()
		_ = ss.stdin.Close()
		ss.writeMu.Unlock()
		mcpgate.Terminate(ss.cmd, ss.waited, 2*time.Second)
		ss.logf("closed session %s", ss.short())
	})
}
