// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

// Command archytan-mcp-gate-http serves the MCP gate over MCP's Streamable
// HTTP transport, with OAuth sign-in, for agents that reach tools only over
// the network, such as a hosted assistant's custom connectors.
//
//	archytan-mcp-gate-http --public-url https://mcp.example.com \
//	    --passphrase-file /etc/archytan/owner.passphrase \
//	    -- archytan-mcp-gate --config /etc/archytan/mcp-gate.json
//
// Everything after "--" starts one MCP gate per session, with this
// process's environment, so the ARCHYTAN_MCP_GATE_* variables set here
// reach it. The gate does all the deciding; this command only carries
// messages and decides who may connect.
//
// Listening without TLS is accepted only on a loopback address, for a
// reverse proxy on the same machine (Caddy, nginx) that terminates TLS.
// Give --tls-cert and --tls-key to serve TLS directly.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/httpfront"
	"github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/mcpgate"
)

const usage = "usage: archytan-mcp-gate-http --public-url URL --passphrase-file FILE [--listen ADDR] [--tls-cert FILE --tls-key FILE] -- archytan-mcp-gate --config mcp-gate.json [...]"

func main() { os.Exit(run()) }

func run() int {
	logger := log.New(os.Stderr, "archytan-mcp-gate-http: ", log.LstdFlags)
	logf := func(format string, args ...any) { logger.Printf(format, args...) }

	fs := flag.NewFlagSet("archytan-mcp-gate-http", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8480", "address to listen on")
	publicURL := fs.String("public-url", "", "the https address clients use, such as https://mcp.example.com (required)")
	passFile := fs.String("passphrase-file", "", "file holding the owner's sign-in passphrase, at least 16 characters (required)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file, to serve TLS directly")
	tlsKey := fs.String("tls-key", "", "TLS key file, with --tls-cert")
	maxSessions := fs.Int("max-sessions", 8, "most MCP sessions (gate processes) at once")
	callTimeout := fs.Duration("call-timeout", 65*time.Minute, "longest a request waits for its answer; must cover ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS")
	idle := fs.Duration("idle-timeout", 30*time.Minute, "close a session with nothing in flight after this long")
	origins := fs.String("allow-origin", "", "comma-separated browser origins allowed to call /mcp; requests without an Origin header are unaffected")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if *publicURL == "" || *passFile == "" || len(fs.Args()) == 0 {
		logf(usage)
		return 2
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		logf("give --tls-cert and --tls-key together")
		return 2
	}
	if *tlsCert == "" {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			logf("--listen: %v", err)
			return 2
		}
		ip := net.ParseIP(host)
		if !(strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())) {
			logf("refusing to serve plain HTTP on %s: bearer tokens would cross the network unencrypted. Listen on loopback behind a TLS proxy, or give --tls-cert and --tls-key", *listen)
			return 2
		}
	}
	raw, err := os.ReadFile(*passFile)
	if err != nil {
		logf("read passphrase: %v", err)
		return 1
	}
	pass := []byte(strings.TrimRight(string(raw), "\r\n"))

	var allowed []string
	for _, o := range strings.Split(*origins, ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowed = append(allowed, o)
		}
	}

	if err := mcpgate.EnterKillOnCloseJob(); err != nil {
		logf("refusing to start: could not bind the gate processes' lifetime to this one: %v", err)
		return 1
	}
	front, err := httpfront.New(httpfront.Options{
		PublicURL:      *publicURL,
		Passphrase:     pass,
		GateArgv:       fs.Args(),
		MaxSessions:    *maxSessions,
		CallTimeout:    *callTimeout,
		IdleTimeout:    *idle,
		AllowedOrigins: allowed,
		Logf:           logf,
	})
	if err != nil {
		logf("%v", err)
		return 2
	}
	defer front.Close()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           front,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          logger,
	}
	errc := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			errc <- srv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	logf("serving MCP at %s/mcp (listening on %s)", strings.TrimRight(*publicURL, "/"), *listen)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			logf("%v", err)
			return 1
		}
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	return 0
}
