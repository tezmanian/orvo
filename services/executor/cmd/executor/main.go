// Command executor runs the Orvo executor service and manages its local PKI.
//
//	executor init           create CA, server and API client certificates and the
//	                        credential encryption key (existing ones are kept
//	                        unless -force)
//	executor rotate-client  issue a new API client certificate, revoke the old
//	executor serve          run the HTTPS server (default); refuses to start
//	                        without a valid credential key
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
	"github.com/tezmanian/orvo/services/executor/internal/credactions"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
	"github.com/tezmanian/orvo/services/executor/internal/docker"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
	"github.com/tezmanian/orvo/services/executor/internal/server"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "init":
		return runInit(args, stdout, stderr)
	case "rotate-client":
		return runRotateClient(args, stdout, stderr)
	case "serve":
		return runServe(args, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q; use init, rotate-client or serve\n", cmd)
		return 2
	}
}

func runServe(args []string, stderr io.Writer) int {
	fs, dataDir := newFlagSet("serve", stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	// Localhost only by default; exposing the executor to the LAN is an
	// explicit configuration choice.
	addr := os.Getenv("ORVO_EXECUTOR_ADDR")
	if addr == "" {
		addr = "127.0.0.1:4100"
	}

	tlsConfig, revoker, err := server.LoadTLSConfig(pki.PKIDir(*dataDir))
	if err != nil {
		// No plain-HTTP fallback: without a valid PKI the executor does not start.
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	// Without a valid key the executor does not start (no unencrypted mode).
	key, err := credstore.LoadKey(*dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	store, err := credstore.Open(*dataDir, key)
	if err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: open credential store: %v\n", err)
		return 1
	}
	// Integrations register their actions (each in its own package). Without
	// actions, /actions rejects everything.
	registry := action.NewRegistry()
	if err := credactions.Register(registry, store); err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	if err := registerDocker(registry, *dataDir, logger); err != nil {
		// Invalid integration configuration is a start-up error, never a
		// silent fallback.
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	confirms := confirm.New()
	dispatcher := action.NewDispatcher(registry, confirms, audit.New(logger))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sweepConfirmations(ctx, confirms)

	srv := server.NewHTTPServer(addr, server.New(revoker, dispatcher, logger), tlsConfig)

	failed := make(chan error, 1)
	go func() {
		logger.Info("executor listening (mTLS, TLS 1.3)", "addr", addr, "version", server.Version)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	select {
	case err := <-failed:
		logger.Error("executor stopped", "err", err)
		return 1
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown failed", "err", err)
	}
	return 0
}

// registerDocker loads the Docker endpoint configuration (a stop-gap until the
// credential store exists) and registers the read-only Docker actions. A
// missing file means no Docker actions. An unreachable daemon is not a
// start-up error; it is reported per action.
func registerDocker(reg *action.Registry, dataDir string, logger *slog.Logger) error {
	path := docker.ConfigPath(dataDir)
	endpoints, found, err := docker.LoadConfig(path)
	if err != nil {
		return err
	}
	if !found {
		logger.Info("no docker configuration found, docker actions are disabled", "path", path)
		return nil
	}
	if err := docker.Register(reg, endpoints); err != nil {
		return err
	}
	logger.Info("docker actions registered (read-only)", "endpoints", len(endpoints))
	return nil
}

// sweepConfirmations periodically drops expired confirmation tokens.
func sweepConfirmations(ctx context.Context, s *confirm.Store) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep()
		}
	}
}
