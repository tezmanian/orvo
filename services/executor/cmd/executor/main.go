// Command executor runs the Orvo executor service and manages its local PKI.
//
//	executor init           create CA, server and API client certificates and the
//	                        credential encryption key (existing ones are kept
//	                        unless -force)
//	executor rotate-client  issue a new API client certificate, revoke the old
//	executor healthcheck    exit 0 if the local listener accepts TCP connections
//	                        (container health checks; sends no request)
//	executor serve          run the HTTPS server (default); with -agent-listener or
//	                        ORVO_EXECUTOR_AGENT_ADDR also the host agent listener;
//	                        refuses to start without a valid credential key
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
	"github.com/tezmanian/orvo/services/executor/internal/agentreg"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
	"github.com/tezmanian/orvo/services/executor/internal/credactions"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
	"github.com/tezmanian/orvo/services/executor/internal/docker"
	"github.com/tezmanian/orvo/services/executor/internal/dococd"
	"github.com/tezmanian/orvo/services/executor/internal/kubernetes"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
	"github.com/tezmanian/orvo/services/executor/internal/proxmox"
	"github.com/tezmanian/orvo/services/executor/internal/server"
	"github.com/tezmanian/orvo/services/executor/internal/unifi"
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
	case "healthcheck":
		return runHealthcheck(stderr)
	case "serve":
		return runServe(args, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q; use init, rotate-client, healthcheck or serve\n", cmd)
		return 2
	}
}

func runServe(args []string, stderr io.Writer) int {
	fs, dataDir := newFlagSet("serve", stderr)
	agentFlag := fs.Bool("agent-listener", false, "enable the host agent listener (default 127.0.0.1:4101; env "+agentreg.AddrEnv+" sets the address and also enables it)")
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
	if err := registerProxmox(registry, *dataDir, store, logger); err != nil {
		// Invalid configuration or a missing vault entry is a start-up error.
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	if err := registerDococd(registry, *dataDir, store, logger); err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	if err := registerUnifi(registry, *dataDir, store, logger); err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	if err := registerKubernetes(registry, store, *dataDir, logger); err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	// The host agent listener is off unless enabled explicitly (flag or
	// address); an invalid configuration is a start-up error.
	agentAddr, agentOn, err := agentreg.ResolveAddr(os.Getenv(agentreg.AddrEnv), *agentFlag, envTrue(os.Getenv(agentreg.AllowLANEnv)))
	if err != nil {
		fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
		return 1
	}
	var agentSrv *http.Server
	if agentOn {
		agentSrv, err = setupAgents(registry, *dataDir, agentAddr, logger)
		if err != nil {
			fmt.Fprintf(stderr, "executor: cannot start: %v\n", err)
			return 1
		}
	} else {
		logger.Info("agent listener disabled (set " + agentreg.AddrEnv + " or -agent-listener to enable it)")
	}
	confirms := confirm.New()
	dispatcher := action.NewDispatcher(registry, confirms, audit.New(logger))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sweepConfirmations(ctx, confirms)

	srv := server.NewHTTPServer(addr, server.New(revoker, dispatcher, logger), tlsConfig)

	failed := make(chan error, 2)
	go func() {
		logger.Info("executor listening (mTLS, TLS 1.3)", "addr", addr, "version", server.Version)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()
	if agentSrv != nil {
		go func() {
			logger.Info("agent listener listening (TLS 1.3)", "addr", agentAddr)
			if err := agentSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}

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
	if agentSrv != nil {
		if err := agentSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("agent listener shutdown failed", "err", err)
		}
	}
	return 0
}

// envTrue reports whether an explicit opt-in variable is set to "true" or "1".
func envTrue(v string) bool { return v == "true" || v == "1" }

// setupAgents opens the agent registry, registers the agent and host actions
// and returns the agent HTTP server (not started). The CA key is loaded only
// inside the registry's signer; it is never passed to handlers.
func setupAgents(reg *action.Registry, dataDir, addr string, logger *slog.Logger) (*http.Server, error) {
	agents, err := agentreg.Open(dataDir, nil)
	if err != nil {
		return nil, err
	}
	units, err := agentreg.LoadAllowlist(agentreg.UnitsPath(dataDir))
	if err != nil {
		return nil, err
	}
	hub := agentreg.NewHub()
	svc := &agentreg.Service{Registry: agents, Hub: hub, Units: units}
	if err := agentreg.Register(reg, svc); err != nil {
		return nil, err
	}
	tlsConfig, err := agentreg.LoadTLSConfig(pki.PKIDir(dataDir), agents)
	if err != nil {
		return nil, err
	}
	l := agentreg.NewListener(agents, hub, agentreg.ListenerOptions{Audit: audit.New(logger), Logger: logger})
	logger.Info("agent actions registered", "allowed_units", units.Len())
	return agentreg.NewHTTPServer(addr, l.Handler(), tlsConfig), nil
}

// registerDocker loads the Docker endpoint configuration (a stop-gap until the
// credential store exists) and registers the Docker actions. A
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
	logger.Info("docker actions registered", "endpoints", len(endpoints))
	return nil
}

// registerProxmox loads the Proxmox cluster configuration and registers the
// read-only Proxmox actions. A missing file means no Proxmox actions. An
// invalid configuration or a missing or malformed proxmox.token vault entry
// is a start-up error; an unreachable cluster is not (reported per action).
// Only the number of clusters is logged.
func registerProxmox(reg *action.Registry, dataDir string, secrets proxmox.SecretSource, logger *slog.Logger) error {
	path := proxmox.ConfigPath(dataDir)
	clusters, found, err := proxmox.LoadConfig(path)
	if err != nil {
		return err
	}
	if !found {
		logger.Info("no proxmox configuration found, proxmox actions are disabled", "path", path)
		return nil
	}
	if err := proxmox.Register(reg, clusters, secrets); err != nil {
		return err
	}
	logger.Info("proxmox actions registered", "clusters", len(clusters))
	return nil
}

// registerDococd loads the doco-cd endpoint configuration and registers the
// read-only doco-cd actions. A missing file means no doco-cd actions. An
// invalid configuration or a missing or malformed dococd.apikey vault entry
// is a start-up error; an unreachable doco-cd is not (reported per action).
// Only the number of endpoints is logged.
func registerDococd(reg *action.Registry, dataDir string, secrets dococd.SecretSource, logger *slog.Logger) error {
	path := dococd.ConfigPath(dataDir)
	endpoints, found, err := dococd.LoadConfig(path)
	if err != nil {
		return err
	}
	if !found {
		logger.Info("no dococd configuration found, doco-cd actions are disabled", "path", path)
		return nil
	}
	if err := dococd.Register(reg, endpoints, secrets); err != nil {
		return err
	}
	logger.Info("doco-cd actions registered", "endpoints", len(endpoints))
	return nil
}

// registerUnifi loads the UniFi controller configuration and registers the
// read actions. A missing file means no UniFi actions; an invalid file is a
// start-up error. An unreachable controller is not a start-up error; it is
// reported per action. Credentials are read from the store on demand.
func registerUnifi(reg *action.Registry, dataDir string, secrets unifi.Secrets, logger *slog.Logger) error {
	path := unifi.ConfigPath(dataDir)
	endpoints, found, err := unifi.LoadConfig(path)
	if err != nil {
		return err
	}
	if !found {
		logger.Info("no unifi configuration found, unifi actions are disabled", "path", path)
		return nil
	}
	if err := unifi.Register(reg, endpoints, secrets); err != nil {
		return err
	}
	logger.Info("unifi actions registered", "endpoints", len(endpoints))
	return nil
}

// registerKubernetes loads the cluster configuration (name -> credentialRef)
// and registers the Kubernetes actions. A missing file means no Kubernetes
// actions; an invalid file is a start-up error. Kubeconfigs are read from the
// credential store per call, so an unreachable cluster is not a start-up error.
func registerKubernetes(reg *action.Registry, store *credstore.Store, dataDir string, logger *slog.Logger) error {
	path := kubernetes.ConfigPath(dataDir)
	clusters, found, err := kubernetes.LoadConfig(path)
	if err != nil {
		return err
	}
	if !found {
		logger.Info("no kubernetes configuration found, kubernetes actions are disabled", "path", path)
		return nil
	}
	if err := kubernetes.Register(reg, clusters, store); err != nil {
		return err
	}
	logger.Info("kubernetes actions registered", "clusters", len(clusters))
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
