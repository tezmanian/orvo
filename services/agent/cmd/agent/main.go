// Command agent is the Orvo host agent. It enrols once with a one-time token
// and then pulls fixed host actions from the executor over mutual TLS 1.3.
//
//	agent enrol  -ca-file ca.crt -token-file token   (once)
//	agent run                                        (as a service)
//	agent -version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tezmanian/orvo/services/agent/internal/actions"
	"github.com/tezmanian/orvo/services/agent/internal/client"
	"github.com/tezmanian/orvo/services/agent/internal/config"
	"github.com/tezmanian/orvo/services/agent/internal/enrol"
	"github.com/tezmanian/orvo/services/agent/internal/state"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// Exit codes.
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
	exitRevoked = 3
)

const (
	envConfig   = "ORVO_AGENT_CONFIG"
	envStateDir = "ORVO_AGENT_STATE_DIR"
	envToken    = "ORVO_AGENT_TOKEN"

	defaultConfigPath = "/etc/orvo-agent/config.json"
	maxTokenFileBytes = 1024
)

const usage = `usage:
  agent enrol [-config FILE] [-state-dir DIR] (-ca-file FILE | -ca-fingerprint SHA256) [-token-file FILE|-]
  agent run   [-config FILE] [-state-dir DIR]
  agent -version

The enrolment token is read from -token-file ("-" = stdin) or from the
environment variable ORVO_AGENT_TOKEN. It is never accepted as an argument.
`

// env abstracts the environment so tests do not touch the real one.
type env struct {
	get   func(string) string
	unset func(string)
	stdin io.Reader
	out   io.Writer
	err   io.Writer
}

func main() {
	e := env{get: os.Getenv, unset: func(k string) { _ = os.Unsetenv(k) }, stdin: os.Stdin, out: os.Stdout, err: os.Stderr}
	os.Exit(run(os.Args[1:], e))
}

func run(args []string, e env) int {
	if len(args) == 0 {
		fmt.Fprint(e.err, usage)
		return exitUsage
	}
	switch args[0] {
	case "-version", "--version":
		fmt.Fprintln(e.out, "orvo-agent", version)
		return exitOK
	case "-h", "-help", "--help":
		fmt.Fprint(e.out, usage)
		return exitOK
	case "enrol":
		return runEnrol(args[1:], e)
	case "run":
		return runAgent(args[1:], e)
	default:
		fmt.Fprintf(e.err, "unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

type commonFlags struct {
	configPath string
	stateDir   string
}

func newFlagSet(name string, e env, c *commonFlags) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.err)
	fs.StringVar(&c.configPath, "config", "", "configuration file (default $"+envConfig+" or "+defaultConfigPath+")")
	fs.StringVar(&c.stateDir, "state-dir", "", "state directory (default $"+envStateDir+" or the config file)")
	return fs
}

// load reads the configuration and resolves the state directory:
// flag > environment > configuration file.
func (c commonFlags) load(e env) (*config.Config, string, error) {
	path := c.configPath
	if path == "" {
		path = e.get(envConfig)
	}
	if path == "" {
		path = defaultConfigPath
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, "", err
	}
	dir := c.stateDir
	if dir == "" {
		dir = e.get(envStateDir)
	}
	if dir == "" {
		dir = cfg.StateDir
	}
	return cfg, dir, nil
}

func newLogger(e env) *slog.Logger {
	return slog.New(slog.NewTextHandler(e.err, nil))
}

func runEnrol(args []string, e env) int {
	var c commonFlags
	var caFile, caFingerprint, tokenFile string
	fs := newFlagSet("enrol", e, &c)
	fs.StringVar(&caFile, "ca-file", "", "PEM file with the executor CA certificate (recommended trust anchor)")
	fs.StringVar(&caFingerprint, "ca-fingerprint", "", "SHA-256 fingerprint of the executor CA (alternative trust anchor)")
	fs.StringVar(&tokenFile, "token-file", "", "file with the enrolment token, or - for stdin (default $"+envToken+")")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(e.err, "enrol takes no positional arguments")
		return exitUsage
	}
	token, err := readToken(tokenFile, e)
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	cfg, dir, err := c.load(e)
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	store, err := state.Open(dir, true)
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	id, err := enrol.Run(context.Background(), enrol.Options{
		ExecutorURL:   cfg.Executor,
		CAFile:        caFile,
		CAFingerprint: caFingerprint,
		Token:         token,
		Store:         store,
		Logger:        newLogger(e),
	})
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	fmt.Fprintln(e.out, "enrolled as agent", id)
	return exitOK
}

// readToken reads the token from a file, stdin or the environment. The
// environment variable is removed afterwards (best effort).
func readToken(tokenFile string, e env) (string, error) {
	var raw []byte
	var err error
	switch {
	case tokenFile == "-":
		raw, err = readLimited(e.stdin)
	case tokenFile != "":
		raw, err = readTokenFile(tokenFile)
	case e.get(envToken) != "":
		raw = []byte(e.get(envToken))
		e.unset(envToken)
	default:
		return "", errors.New("no enrolment token: use -token-file or " + envToken)
	}
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("enrolment token is empty")
	}
	return token, nil
}

func readTokenFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be accessible by group or others (mode %04o)", path, info.Mode().Perm())
	}
	return readLimited(f)
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxTokenFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTokenFileBytes {
		return nil, errors.New("token input too large")
	}
	return data, nil
}

func runAgent(args []string, e env) int {
	var c commonFlags
	fs := newFlagSet("run", e, &c)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(e.err, "run takes no positional arguments")
		return exitUsage
	}
	cfg, dir, err := c.load(e)
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	store, err := state.Open(dir, false)
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	material, err := store.Load()
	if err != nil {
		fmt.Fprintln(e.err, "agent: not enrolled or state unusable:", err)
		return exitFailure
	}
	registry, err := actions.New(actions.Options{Units: cfg.Units, WireGuardInterfaces: cfg.WireGuardInterfaces, WireGuardConfigDir: cfg.WireGuardConfigDir})
	if err != nil {
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	log := newLogger(e)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("agent starting", "version", version, "agentId", material.AgentID, "actions", registry.Names())
	err = client.Run(ctx, client.Config{
		ExecutorURL: cfg.Executor,
		Material:    material,
		Actions:     registry,
		Logger:      log,
	})
	switch {
	case errors.Is(err, client.ErrRevoked):
		fmt.Fprintln(e.err, "agent:", err)
		return exitRevoked
	case err != nil:
		fmt.Fprintln(e.err, "agent:", err)
		return exitFailure
	}
	log.Info("agent stopped")
	return exitOK
}
