package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tezmanian/orvo/services/executor/internal/credstore"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

func defaultDataDir() string {
	if v := os.Getenv("ORVO_EXECUTOR_DATA_DIR"); v != "" {
		return v
	}
	return "./data/executor"
}

func newFlagSet(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", defaultDataDir(), "executor data directory (env ORVO_EXECUTOR_DATA_DIR)")
	return fs, dataDir
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs, dataDir := newFlagSet("init", stderr)
	force := fs.Bool("force", false, "replace an existing PKI and credential key (invalidates all issued certificates and makes stored credentials unreadable)")
	san := fs.String("san", "", "comma-separated extra DNS names/IPs for the server certificate")
	exportDir := fs.String("export-dir", "", "also write API client cert/key and CA cert (never the CA key) to this directory")
	ifMissing := fs.Bool("if-missing", false, "succeed without changes when PKI and credential key already exist (idempotent bootstrap, e.g. in Compose); never replaces anything")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *ifMissing && *force {
		fmt.Fprintln(stderr, "executor init: -if-missing and -force are mutually exclusive")
		return 2
	}
	var sans []string
	for _, s := range strings.Split(*san, ",") {
		if s = strings.TrimSpace(s); s != "" {
			sans = append(sans, s)
		}
	}
	dir := pki.PKIDir(*dataDir)
	switch {
	case pkiExists(dir) && !*force:
		// Retrofit: an existing PKI is never touched without -force; only a
		// missing credential key is added.
		if credstore.KeyExists(*dataDir) && *ifMissing {
			fmt.Fprintf(stdout, "PKI and credential key in %s already exist and were left unchanged\n", *dataDir)
			return export(dir, *exportDir, stdout, stderr)
		}
		if credstore.KeyExists(*dataDir) {
			fmt.Fprintf(stderr, "executor init: PKI and credential key already exist in %s; refusing to overwrite (use -force to replace both, which invalidates all issued certificates and makes stored credentials unreadable)\n", *dataDir)
			return 1
		}
		fmt.Fprintf(stdout, "PKI in %s already exists and was left unchanged\n", dir)
	default:
		if _, err := pki.Init(*dataDir, pki.InitOptions{Force: *force, ExtraSANs: sans}); err != nil {
			fmt.Fprintf(stderr, "executor init: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "PKI created in %s\n", dir)
	}
	if code := initKey(*dataDir, *force, stdout, stderr); code != 0 {
		return code
	}
	return export(dir, *exportDir, stdout, stderr)
}

func runRotateClient(args []string, stdout, stderr io.Writer) int {
	fs, dataDir := newFlagSet("rotate-client", stderr)
	exportDir := fs.String("export-dir", "", "also write API client cert/key and CA cert (never the CA key) to this directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := pki.PKIDir(*dataDir)
	res, err := pki.RotateClient(dir)
	if err != nil {
		fmt.Fprintf(stderr, "executor rotate-client: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "new client certificate %s issued, old certificate %s revoked\n", res.NewSerial, res.OldSerial)
	fmt.Fprintln(stdout, "restart the API so it loads the new certificate")
	return export(dir, *exportDir, stdout, stderr)
}

func export(pkiDir, exportDir string, stdout, stderr io.Writer) int {
	if exportDir == "" {
		return 0
	}
	if err := pki.ExportClient(pkiDir, exportDir); err != nil {
		fmt.Fprintf(stderr, "executor: export failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "API client certificate, key and CA certificate written to %s\n", exportDir)
	return 0
}

// pkiExists reports whether a CA certificate or CA key is present.
func pkiExists(pkiDir string) bool {
	for _, name := range []string{pki.CACertFile, pki.CAKeyFile} {
		if _, err := os.Lstat(filepath.Join(pkiDir, name)); err == nil {
			return true
		}
	}
	return false
}

// initKey creates the credential key unless one exists (then it is kept,
// except with force). The key itself is never printed.
func initKey(dataDir string, force bool, stdout, stderr io.Writer) int {
	if credstore.KeyExists(dataDir) && !force {
		fmt.Fprintf(stdout, "credential key %s already exists and was kept\n", credstore.KeyPath(dataDir))
		return 0
	}
	if err := credstore.GenerateKey(dataDir, force); err != nil {
		fmt.Fprintf(stderr, "executor init: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "credential key created in %s; back it up separately from the credentials/ directory (see docs/backup-credentials.md)\n", credstore.KeyPath(dataDir))
	return 0
}
