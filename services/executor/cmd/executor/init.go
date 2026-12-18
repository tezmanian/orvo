package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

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
	force := fs.Bool("force", false, "replace an existing PKI (invalidates all issued certificates)")
	san := fs.String("san", "", "comma-separated extra DNS names/IPs for the server certificate")
	exportDir := fs.String("export-dir", "", "also write API client cert/key and CA cert (never the CA key) to this directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var sans []string
	for _, s := range strings.Split(*san, ",") {
		if s = strings.TrimSpace(s); s != "" {
			sans = append(sans, s)
		}
	}
	dir, err := pki.Init(*dataDir, pki.InitOptions{Force: *force, ExtraSANs: sans})
	if err != nil {
		fmt.Fprintf(stderr, "executor init: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "PKI created in %s\n", dir)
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
