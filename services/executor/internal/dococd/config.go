// Package dococd is the doco-cd integration of the executor. It holds the
// API client, the read-only actions dococd.api.health, dococd.run.list,
// dococd.run.get, dococd.project.list, dococd.project.get, dococd.job.list and
// dococd.syncwindow.list, and the write actions dococd.project.start, .stop,
// .restart, .recreate, dococd.poll.trigger and dococd.job.run.
//
// The client talks to the doco-cd REST API (/v1/api, header x-api-key) with
// the standard library only. The API key comes from the credential vault
// (type dococd.apikey), is read per request and never logged. Only requests
// to a fixed allowlist of (method, path) pairs are sent (GET plus six POST
// routes); raw doco-cd JSON never leaves this package. The executor never
// talks to the Docker socket here.
package dococd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// ConfigFile is the default file name inside the executor data directory.
const ConfigFile = "dococd.json"

// ConfigEnv overrides the path of the configuration file.
const ConfigEnv = "ORVO_EXECUTOR_DOCOCD_CONFIG"

const (
	defaultTimeout    = 10 * time.Second
	maxTimeoutSeconds = 120
	maxConfigBytes    = 64 << 10
	maxEndpoints      = 32
	maxContexts       = 32
	maxRepositories   = 256
	maxPollRepos      = 64
)

var (
	endpointNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	credentialIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	hostnameRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	fingerprintRE  = regexp.MustCompile(`^(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})$`)
	contextNameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	repositoryRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$`)
	referenceRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$`)
)

// Endpoint is one doco-cd instance the executor may talk to. The
// configuration holds no secret: CredentialID points to a vault entry of type
// dococd.apikey.
//
// URL is https://host[:port] or, for literal loopback addresses only,
// http://127.0.0.1[:port] / http://[::1][:port]. For https exactly one of
// CACert and FingerprintSHA256 is set; for http both are forbidden. There is
// no option to disable certificate verification.
//
// DockerContexts is the allowlist of Docker contexts an action may name;
// Repositories lists the repositories whose runs and projects are shown (all
// when empty).
type Endpoint struct {
	Name              string           `json:"name"`
	URL               string           `json:"url"`
	CredentialID      string           `json:"credentialId"`
	CACert            string           `json:"caCert,omitempty"`
	FingerprintSHA256 string           `json:"fingerprintSha256,omitempty"`
	TimeoutSeconds    int              `json:"timeoutSeconds,omitempty"`
	DockerContexts    []string         `json:"dockerContexts,omitempty"`
	Repositories      []string         `json:"repositories,omitempty"`
	PollRepositories  []PollRepository `json:"pollRepositories,omitempty"`
}

// PollRepository is one repository dococd.poll.trigger may poll. URL is https
// or ssh without userinfo, query or fragment.
type PollRepository struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Reference string `json:"reference,omitempty"`
}

type fileConfig struct {
	Endpoints []Endpoint `json:"endpoints"`
}

// ConfigPath returns the configuration file path: the environment override or
// <dataDir>/dococd.json.
func ConfigPath(dataDir string) string {
	if v := os.Getenv(ConfigEnv); v != "" {
		return v
	}
	return filepath.Join(dataDir, ConfigFile)
}

func (e Endpoint) timeout() time.Duration {
	if e.TimeoutSeconds <= 0 {
		return defaultTimeout
	}
	return time.Duration(e.TimeoutSeconds) * time.Second
}

// isHTTPS reports whether the endpoint URL uses https (validated before).
func (e Endpoint) isHTTPS() bool { return strings.HasPrefix(e.URL, "https://") }

// contextAllowed reports whether name is in the Docker context allowlist.
func (e Endpoint) contextAllowed(name string) bool {
	for _, c := range e.DockerContexts {
		if c == name {
			return true
		}
	}
	return false
}

// LoadConfig reads and validates the configuration file. A missing file gives
// found=false and no error (no doco-cd actions). Any other problem is an
// error: there is no silent fallback.
func LoadConfig(path string) (endpoints []Endpoint, found bool, err error) {
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if err := checkPrivateFile(path); err != nil {
		return nil, true, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, fmt.Errorf("open dococd config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read dococd config %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, true, fmt.Errorf("dococd config %s is too large", path)
	}
	eps, err := ParseConfig(data, filepath.Dir(path))
	if err != nil {
		return nil, true, fmt.Errorf("dococd config %s: %w", path, err)
	}
	return eps, true, nil
}

// ParseConfig validates configuration JSON. A relative caCert path resolves
// against baseDir.
func ParseConfig(data []byte, baseDir string) ([]Endpoint, error) {
	var cfg fileConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("invalid JSON or unknown field: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after JSON object")
	}
	if len(cfg.Endpoints) > maxEndpoints {
		return nil, fmt.Errorf("too many endpoints (max %d)", maxEndpoints)
	}
	seen := map[string]bool{}
	for i := range cfg.Endpoints {
		e := &cfg.Endpoints[i]
		if err := e.validate(baseDir); err != nil {
			return nil, fmt.Errorf("endpoint %d (%q): %w", i, e.Name, err)
		}
		if seen[e.Name] {
			return nil, fmt.Errorf("endpoint %q is defined twice", e.Name)
		}
		seen[e.Name] = true
	}
	return cfg.Endpoints, nil
}

func (e *Endpoint) validate(baseDir string) error {
	if !endpointNameRE.MatchString(e.Name) {
		return errors.New("name must match " + endpointNameRE.String())
	}
	if e.TimeoutSeconds < 0 || e.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("timeoutSeconds must be between 0 and %d", maxTimeoutSeconds)
	}
	if !credentialIDRE.MatchString(e.CredentialID) {
		return errors.New("credentialId must be the id of a dococd.apikey vault entry")
	}
	https, err := validateURL(e.URL)
	if err != nil {
		return err
	}
	if err := e.validateTLS(https, baseDir); err != nil {
		return err
	}
	if err := validateList("dockerContexts", e.DockerContexts, maxContexts, contextNameRE); err != nil {
		return err
	}
	if err := validateList("repositories", e.Repositories, maxRepositories, repositoryRE); err != nil {
		return err
	}
	return validatePollRepositories(e.PollRepositories)
}

// validatePollRepositories checks the pollRepositories list: unique names,
// https or ssh URLs without userinfo, query or fragment, a plain reference.
func validatePollRepositories(list []PollRepository) error {
	if len(list) > maxPollRepos {
		return fmt.Errorf("pollRepositories has too many entries (max %d)", maxPollRepos)
	}
	seen := map[string]bool{}
	for _, r := range list {
		if !repositoryRE.MatchString(r.Name) {
			return fmt.Errorf("pollRepositories name %q must match %s", r.Name, repositoryRE.String())
		}
		if seen[r.Name] {
			return fmt.Errorf("pollRepositories name %q is listed twice", r.Name)
		}
		seen[r.Name] = true
		if err := validateRepoURL(r.URL); err != nil {
			return fmt.Errorf("pollRepositories %q: %w", r.Name, err)
		}
		if r.Reference != "" && (!referenceRE.MatchString(r.Reference) || strings.Contains(r.Reference, "..")) {
			return fmt.Errorf("pollRepositories %q: reference must match %s", r.Name, referenceRE.String())
		}
	}
	return nil
}

// validateRepoURL accepts https:// and ssh:// URLs with a host and a path and
// without userinfo, query, fragment or whitespace.
func validateRepoURL(raw string) error {
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n#?\\") {
		return errors.New("url is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("url is invalid")
	}
	if u.Scheme != "https" && u.Scheme != "ssh" {
		return errors.New("url must start with https:// or ssh://")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("url must not contain userinfo, query or fragment")
	}
	host := u.Hostname()
	if host == "" || (!hostnameRE.MatchString(host) && net.ParseIP(host) == nil) {
		return errors.New("url has no valid host")
	}
	if u.Path == "" || u.Path == "/" || strings.Contains(u.Path, "..") {
		return errors.New("url needs a repository path")
	}
	return nil
}

func (e *Endpoint) validateTLS(https bool, baseDir string) error {
	if !https {
		if e.CACert != "" || e.FingerprintSHA256 != "" {
			return errors.New("caCert and fingerprintSha256 are only allowed for https")
		}
		return nil
	}
	switch {
	case e.CACert != "" && e.FingerprintSHA256 != "":
		return errors.New("exactly one of caCert and fingerprintSha256 allowed")
	case e.CACert == "" && e.FingerprintSHA256 == "":
		return errors.New("caCert or fingerprintSha256 is required; certificate verification cannot be disabled")
	case e.CACert != "":
		if !filepath.IsAbs(e.CACert) {
			e.CACert = filepath.Join(baseDir, e.CACert)
		}
	default:
		if !fingerprintRE.MatchString(e.FingerprintSHA256) {
			return errors.New("fingerprintSha256 must be 64 hex digits (colons allowed)")
		}
		e.FingerprintSHA256 = strings.ToLower(strings.ReplaceAll(e.FingerprintSHA256, ":", ""))
	}
	return nil
}

func validateList(field string, values []string, max int, re *regexp.Regexp) error {
	if len(values) > max {
		return fmt.Errorf("%s has too many entries (max %d)", field, max)
	}
	seen := map[string]bool{}
	for _, v := range values {
		if !re.MatchString(v) {
			return fmt.Errorf("%s entry %q must match %s", field, v, re.String())
		}
		if seen[v] {
			return fmt.Errorf("%s entry %q is listed twice", field, v)
		}
		seen[v] = true
	}
	return nil
}

// validateURL checks the endpoint URL and reports whether it is https. Plain
// http is only accepted for literal loopback IP addresses; the name
// "localhost" is rejected on purpose so no name resolution is involved.
func validateURL(raw string) (https bool, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return false, errors.New("url is invalid")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false, errors.New("url must start with https:// (or http:// for a loopback IP)")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || strings.Contains(raw, "#") {
		return false, errors.New("url must be scheme://host[:port] only (no userinfo, path, query or fragment)")
	}
	host := u.Hostname()
	if host == "" {
		return false, errors.New("url has no host")
	}
	if p := u.Port(); p != "" {
		n := 0
		for _, c := range p {
			n = n*10 + int(c-'0')
			if n > 65535 {
				break
			}
		}
		if n < 1 || n > 65535 {
			return false, errors.New("url has an invalid port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false, errors.New("url has an empty port")
	}
	ip := net.ParseIP(host)
	if u.Scheme == "http" {
		if ip == nil || !ip.IsLoopback() {
			return false, errors.New("plain http is only allowed for loopback IP addresses (127.0.0.0/8, ::1)")
		}
		return false, nil
	}
	if ip == nil && !hostnameRE.MatchString(host) {
		return false, errors.New("url host contains invalid characters")
	}
	return true, nil
}

// checkPrivateFile fails if path is not a regular file or is accessible by
// group or others. No-op on Windows.
func checkPrivateFile(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o and is accessible by group/others; run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	return nil
}
