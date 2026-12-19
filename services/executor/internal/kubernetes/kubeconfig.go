// Package kubernetes is the Kubernetes integration of the executor: read-only
// actions for namespaces, workloads and pods (ADR 0015).
//
// It talks to the Kubernetes REST API with the standard library only. The
// cluster credential is a kubeconfig from the credential store; it is parsed
// as JSON with an allowlist of known fields and never leaves this package.
// Only GET requests to a fixed set of paths are ever sent.
package kubernetes

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode"
)

const (
	maxKubeconfigEntries = 32
	maxTokenLen          = 8 << 10
)

// ErrInvalidKubeconfig is returned for every kubeconfig problem. The wrapping
// message names the problem but never contains kubeconfig content.
var ErrInvalidKubeconfig = errors.New("invalid kubeconfig")

func invalid(msg string) error { return fmt.Errorf("%w: %s", ErrInvalidKubeconfig, msg) }

// rawConfig mirrors the kubeconfig fields the executor understands. Unknown
// fields are rejected during decoding.
type rawConfig struct {
	APIVersion     string            `json:"apiVersion"`
	Kind           string            `json:"kind"`
	Preferences    json.RawMessage   `json:"preferences"`
	CurrentContext string            `json:"current-context"`
	Clusters       []namedCluster    `json:"clusters"`
	Users          []namedUser       `json:"users"`
	Contexts       []namedContext    `json:"contexts"`
	Extensions     []json.RawMessage `json:"extensions"`
}

type namedCluster struct {
	Name    string     `json:"name"`
	Cluster rawCluster `json:"cluster"`
}

type rawCluster struct {
	Server                   string `json:"server"`
	CertificateAuthorityData []byte `json:"certificate-authority-data"`
	TLSServerName            string `json:"tls-server-name"`
	InsecureSkipTLSVerify    bool   `json:"insecure-skip-tls-verify"`
}

type namedUser struct {
	Name string  `json:"name"`
	User rawUser `json:"user"`
}

type rawUser struct {
	Token                 string `json:"token"`
	ClientCertificateData []byte `json:"client-certificate-data"`
	ClientKeyData         []byte `json:"client-key-data"`
}

type namedContext struct {
	Name    string     `json:"name"`
	Context rawContext `json:"context"`
}

type rawContext struct {
	Cluster   string `json:"cluster"`
	User      string `json:"user"`
	Namespace string `json:"namespace"`
}

// Config is a validated kubeconfig reduced to what the client needs.
type Config struct {
	// Server is the API server base URL (https, no path).
	Server *url.URL
	// RootCAs is nil to use the system roots.
	RootCAs *x509.CertPool
	// ServerName overrides the TLS server name (optional).
	ServerName string
	// Token is the bearer token; empty if a client certificate is used.
	Token string
	// ClientCert is the client certificate; nil if a token is used.
	ClientCert *tls.Certificate
}

// rejectedKeyMessage returns the specific error for keys that are explicitly
// unsupported. Any other unknown key is rejected as well, with a generic
// message from the strict decoder.
func rejectedKeyMessage(key string) (string, bool) {
	switch key {
	case "exec":
		return "exec plugins are not supported", true
	case "auth-provider":
		return "auth providers are not supported", true
	case "tokenFile":
		return "tokenFile is not supported, embed the token", true
	case "username", "password":
		return "basic auth is not supported", true
	case "client-certificate", "client-key", "certificate-authority":
		return "file references are not supported, embed the *-data fields", true
	case "proxy-url":
		return "proxy-url is not supported", true
	case "as", "as-groups", "as-user-extra", "as-uid":
		return "impersonation is not supported", true
	}
	return "", false
}

// ParseKubeconfig parses and validates a kubeconfig in JSON form (see ADR 0015;
// convert YAML with `kubectl config view --raw --flatten --minify -o json`).
// Errors never contain content of data.
func ParseKubeconfig(data []byte) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, invalid("kubeconfig is empty")
	}
	if err := scanRejected(data); err != nil {
		return nil, err
	}
	var raw rawConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		// The decoder error may quote data; keep the message generic.
		return nil, invalid("kubeconfig is not valid JSON or contains unsupported fields (YAML must be converted to JSON)")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("unexpected data after the kubeconfig object")
	}
	if raw.APIVersion != "" && raw.APIVersion != "v1" {
		return nil, invalid("unsupported apiVersion")
	}
	if raw.Kind != "" && raw.Kind != "Config" {
		return nil, invalid("unsupported kind")
	}
	if p := bytes.TrimSpace(raw.Preferences); len(p) > 0 && !bytes.Equal(p, []byte("{}")) && !bytes.Equal(p, []byte("null")) {
		return nil, invalid("preferences are not supported")
	}
	if len(raw.Extensions) > 0 {
		return nil, invalid("extensions are not supported")
	}
	if len(raw.Clusters) > maxKubeconfigEntries || len(raw.Users) > maxKubeconfigEntries || len(raw.Contexts) > maxKubeconfigEntries {
		return nil, invalid("too many clusters, users or contexts")
	}
	if raw.CurrentContext == "" {
		return nil, invalid("current-context is required")
	}

	var kctx *rawContext
	for i := range raw.Contexts {
		if raw.Contexts[i].Name == raw.CurrentContext {
			if kctx != nil {
				return nil, invalid("duplicate context name")
			}
			kctx = &raw.Contexts[i].Context
		}
	}
	if kctx == nil {
		return nil, invalid("current-context does not exist")
	}
	var cluster *rawCluster
	for i := range raw.Clusters {
		if raw.Clusters[i].Name == kctx.Cluster {
			if cluster != nil {
				return nil, invalid("duplicate cluster name")
			}
			cluster = &raw.Clusters[i].Cluster
		}
	}
	var user *rawUser
	for i := range raw.Users {
		if raw.Users[i].Name == kctx.User {
			if user != nil {
				return nil, invalid("duplicate user name")
			}
			user = &raw.Users[i].User
		}
	}
	if cluster == nil {
		return nil, invalid("cluster of the current context does not exist")
	}
	if user == nil {
		return nil, invalid("user of the current context does not exist")
	}

	cfg := &Config{ServerName: cluster.TLSServerName}
	if err := cfg.setServer(cluster); err != nil {
		return nil, err
	}
	if err := cfg.setAuth(user); err != nil {
		return nil, err
	}
	return cfg, nil
}

// scanRejected looks for keys that are explicitly unsupported anywhere in the
// document, to give a precise error. It never echoes values.
func scanRejected(data []byte) error {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return invalid("kubeconfig is not valid JSON (YAML must be converted to JSON)")
	}
	return scanValue(doc, 0)
}

func scanValue(v any, depth int) error {
	if depth > 16 {
		return invalid("kubeconfig is nested too deeply")
	}
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if msg, ok := rejectedKeyMessage(k); ok {
				return invalid(msg)
			}
			if k == "insecure-skip-tls-verify" {
				if b, _ := child.(bool); b {
					return invalid("insecure-skip-tls-verify is not supported")
				}
			}
			if err := scanValue(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range t {
			if err := scanValue(child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Config) setServer(cl *rawCluster) error {
	u, err := url.Parse(cl.Server)
	if err != nil || cl.Server == "" {
		return invalid("cluster server is missing or not a valid URL")
	}
	if u.Scheme != "https" {
		return invalid("cluster server must use https")
	}
	if u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return invalid("cluster server must be https://host[:port] without user info, path or query")
	}
	c.Server = &url.URL{Scheme: "https", Host: u.Host}
	if len(cl.CertificateAuthorityData) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cl.CertificateAuthorityData) {
			return invalid("certificate-authority-data contains no valid PEM certificate")
		}
		c.RootCAs = pool
	}
	return nil
}

func (c *Config) setAuth(u *rawUser) error {
	hasCert := len(u.ClientCertificateData) > 0 || len(u.ClientKeyData) > 0
	switch {
	case u.Token != "" && hasCert:
		return invalid("user must have either a token or a client certificate, not both")
	case u.Token != "":
		if len(u.Token) > maxTokenLen || strings.IndexFunc(u.Token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return invalid("token is malformed")
		}
		c.Token = u.Token
	case hasCert:
		if len(u.ClientCertificateData) == 0 || len(u.ClientKeyData) == 0 {
			return invalid("client-certificate-data and client-key-data are both required")
		}
		pair, err := tls.X509KeyPair(u.ClientCertificateData, u.ClientKeyData)
		if err != nil {
			return invalid("client certificate and key are not a valid PEM pair")
		}
		c.ClientCert = &pair
	default:
		return invalid("user needs a token or a client certificate")
	}
	return nil
}
