package kubernetes

import (
	"errors"
	"strings"
	"testing"
)

func TestParseKubeconfigToken(t *testing.T) {
	f := newFakeAPI(t, secretToken, nil)
	cfg, err := ParseKubeconfig(mustJSON(t, kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"token": secretToken})))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != secretToken || cfg.ClientCert != nil || cfg.RootCAs == nil {
		t.Fatalf("unexpected config: token=%v cert=%v ca=%v", cfg.Token != "", cfg.ClientCert != nil, cfg.RootCAs != nil)
	}
	if cfg.Server.Scheme != "https" || cfg.Server.Host != f.srv.Listener.Addr().String() {
		t.Fatalf("server = %s", cfg.Server)
	}
}

func TestParseKubeconfigClientCertificate(t *testing.T) {
	_, certPEM, keyPEM := newClientCert(t)
	doc := kubeconfigDoc("https://10.0.0.1:6443", nil, map[string]any{"client-certificate-data": b64(certPEM), "client-key-data": b64(keyPEM)})
	cfg, err := ParseKubeconfig(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientCert == nil || cfg.Token != "" || cfg.RootCAs != nil {
		t.Fatal("expected client certificate and system roots")
	}
}

func TestParseKubeconfigAllowsInsecureFalse(t *testing.T) {
	doc := kubeconfigDoc("https://10.0.0.1:6443", nil, map[string]any{"token": secretToken})
	doc["clusters"].([]any)[0].(map[string]any)["cluster"].(map[string]any)["insecure-skip-tls-verify"] = false
	if _, err := ParseKubeconfig(mustJSON(t, doc)); err != nil {
		t.Fatal(err)
	}
}

func TestParseKubeconfigRejects(t *testing.T) {
	_, certPEM, keyPEM := newClientCert(t)
	cluster := func(doc map[string]any) map[string]any {
		return doc["clusters"].([]any)[0].(map[string]any)["cluster"].(map[string]any)
	}
	base := func(u map[string]any) map[string]any { return kubeconfigDoc("https://10.0.0.1:6443", nil, u) }
	tok := map[string]any{"token": secretToken}

	cases := []struct {
		name string
		doc  func() map[string]any
	}{
		{"exec plugin", func() map[string]any {
			return base(map[string]any{"exec": map[string]any{"command": "/bin/" + secretToken, "apiVersion": "client.authentication.k8s.io/v1"}})
		}},
		{"auth provider", func() map[string]any {
			return base(map[string]any{"auth-provider": map[string]any{"name": "gcp", "config": map[string]any{"access-token": secretToken}}})
		}},
		{"tokenFile", func() map[string]any { return base(map[string]any{"tokenFile": "/var/" + secretToken}) }},
		{"basic auth", func() map[string]any {
			return base(map[string]any{"username": "admin", "password": secretToken})
		}},
		{"client certificate file", func() map[string]any {
			return base(map[string]any{"client-certificate": "/x/" + secretToken, "client-key": "/x/key"})
		}},
		{"CA file", func() map[string]any {
			d := base(tok)
			cluster(d)["certificate-authority"] = "/x/" + secretToken
			return d
		}},
		{"insecure skip verify", func() map[string]any {
			d := base(tok)
			cluster(d)["insecure-skip-tls-verify"] = true
			return d
		}},
		{"proxy url", func() map[string]any {
			d := base(tok)
			cluster(d)["proxy-url"] = "http://proxy/" + secretToken
			return d
		}},
		{"impersonation", func() map[string]any {
			return base(map[string]any{"token": secretToken, "as": "root"})
		}},
		{"unknown field", func() map[string]any {
			d := base(tok)
			d["surprise"] = secretToken
			return d
		}},
		{"unknown user field", func() map[string]any {
			return base(map[string]any{"token": secretToken, "surprise": secretToken})
		}},
		{"http server", func() map[string]any { return kubeconfigDoc("http://10.0.0.1:6443", nil, tok) }},
		{"server with path", func() map[string]any { return kubeconfigDoc("https://10.0.0.1:6443/k8s/clusters/x", nil, tok) }},
		{"server with user info", func() map[string]any { return kubeconfigDoc("https://u:"+secretToken+"@10.0.0.1", nil, tok) }},
		{"empty server", func() map[string]any { return kubeconfigDoc("", nil, tok) }},
		{"no auth", func() map[string]any { return base(map[string]any{}) }},
		{"token and certificate", func() map[string]any {
			return base(map[string]any{"token": secretToken, "client-certificate-data": b64(certPEM), "client-key-data": b64(keyPEM)})
		}},
		{"certificate without key", func() map[string]any {
			return base(map[string]any{"client-certificate-data": b64(certPEM)})
		}},
		{"mismatched certificate and key", func() map[string]any {
			return base(map[string]any{"client-certificate-data": b64(certPEM), "client-key-data": b64([]byte("-----BEGIN PRIVATE KEY-----\n" + secretCertMarker + "\n-----END PRIVATE KEY-----\n"))})
		}},
		{"token with whitespace", func() map[string]any { return base(map[string]any{"token": secretToken + " x"}) }},
		{"token with newline", func() map[string]any { return base(map[string]any{"token": secretToken + "\nX-Evil: 1"}) }},
		{"invalid CA data", func() map[string]any {
			return kubeconfigDoc("https://10.0.0.1:6443", []byte(secretCertMarker), tok)
		}},
		{"missing current-context", func() map[string]any {
			d := base(tok)
			delete(d, "current-context")
			return d
		}},
		{"unknown current-context", func() map[string]any {
			d := base(tok)
			d["current-context"] = "nope"
			return d
		}},
		{"missing user", func() map[string]any {
			d := base(tok)
			d["users"] = []any{}
			return d
		}},
		{"missing cluster", func() map[string]any {
			d := base(tok)
			d["clusters"] = []any{}
			return d
		}},
		{"wrong kind", func() map[string]any {
			d := base(tok)
			d["kind"] = "Pod"
			return d
		}},
		{"preferences set", func() map[string]any {
			d := base(tok)
			d["preferences"] = map[string]any{"colors": true}
			return d
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseKubeconfig(mustJSON(t, tc.doc()))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !errors.Is(err, ErrInvalidKubeconfig) {
				t.Fatalf("error does not wrap ErrInvalidKubeconfig: %v", err)
			}
			assertNoSecret(t, err.Error())
		})
	}
}

func TestParseKubeconfigRejectsReasons(t *testing.T) {
	cases := [][2]string{
		{`{"users":[{"name":"u","user":{"exec":{}}}]}`, "exec"},
		{`{"users":[{"name":"u","user":{"auth-provider":{}}}]}`, "auth providers"},
		{`{"users":[{"name":"u","user":{"tokenFile":"/t"}}]}`, "tokenFile"},
		{`{"clusters":[{"name":"c","cluster":{"insecure-skip-tls-verify":true}}]}`, "insecure"},
	}
	for _, c := range cases {
		doc, want := c[0], c[1]
		_, err := ParseKubeconfig([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("doc %s: err = %v, want mention of %q", doc, err, want)
		}
	}
}

func TestParseKubeconfigRejectsMalformed(t *testing.T) {
	inputs := [][2]string{
		{"empty", ``},
		{"blank", "  \n"},
		{"yaml", "apiVersion: v1\nkind: Config\nusers:\n- name: u\n  user:\n    token: " + secretToken + "\n"},
		{"truncated", `{"apiVersion": "v1", "users": [{"user": {"token": "` + secretToken},
		{"trailing data", `{"current-context":"x"} {"x":1}`},
		{"array", `[{"token":"` + secretToken + `"}]`},
		{"wrong types", `{"clusters": "` + secretToken + `"}`},
		{"too nested", strings.Repeat(`{"a":`, 40) + `1` + strings.Repeat(`}`, 40)},
	}
	for _, c := range inputs {
		name, in := c[0], c[1]
		t.Run(name, func(t *testing.T) {
			_, err := ParseKubeconfig([]byte(in))
			if err == nil {
				t.Fatal("expected an error")
			}
			assertNoSecret(t, err.Error())
		})
	}
}

func assertNoSecret(t *testing.T, s string) {
	t.Helper()
	for _, m := range []string{secretToken, "SECRETMARKER", secretCertMarker, "BEGIN", "X-Evil"} {
		if strings.Contains(s, m) {
			t.Fatalf("secret marker %q leaked into: %s", m, s)
		}
	}
}
