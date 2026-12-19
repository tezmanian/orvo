package kubernetes

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

func wantCode(t *testing.T, err error, code action.Code) *action.Error {
	t.Helper()
	ae, ok := err.(*action.Error)
	if !ok || ae.Code != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
	return ae
}

func TestClientBearerToken(t *testing.T) {
	c, f := tokenClient(t)
	list, err := c.ListNamespaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Namespaces) != 2 || list.Namespaces[0].Name != "default" || list.Namespaces[0].Phase != "Active" {
		t.Fatalf("namespaces = %+v", list)
	}
	reqs := f.requests()
	if len(reqs) != 1 || reqs[0].Method != http.MethodGet || reqs[0].Auth != "Bearer "+secretToken || reqs[0].Query != "limit=500" {
		t.Fatalf("requests = %+v", reqs)
	}
}

func TestClientWrongToken(t *testing.T) {
	f := newFakeAPI(t, secretToken, nil)
	cfg, err := ParseKubeconfig(mustJSON(t, kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"token": "wrong-" + secretToken})))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewClient(cfg)
	defer c.Close()
	_, err = c.ListNamespaces(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamError)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
	if ae.Reason != "status 401" {
		t.Fatalf("reason = %q", ae.Reason)
	}
}

func TestClientCertificateAuth(t *testing.T) {
	cert, certPEM, keyPEM := newClientCert(t)
	f := newFakeAPI(t, "", cert)
	doc := kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"client-certificate-data": b64(certPEM), "client-key-data": b64(keyPEM)})
	cfg, err := ParseKubeconfig(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ListNamespaces(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.requests(); len(got) != 1 || got[0].Auth != "" {
		t.Fatalf("requests = %+v", got)
	}

	// Another client certificate is not accepted by the server.
	_, otherCert, otherKey := newClientCert(t)
	doc = kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"client-certificate-data": b64(otherCert), "client-key-data": b64(otherKey)})
	cfg, err = ParseKubeconfig(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := NewClient(cfg)
	defer c2.Close()
	_, err = c2.ListNamespaces(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
}

func TestClientWrongCA(t *testing.T) {
	f := newFakeAPI(t, secretToken, nil)
	// httptest servers share one built-in certificate, so an unrelated
	// certificate stands in for a CA that did not sign the server.
	_, otherCA, _ := newClientCert(t)
	cfg, err := ParseKubeconfig(mustJSON(t, kubeconfigDoc(f.srv.URL, otherCA, map[string]any{"token": secretToken})))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewClient(cfg)
	defer c.Close()
	_, err = c.ListNamespaces(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
	if len(f.requests()) != 0 {
		t.Fatal("request reached the server despite the untrusted certificate")
	}
}

func TestClientMapsStatusCodes(t *testing.T) {
	c, f := tokenClient(t)
	_, err := c.ListPods(context.Background(), "secret-ns")
	ae := wantCode(t, err, action.CodeUpstreamError)
	if ae.Reason != "status 403" {
		t.Fatalf("reason = %q", ae.Reason)
	}
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)

	_, err = c.ListPods(context.Background(), "missing")
	ae = wantCode(t, err, action.CodeNotFound)
	if ae.Reason != "status 404" {
		t.Fatalf("reason = %q", ae.Reason)
	}

	f.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(secretToken))
	})
	_, err = c.ListNamespaces(context.Background())
	ae = wantCode(t, err, action.CodeUpstreamError)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
}

func TestClientTimeout(t *testing.T) {
	c, f := tokenClient(t, WithTimeout(100*time.Millisecond))
	f.setOverride(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	})
	_, err := c.ListNamespaces(context.Background())
	wantCode(t, err, action.CodeUpstreamTimeout)
}

func TestClientResponseTooLarge(t *testing.T) {
	c, f := tokenClient(t)
	f.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[]}` + strings.Repeat(" ", maxResponseBytes)))
	})
	_, err := c.ListNamespaces(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamError)
	if ae.Reason != "response too large" {
		t.Fatalf("reason = %q", ae.Reason)
	}
}

func TestClientInvalidJSON(t *testing.T) {
	c, f := tokenClient(t)
	f.setOverride(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`<html>` + secretToken)) })
	_, err := c.ListNamespaces(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamError)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	c, f := tokenClient(t)
	f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/api/v1/namespaces/default/pods", http.StatusFound)
	})
	_, err := c.ListNamespaces(context.Background())
	wantCode(t, err, action.CodeUpstreamError)
	if got := f.requests(); len(got) != 1 {
		t.Fatalf("requests = %+v, want exactly one", got)
	}
}

func TestClientUnreachable(t *testing.T) {
	f := newFakeAPI(t, secretToken, nil)
	cfg, err := ParseKubeconfig(mustJSON(t, kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"token": secretToken})))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	c, _ := NewClient(cfg, WithTimeout(time.Second))
	defer c.Close()
	_, err = c.ListNamespaces(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
}

// TestAllowedRequestsPinned pins the complete set of requests the client may
// send. Adding an API path or method must show up here in review.
func TestAllowedRequestsPinned(t *testing.T) {
	type pair struct{ method, path string }
	allowed := []pair{
		{http.MethodGet, "/api/v1/namespaces"},
		{http.MethodGet, "/apis/apps/v1/namespaces/default/deployments"},
		{http.MethodGet, "/apis/apps/v1/namespaces/default/statefulsets"},
		{http.MethodGet, "/apis/apps/v1/namespaces/default/daemonsets"},
		{http.MethodGet, "/apis/apps/v1/namespaces/kube-system/deployments"},
		{http.MethodGet, "/api/v1/namespaces/a/pods"},
		{http.MethodGet, "/api/v1/namespaces/my-ns-1/pods"},
		{http.MethodGet, "/api/v1/namespaces/default/pods/web-1/log"},
		{http.MethodGet, "/api/v1/namespaces/default/pods/web.1-a/log"},
		{http.MethodPatch, "/apis/apps/v1/namespaces/default/deployments/web"},
		{http.MethodPatch, "/apis/apps/v1/namespaces/default/statefulsets/db"},
		{http.MethodPatch, "/apis/apps/v1/namespaces/default/daemonsets/agent"},
		{http.MethodPatch, "/apis/apps/v1/namespaces/default/deployments/web/scale"},
		{http.MethodPatch, "/apis/apps/v1/namespaces/default/statefulsets/db/scale"},
	}
	isAllowed := map[pair]bool{}
	for _, p := range allowed {
		isAllowed[p] = true
		if err := checkRequest(p.method, p.path); err != nil {
			t.Errorf("%s %s should be allowed: %v", p.method, p.path, err)
		}
	}
	// Every other method on every allowed path is denied.
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions, http.MethodConnect, http.MethodTrace, "get", "patch", ""}
	for _, m := range methods {
		for _, p := range allowed {
			if isAllowed[pair{m, p.path}] {
				continue
			}
			if err := checkRequest(m, p.path); err == nil {
				t.Errorf("%q %s should be denied", m, p.path)
			}
		}
	}
	denied := []string{
		"",
		"/",
		"/api",
		"/api/v1",
		"/api/v1/namespaces/",
		"/api/v1/namespaces/default",
		"/api/v1/namespaces/default/secrets",
		"/api/v1/namespaces/default/pods/web-1",
		"/api/v1/namespaces/default/pods/web-1/",
		"/api/v1/namespaces/default/pods/web-1/log/",
		"/api/v1/namespaces/default/pods/web-1/exec",
		"/api/v1/namespaces/default/pods/web-1/attach",
		"/api/v1/namespaces/default/pods/web-1/portforward",
		"/api/v1/namespaces/default/pods/web-1/eviction",
		"/api/v1/namespaces/default/pods/web-1/status",
		"/api/v1/namespaces/default/pods/web-1/proxy/log",
		"/api/v1/namespaces/default/pods/web-1/log/extra",
		"/api/v1/namespaces/default/pods/../secrets/log",
		"/api/v1/namespaces/default/pods/a..b/log",
		"/api/v1/namespaces/default/pods/%2e%2e/log",
		"/api/v1/namespaces/default/pods/Web/log",
		"/api/v1/namespaces/default/pods/-web/log",
		"/api/v1/namespaces/default/pods//log",
		"/api/v1/namespaces/default/configmaps",
		"/api/v1/secrets",
		"/api/v1/pods",
		"/api/v1/nodes",
		"/apis/apps/v1/deployments",
		"/apis/apps/v1/namespaces/default/replicasets",
		"/apis/apps/v1/namespaces/default/replicasets/web",
		"/apis/apps/v1/namespaces/default/replicasets/web/scale",
		"/apis/apps/v1/namespaces/default/deployments/",
		"/apis/apps/v1/namespaces/default/deployments/web/",
		"/apis/apps/v1/namespaces/default/deployments/web/status",
		"/apis/apps/v1/namespaces/default/deployments/web/rollback",
		"/apis/apps/v1/namespaces/default/deployments/web/scale/",
		"/apis/apps/v1/namespaces/default/deployments/web/scale/extra",
		"/apis/apps/v1/namespaces/default/daemonsets/agent/scale",
		"/apis/apps/v1/namespaces/default/deployments/../statefulsets/db",
		"/apis/apps/v1/namespaces/default/deployments/a..b",
		"/apis/apps/v1/namespaces/default/deployments/Web",
		"/apis/apps/v1/namespaces/default/deployments/web?dryRun=All",
		"/apis/apps/v1/namespaces/" + strings.Repeat("a", 64) + "/deployments/web",
		"/apis/apps/v1/namespaces/default/deployments/web\n",
		"/apis/batch/v1/namespaces/default/jobs",
		"/api/v1/namespaces/../secrets",
		"/api/v1/namespaces/default/../kube-system/pods",
		"/api/v1/namespaces/%2e%2e/pods",
		"/api/v1/namespaces/Default/pods",
		"/api/v1/namespaces/-bad/pods",
		"/api/v1/namespaces/bad-/pods",
		"/api/v1/namespaces/a b/pods",
		"/api/v1/namespaces/a?x=1/pods",
		"/api/v1/namespaces/default/pods?watch=true",
		"/api/v1/namespaces/default/pods\n",
		"/api/v1/namespaces/" + strings.Repeat("a", 64) + "/pods",
		"/healthz",
		"/metrics",
		"//api/v1/namespaces",
		"/api/v1/namespaces/default/pods/",
		"https://evil.example/api/v1/namespaces",
	}
	for _, p := range denied {
		for _, m := range []string{http.MethodGet, http.MethodPatch, http.MethodPost, http.MethodPut, http.MethodDelete} {
			if err := checkRequest(m, p); err == nil {
				t.Errorf("%s %q should be denied", m, p)
			}
		}
	}
}

// TestDeniedRequestsNeverReachTheServer checks the guard in front of the
// network: refused requests do not leave the process.
func TestDeniedRequestsNeverReachTheServer(t *testing.T) {
	c, f := tokenClient(t)
	ctx := context.Background()
	var out any
	attempts := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/namespaces"},
		{http.MethodPut, "/api/v1/namespaces/default/pods"},
		{http.MethodPatch, "/api/v1/namespaces/default/pods/web-1"},
		{http.MethodPatch, "/api/v1/namespaces/default/secrets/x"},
		{http.MethodDelete, "/apis/apps/v1/namespaces/default/deployments/web"},
		{http.MethodDelete, "/api/v1/namespaces/default/pods"},
		{http.MethodGet, "/api/v1/namespaces/default/secrets"},
		{http.MethodGet, "/api/v1/namespaces/../secrets"},
		{http.MethodGet, "/api/v1/nodes"},
	}
	for _, a := range attempts {
		err := c.request(ctx, a.method, a.path, 0, &out)
		wantCode(t, err, action.CodeInvalidRequest)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("server saw requests: %+v", got)
	}
	// The public helpers refuse invalid names before building a path.
	if _, err := c.ListPods(ctx, "../secrets"); err == nil {
		t.Fatal("expected an error for a traversal namespace")
	}
	if _, err := c.ListWorkloads(ctx, "default", "job"); err == nil {
		t.Fatal("expected an error for an unknown kind")
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("server saw requests: %+v", got)
	}
}

func TestNoProxyFromEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	c, _ := tokenClient(t)
	if _, err := c.ListNamespaces(context.Background()); err != nil {
		t.Fatalf("request must bypass the environment proxy: %v", err)
	}
}
