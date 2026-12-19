package credactions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

const marker = "SECRET-MARKER-123"

type fixture struct {
	d        *action.Dispatcher
	store    *credstore.Store
	confirms *confirm.Store
	logs     *bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	store, err := credstore.Open(t.TempDir(), bytes.Repeat([]byte{9}, credstore.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	reg := action.NewRegistry()
	if err := Register(reg, store); err != nil {
		t.Fatal(err)
	}
	f := &fixture{store: store, confirms: confirm.New(), logs: &bytes.Buffer{}}
	f.d = action.NewDispatcher(reg, f.confirms, audit.New(slog.New(slog.NewJSONHandler(f.logs, nil))))
	return f
}

func (f *fixture) run(role, act, target, params, token string) (any, error) {
	e := action.Envelope{User: "u1", Role: role, Action: act, Target: target, ConfirmationToken: token}
	if params != "" {
		e.Params = json.RawMessage(params)
	}
	return f.d.Execute(context.Background(), e)
}

func secretParams(name, secret string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "secret": secret})
	return string(b)
}

func wantCode(t *testing.T, err error, code action.Code) {
	t.Helper()
	if err == nil || action.CodeOf(err) != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func create(t *testing.T, f *fixture, typ, name, secret string) credstore.Meta {
	t.Helper()
	res, err := f.run("admin", ActionCreate, typ, secretParams(name, secret), "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	m, ok := res.(credstore.Meta)
	if !ok {
		t.Fatalf("create result is %T", res)
	}
	return m
}

func TestAllActionsRegisterable(t *testing.T) {
	f := newFixture(t)
	// Register runs the forbidden-word and schema checks.
	reg := action.NewRegistry()
	if err := Register(reg, f.store); err != nil {
		t.Fatal(err)
	}
	names := reg.Names()
	if len(names) != 4 {
		t.Fatalf("names = %v", names)
	}
	for _, n := range names {
		if !strings.HasPrefix(n, "credentials.entry.") {
			t.Errorf("unexpected action %q", n)
		}
		spec, _ := reg.Lookup(n)
		if spec.MinRole != action.RoleAdmin {
			t.Errorf("%s: MinRole = %s", n, spec.MinRole)
		}
		if spec.Destructive != (n == ActionDelete) {
			t.Errorf("%s: Destructive = %v", n, spec.Destructive)
		}
	}
}

func TestLifecycle(t *testing.T) {
	f := newFixture(t)
	m := create(t, f, credstore.TypeProxmoxToken, "pve", marker)
	if m.ID == "" || m.Type != credstore.TypeProxmoxToken {
		t.Fatalf("meta = %+v", m)
	}
	if got, err := f.store.Decrypt(m.ID); err != nil || string(got) != marker {
		t.Fatalf("stored secret = %q, %v", got, err)
	}

	res, err := f.run("admin", ActionReplace, m.ID, secretParams2("new"), "")
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	if rm := res.(credstore.Meta); rm.ID != m.ID || !rm.Created.Equal(m.Created) {
		t.Fatalf("replace meta = %+v", rm)
	}
	if got, _ := f.store.Decrypt(m.ID); string(got) != "new" {
		t.Fatalf("secret after replace = %q", got)
	}

	res, err = f.run("admin", ActionList, ListTarget, "", "")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if out := toJSON(t, res); !strings.Contains(out, m.ID) || strings.Contains(out, "ciphertext") {
		t.Fatalf("list = %s", out)
	}

	tok, _, err := f.confirms.Issue("u1", ActionDelete, m.ID, action.Params{}.Digest())
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.run("admin", ActionDelete, m.ID, "", tok)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if toJSON(t, res) != `{"deleted":true}` {
		t.Fatalf("delete result = %s", toJSON(t, res))
	}
	if len(f.store.List()) != 0 {
		t.Fatal("entry not deleted")
	}
}

func secretParams2(secret string) string {
	b, _ := json.Marshal(map[string]string{"secret": secret})
	return string(b)
}

func TestRoleBelowAdminForbidden(t *testing.T) {
	f := newFixture(t)
	for _, role := range []string{"viewer", "operator"} {
		for _, c := range []struct{ act, target, params string }{
			{ActionCreate, credstore.TypeKubeconfig, secretParams("a", marker)},
			{ActionReplace, "abc", secretParams2(marker)},
			{ActionDelete, "abc", ""},
			{ActionList, ListTarget, ""},
		} {
			_, err := f.run(role, c.act, c.target, c.params, "")
			wantCode(t, err, action.CodeForbidden)
		}
	}
	if len(f.store.List()) != 0 {
		t.Fatal("store changed")
	}
}

func TestDeleteNeedsConfirmation(t *testing.T) {
	f := newFixture(t)
	m := create(t, f, credstore.TypeDockerEndpoint, "d", marker)
	_, err := f.run("admin", ActionDelete, m.ID, "", "")
	wantCode(t, err, action.CodeConfirmationRequired)
	_, err = f.run("admin", ActionDelete, m.ID, "", "wrong")
	wantCode(t, err, action.CodeConfirmationInvalid)
	// A token for another target is rejected.
	tok, _, _ := f.confirms.Issue("u1", ActionDelete, "other", action.Params{}.Digest())
	_, err = f.run("admin", ActionDelete, m.ID, "", tok)
	wantCode(t, err, action.CodeConfirmationInvalid)
	if len(f.store.List()) != 1 {
		t.Fatal("entry deleted without valid confirmation")
	}
}

func TestInvalidInput(t *testing.T) {
	f := newFixture(t)
	big := strings.Repeat("a", credstore.DefaultMaxSecretBytes+1)
	cases := []struct {
		name, target, params string
		code                 action.Code
	}{
		{"invalid type", "evil.type", secretParams("a", marker), action.CodeInvalidParams},
		{"secret over default limit", credstore.TypeProxmoxToken, secretParams("a", big), action.CodeInvalidParams},
		{"unknown param", credstore.TypeProxmoxToken, `{"name":"a","secret":"x","extra":1}`, action.CodeInvalidParams},
		{"missing secret", credstore.TypeProxmoxToken, `{"name":"a"}`, action.CodeInvalidParams},
		{"missing name", credstore.TypeProxmoxToken, `{"secret":"x"}`, action.CodeInvalidParams},
		{"bad name", credstore.TypeProxmoxToken, secretParams("../x", marker), action.CodeInvalidParams},
		{"control char in secret", credstore.TypeProxmoxToken, secretParams("a", "x\x00y"), action.CodeInvalidParams},
		{"newline in secret is allowed", credstore.TypeKubeconfig, secretParams("a", "a: b\nc: d\n"), ""},
	}
	for _, c := range cases {
		_, err := f.run("admin", ActionCreate, c.target, c.params, "")
		if c.code == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if action.CodeOf(err) != c.code {
			t.Errorf("%s: err = %v, want %s", c.name, err, c.code)
		}
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error contains secret", c.name)
		}
	}
	// Unknown param on replace, bad id, not found.
	_, err := f.run("admin", ActionReplace, "abc", `{"secret":"x","name":"n"}`, "")
	wantCode(t, err, action.CodeInvalidParams)
	_, err = f.run("admin", ActionReplace, "abc", secretParams2("x"), "")
	wantCode(t, err, action.CodeNotFound)
	_, err = f.run("admin", ActionReplace, "A/B", secretParams2("x"), "")
	wantCode(t, err, action.CodeInvalidRequest)
	_, err = f.run("admin", ActionList, "something", "", "")
	wantCode(t, err, action.CodeInvalidRequest)
}

func TestDuplicateName(t *testing.T) {
	f := newFixture(t)
	create(t, f, credstore.TypeUnifiLogin, "u", marker)
	_, err := f.run("admin", ActionCreate, credstore.TypeUnifiLogin, secretParams("u", marker), "")
	wantCode(t, err, action.CodeInvalidParams)
}

func TestSizeLimits(t *testing.T) {
	f := newFixture(t)

	// Default type: 8 KiB passes, one byte more fails.
	if _, err := f.run("admin", ActionCreate, credstore.TypeTailscaleAPIKey,
		secretParams("ok", strings.Repeat("a", credstore.DefaultMaxSecretBytes)), ""); err != nil {
		t.Fatalf("8 KiB: %v", err)
	}
	_, err := f.run("admin", ActionCreate, credstore.TypeTailscaleAPIKey,
		secretParams("big", strings.Repeat("a", credstore.DefaultMaxSecretBytes+1)), "")
	wantCode(t, err, action.CodeInvalidParams)

	// Kubeconfig: 96 KiB (with many newlines, so JSON escaping grows the body)
	// passes through the 128 KiB params limit, one byte more fails.
	line := strings.Repeat("a", 31) + "\n"
	kube := strings.Repeat(line, credstore.KubeconfigMaxSecretBytes/len(line))
	if len(kube) != credstore.KubeconfigMaxSecretBytes {
		t.Fatalf("test data has %d bytes", len(kube))
	}
	m := create(t, f, credstore.TypeKubeconfig, "k", kube)
	if got, _ := f.store.Decrypt(m.ID); string(got) != kube {
		t.Fatal("kubeconfig not stored intact")
	}
	_, err = f.run("admin", ActionReplace, m.ID, secretParams2(kube+"a"), "")
	wantCode(t, err, action.CodeInvalidParams)

	// Params larger than 128 KiB are rejected by the dispatcher.
	_, err = f.run("admin", ActionCreate, credstore.TypeKubeconfig,
		secretParams("huge", strings.Repeat("a", action.MaxParamsBytesCeiling)), "")
	wantCode(t, err, action.CodeInvalidParams)
}

func TestResultsNeverContainSecret(t *testing.T) {
	f := newFixture(t)
	m := create(t, f, credstore.TypeProxmoxToken, "p", marker)
	res, err := f.run("admin", ActionReplace, m.ID, secretParams2(marker+"2"), "")
	if err != nil {
		t.Fatal(err)
	}
	lst, _ := f.run("admin", ActionList, ListTarget, "", "")
	for _, v := range []any{m, res, lst} {
		out := toJSON(t, v)
		if strings.Contains(out, marker) || strings.Contains(out, "ciphertext") || strings.Contains(out, "nonce") {
			t.Errorf("result leaks secret material: %s", out)
		}
	}
	if strings.Contains(f.logs.String(), marker) {
		t.Errorf("action log contains the secret: %s", f.logs.String())
	}
}

func TestMapErrorGenericForUnknown(t *testing.T) {
	err := mapError(errors.New("disk exploded with " + marker))
	if strings.Contains(err.Error(), marker) {
		t.Fatal("unknown store errors must not be passed through")
	}
}
