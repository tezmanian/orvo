package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

func newCSR(t *testing.T, key *ecdsa.PrivateKey, tmpl *x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestIssueAgentIgnoresCSRContentAndSetsIdentity(t *testing.T) {
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The request tries to claim the API identity; none of it may be used.
	der := newCSR(t, key, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: APIClientName, Organization: []string{"Orvo"}},
		DNSNames: []string{APIClientName},
	})
	pub, err := ParseAgentCSR(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewAgentID()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, cert, err := signer.IssueAgent(pub, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(certPEM); block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("no PEM certificate returned")
	}
	if cert.Subject.CommonName != "orvo-agent-"+id {
		t.Errorf("CN = %q", cert.Subject.CommonName)
	}
	if len(cert.DNSNames) != 0 {
		t.Errorf("DNS SANs = %v, want none", cert.DNSNames)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != AgentOrganization {
		t.Errorf("organisation = %v", cert.Subject.Organization)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ext key usage = %v", cert.ExtKeyUsage)
	}
	if got, ok := AgentID(cert); !ok || got != id {
		t.Errorf("AgentID = %q, %v", got, ok)
	}
	if !IsAgentCert(cert) {
		t.Error("IsAgentCert = false")
	}
	if cert.IsCA {
		t.Error("agent certificate must not be a CA")
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got < 360*24*time.Hour {
		t.Errorf("validity = %v", got)
	}
	// The API client certificate is not an agent certificate.
	api, err := ReadCertificate(dir + "/" + ClientCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if IsAgentCert(api) {
		t.Error("API client certificate looks like an agent certificate")
	}
	if _, ok := AgentID(api); ok {
		t.Error("API client certificate has an agent ID")
	}
}

func TestParseAgentCSRRejectsBadRequests(t *testing.T) {
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := ParseAgentCSR(newCSR(t, good, &x509.CertificateRequest{})); err != nil {
		t.Fatalf("valid CSR rejected: %v", err)
	}

	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := ParseAgentCSR(newCSR(t, p384, &x509.CertificateRequest{})); err == nil {
		t.Error("P-384 key accepted")
	}

	// Altering the signature (the last bytes of the DER) must fail.
	bad := newCSR(t, good, &x509.CertificateRequest{})
	bad[len(bad)-1] ^= 0xff
	if _, err := ParseAgentCSR(bad); err == nil {
		t.Error("CSR with broken signature accepted")
	}

	if _, err := ParseAgentCSR([]byte("not a csr")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestIssueAgentRejectsInvalidID(t *testing.T) {
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, _, err := signer.IssueAgent(&key.PublicKey, "../x", time.Now()); err == nil {
		t.Error("invalid agent ID accepted")
	}
}

func TestLoadSignerFailsClosedOnOpenCAKey(t *testing.T) {
	skipOnWindows(t)
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir+"/"+CAKeyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(dir); err == nil {
		t.Fatal("LoadSigner accepted a CA key readable by others")
	}
}

func TestRevokeSerialAndInitDenyList(t *testing.T) {
	path := t.TempDir() + "/agent-revoked.json"
	if err := InitDenyList(path); err != nil {
		t.Fatal(err)
	}
	if err := RevokeSerial(path, "abc", "orvo-agent-x", time.Now()); err != nil {
		t.Fatal(err)
	}
	// InitDenyList must not wipe an existing list.
	if err := InitDenyList(path); err != nil {
		t.Fatal(err)
	}
	d := NewDenyList(path)
	if ok, err := d.IsSerialRevoked("abc"); err != nil || !ok {
		t.Fatalf("IsSerialRevoked = %v, %v", ok, err)
	}
	if ok, err := d.IsSerialRevoked("def"); err != nil || ok {
		t.Fatalf("IsSerialRevoked(def) = %v, %v", ok, err)
	}
}
