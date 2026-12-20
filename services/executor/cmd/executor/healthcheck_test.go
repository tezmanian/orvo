package main

import (
	"bytes"
	"net"
	"testing"
)

func TestHealthcheckAddr(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	if code := healthcheckAddr(ln.Addr().String(), &errb); code != 0 {
		t.Fatalf("healthcheck on open port = %d: %s", code, errb.String())
	}
	// The wildcard address of the container resolves to the same port on loopback.
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if code := healthcheckAddr("0.0.0.0:"+port, &errb); code != 0 {
		t.Fatalf("healthcheck with wildcard address = %d", code)
	}
	_ = ln.Close()
	if code := healthcheckAddr(ln.Addr().String(), &errb); code == 0 {
		t.Fatal("healthcheck on closed port succeeded")
	}
	if code := healthcheckAddr("no-port", &errb); code == 0 {
		t.Fatal("healthcheck with invalid address succeeded")
	}
}
