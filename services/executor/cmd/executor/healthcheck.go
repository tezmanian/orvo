package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// runHealthcheck dials the executor's own listener on the loopback interface.
// It only opens a TCP connection (no TLS handshake, no request), so it needs
// no client certificate. Used as the container health check of the
// distroless image, which has no shell or curl.
func runHealthcheck(stderr io.Writer) int {
	addr := os.Getenv("ORVO_EXECUTOR_ADDR")
	if addr == "" {
		addr = "127.0.0.1:4100"
	}
	return healthcheckAddr(addr, stderr)
}

func healthcheckAddr(addr string, stderr io.Writer) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintf(stderr, "executor healthcheck: invalid ORVO_EXECUTOR_ADDR: %v\n", err)
		return 1
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "executor healthcheck: %v\n", err)
		return 1
	}
	_ = conn.Close()
	return 0
}
