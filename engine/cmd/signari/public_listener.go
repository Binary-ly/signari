package main

import (
	"fmt"
	"net"
	"strings"
)

// Never resolve a host name for a safety decision and then resolve it again
// when binding. Pin localhost to a literal loopback address.
func publicListener(addr, cert, key, allowHTTP string) (string, error) {
	if (cert == "") != (key == "") {
		return "", fmt.Errorf("supply both -tls-cert and -tls-key for HTTPS")
	}
	if cert != "" || allowHTTP == "1" {
		return addr, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("HTTP listener: %w", err)
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	if net.ParseIP(host).IsLoopback() {
		return addr, nil
	}
	return "", fmt.Errorf("refusing plain HTTP on %s: use -addr 127.0.0.1:%s, configure HTTPS with -tls-cert and -tls-key, or set SIGNARI_ALLOW_HTTP=1 behind a trusted TLS proxy", addr, port)
}
