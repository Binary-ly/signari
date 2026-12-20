package main

import "testing"

func TestPublicListener(t *testing.T) {
	for _, address := range []string{":8080", "0.0.0.0:80", "[::]:80", "10.0.0.4:8080", "localhost.example:80", "example.test:80", "[::ffff:192.0.2.1]:80"} {
		for _, v := range []string{"", "0", "true", " 1"} {
			if _, err := publicListener(address, "", "", v); err == nil {
				t.Errorf("allowed %s with %q", address, v)
			}
		}
		for _, opts := range [][3]string{{"cert", "key", ""}, {"", "", "1"}} {
			if got, err := publicListener(address, opts[0], opts[1], opts[2]); err != nil || got != address {
				t.Errorf("%s: got %s, %v", address, got, err)
			}
		}
	}
	for _, address := range []string{"127.0.0.2:80", "[::1]:80", "[::ffff:127.0.0.1]:80"} {
		if got, err := publicListener(address, "", "", ""); err != nil || got != address {
			t.Errorf("%s: got %s, %v", address, got, err)
		}
	}
	if got, err := publicListener("localhost:8080", "", "", ""); err != nil || got != "127.0.0.1:8080" {
		t.Errorf("localhost: %q %v", got, err)
	}
	for _, pair := range [][2]string{{"cert", ""}, {"", "key"}} {
		if _, err := publicListener("127.0.0.1:8080", pair[0], pair[1], "1"); err == nil {
			t.Error("incomplete TLS configuration accepted")
		}
	}
}

func TestRemoteProxySetupOptsInOnlyForRemoteHTTP(t *testing.T) {
	r := setupRun{a: setupAnswers{addr: "10.0.0.4:8080", tls: tlsProxy}}
	if r.envValues()["SIGNARI_ALLOW_HTTP"] != "1" {
		t.Fatal("remote proxy missing opt-in")
	}
	r.a.addr = "127.0.0.1:8080"
	if r.envValues()["SIGNARI_ALLOW_HTTP"] != "" {
		t.Fatal("loopback proxy opts in to remote HTTP")
	}
	r.a.addr = "10.0.0.4:8080"
	r.a.tls = tlsFiles
	if r.envValues()["SIGNARI_ALLOW_HTTP"] != "" {
		t.Fatal("TLS setup opts in to HTTP")
	}
}
