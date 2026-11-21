package main

import "testing"

func TestParseProxyPayloadGatewaySuppressed(t *testing.T) {
	body := []byte(`{"count":2,"proxies":[{"addr":"1.2.3.4:8080","proto":"http","url":"http://1.2.3.4:8080"}],"gateway":"127.0.0.1:8899"}`)
	got := parseProxyPayload(body)
	if len(got) != 1 || got[0] != "http://1.2.3.4:8080" {
		t.Fatalf("got %v", got)
	}
}

func TestParseProxyPayloadPlainText(t *testing.T) {
	got := parseProxyPayload([]byte("127.0.0.1:7897\nsocks5://127.0.0.1:1080\n# comment\n"))
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

func TestNormalizeProxy(t *testing.T) {
	e, ok := normalizeProxy("127.0.0.1:8080", 0)
	if !ok || e.key != "http://127.0.0.1:8080" {
		t.Fatalf("http normalize failed: %+v", e)
	}
	e, ok = normalizeProxy("socks5://u:p@1.2.3.4:1080", 0)
	if !ok || e.kind != kindSocks5 {
		t.Fatalf("socks5 normalize failed: %+v", e)
	}
	if _, ok := normalizeProxy("not a proxy", 0); ok {
		t.Fatalf("should reject junk")
	}
}
