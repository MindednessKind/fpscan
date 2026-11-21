package main

import "testing"

func TestMMH3(t *testing.T) {
	if got := mmh3([]byte("hello")); got != 613153351 {
		t.Fatalf("mmh3(hello) = %d, want 613153351", got)
	}
}

// Reference value produced by python-mmh3:
//
//	mmh3.hash(base64.encodebytes(b"\x00\x00\x01\x00fakeiconbytes"))
func TestFofaHash(t *testing.T) {
	got := fofaHash([]byte("\x00\x00\x01\x00fakeiconbytes"))
	if got != 416461831 {
		t.Fatalf("fofaHash = %d, want 416461831", got)
	}
}

func TestExpandRange(t *testing.T) {
	hosts, err := expandRange("10.0.0.1-4")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 4 || hosts[0] != "10.0.0.1" || hosts[3] != "10.0.0.4" {
		t.Fatalf("unexpected expansion: %v", hosts)
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts("80,443,8000-8002")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("got %v", ports)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("got %v want %v", ports, want)
		}
	}
}
