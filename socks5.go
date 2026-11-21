package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"
)

// socks5Dialer implements a minimal SOCKS5 client (RFC 1928) with optional
// username/password auth (RFC 1929), so the binary needs no extra modules.
type socks5Dialer struct {
	addr    string
	user    string
	pass    string
	timeout time.Duration
}

func newSocks5Dialer(u *url.URL, timeout time.Duration) (*socks5Dialer, error) {
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("socks5 proxy missing host")
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	d := &socks5Dialer{
		addr:    net.JoinHostPort(host, port),
		timeout: timeout,
	}
	if u.User != nil {
		d.user = u.User.Username()
		d.pass, _ = u.User.Password()
	}
	return d, nil
}

func (d *socks5Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: d.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(d.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}

	// Method negotiation: no-auth, plus user/pass when credentials are set.
	greet := []byte{0x05, 0x01, 0x00}
	if d.user != "" {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greet); err != nil {
		return fail(err)
	}
	res := make([]byte, 2)
	if _, err := io.ReadFull(conn, res); err != nil {
		return fail(err)
	}
	if res[0] != 0x05 {
		return fail(fmt.Errorf("socks5: bad version"))
	}
	switch res[1] {
	case 0x00:
	case 0x02:
		if d.user == "" {
			return fail(fmt.Errorf("socks5: server requires auth"))
		}
		auth := []byte{0x01, byte(len(d.user))}
		auth = append(auth, d.user...)
		auth = append(auth, byte(len(d.pass)))
		auth = append(auth, d.pass...)
		if _, err := conn.Write(auth); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(conn, res); err != nil {
			return fail(err)
		}
		if res[1] != 0x00 {
			return fail(fmt.Errorf("socks5: auth failed"))
		}
	default:
		return fail(fmt.Errorf("socks5: no acceptable auth method"))
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fail(err)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("socks5: hostname too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail(err)
	}
	if head[0] != 0x05 {
		return fail(fmt.Errorf("socks5: bad reply version"))
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("socks5: connect failed (code %d)", head[1]))
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return fail(err)
		}
		skip = int(l[0])
	default:
		return fail(fmt.Errorf("socks5: bad address type"))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
