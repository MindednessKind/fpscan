package main

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type svcProbe struct {
	name string
	send string
	read bool
}

var svcProbes = map[int]svcProbe{
	21:    {"ftp", "", true},
	22:    {"ssh", "", true},
	23:    {"telnet", "", true},
	25:    {"smtp", "", true},
	110:   {"pop3", "", true},
	143:   {"imap", "", true},
	3306:  {"mysql", "", true},
	6379:  {"redis", "INFO server\r\n", true},
	11211: {"memcached", "stats\r\n", true},
	5900:  {"vnc", "", true},
}

var reRedisVersion = regexp.MustCompile(`redis_version:([\w.\-]+)`)

// probeService grabs a banner from a known non-web service and flags obvious
// unauthenticated exposure (redis INFO, memcached stats).
func (s *Scanner) probeService(host string, port int) (string, string, []string) {
	sp, ok := svcProbes[port]
	if !ok {
		return portNames[port], "", nil
	}
	conn, err := s.dialTCP(net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return sp.name, "", nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	if sp.send != "" {
		_, _ = conn.Write([]byte(sp.send))
	}
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	raw := string(buf[:n])
	banner := sanitizeBanner(raw)
	svc := sp.name
	var exposures []string

	switch port {
	case 6379:
		if m := reRedisVersion.FindStringSubmatch(raw); len(m) > 1 {
			svc = "redis"
			banner = "redis " + m[1]
			exposures = append(exposures, "unauth:redis")
		}
	case 11211:
		if strings.Contains(raw, "STAT version") {
			exposures = append(exposures, "unauth:memcached")
		}
	case 3306:
		if len(raw) > 4 {
			svc = "mysql"
		}
	}
	if strings.HasPrefix(raw, "SSH-") {
		svc = "ssh"
		banner = strings.TrimSpace(strings.SplitN(raw, "\r\n", 2)[0])
	}
	return svc, banner, exposures
}

func sanitizeBanner(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 32 || r > 126:
			b.WriteByte('.')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if len(out) > 160 {
		out = out[:160]
	}
	return out
}
