package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// readFileLines reads one target per line, skipping blanks and '#' comments.
func readFileLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// expandTargets turns CIDRs, ranges and hosts/domains into a deduped host list.
func expandTargets(items []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	for _, item := range items {
		hosts, err := expandItem(item)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out, nil
}

func expandItem(item string) ([]string, error) {
	if strings.Contains(item, "/") {
		_, ipnet, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q: %v", item, err)
		}
		var out []string
		ip := make(net.IP, len(ipnet.IP))
		copy(ip, ipnet.IP)
		for ipnet.Contains(ip) {
			out = append(out, ip.String())
			if len(out) > 1<<20 {
				return nil, fmt.Errorf("CIDR %q too large (over 1M addresses)", item)
			}
			incIP(ip)
		}
		return out, nil
	}
	if strings.Contains(item, "-") {
		return expandRange(item)
	}
	return []string{item}, nil
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

// expandRange supports "10.0.0.1-10.0.0.20" and shorthand "10.0.0.1-20".
func expandRange(s string) ([]string, error) {
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return []string{s}, nil
	}
	start := net.ParseIP(strings.TrimSpace(parts[0])).To4()
	if start == nil {
		return nil, fmt.Errorf("bad range start %q", s)
	}
	endStr := strings.TrimSpace(parts[1])
	var end uint32
	if strings.Contains(endStr, ".") {
		e := net.ParseIP(endStr).To4()
		if e == nil {
			return nil, fmt.Errorf("bad range end %q", s)
		}
		end = binary.BigEndian.Uint32(e)
	} else {
		n, err := strconv.Atoi(endStr)
		if err != nil || n < 0 || n > 255 {
			return nil, fmt.Errorf("bad range end %q", s)
		}
		end = binary.BigEndian.Uint32(start)&0xffffff00 | uint32(n)
	}
	cur := binary.BigEndian.Uint32(start)
	if end < cur {
		return nil, fmt.Errorf("range end before start: %q", s)
	}
	var out []string
	for ; cur <= end; cur++ {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, cur)
		out = append(out, net.IP(b).String())
		if len(out) > 1<<18 {
			break
		}
	}
	return out, nil
}

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return "http://" + raw
	}
	return raw
}
