package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type proxyKind int

const (
	kindHTTP proxyKind = iota
	kindSocks5
)

const proxyCooldown = 90 * time.Second

var (
	proxyURLRe = regexp.MustCompile(`(?i)^(https?|socks5h?)://\S+$`)
	hostPortRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$`)
)

type proxyEntry struct {
	key    string
	kind   proxyKind
	u      *url.URL
	dialer *socks5Dialer

	mu        sync.Mutex
	fails     int
	deadUntil time.Time
}

func (e *proxyEntry) healthy() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return time.Now().After(e.deadUntil)
}

// ProxyPool is an http.RoundTripper that rotates across proxies, sticks to
// one proxy per target host, cools down failing nodes, and can refresh its
// member list from a JSON API.
type ProxyPool struct {
	mu       sync.Mutex
	entries  []*proxyEntry
	byKey    map[string]*proxyEntry
	sticky   map[string]*proxyEntry
	idx      int
	random   bool
	stickyOn bool

	api      string
	interval time.Duration
	timeout  time.Duration
	checkURL string
	checkTLS bool

	trMu       sync.Mutex
	transports map[string]*http.Transport

	stopOnce sync.Once
	stopCh   chan struct{}
}

func NewProxyPool(opt *Options) (*ProxyPool, error) {
	p := &ProxyPool{
		byKey:      make(map[string]*proxyEntry),
		sticky:     make(map[string]*proxyEntry),
		random:     opt.ProxyRandom,
		stickyOn:   opt.ProxySticky,
		api:        opt.ProxyAPI,
		interval:   time.Duration(opt.ProxyInterval) * time.Second,
		timeout:    time.Duration(opt.Timeout) * time.Second,
		checkURL:   opt.ProxyCheckURL,
		checkTLS:   opt.ProxyCheckTLS,
		transports: make(map[string]*http.Transport),
		stopCh:     make(chan struct{}),
	}

	var raw []string
	if opt.Proxy != "" {
		raw = append(raw, opt.Proxy)
	}
	for _, item := range splitList(opt.ProxySpec) {
		if strings.HasPrefix(item, "@") {
			lines, err := readFileLines(strings.TrimPrefix(item, "@"))
			if err != nil {
				return nil, fmt.Errorf("proxy file %s: %v", strings.TrimPrefix(item, "@"), err)
			}
			raw = append(raw, lines...)
			continue
		}
		raw = append(raw, item)
	}
	if opt.ProxyFile != "" {
		lines, err := readFileLines(opt.ProxyFile)
		if err != nil {
			return nil, fmt.Errorf("proxy file %s: %v", opt.ProxyFile, err)
		}
		raw = append(raw, lines...)
	}

	p.merge(raw)

	if p.api != "" {
		list, err := p.fetchAPI()
		if err != nil {
			return nil, fmt.Errorf("proxy api %s: %v", p.api, err)
		}
		p.merge(list)
		if p.interval <= 0 {
			p.interval = 5 * time.Minute
		}
		p.startRefresh()
	}
	if len(p.entries) == 0 {
		return nil, fmt.Errorf("proxy pool has no usable entries")
	}
	return p, nil
}

func normalizeProxy(raw string, timeout time.Duration) (*proxyEntry, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") {
		return nil, false
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Port() == "" {
		switch scheme {
		case "http":
			u.Host = net.JoinHostPort(u.Hostname(), "80")
		case "https":
			u.Host = net.JoinHostPort(u.Hostname(), "443")
		case "socks5", "socks5h":
			u.Host = net.JoinHostPort(u.Hostname(), "1080")
		default:
			return nil, false
		}
	}
	switch scheme {
	case "http", "https":
		return &proxyEntry{key: strings.ToLower(scheme) + "://" + u.Host, kind: kindHTTP, u: u}, true
	case "socks5", "socks5h":
		u.Scheme = "socks5"
		d, err := newSocks5Dialer(u, timeout)
		if err != nil {
			return nil, false
		}
		return &proxyEntry{key: "socks5://" + u.Host, kind: kindSocks5, u: u, dialer: d}, true
	}
	return nil, false
}

func (p *ProxyPool) merge(raw []string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	added := 0
	for _, s := range raw {
		e, ok := normalizeProxy(s, p.timeout)
		if !ok {
			continue
		}
		if _, exists := p.byKey[e.key]; exists {
			continue
		}
		p.byKey[e.key] = e
		p.entries = append(p.entries, e)
		added++
	}
	return added
}

func (p *ProxyPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

func (p *ProxyPool) Stats() (total, httpN, socksN int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.entries {
		if e.kind == kindSocks5 {
			socksN++
		} else {
			httpN++
		}
	}
	return len(p.entries), httpN, socksN
}

func (p *ProxyPool) HasSocks() bool {
	_, _, socks := p.Stats()
	return socks > 0
}

// next picks a pool member. When sticky mode is on and host is non-empty, the
// same member is reused for that host (important for active fingerprinting,
// where 60 requests from 60 IPs would look like an attack).
func (p *ProxyPool) next(host string, requireSocks bool) *proxyEntry {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.entries) == 0 {
		return nil
	}
	if p.stickyOn && host != "" {
		if e, ok := p.sticky[host]; ok && (!requireSocks || e.kind == kindSocks5) && e.healthy() {
			return e
		}
	}

	var chosen *proxyEntry
	for i := 0; i < len(p.entries); i++ {
		var e *proxyEntry
		if p.random {
			e = p.entries[rand.Intn(len(p.entries))]
		} else {
			e = p.entries[p.idx%len(p.entries)]
			p.idx++
		}
		if requireSocks && e.kind != kindSocks5 {
			continue
		}
		if e.healthy() {
			chosen = e
			break
		}
	}
	if chosen == nil {
		// everything is cooling down; still rotate through them rather than
		// pinning every retry on the same (possibly dead) first entry
		for i := 0; i < len(p.entries); i++ {
			e := p.entries[p.idx%len(p.entries)]
			p.idx++
			if requireSocks && e.kind != kindSocks5 {
				continue
			}
			chosen = e
			break
		}
	}
	if chosen != nil && p.stickyOn && host != "" {
		p.sticky[host] = chosen
	}
	return chosen
}

func (p *ProxyPool) clearSticky(host string, e *proxyEntry) {
	if host == "" {
		return
	}
	p.mu.Lock()
	if cur, ok := p.sticky[host]; ok && cur == e {
		delete(p.sticky, host)
	}
	p.mu.Unlock()
}

func (p *ProxyPool) fail(e *proxyEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fails++
	if e.fails >= 2 {
		e.deadUntil = time.Now().Add(proxyCooldown)
		e.fails = 0
	}
}

func (p *ProxyPool) ok(e *proxyEntry) {
	e.mu.Lock()
	e.fails = 0
	e.deadUntil = time.Time{}
	e.mu.Unlock()
}

func (p *ProxyPool) transportFor(e *proxyEntry) *http.Transport {
	p.trMu.Lock()
	defer p.trMu.Unlock()
	if tr, ok := p.transports[e.key]; ok {
		return tr
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
	}
	if e.kind == kindHTTP {
		tr.Proxy = http.ProxyURL(e.u)
	} else {
		tr.DialContext = e.dialer.DialContext
	}
	p.transports[e.key] = tr
	return tr
}

// RoundTrip implements http.RoundTripper with retry across pool members.
func (p *ProxyPool) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		e := p.next(host, false)
		if e == nil {
			return nil, fmt.Errorf("proxy pool is empty")
		}
		r := req.Clone(req.Context())
		resp, err := p.transportFor(e).RoundTrip(r)
		if err == nil {
			p.ok(e)
			return resp, nil
		}
		lastErr = err
		p.fail(e)
		p.clearSticky(host, e)
		if req.Body != nil && req.GetBody == nil {
			break
		}
		if req.GetBody != nil {
			body, berr := req.GetBody()
			if berr != nil {
				break
			}
			r.Body = body
		}
	}
	return nil, lastErr
}

// DialContext dials through SOCKS5 pool members; used for raw TCP scanning.
func (p *ProxyPool) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		e := p.next(host, true)
		if e == nil {
			return nil, fmt.Errorf("proxy pool has no socks5 member")
		}
		conn, err := e.dialer.DialContext(ctx, network, address)
		if err == nil {
			p.ok(e)
			return conn, nil
		}
		lastErr = err
		p.fail(e)
		p.clearSticky(host, e)
	}
	return nil, lastErr
}

// Check performs a health check against every pool member concurrently.
func (p *ProxyPool) Check(ctx context.Context, logf func(string, ...any)) {
	p.mu.Lock()
	entries := make([]*proxyEntry, len(p.entries))
	copy(entries, p.entries)
	p.mu.Unlock()

	var alive atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, e := range entries {
		wg.Add(1)
		sem <- struct{}{}
		go func(e *proxyEntry) {
			defer wg.Done()
			defer func() { <-sem }()
			tr := &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: !p.checkTLS},
			}
			if e.kind == kindHTTP {
				tr.Proxy = http.ProxyURL(e.u)
			} else {
				tr.DialContext = e.dialer.DialContext
			}
			client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
			for attempt := 0; attempt < 2; attempt++ {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.checkURL, nil)
				if err != nil {
					break
				}
				req.Header.Set("User-Agent", defaultUA)
				resp, err := client.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
					_ = resp.Body.Close()
					if resp.StatusCode < 500 {
						p.ok(e)
						alive.Add(1)
						return
					}
				}
				time.Sleep(250 * time.Millisecond)
			}
			e.mu.Lock()
			e.deadUntil = time.Now().Add(proxyCooldown)
			e.fails = 0
			e.mu.Unlock()
		}(e)
	}
	wg.Wait()
	logf("[*] proxy pool check: %d/%d alive (check url: %s)", alive.Load(), len(entries), p.checkURL)
}

func (p *ProxyPool) startRefresh() {
	go func() {
		t := time.NewTicker(p.interval)
		defer t.Stop()
		for {
			select {
			case <-p.stopCh:
				return
			case <-t.C:
				list, err := p.fetchAPI()
				if err != nil {
					continue
				}
				added := p.merge(list)
				_ = added
			}
		}
	}()
}

func (p *ProxyPool) Close() {
	p.stopOnce.Do(func() { close(p.stopCh) })
}

func (p *ProxyPool) fetchAPI() ([]string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(p.api)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	return parseProxyPayload(body), nil
}

// parseProxyPayload understands the common shapes: a JSON array of proxy
// strings, objects carrying addr/proto (the local gateway's /get and /list
// format), or plain text with one proxy per line.
func parseProxyPayload(body []byte) []string {
	var out []string
	var v any
	if err := json.Unmarshal(body, &v); err == nil {
		collectProxyStrings(v, "", &out)
	}
	if len(out) == 0 {
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if looksLikeProxy(line) {
				out = append(out, line)
			}
		}
	}
	seen := make(map[string]bool, len(out))
	uniq := out[:0]
	for _, s := range out {
		if seen[s] {
			continue
		}
		seen[s] = true
		uniq = append(uniq, s)
	}
	return uniq
}

func collectProxyStrings(v any, key string, out *[]string) {
	switch t := v.(type) {
	case string:
		if looksLikeProxy(t) {
			*out = append(*out, t)
		}
	case []any:
		for _, x := range t {
			collectProxyStrings(x, key, out)
		}
	case map[string]any:
		switch key {
		case "gateway", "listen", "api", "endpoint":
			return
		}
		addr, _ := t["addr"].(string)
		proto, _ := t["proto"].(string)
		if addr != "" {
			if proto == "" {
				proto = "http"
			}
			*out = append(*out, proto+"://"+addr)
			return
		}
		for k, x := range t {
			switch k {
			case "count", "gateway", "uptime_s", "connections", "failovers":
				continue
			}
			collectProxyStrings(x, k, out)
		}
	}
}

func looksLikeProxy(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if proxyURLRe.MatchString(s) {
		return true
	}
	return hostPortRe.MatchString(s)
}
