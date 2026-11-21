package main

import (
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
)

var (
	titleRe  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	metaCTRe = regexp.MustCompile(`(?i)charset=["']?([a-zA-Z0-9_-]+)`)
	iconRe   = regexp.MustCompile(`(?is)<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*>`)
	hrefRe   = regexp.MustCompile(`(?i)href=["']([^"']+)["']`)
)

// exposureChecks are GET-only, non-destructive probes for well-known exposed
// management interfaces.
type exposureCheck struct {
	path   string
	marker string
	label  string
}

var exposureChecks = []exposureCheck{
	{"/actuator/env", "propertySources", "actuator-env"},
	{"/actuator", "\"_links\"", "actuator"},
	{"/v2/api-docs", "\"swagger\"", "swagger-api"},
	{"/swagger-ui.html", "Swagger UI", "swagger-ui"},
	{"/druid/index.html", "Druid", "druid-monitor"},
	{"/nacos/", "Nacos", "nacos"},
	{"/solr/", "Solr", "solr"},
	{"/wp-json/wp/v2/users", "\"id\"", "wp-users"},
	{"/.git/HEAD", "ref:", "git-leak"},
	{"/server-status", "Apache Server Status", "apache-status"},
	{"/manager/html", "Tomcat", "tomcat-manager"},
	{"/jmx-console/", "JBoss", "jboss-jmx"},
	{"/_cat/indices", "health", "elasticsearch"},
	{"/api/v2.0/systeminfo", "harbor", "harbor-api"},
	{"/minio/health/live", "", "minio"},
}

func (s *Scanner) httpGet(rawURL string) (*Page, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		p, err := s.httpGetOnce(rawURL)
		if err == nil {
			return p, nil
		}
		lastErr = err
		time.Sleep(120 * time.Millisecond)
	}
	return nil, lastErr
}

func (s *Scanner) httpGetOnce(rawURL string) (*Page, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.opt.UA)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(s.opt.MaxBody)))
	if err != nil && len(raw) == 0 {
		return nil, err
	}
	p := &Page{
		Status:  resp.StatusCode,
		Header:  resp.Header,
		Body:    decodeHTML(raw, resp.Header.Get("Content-Type")),
		URL:     resp.Request.URL.String(),
		Cookies: strings.Join(resp.Header.Values("Set-Cookie"), "; "),
	}
	p.Title = extractTitle(p.Body)
	if resp.TLS != nil {
		p.TLS = certName(resp.TLS)
	}
	return p, nil
}

func (s *Scanner) httpGetBytes(rawURL string) ([]byte, string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		b, ct, err := s.httpGetBytesOnce(rawURL)
		if err == nil {
			return b, ct, nil
		}
		lastErr = err
		time.Sleep(120 * time.Millisecond)
	}
	return nil, "", lastErr
}

func (s *Scanner) httpGetBytesOnce(rawURL string) ([]byte, string, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", s.opt.UA)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, "", fmt.Errorf("status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return raw, resp.Header.Get("Content-Type"), err
}

func decodeHTML(raw []byte, ct string) string {
	cs := ""
	if _, params, err := mime.ParseMediaType(ct); err == nil {
		cs = params["charset"]
	}
	if cs == "" {
		head := raw
		if len(head) > 4096 {
			head = head[:4096]
		}
		if m := metaCTRe.FindSubmatch(head); len(m) > 1 {
			cs = string(m[1])
		}
	}
	switch strings.ToLower(cs) {
	case "gbk", "gb2312", "gb18030", "x-gbk":
		if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw); err == nil {
			return string(out)
		}
	}
	return string(raw)
}

func extractTitle(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return strings.Join(strings.Fields(html.UnescapeString(m[1])), " ")
}

func certName(st *tls.ConnectionState) string {
	if len(st.PeerCertificates) == 0 {
		return ""
	}
	c := st.PeerCertificates[0]
	name := c.Subject.CommonName
	if name == "" && len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	if name == "" {
		return ""
	}
	if len(c.DNSNames) > 1 {
		return fmt.Sprintf("%s (+%d SAN)", name, len(c.DNSNames)-1)
	}
	return name
}

func (s *Scanner) probeWeb(host string, port int, schemeHint string) *Result {
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	var schemes []string
	switch {
	case schemeHint != "":
		schemes = []string{schemeHint}
	case httpsPort(port):
		schemes = []string{"https", "http"}
	default:
		schemes = []string{"http", "https"}
	}
	for _, sch := range schemes {
		p, err := s.httpGet(sch + "://" + hostPort + "/")
		if err != nil {
			continue
		}
		return s.buildResult(host, port, sch, p)
	}
	return nil
}

func (s *Scanner) probeWebURL(raw string) *Result {
	full := normalizeURL(raw)
	pu, err := url.Parse(full)
	if err != nil || pu.Hostname() == "" {
		s.out.Info("[!] invalid url %q", raw)
		return nil
	}
	p, err := s.httpGet(full)
	if err != nil {
		s.out.Info("[!] %s: %v", full, err)
		return nil
	}
	port := 0
	if ps := pu.Port(); ps != "" {
		port, _ = strconv.Atoi(ps)
	} else if pu.Scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return s.buildResult(pu.Hostname(), port, pu.Scheme, p)
}

func (s *Scanner) buildResult(host string, port int, scheme string, p *Page) *Result {
	base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))

	if !p.HasFavicon {
		if f, ok := s.fetchFavicon(base, p); ok {
			p.Favicon, p.HasFavicon = f, true
		}
	}

	matched := make([]bool, len(s.rules))
	for i := range s.rules {
		matched[i] = s.rules[i].passiveMatch(p)
	}

	var cache map[string]*Page
	if s.opt.Active {
		if paths := s.activePathsFor(matched); len(paths) > 0 {
			cache = s.activeProbePaths(base, paths)
		}
	}

	r := &Result{
		Host:     host,
		Port:     port,
		Protocol: scheme,
		Status:   p.Status,
		URL:      p.URL,
		Title:    p.Title,
		TLS:      p.TLS,
	}
	r.Server = p.Header.Get("Server")
	r.PoweredBy = p.Header.Get("X-Powered-By")

	tech := make(map[string]bool)
	var versions []string
	for i := range s.rules {
		rule := &s.rules[i]
		ok := matched[i]
		if !ok && cache != nil {
			if len(rule.Paths) > 0 && rule.activeMatch(cache) {
				ok = true
			}
			// server-signature rules (Tomcat/Catalina 404 pages, Whitelabel
			// error pages, ...) can match on any page we already fetched
			if !ok && rule.matchAnyPage(cache) {
				ok = true
			}
		}
		if !ok || tech[rule.Name] {
			continue
		}
		tech[rule.Name] = true
		r.Tech = append(r.Tech, rule.Name)
		if rule.Category == "cms" && r.CMS == "" {
			r.CMS = rule.Name
		}
		if v := ruleVersion(rule, p, cache); v != "" {
			versions = append(versions, rule.Name+" "+v)
		}
	}
	if s.opt.Wappalyze && s.wapp != nil {
		for _, h := range s.wapp.Match(p) {
			if tech[h.Name] {
				continue
			}
			tech[h.Name] = true
			r.Tech = append(r.Tech, h.Name)
			if r.CMS == "" && hasInt(h.Cats, 1) {
				r.CMS = h.Name
			}
			if h.Version != "" {
				versions = append(versions, h.Name+" "+h.Version)
			}
		}
	}
	r.Versions = versions
	if p.HasFavicon {
		f := p.Favicon
		r.Favicon = &f
	}

	if s.opt.WAF {
		pages := []*Page{p}
		for _, pp := range cache {
			pages = append(pages, pp)
		}
		r.WAF = detectWAF(pages)
	}
	if cache != nil {
		r.Exposure = append(r.Exposure, checkExposures(cache)...)
	}
	r.Exposure = append(r.Exposure, portExposures(port, p.Body)...)
	r.Exposure = dedupeStrings(r.Exposure)
	return r
}

func ruleVersion(rule *Rule, root *Page, cache map[string]*Page) string {
	if v := rule.extractVersion(root); v != "" {
		return v
	}
	for _, path := range rule.Paths {
		if p := cache[path]; p != nil {
			if v := rule.extractVersion(p); v != "" {
				return v
			}
		}
	}
	for _, p := range cache {
		if v := rule.extractVersion(p); v != "" {
			return v
		}
	}
	return ""
}

func (s *Scanner) fetchFavicon(base string, p *Page) (int32, bool) {
	target := base + "/favicon.ico"
	if m := iconRe.FindString(p.Body); m != "" {
		if hm := hrefRe.FindStringSubmatch(m); len(hm) > 1 {
			if bu, err := url.Parse(base + "/"); err == nil {
				if ru, err := url.Parse(hm[1]); err == nil {
					u := bu.ResolveReference(ru)
					if u.Scheme == "http" || u.Scheme == "https" {
						target = u.String()
					}
				}
			}
		}
	}
	raw, ct, err := s.httpGetBytes(target)
	if err != nil || len(raw) == 0 || len(raw) > 512*1024 {
		return 0, false
	}
	low := strings.ToLower(ct)
	if low != "" && !strings.Contains(low, "image") &&
		!strings.Contains(low, "icon") && !strings.Contains(low, "octet-stream") {
		return 0, false
	}
	return fofaHash(raw), true
}

func (s *Scanner) activePathsFor(matched []bool) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, e := range exposureChecks {
		add(e.path)
	}
	for i := range s.rules {
		if matched != nil && i < len(matched) && matched[i] {
			continue
		}
		for _, p := range s.rules[i].Paths {
			add(p)
		}
	}
	if s.opt.ActivePaths > 0 && len(out) > s.opt.ActivePaths {
		out = out[:s.opt.ActivePaths]
	}
	return out
}

func (s *Scanner) activeProbePaths(base string, paths []string) map[string]*Page {
	cache := make(map[string]*Page)
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, path := range paths {
		wg.Add(1)
		sem <- struct{}{}
		go func(path string) {
			defer wg.Done()
			defer func() { <-sem }()
			p, err := s.httpGet(base + path)
			if err != nil {
				return
			}
			mu.Lock()
			cache[path] = p
			mu.Unlock()
		}(path)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(s.timeout * 2):
	}
	mu.Lock()
	out := make(map[string]*Page, len(cache))
	for k, v := range cache {
		out[k] = v
	}
	mu.Unlock()
	return out
}

func checkExposures(cache map[string]*Page) []string {
	var out []string
	for _, e := range exposureChecks {
		p := cache[e.path]
		if p == nil || p.Status < 200 || p.Status >= 400 {
			continue
		}
		if e.marker == "" || strings.Contains(p.Body, e.marker) {
			out = append(out, "exposure:"+e.label)
		}
	}
	return out
}

func portExposures(port int, body string) []string {
	var out []string
	switch port {
	case 2375:
		if strings.Contains(body, "ApiVersion") {
			out = append(out, "unauth:docker-api")
		}
	case 2379:
		if strings.Contains(body, "etcdserver") {
			out = append(out, "unauth:etcd")
		}
	case 9200:
		if strings.Contains(body, "cluster_name") {
			out = append(out, "unauth:elasticsearch")
		}
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// matchAnyPage evaluates a rule's passive criteria against every page that
// active probing already fetched. This is how Tomcat/Catalina, Spring
// Whitelabel and similar signatures get caught from default error pages.
func (r *Rule) matchAnyPage(cache map[string]*Page) bool {
	if len(r.headers) == 0 && len(r.cookies) == 0 && len(r.body) == 0 && len(r.title) == 0 && len(r.Favicon) == 0 {
		return false
	}
	for _, p := range cache {
		// only error pages: a successful page belonging to another product
		// can legitimately mention a technology without being it
		if p.Status < 400 {
			continue
		}
		if r.passiveMatch(p) {
			return true
		}
	}
	return false
}
