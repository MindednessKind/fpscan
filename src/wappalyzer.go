package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

//go:embed wappalyzer.json
var wappalyzerJSON []byte

// wappPattern is one Wappalyzer signature: a regex plus an optional version
// template (the "\;version:\1" suffix in the dataset).
type wappPattern struct {
	re      *regexp.Regexp
	version string
}

type wappTech struct {
	name     string
	cats     []int
	headers  map[string][]wappPattern
	cookies  map[string][]wappPattern
	meta     map[string][]wappPattern
	html     []wappPattern
	scripts  []wappPattern
	css      []wappPattern
	urls     []wappPattern
	implies  []string
	excludes []string
}

type wappalyzer struct {
	techs map[string]*wappTech
	names []string
}

type wappHit struct {
	Name    string
	Version string
	Cats    []int
}

var (
	scriptSrcRe = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	cssHrefRe   = regexp.MustCompile(`(?is)<link[^>]+href=["']([^"']+)["']`)
	metaTagRe   = regexp.MustCompile(`(?is)<meta\s+[^>]*>`)
	metaAttrRe  = regexp.MustCompile(`(?i)(name|property|content)\s*=\s*["']([^"']*)["']`)
)

func loadWappalyzer(data []byte) (*wappalyzer, error) {
	var raw struct {
		Technologies map[string]struct {
			Cats     []int                      `json:"cats"`
			HTML     json.RawMessage            `json:"html"`
			Scripts  json.RawMessage            `json:"scripts"`
			CSS      json.RawMessage            `json:"css"`
			URL      json.RawMessage            `json:"url"`
			Headers  map[string]json.RawMessage `json:"headers"`
			Cookies  map[string]json.RawMessage `json:"cookies"`
			Meta     map[string]json.RawMessage `json:"meta"`
			Implies  json.RawMessage            `json:"implies"`
			Excludes json.RawMessage            `json:"excludes"`
		} `json:"technologies"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	w := &wappalyzer{techs: make(map[string]*wappTech, len(raw.Technologies))}
	for name, t := range raw.Technologies {
		wt := &wappTech{
			name:     name,
			cats:     t.Cats,
			html:     compileWappPatterns(t.HTML),
			scripts:  compileWappPatterns(t.Scripts),
			css:      compileWappPatterns(t.CSS),
			urls:     compileWappPatterns(t.URL),
			headers:  compileWappMap(t.Headers),
			cookies:  compileWappMap(t.Cookies),
			meta:     compileWappMap(t.Meta),
			implies:  parseWappStrings(t.Implies),
			excludes: parseWappStrings(t.Excludes),
		}
		w.techs[name] = wt
		w.names = append(w.names, name)
	}
	sort.Strings(w.names)
	return w, nil
}

func parseWappStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var arr []string
	if json.Unmarshal(raw, &arr) == nil {
		return arr
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	return nil
}

func compileWappPatterns(raw json.RawMessage) []wappPattern {
	ss := parseWappStrings(raw)
	out := make([]wappPattern, 0, len(ss))
	for _, s := range ss {
		if p, ok := compileWappPattern(s); ok {
			out = append(out, p)
		}
	}
	return out
}

func compileWappMap(m map[string]json.RawMessage) map[string][]wappPattern {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]wappPattern, len(m))
	for k, raw := range m {
		if ps := compileWappPatterns(raw); len(ps) > 0 {
			out[k] = ps
		}
	}
	return out
}

// compileWappPattern splits the optional "\;version:\1" suffix and compiles
// the regex case-insensitively. RE2 cannot compile lookarounds, which a small
// minority of dataset patterns use; those are skipped.
func compileWappPattern(s string) (wappPattern, bool) {
	ver := ""
	if i := strings.Index(s, `\;version:`); i >= 0 {
		ver = s[i+len(`\;version:`):]
		s = s[:i]
	}
	if s == "" {
		return wappPattern{}, false
	}
	re, err := regexp.Compile("(?i)" + s)
	if err != nil {
		return wappPattern{}, false
	}
	return wappPattern{re: re, version: ver}, true
}

func (p *wappPattern) matchVersion(s string) (bool, string) {
	m := p.re.FindStringSubmatch(s)
	if m == nil {
		return false, ""
	}
	if p.version == "" {
		return true, ""
	}
	v := p.version
	for i := 1; i < len(m) && i <= 9; i++ {
		v = strings.ReplaceAll(v, fmt.Sprintf(`\%d`, i), m[i])
	}
	return true, strings.TrimSpace(v)
}

type wappInput struct {
	url     string
	html    string
	header  http.Header
	cookies map[string]string
	meta    map[string]string
	scripts []string
	css     []string
}

func newWappInput(p *Page) *wappInput {
	in := &wappInput{
		url:     p.URL,
		html:    p.Body,
		header:  p.Header,
		cookies: parseCookieString(p.Cookies),
		meta:    parseMetaTags(p.Body),
	}
	for _, m := range scriptSrcRe.FindAllStringSubmatch(p.Body, -1) {
		in.scripts = append(in.scripts, m[1])
	}
	for _, m := range cssHrefRe.FindAllStringSubmatch(p.Body, -1) {
		in.css = append(in.css, m[1])
	}
	return in
}

func parseCookieString(s string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		i := strings.Index(part, "=")
		if i <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(part[:i]))
		val := strings.TrimSpace(part[i+1:])
		if _, exists := out[name]; !exists {
			out[name] = val
		}
	}
	return out
}

func parseMetaTags(html string) map[string]string {
	out := make(map[string]string)
	for _, tag := range metaTagRe.FindAllString(html, -1) {
		var name, content string
		for _, m := range metaAttrRe.FindAllStringSubmatch(tag, -1) {
			switch strings.ToLower(m[1]) {
			case "name", "property":
				if name == "" {
					name = m[2]
				}
			case "content":
				content = m[2]
			}
		}
		if name != "" {
			out[strings.ToLower(name)] = content
		}
	}
	return out
}

func (t *wappTech) match(in *wappInput) (string, bool) {
	for name, pats := range t.headers {
		vals := in.header.Values(name)
		if len(vals) == 0 {
			continue
		}
		joined := strings.Join(vals, ", ")
		for i := range pats {
			if ok, v := pats[i].matchVersion(joined); ok {
				return v, true
			}
		}
	}
	for cname, pats := range t.cookies {
		val, ok := in.cookies[strings.ToLower(cname)]
		if !ok {
			continue
		}
		for i := range pats {
			if ok, v := pats[i].matchVersion(val); ok {
				return v, true
			}
		}
	}
	for mname, pats := range t.meta {
		val, ok := in.meta[strings.ToLower(mname)]
		if !ok {
			continue
		}
		for i := range pats {
			if ok, v := pats[i].matchVersion(val); ok {
				return v, true
			}
		}
	}
	for i := range t.html {
		if ok, v := t.html[i].matchVersion(in.html); ok {
			return v, true
		}
	}
	if len(in.scripts) > 0 {
		joined := strings.Join(in.scripts, "\n")
		for i := range t.scripts {
			if ok, v := t.scripts[i].matchVersion(joined); ok {
				return v, true
			}
		}
	}
	if len(in.css) > 0 {
		joined := strings.Join(in.css, "\n")
		for i := range t.css {
			if ok, v := t.css[i].matchVersion(joined); ok {
				return v, true
			}
		}
	}
	for i := range t.urls {
		if ok, v := t.urls[i].matchVersion(in.url); ok {
			return v, true
		}
	}
	return "", false
}

// Match detects technologies on one page, then resolves implies/excludes.
func (w *wappalyzer) Match(p *Page) []wappHit {
	if w == nil || p == nil {
		return nil
	}
	in := newWappInput(p)
	hits := make(map[string]string)
	for _, name := range w.names {
		if v, ok := w.techs[name].match(in); ok {
			hits[name] = v
		}
	}
	// transitive implies
	for changed := true; changed; {
		changed = false
		for name := range hits {
			t := w.techs[name]
			if t == nil {
				continue
			}
			for _, imp := range t.implies {
				if _, ok := hits[imp]; !ok {
					hits[imp] = ""
					changed = true
				}
			}
		}
	}
	// excludes
	for name := range hits {
		t := w.techs[name]
		if t == nil {
			continue
		}
		for _, ex := range t.excludes {
			delete(hits, ex)
		}
	}
	out := make([]wappHit, 0, len(hits))
	for name, ver := range hits {
		h := wappHit{Name: name, Version: ver}
		if t := w.techs[name]; t != nil {
			h.Cats = t.cats
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Scanner) WappalyzerCount() int {
	if s.wapp == nil {
		return 0
	}
	return len(s.wapp.techs)
}
