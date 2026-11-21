package main

import (
	"net/http"
	"regexp"
	"strings"
)

// Page is the response snapshot a rule is evaluated against.
type Page struct {
	Status     int
	Header     http.Header
	Body       string
	Title      string
	Cookies    string
	Favicon    int32
	HasFavicon bool
	URL        string
	TLS        string
}

func (r *Rule) passiveMatch(p *Page) bool {
	groups, hit := 0, 0

	if len(r.headers) > 0 {
		groups++
		if matchHeaders(r.headers, p.Header) {
			hit++
		}
	}
	if len(r.cookies) > 0 {
		groups++
		if anyRe(r.cookies, p.Cookies) {
			hit++
		}
	}
	if len(r.body) > 0 {
		groups++
		if anyRe(r.body, p.Body) {
			hit++
		}
	}
	if len(r.title) > 0 {
		groups++
		if anyRe(r.title, p.Title) {
			hit++
		}
	}
	if len(r.Favicon) > 0 {
		groups++
		if p.HasFavicon {
			for _, f := range r.Favicon {
				if f == p.Favicon {
					hit++
					break
				}
			}
		}
	}

	if groups == 0 {
		return false
	}
	if r.And {
		return hit == groups
	}
	return hit > 0
}

// matchHeaders requires every configured header pattern to match its header.
func matchHeaders(res map[string]*regexp.Regexp, h http.Header) bool {
	for name, re := range res {
		vals := h.Values(name)
		if len(vals) == 0 {
			return false
		}
		if !re.MatchString(strings.Join(vals, ", ")) {
			return false
		}
	}
	return true
}

func anyRe(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func (r *Rule) extractVersion(p *Page) string {
	if r.version == nil {
		return ""
	}
	var corpus strings.Builder
	corpus.WriteString(p.Body)
	corpus.WriteString("\n")
	corpus.WriteString(p.Title)
	for k, v := range p.Header {
		corpus.WriteString("\n")
		corpus.WriteString(k)
		corpus.WriteString(": ")
		corpus.WriteString(strings.Join(v, ", "))
	}
	if m := r.version.FindStringSubmatch(corpus.String()); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// activeMatch checks the cached probe responses for this rule's paths.
func (r *Rule) activeMatch(cache map[string]*Page) bool {
	if len(r.Paths) == 0 {
		return false
	}
	for _, path := range r.Paths {
		p := cache[path]
		if p == nil {
			continue
		}
		ok := false
		if len(r.Status) > 0 {
			ok = hasInt(r.Status, p.Status)
		} else {
			ok = p.Status >= 200 && p.Status < 400
		}
		if !ok {
			continue
		}
		if len(r.keyword) == 0 {
			return true
		}
		if anyRe(r.keyword, p.Body) || anyRe(r.keyword, p.Title) {
			return true
		}
	}
	return false
}

func hasInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
