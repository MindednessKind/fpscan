package main

import (
	"net/http"
	"testing"
)

const testWappJSON = `{
  "technologies": {
    "Nginx": {"cats": [22], "headers": {"Server": "nginx(?:/([\\d.]+))?\\;version:\\1"}},
    "PHP": {"cats": [27], "headers": {"X-Powered-By": "php/?([\\d.]+)?\\;version:\\1"}},
    "WordPress": {"cats": [1], "html": ["wp-content"], "implies": ["PHP"]},
    "jQuery": {"cats": [59], "scripts": ["jquery[.-]([\\d.]+)(?:\\.min)?\\.js\\;version:\\1"]},
    "Google Analytics": {"cats": [10], "html": ["googletagmanager\\.com/gtag/js"]}
  }
}`

func TestWappalyzerHeadersVersionAndImplies(t *testing.T) {
	w, err := loadWappalyzer([]byte(testWappJSON))
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Server", "nginx/1.24.0")
	h.Set("X-Powered-By", "PHP/8.2.10")
	p := &Page{
		Status: 200,
		Header: h,
		Body: `<html><script src="/js/jquery-3.6.0.min.js"></script>wp-content` +
			`<script src="https://www.googletagmanager.com/gtag/js?id=G-X"></script></html>`,
		URL: "http://example/",
	}
	hits := map[string]string{}
	for _, hit := range w.Match(p) {
		hits[hit.Name] = hit.Version
	}
	for name, want := range map[string]string{
		"Nginx":            "1.24.0",
		"PHP":              "8.2.10",
		"WordPress":        "",
		"jQuery":           "3.6.0",
		"Google Analytics": "",
	} {
		got, ok := hits[name]
		if !ok {
			t.Fatalf("%s not detected; hits=%v", name, hits)
		}
		if got != want {
			t.Fatalf("%s version=%q want %q", name, got, want)
		}
	}
}

func TestWappalyzerMetaAndCookie(t *testing.T) {
	w, err := loadWappalyzer([]byte(`{"technologies":{
		"MetaTech":{"meta":{"generator":"MetaTech ([\\d.]+)\\;version:\\1"}},
		"CookieTech":{"cookies":{"cookietech":"([\\d.]+)\\;version:\\1"}}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	p := &Page{
		Status:  200,
		Header:  http.Header{},
		Body:    `<meta name="generator" content="MetaTech 2.5">`,
		Cookies: "cookietech=9.1; Path=/",
	}
	got := map[string]string{}
	for _, h := range w.Match(p) {
		got[h.Name] = h.Version
	}
	if got["MetaTech"] != "2.5" || got["CookieTech"] != "9.1" {
		t.Fatalf("got %v", got)
	}
}

func TestMatchAnyPageIgnoresSuccessPages(t *testing.T) {
	r := &Rule{Body: []string{"Apache Tomcat"}}
	r.compile()
	cache := map[string]*Page{
		"/ok":  {Status: 200, Body: "Apache Tomcat"},
		"/err": {Status: 404, Body: "Apache Tomcat/9.0.83"},
	}
	if !r.matchAnyPage(cache) {
		t.Fatal("should match the 404 page")
	}
	if r.matchAnyPage(map[string]*Page{"/ok": {Status: 200, Body: "Apache Tomcat"}}) {
		t.Fatal("should not match a 200 page")
	}
}

func TestEmbeddedRulesLoad(t *testing.T) {
	rules, err := loadRules("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 140 {
		t.Fatalf("only %d rules loaded", len(rules))
	}
	seen := map[string]bool{}
	for _, r := range rules {
		seen[r.Name] = true
	}
	for _, want := range []string{"Jeecg-Boot", "JimuReport (积木报表)", "RuoYi (若依)", "Apache Tomcat"} {
		if !seen[want] {
			t.Fatalf("rule %q missing", want)
		}
	}
}
