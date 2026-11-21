package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

//go:embed rules.json
var defaultRulesJSON []byte

// Rule is one fingerprint signature. Criteria groups (headers/cookies/body/
// title/favicon) are ORed by default, or ANDed when "and" is true.
// Rules with "paths" are additionally checked against active probes.
type Rule struct {
	Name     string            `json:"name"`
	Category string            `json:"category,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Cookies  []string          `json:"cookies,omitempty"`
	Body     []string          `json:"body,omitempty"`
	Title    []string          `json:"title,omitempty"`
	Favicon  []int32           `json:"favicon,omitempty"`
	Paths    []string          `json:"paths,omitempty"`
	Keyword  []string          `json:"keyword,omitempty"`
	Status   []int             `json:"status,omitempty"`
	Version  string            `json:"version,omitempty"`
	And      bool              `json:"and,omitempty"`

	headers map[string]*regexp.Regexp
	cookies []*regexp.Regexp
	body    []*regexp.Regexp
	title   []*regexp.Regexp
	keyword []*regexp.Regexp
	version *regexp.Regexp
}

func loadRules(path string) ([]Rule, error) {
	var rules []Rule
	if err := json.Unmarshal(defaultRulesJSON, &rules); err != nil {
		return nil, fmt.Errorf("embedded rules.json: %v", err)
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var extra []Rule
		if err := json.Unmarshal(data, &extra); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		rules = append(rules, extra...)
	}
	for i := range rules {
		rules[i].compile()
	}
	return rules, nil
}

func (r *Rule) compile() {
	r.headers = make(map[string]*regexp.Regexp)
	for k, v := range r.Headers {
		if re, err := regexp.Compile(v); err == nil {
			r.headers[k] = re
		}
	}
	r.cookies = compileAll(r.Cookies)
	r.body = compileAll(r.Body)
	r.title = compileAll(r.Title)
	r.keyword = compileAll(r.Keyword)
	if r.Version != "" {
		r.version, _ = regexp.Compile(r.Version)
	}
}

func compileAll(patterns []string) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			out = append(out, re)
		}
	}
	return out
}
