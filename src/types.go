package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
)

type Result struct {
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Protocol  string   `json:"protocol,omitempty"`
	Service   string   `json:"service,omitempty"`
	Status    int      `json:"status,omitempty"`
	URL       string   `json:"url,omitempty"`
	Title     string   `json:"title,omitempty"`
	Server    string   `json:"server,omitempty"`
	PoweredBy string   `json:"powered_by,omitempty"`
	Tech      []string `json:"tech,omitempty"`
	Versions  []string `json:"versions,omitempty"`
	CMS       string   `json:"cms,omitempty"`
	Favicon   *int32   `json:"favicon,omitempty"`
	TLS       string   `json:"tls,omitempty"`
	WAF       string   `json:"waf,omitempty"`
	Exposure  []string `json:"exposure,omitempty"`
	Banner    string   `json:"banner,omitempty"`
}

const (
	cReset  = "\x1b[0m"
	cGreen  = "\x1b[32m"
	cCyan   = "\x1b[36m"
	cYellow = "\x1b[33m"
	cRed    = "\x1b[31m"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

type Output struct {
	mu      sync.Mutex
	json    bool
	silent  bool
	color   bool
	file    *os.File
	stdEnc  *json.Encoder
	fileEnc *json.Encoder
}

func NewOutput(jsonOut, silent, color bool, path string) (*Output, error) {
	o := &Output{json: jsonOut, silent: silent, color: color}
	if jsonOut {
		o.stdEnc = json.NewEncoder(os.Stdout)
	}
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		o.file = f
		if jsonOut {
			o.fileEnc = json.NewEncoder(f)
		}
	}
	return o, nil
}

func (o *Output) Close() {
	if o.file != nil {
		_ = o.file.Close()
	}
}

func (o *Output) Emit(r *Result) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.json {
		if o.stdEnc != nil {
			_ = o.stdEnc.Encode(r)
		}
		if o.fileEnc != nil {
			_ = o.fileEnc.Encode(r)
		}
		return
	}
	line := formatResult(r, o.color)
	fmt.Fprintln(os.Stdout, line)
	if o.file != nil {
		fmt.Fprintln(o.file, stripANSI(line))
	}
}

func (o *Output) Info(format string, args ...any) {
	if o.silent {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.json {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
		return
	}
	fmt.Fprintf(os.Stdout, format+"\n", args...)
}

func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func mark(s, color string, enabled bool) string {
	if !enabled {
		return s
	}
	return color + s + cReset
}

func formatResult(r *Result, color bool) string {
	var b strings.Builder
	b.WriteString(mark("[+] ", cGreen, color))
	addr := r.Host
	if r.Port > 0 {
		addr = net.JoinHostPort(r.Host, fmt.Sprintf("%d", r.Port))
	}
	b.WriteString(mark(addr, cCyan, color))
	if r.Protocol != "" {
		b.WriteString(" [" + r.Protocol + "]")
	}
	if r.Service != "" && r.Protocol == "" {
		b.WriteString(" [" + r.Service + "]")
	}
	if r.Status > 0 {
		b.WriteString(fmt.Sprintf(" [%d]", r.Status))
	}
	if r.Title != "" {
		b.WriteString(" [" + truncate(r.Title, 60) + "]")
	}
	for _, t := range r.Tech {
		b.WriteString(" [" + mark(t, cYellow, color) + "]")
	}
	if len(r.Versions) > 0 {
		b.WriteString(" [" + strings.Join(r.Versions, "; ") + "]")
	}
	if r.Favicon != nil {
		b.WriteString(fmt.Sprintf(" [favicon:%d]", *r.Favicon))
	}
	if r.Banner != "" {
		b.WriteString(" [" + truncate(r.Banner, 80) + "]")
	}
	if r.TLS != "" {
		b.WriteString(" [tls:" + truncate(r.TLS, 50) + "]")
	}
	if r.WAF != "" {
		b.WriteString(" [" + mark("WAF:"+r.WAF, cRed, color) + "]")
	}
	for _, e := range r.Exposure {
		b.WriteString(" [" + mark(e, cRed, color) + "]")
	}
	return b.String()
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	return string(rs[:n]) + "..."
}
