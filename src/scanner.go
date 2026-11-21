package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type portJob struct {
	host string
	port int
}

type Scanner struct {
	opt     *Options
	client  *http.Client
	rules   []Rule
	wapp    *wappalyzer
	out     *Output
	timeout time.Duration
	webJobs chan portJob
	stats   struct {
		open  atomic.Int64
		web   atomic.Int64
		hosts atomic.Int64
	}
}

func NewScanner(opt *Options, rules []Rule, out *Output) (*Scanner, error) {
	client, err := buildClient(opt)
	if err != nil {
		return nil, err
	}
	s := &Scanner{
		opt:     opt,
		client:  client,
		rules:   rules,
		out:     out,
		timeout: time.Duration(opt.Timeout) * time.Second,
		webJobs: make(chan portJob, 8192),
	}
	if opt.Wappalyze {
		w, err := loadWappalyzer(wappalyzerJSON)
		if err != nil {
			return nil, fmt.Errorf("wappalyzer data: %v", err)
		}
		s.wapp = w
	}
	return s, nil
}

func buildClient(opt *Options) (*http.Client, error) {
	var rt http.RoundTripper
	if opt.Pool != nil {
		rt = opt.Pool
	} else {
		tr := &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        512,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     30 * time.Second,
		}
		if opt.Proxy != "" {
			u, err := url.Parse(opt.Proxy)
			if err != nil {
				return nil, fmt.Errorf("bad proxy %q: %v", opt.Proxy, err)
			}
			switch strings.ToLower(u.Scheme) {
			case "http", "https":
				tr.Proxy = http.ProxyURL(u)
			case "socks5", "socks5h":
				d, err := newSocks5Dialer(u, time.Duration(opt.Timeout)*time.Second)
				if err != nil {
					return nil, err
				}
				tr.DialContext = d.DialContext
			default:
				return nil, fmt.Errorf("unsupported proxy scheme %q (use http:// or socks5://)", u.Scheme)
			}
		}
		rt = tr
	}
	return &http.Client{
		Transport: rt,
		Timeout:   time.Duration(opt.Timeout) * 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
}

// Scan runs TCP connect scanning over host x port, then hands web ports to a
// second worker pool so slow HTTP probes never block the port scanner.
func (s *Scanner) Scan(hosts []string) {
	jobs := make(chan portJob, 8192)
	var scanWG, webWG sync.WaitGroup

	for i := 0; i < s.opt.Threads; i++ {
		scanWG.Add(1)
		go func() {
			defer scanWG.Done()
			for j := range jobs {
				s.scanPort(j)
			}
		}()
	}

	for i := 0; i < s.opt.WebThreads; i++ {
		webWG.Add(1)
		go func() {
			defer webWG.Done()
			for j := range s.webJobs {
				s.stats.web.Add(1)
				if r := s.probeWeb(j.host, j.port, ""); r != nil {
					s.out.Emit(r)
				}
			}
		}()
	}

	for _, h := range hosts {
		s.stats.hosts.Add(1)
		for _, p := range s.opt.Ports {
			jobs <- portJob{h, p}
		}
	}
	close(jobs)
	scanWG.Wait()
	close(s.webJobs)
	webWG.Wait()
}

func (s *Scanner) ScanURLs(urls []string) {
	var wg sync.WaitGroup
	for _, u := range urls {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			s.stats.web.Add(1)
			if r := s.probeWebURL(u); r != nil {
				s.out.Emit(r)
			}
		}(u)
	}
	wg.Wait()
}

func (s *Scanner) dialTCP(address string) (net.Conn, error) {
	if s.opt.ProxyTCP && s.opt.Pool != nil {
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout*3)
		defer cancel()
		return s.opt.Pool.DialContext(ctx, "tcp", address)
	}
	return net.DialTimeout("tcp", address, s.timeout)
}

func (s *Scanner) scanPort(j portJob) {
	addr := net.JoinHostPort(j.host, strconv.Itoa(j.port))
	conn, err := s.dialTCP(addr)
	if err != nil {
		return
	}
	_ = conn.Close()
	s.stats.open.Add(1)

	if isWebPort(j.port) || s.opt.AllWeb {
		s.webJobs <- j
		return
	}
	svc, banner, exposures := s.probeService(j.host, j.port)
	if strings.HasPrefix(banner, "HTTP/") || strings.Contains(banner, "HTTP/1.") {
		s.webJobs <- j
		return
	}
	s.out.Emit(&Result{
		Host:     j.host,
		Port:     j.port,
		Service:  svc,
		Banner:   banner,
		Exposure: exposures,
	})
}
