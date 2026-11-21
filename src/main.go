package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

const version = "1.2.0"

const defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

type Options struct {
	Hosts         string
	HostFile      string
	URL           string
	URLFile       string
	PortSpec      string
	Proxy         string
	ProxySpec     string
	ProxyFile     string
	ProxyAPI      string
	ProxyCheckURL string
	ProxyInterval int
	ProxyCheck    bool
	ProxyCheckTLS bool
	ProxyTCP      bool
	ProxyRandom   bool
	ProxySticky   bool
	Pool          *ProxyPool
	UA            string
	Out           string
	RulesFile     string

	Threads     int
	WebThreads  int
	Timeout     int
	ActivePaths int
	MaxBody     int

	Active      bool
	Wappalyze   bool
	WAF         bool
	Silent      bool
	NoColor     bool
	JSON        bool
	DumpRules   bool
	WebOnly     bool
	AllWeb      bool
	ShowVersion bool

	Ports []int
}

func main() {
	var opt Options
	flag.StringVar(&opt.Hosts, "h", "", "targets: IP / CIDR / range / domain (comma separated)")
	flag.StringVar(&opt.HostFile, "hf", "", "file with targets, one per line")
	flag.StringVar(&opt.URL, "u", "", "scan URL(s) directly (comma separated)")
	flag.StringVar(&opt.URLFile, "uf", "", "file with URLs, one per line")
	flag.StringVar(&opt.PortSpec, "p", "", "ports: 80,443,8000-8100 or preset top100/web/db")
	flag.IntVar(&opt.Threads, "t", 200, "port scan concurrency")
	flag.IntVar(&opt.WebThreads, "wt", 30, "web/http worker concurrency")
	flag.IntVar(&opt.Timeout, "time", 3, "dial/request timeout in seconds")
	flag.BoolVar(&opt.Active, "af", true, "active fingerprint probes (use -af=false to disable)")
	flag.IntVar(&opt.ActivePaths, "ap", 120, "max active probe paths per target")
	flag.BoolVar(&opt.WAF, "waf", true, "detect WAF")
	flag.BoolVar(&opt.Wappalyze, "wapp", true, "Wappalyzer technology detection (1888 signatures)")
	flag.StringVar(&opt.Proxy, "proxy", "", "single proxy: http://host:port or socks5://[user:pass@]host:port")
	flag.StringVar(&opt.ProxySpec, "pp", "", "proxy pool: comma-separated proxies or @file")
	flag.StringVar(&opt.ProxyFile, "pp-file", "", "proxy pool file, one proxy per line")
	flag.StringVar(&opt.ProxyAPI, "pp-api", "", "proxy pool API url (auto-refreshed)")
	flag.IntVar(&opt.ProxyInterval, "pp-interval", 300, "proxy pool API refresh interval (seconds)")
	flag.BoolVar(&opt.ProxyCheck, "pp-check", false, "health-check pool members on startup")
	flag.StringVar(&opt.ProxyCheckURL, "pp-check-url", "https://example.com/", "URL used for pool health checks")
	flag.BoolVar(&opt.ProxyCheckTLS, "pp-check-tls", false, "require valid TLS in health checks (drops MITM proxies)")
	flag.BoolVar(&opt.ProxyTCP, "pp-tcp", false, "route TCP port scanning through SOCKS5 pool members")
	flag.BoolVar(&opt.ProxyRandom, "pp-random", false, "pick pool members randomly instead of round-robin")
	flag.BoolVar(&opt.ProxySticky, "pp-sticky", true, "use one stable proxy per target host")
	flag.StringVar(&opt.UA, "ua", defaultUA, "HTTP User-Agent")
	flag.BoolVar(&opt.JSON, "json", false, "JSONL output")
	flag.StringVar(&opt.Out, "o", "", "write results to file")
	flag.BoolVar(&opt.Silent, "silent", false, "suppress info lines")
	flag.BoolVar(&opt.NoColor, "nc", false, "disable ANSI color")
	flag.StringVar(&opt.RulesFile, "rules", "", "extra fingerprint rules JSON to merge")
	flag.BoolVar(&opt.DumpRules, "dump-rules", false, "print embedded rules.json and exit")
	flag.BoolVar(&opt.WebOnly, "webonly", false, "scan only web ports")
	flag.BoolVar(&opt.AllWeb, "allweb", false, "probe every open port as HTTP(S)")
	flag.BoolVar(&opt.ShowVersion, "v", false, "print version and exit")
	flag.IntVar(&opt.MaxBody, "max-body", 2<<20, "max response body bytes to read")
	flag.Usage = usage
	flag.Parse()

	if opt.ShowVersion {
		fmt.Printf("fpscan %s\n", version)
		return
	}
	if opt.DumpRules {
		_, _ = os.Stdout.Write(defaultRulesJSON)
		return
	}

	if opt.Threads < 1 {
		opt.Threads = 1
	}
	if opt.WebThreads < 1 {
		opt.WebThreads = 1
	}
	if opt.Timeout < 1 {
		opt.Timeout = 1
	}
	if opt.MaxBody < 4096 {
		opt.MaxBody = 4096
	}
	if os.Getenv("NO_COLOR") != "" {
		opt.NoColor = true
	}
	color := !opt.NoColor

	var hostItems []string
	hostItems = append(hostItems, splitList(opt.Hosts)...)
	if opt.HostFile != "" {
		lines, err := readFileLines(opt.HostFile)
		if err != nil {
			fatalf("read %s: %v", opt.HostFile, err)
		}
		hostItems = append(hostItems, lines...)
	}

	var urlItems []string
	urlItems = append(urlItems, splitList(opt.URL)...)
	if opt.URLFile != "" {
		lines, err := readFileLines(opt.URLFile)
		if err != nil {
			fatalf("read %s: %v", opt.URLFile, err)
		}
		urlItems = append(urlItems, lines...)
	}

	if len(hostItems) == 0 && len(urlItems) == 0 {
		usage()
		os.Exit(1)
	}

	portSpec := opt.PortSpec
	if opt.WebOnly {
		portSpec = "web"
	}
	ports, err := parsePorts(portSpec)
	if err != nil {
		fatalf("ports: %v", err)
	}
	opt.Ports = ports

	rules, err := loadRules(opt.RulesFile)
	if err != nil {
		fatalf("rules: %v", err)
	}

	out, err := NewOutput(opt.JSON, opt.Silent, color, opt.Out)
	if err != nil {
		fatalf("output: %v", err)
	}
	defer out.Close()

	if opt.ProxySpec != "" || opt.ProxyFile != "" || opt.ProxyAPI != "" {
		pool, perr := NewProxyPool(&opt)
		if perr != nil {
			fatalf("proxy pool: %v", perr)
		}
		opt.Pool = pool
		defer pool.Close()
		total, httpN, socksN := pool.Stats()
		out.Info("[*] proxy pool: %d entries (http=%d socks5=%d, sticky=%v)", total, httpN, socksN, opt.ProxySticky)
		if opt.ProxyCheck {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			pool.Check(ctx, out.Info)
			cancel()
		}
		if opt.ProxyTCP && socksN == 0 {
			out.Info("[!] -pp-tcp needs socks5 members; port scanning stays direct")
			opt.ProxyTCP = false
		}
	}

	scanner, err := NewScanner(&opt, rules, out)
	if err != nil {
		fatalf("init: %v", err)
	}

	start := time.Now()
	out.Info("[*] fpscan v%s | rules=%d | ports=%d | threads=%d/%d | active=%v",
		version, len(rules), len(opt.Ports), opt.Threads, opt.WebThreads, opt.Active)

	if len(urlItems) > 0 {
		out.Info("[*] probing %d URL(s)", len(urlItems))
		scanner.ScanURLs(urlItems)
	}
	if len(hostItems) > 0 {
		hosts, err := expandTargets(hostItems)
		if err != nil {
			fatalf("targets: %v", err)
		}
		out.Info("[*] scanning %d host(s) x %d port(s)", len(hosts), len(opt.Ports))
		scanner.Scan(hosts)
	}

	out.Info("[*] done in %s | open ports: %d | web: %d",
		time.Since(start).Round(time.Millisecond),
		scanner.stats.open.Load(), scanner.stats.web.Load())
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[!] "+format+"\n", args...)
	os.Exit(1)
}

func usage() {
	fmt.Fprintf(os.Stderr, `fpscan v%s - port scan + web fingerprint in one binary

Usage:
  fpscan -h 192.168.1.0/24 -p web
  fpscan -h 10.0.0.1-10.0.0.20 -p 80,443,8080 -o out.txt
  fpscan -u https://example.com
  fpscan -hf hosts.txt -uf urls.txt -json -o result.jsonl

Flags:
`, version)
	flag.PrintDefaults()
}
