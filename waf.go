package main

import (
	"strings"
)

type wafSig struct {
	name    string
	headers map[string][]string // header name -> lowercase substrings
	cookies []string
	body    []string
}

var wafSigs = []wafSig{
	{name: "Cloudflare", headers: map[string][]string{"cf-ray": {""}, "server": {"cloudflare"}}, body: []string{"cloudflare"}},
	{name: "Akamai", headers: map[string][]string{"server": {"akamaighost"}, "x-akamai-transformed": {""}}},
	{name: "AWS WAF", headers: map[string][]string{"x-amzn-requestid": {""}}, body: []string{"request blocked", "aws waf"}},
	{name: "F5 BIG-IP", headers: map[string][]string{"x-wa-info": {""}}, cookies: []string{"bigipserver", "ts01"}},
	{name: "Imperva / Incapsula", cookies: []string{"visid_incap", "incap_ses"}, headers: map[string][]string{"x-iinfo": {""}}},
	{name: "Sucuri", headers: map[string][]string{"x-sucuri-id": {""}, "server": {"sucuri"}}},
	{name: "ModSecurity", headers: map[string][]string{"server": {"modsecurity"}}, body: []string{"modsecurity", "not acceptable"}},
	{name: "Wallarm", headers: map[string][]string{"x-wallarmid": {""}}},
	{name: "FortiWeb", cookies: []string{"fortiwafsid"}, body: []string{"fortiweb"}},
	{name: "Barracuda", cookies: []string{"barra_counter_session"}, body: []string{"barracuda"}},
	{name: "安全狗", cookies: []string{"safedog"}, body: []string{"safedog", "安全狗"}},
	{name: "云锁", cookies: []string{"yunsuo_session"}, body: []string{"yunsuo", "云锁"}},
	{name: "360 WAF", headers: map[string][]string{"x-powered-by-360wzb": {""}}, body: []string{"360wzws", "wangzhan.360"}},
	{name: "阿里云盾", body: []string{"errors.aliyun.com", "aliyun_waf", "aliyun.com/waf"}},
	{name: "腾讯云 WAF", body: []string{"waf.tencent", "tencent.com/waf"}},
	{name: "长亭雷池 SafeLine", body: []string{"safeline", "雷池"}},
	{name: "创宇盾", body: []string{"创宇盾", "knownsec"}},
	{name: "百度云加速", headers: map[string][]string{"server": {"yunjiasu"}, "yunjiasu-ngnix": {""}}},
	{name: "加速乐", cookies: []string{"__jsluid"}, body: []string{"jiasule"}},
	{name: "瑞数动态防护", cookies: []string{"fssbbil1ugzbn7n"}},
	{name: "网宿", headers: map[string][]string{"x-cache": {"chn"}}},
}

func detectWAF(pages []*Page) string {
	for i := range wafSigs {
		sig := &wafSigs[i]
		for _, p := range pages {
			if p == nil {
				continue
			}
			if sig.match(p) {
				return sig.name
			}
		}
	}
	return ""
}

func (s *wafSig) match(p *Page) bool {
	for name, subs := range s.headers {
		vals := p.Header.Values(name)
		if len(vals) == 0 {
			continue
		}
		joined := strings.ToLower(strings.Join(vals, ", "))
		for _, sub := range subs {
			if sub == "" || strings.Contains(joined, sub) {
				return true
			}
		}
	}
	cookies := strings.ToLower(p.Cookies)
	for _, c := range s.cookies {
		if strings.Contains(cookies, c) {
			return true
		}
	}
	body := strings.ToLower(p.Body)
	for _, b := range s.body {
		if strings.Contains(body, b) {
			return true
		}
	}
	return false
}
