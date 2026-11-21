# fpscan

把 **fscan 式的端口/服务扫描** 和 **Web 指纹识别**（httpx / whatweb / EHole 那套）合并成一个 Go 单文件二进制。无运行时依赖，交叉编译后可直接丢到 Linux / Windows / macOS 服务器上执行。

```
端口扫描 → 服务 banner / 未授权识别 → HTTP(S) 探测 → 被动指纹 → 主动路径指纹 → WAF / 暴露面 → 控制台 / JSONL
```

## 能力

- **TCP 端口扫描**：IP / CIDR / 网段简写（`10.0.0.1-20`）/ 域名，端口支持 `80,443,8000-8100` 和预设 `top100` / `web` / `db`
- **服务识别**：SSH / FTP / SMTP / MySQL / Redis / Memcached / VNC banner
- **未授权暴露**：Redis `INFO`、Memcached `stats`、Docker API 2375、etcd 2379、Elasticsearch 9200
- **Web 指纹**：142 条自研规则 + **1888 条 Wappalyzer 规则**，覆盖服务器、框架、CMS、国产 OA/ERP、面板、中间件、大数据组件、安防设备
- **国产框架专项**：Jeecg-Boot、JimuReport（积木报表）、若依 RuoYi、JeeSite、Erupt、BladeX、Spring Boot Admin、MeterSphere、KubeSphere、DataEase 等
- **主被动结合**：响应头 / Cookie / meta / body / title / favicon / scripts 被动匹配 + 按未命中规则**动态生成**主动探测路径（`/jeecg-boot/doc.html`、`/jmreport/login`、`/wui/index.html`、`/seeyon/login.jsp` 等）
- **错误页签名**：Tomcat/Catalina、Spring Whitelabel 这类只在默认 4xx/5xx 页出现的特征，会从任意已探测页里回捞
- **favicon mmh3**：与 FOFA `icon_hash` 完全一致的算法（`mmh3.hash(base64.encodebytes(data))`，已用 python-mmh3 对拍）
- **版本提取**：`ThinkPHP 6.0.12`、`WordPress 6.4` 这类版本号随指纹一起输出
- **WAF 识别**：Cloudflare / Akamai / F5 / Imperva / 安全狗 / 云锁 / 阿里云盾 / 雷池 / 创宇盾 等 21 条
- **GBK/GB2312 解码**：中文站点 title 不乱码
- **代理**：`http://` 和 `socks5://`（含用户名密码认证），自带实现，无额外依赖
- **代理池**：多节点轮换 / 每目标粘性 / 故障自动切换 / 健康检查 / API 自动刷新，SOCKS5 池可承载端口扫描
- **并发模型**：端口扫描 worker 池与 HTTP worker 池分离，慢 HTTP 不阻塞端口探测

## 编译

需要 Go 1.21+。源码位于 `src/`，根目录 `Makefile` 是构建入口：

```bash
make                 # 当前平台 -> dist/fpscan(.exe)
make windows-amd64   # 单目标
make cross           # 六平台 -> dist/
make test            # go test ./...
```

Windows 上用 `mingw32-make` 替代 `make`。Go 不在 PATH 时显式传入：

```bash
mingw32-make GO=D:/Tools/go/bin/go.exe cross
```

`dist/` 内容：

| 文件 | 平台 | 大小 |
|---|---|---|
| `fpscan_windows_amd64.exe` | Windows x64 | ~7.2 MB |
| `fpscan_linux_amd64` | Linux x64 | ~6.9 MB |
| `fpscan_linux_arm64` | Linux ARM64 | ~6.4 MB |
| `fpscan_linux_386` | Linux x86 | ~6.8 MB |
| `fpscan_darwin_arm64` | macOS Apple Silicon | ~6.6 MB |
| `fpscan_darwin_amd64` | macOS Intel | ~7.1 MB |

全部 `CGO_ENABLED=0`，静态链接，`file` 显示 `statically linked`。

## 用法

```bash
# 常见：内网 C 段扫 Web 端口
fpscan -h 192.168.1.0/24 -p web -o web.txt

# 指定端口 + 主动指纹 + JSONL
fpscan -h 10.0.0.1-10.0.0.20 -p 80,443,7001,8080,8443 -json -o out.jsonl

# 直接扫 URL 列表（不做端口扫描）
fpscan -uf urls.txt -t 0 -wt 30

# 走代理
fpscan -h 10.0.0.0/24 -p web -proxy socks5://user:pass@127.0.0.1:1080

# 关闭主动探测（大网段更快、更低调）
fpscan -h 10.0.0.0/16 -p top100 -af=false

# 非标准端口的 Web 也要识别
fpscan -h 10.0.0.5 -p 18080,18081 -allweb
```

### 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-h` | — | 目标：IP / CIDR / `a.b.c.d-e` / 域名，逗号分隔 |
| `-hf` | — | 目标文件，一行一个 |
| `-u` / `-uf` | — | 直接扫 URL（逗号分隔 / 文件） |
| `-p` | `top100` | 端口；预设 `top100` `web` `db` |
| `-t` | 200 | 端口扫描并发 |
| `-wt` | 30 | HTTP 探测并发 |
| `-time` | 3 | 单次连接/请求超时（秒） |
| `-af` | true | 主动指纹探测；`-af=false` 关闭 |
| `-ap` | 120 | 每目标最大主动探测路径数（只对未命中的规则生成） |
| `-wapp` | true | Wappalyzer 技术识别（1888 条）；`-wapp=false` 关闭 |
| `-waf` | true | WAF 识别 |
| `-allweb` | false | 所有开放端口都按 HTTP(S) 探测 |
| `-webonly` | false | 只扫 Web 端口（等价 `-p web`） |
| `-proxy` | — | 单代理：`http://host:port` 或 `socks5://[user:pass@]host:port` |
| `-pp` | — | 代理池：逗号分隔，或 `@文件名` |
| `-pp-file` | — | 代理池文件，一行一个 |
| `-pp-api` | — | 代理池 API（JSON / 纯文本），自动刷新 |
| `-pp-interval` | 300 | API 刷新间隔（秒） |
| `-pp-check` | false | 启动时健康检查，剔除死节点 |
| `-pp-check-url` | example.com | 健康检查目标 URL |
| `-pp-check-tls` | false | 健康检查要求证书有效（过滤 MITM 节点） |
| `-pp-tcp` | false | 端口扫描也走 SOCKS5 池 |
| `-pp-random` | false | 随机选节点（默认轮询） |
| `-pp-sticky` | true | 同一目标固定一个出口 IP |
| `-ua` | Chrome UA | 自定义 User-Agent |
| `-json` | false | JSONL 输出 |
| `-o` | — | 结果写文件 |
| `-silent` | false | 只输出结果，不打印进度 |
| `-nc` | false | 关闭颜色 |
| `-rules` | — | 追加自定义规则 JSON |
| `-dump-rules` | — | 打印内置规则库 |
| `-max-body` | 2 MB | 响应体读取上限 |

## 代理池

三种来源可以混用：直接列表、文件、HTTP API（API 每 `-pp-interval` 秒自动刷新，新节点自动并入）。

```bash
# 直接给多个节点，失败自动换下一个
fpscan -pp "http://1.2.3.4:8080,socks5://5.6.7.8:1080" -u https://target/

# 文件，一行一个
fpscan -pp-file proxies.txt -h 10.0.0.0/24 -p web

# 本地代理池网关（轮换由网关负责）
fpscan -proxy http://127.0.0.1:8899 -h 10.0.0.0/24 -p web

# 本地代理池管理 API，启动体检 + 每 2 分钟刷新
fpscan -pp-api "http://127.0.0.1:8900/get?n=50" -pp-check -pp-interval 120 -h 10.0.0.0/24 -p web

# SOCKS5 池同时承载端口扫描（HTTP 代理只能代理 HTTP）
fpscan -pp socks5://127.0.0.1:1080 -pp-tcp -h 10.0.0.0/24 -p 1-10000
```

API 响应支持这几种形态，无需改格式：

- `{"proxies":[{"addr":"1.2.3.4:8080","proto":"http","url":"..."}]}`（本地池 `/get`、`/list` 的格式）
- `["http://1.2.3.4:8080", ...]` 或任意嵌套 JSON 里的代理字符串
- 纯文本，一行一个，`ip:port` 会自动补 `http://`

行为说明：

- **粘性**（默认开）：同一目标的所有请求固定走同一个节点。关闭后每个请求轮换，适合只做单次探测；主动指纹一轮 60 个请求如果来自 60 个 IP，很容易触发风控。
- **故障切换**：单节点连续失败 2 次进入 90 秒冷却，请求自动换下一个；粘性节点失败会解除绑定。
- **健康检查**：并发探测 `-pp-check-url`，返回 <500 记为存活。免费池普遍 MITM TLS，加 `-pp-check-tls` 只保留证书可验证的节点（会显著减少可用数量）。
- `-pp-tcp` 只对 SOCKS5 节点生效；池里没有 SOCKS5 时自动回退直连并打印提示。

## 输出

控制台：

```
[+] 192.168.1.10:8080 [http] [200] [通达OA] [通达OA] [Apache Tomcat] [7.0.81] [favicon:-123456789] [WAF:安全狗]
[+] 192.168.1.11:6379 [redis] [redis 7.2.4] [unauth:redis]
[+] 192.168.1.12:443 [https] [200] [Example Domain] [tls:example.com (+1 SAN)] [WAF:Cloudflare]
```

JSONL 一条一个对象：

```json
{"host":"127.0.0.1","port":18080,"protocol":"http","status":200,"url":"http://127.0.0.1:18080/","title":"WordPress Test Site","server":"nginx","tech":["WordPress","Nginx"],"versions":["WordPress 6.4"],"cms":"WordPress","favicon":416461831,"waf":"Cloudflare","exposure":["exposure:actuator-env","unauth:redis"]}
```

## 指纹规则

内置规则在 `rules.json`，编译时通过 `go:embed` 打进二进制。字段：

```json
{
  "name": "MyProduct",
  "category": "oa",
  "headers": { "X-Powered-By": "(?i)myproduct" },
  "cookies": ["MYPRODUCT_SID"],
  "body": ["/myproduct/static/"],
  "title": ["(?i)myproduct"],
  "favicon": [-123456789],
  "paths": ["/myproduct/login.jsp"],
  "status": [200, 302, 401],
  "keyword": ["MyProduct"],
  "version": "MyProduct[/ ]?v?([0-9.]+)",
  "and": false
}
```

- `headers` 组内是**全部匹配**（每个 header 都要命中）
- `cookies` / `body` / `title` 组内是**任意匹配**
- 组与组之间默认 **OR**；`"and": true` 改为 **AND**
- `paths` + `keyword` + `status` 是主动探测：请求路径，状态码符合且 body/title 命中关键字即判定
- `version` 正则的第 1 个捕获组作为版本号
- `favicon` 填 FOFA 的 `icon_hash` 值

追加自己的规则：

```bash
fpscan -h target -rules rules-example.json
fpscan -dump-rules > rules.json   # 导出内置规则
```

## 实现要点

- `mmh3.go`：MurmurHash3 x86_32 + `base64.encodebytes` 语义（76 字符换行），与 FOFA 同源
- `finger.go`：规则编译与匹配，主动探测结果按路径缓存，一个目标每路径只请求一次
- `wappalyzer.go`：Wappalyzer 规则引擎（headers/cookies/meta/html/scripts/css/url + implies/excludes + 版本模板），`js`/`dom` 类需要执行 JS 的签名不支持
- 主动探测阶段按目标动态生成路径：已被动命中的产品不再浪费请求，错误页（4xx/5xx）参与签名匹配
- `web.go`：HTTP 探测、title、favicon、GBK 解码、暴露面检查、并发主动探测（每目标 8 并发）
- `scanner.go`：端口 worker 池 + web worker 池、代理客户端构建
- `socks5.go`：RFC 1928/1929 客户端，支持账号密码
- `service.go`：非 Web 服务 banner 与未授权判断

## 关于 Jeecg / JimuReport 这类框架

它们通常部署在非根上下文（如 `/jeecg-boot`、`/jmreport`），根路径只是一个通用 SPA 壳或 404，被动指纹拿不到。可用的判定信号有四类：

1. 特定上下文路径：`/jeecg-boot/doc.html`、`/jeecg-boot/druid/index.html`、`/jmreport/login`
2. 静态资源名与 JS 里的产品标识
3. API 响应形状：如 `/prod-api/captchaImage` 返回 `{"uuid":...}`（若依）
4. 默认错误页：Tomcat 的 404 页带 `Apache Tomcat/9.0.x`，Spring Boot 带 `Whitelabel Error Page`

前两类由主动探测覆盖，第四类由"错误页签名"覆盖。如果目标把所有特征都藏在登录后（例如自定义 404 + 反代抹掉 Server），未认证状态下确实无法判定，需要目录枚举或登录后再确认。

## 已知限制

- 不做 ICMP 存活探测（纯 TCP connect），无 UDP
- 不含弱口令爆破和漏洞 PoC——需要的话按 `service.go` 的探针模式扩展
- 主动指纹默认开启：每 Web 目标约 60 个请求，对 WAF 敏感目标建议 `-af=false` 或 `-ap 20`
- 规则库是静态快照，新增产品请用 `-rules` 追加

本项目用于已获授权的安全测试。
