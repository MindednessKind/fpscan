package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var portPresets = map[string]string{
	"top100": "21,22,23,25,53,80,81,110,111,135,139,143,443,445,465,587,873,993,995," +
		"1080,1433,1521,2049,2181,2222,2375,2379,3000,3306,3389,4440,4848,5000,5432,5555," +
		"5601,5672,5900,5984,6379,6443,7001,7002,8000,8001,8008,8009,8010,8069,8080,8081," +
		"8082,8083,8084,8085,8086,8087,8088,8089,8090,8161,8180,8443,8888,9000,9001,9002," +
		"9042,9090,9200,9300,9418,9999,10000,11211,15672,27017,27018,50000,50070",
	"web": "80,81,82,83,84,85,86,87,88,89,90,443,3000,5000,7001,7002,8000,8001,8008,8009," +
		"8010,8069,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089,8090,8161,8180,8443," +
		"8888,9000,9001,9090,9200,9443,10000,15672,50070",
	"db": "1433,1521,3306,5432,6379,9200,9300,11211,27017,27018",
}

var defaultPorts = portPresets["top100"]

func parsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = defaultPorts
	}
	if p, ok := portPresets[strings.ToLower(spec)]; ok {
		spec = p
	}
	seen := make(map[int]bool)
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			sp := strings.SplitN(part, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(sp[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(sp[1]))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("bad port range %q", part)
			}
			for i := a; i <= b; i++ {
				if !seen[i] {
					seen[i] = true
					out = append(out, i)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("bad port %q", part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

var webPorts = map[int]bool{
	80: true, 81: true, 82: true, 83: true, 84: true, 85: true, 86: true, 87: true,
	88: true, 89: true, 90: true, 443: true, 3000: true, 4443: true, 5000: true,
	7001: true, 7002: true, 8000: true, 8001: true, 8008: true, 8009: true, 8010: true,
	8069: true, 8080: true, 8081: true, 8082: true, 8083: true, 8084: true, 8085: true,
	8086: true, 8087: true, 8088: true, 8089: true, 8090: true, 8161: true, 8180: true,
	8443: true, 8888: true, 9000: true, 9001: true, 9002: true, 9090: true, 9200: true,
	9443: true, 10000: true, 10443: true, 15672: true, 18080: true, 28017: true,
	50070: true, 50075: true, 50090: true, 50470: true, 6443: true, 2375: true, 2379: true,
}

func isWebPort(p int) bool { return webPorts[p] }

func httpsPort(p int) bool {
	switch p {
	case 443, 8443, 9443, 10443, 6443, 50470:
		return true
	}
	return false
}

var portNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
	111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
	465: "smtps", 587: "smtp", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql",
	1521: "oracle", 2049: "nfs", 2181: "zookeeper", 2375: "docker", 2379: "etcd",
	3306: "mysql", 3389: "rdp", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 6379: "redis", 7001: "weblogic", 8080: "http", 8443: "https",
	9000: "http", 9090: "http", 9200: "elasticsearch", 9300: "elasticsearch",
	11211: "memcached", 15672: "rabbitmq", 27017: "mongodb", 50070: "hdfs",
}
