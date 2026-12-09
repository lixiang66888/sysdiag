package analyzer

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// Analyze runs strictly offline, pure-Go environment profiling, database connection detection,
// and rule-based anomaly evaluation on rep in place.
func Analyze(rep *model.Report) {
	if rep == nil {
		return
	}

	idx := indexReport(rep)
	rep.Environment = buildEnvironmentProfile(rep, idx)
	findings := evaluateFindings(rep, idx)

	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) > severityRank(findings[j].Severity)
	})
	rep.Findings = findings
	rep.Health = computeHealthSummary(rep)
}

type itemRef struct {
	secIdx  int
	itemIdx int
	item    *model.Item
}

type reportIndex struct {
	byTitle map[string]*itemRef
	bySec   map[string][]*itemRef
}

func indexReport(rep *model.Report) *reportIndex {
	idx := &reportIndex{
		byTitle: make(map[string]*itemRef),
		bySec:   make(map[string][]*itemRef),
	}
	for si := range rep.Sections {
		sec := &rep.Sections[si]
		for ii := range sec.Items {
			ref := &itemRef{secIdx: si, itemIdx: ii, item: &sec.Items[ii]}
			idx.byTitle[sec.Items[ii].Title] = ref
			idx.bySec[sec.Name] = append(idx.bySec[sec.Name], ref)
		}
	}
	return idx
}

func (r *reportIndex) get(title string) *model.Item {
	if ref, ok := r.byTitle[title]; ok {
		return ref.item
	}
	return nil
}

func (r *reportIndex) markIssue(title string) {
	if ref, ok := r.byTitle[title]; ok {
		ref.item.HasIssue = true
	}
}

func severityRank(s model.Severity) int {
	switch s {
	case model.SeverityCritical:
		return 3
	case model.SeverityWarn:
		return 2
	case model.SeverityInfo:
		return 1
	default:
		return 0
	}
}

func computeHealthSummary(rep *model.Report) model.HealthSummary {
	h := model.HealthSummary{Status: model.SeverityOK}
	for _, f := range rep.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			h.CriticalCount++
		case model.SeverityWarn:
			h.WarnCount++
		case model.SeverityInfo:
			h.InfoCount++
		}
	}
	switch {
	case h.CriticalCount > 0:
		h.Status = model.SeverityCritical
	case h.WarnCount > 0:
		h.Status = model.SeverityWarn
	default:
		h.Status = model.SeverityOK
	}

	for _, sec := range rep.Sections {
		for _, it := range sec.Items {
			h.TotalChecks++
			switch {
			case it.Status == model.StatusSkipped:
				h.SkippedChecks++
			case it.HasIssue || it.Status == model.StatusError:
				h.IssueChecks++
			default:
				h.NormalChecks++
			}
		}
	}
	return h
}

// --- Environment Profiler ---

func buildEnvironmentProfile(rep *model.Report, idx *reportIndex) model.EnvironmentProfile {
	env := model.EnvironmentProfile{}

	// OS Pretty Name
	if it := idx.get("OS Release"); it != nil && it.Status == model.StatusOK {
		for _, line := range splitLines(it.Output) {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				env.OSPretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
				break
			}
		}
	}
	if env.OSPretty == "" {
		env.OSPretty = fmt.Sprintf("%s/%s", rep.Host.OS, rep.Host.Arch)
	}

	// Kernel
	if it := idx.get("Kernel & Architecture"); it != nil && it.Status == model.StatusOK {
		fields := strings.Fields(it.Output)
		if len(fields) >= 3 {
			env.Kernel = fields[2]
		}
	}

	// Virtualization
	if it := idx.get("Virtualization & Container Runtime Context"); it != nil && it.Status == model.StatusOK {
		env.Virtualization = strings.TrimSpace(it.Output)
	}
	if it := idx.get("CPU Summary"); it != nil && it.Status == model.StatusOK {
		for _, line := range splitLines(it.Output) {
			low := strings.ToLower(line)
			if strings.Contains(low, "model name:") || strings.Contains(line, "型号名称") {
				if v := afterColon(line); v != "" {
					env.CPUModel = v
				}
			}
			if env.Virtualization == "" && (strings.Contains(low, "hypervisor vendor:") || strings.Contains(line, "超管理器厂商")) {
				if v := afterColon(line); v != "" {
					env.Virtualization = v + " VM"
				}
			}
		}
	}
	if env.Virtualization == "" && rep.Host.OS == "linux" {
		env.Virtualization = "Bare Metal / Unknown"
	}

	// Memory summary from free -h
	if it := idx.get("Memory Usage"); it != nil && it.Status == model.StatusOK {
		var memStr, swapStr string
		for _, line := range splitLines(it.Output) {
			fields := strings.Fields(line)
			if len(fields) >= 7 && strings.HasPrefix(fields[0], "Mem:") {
				memStr = fmt.Sprintf("%s total / %s used / %s avail", fields[1], fields[2], fields[6])
			} else if len(fields) >= 4 && strings.HasPrefix(fields[0], "Swap:") {
				swapStr = fmt.Sprintf("Swap %s (%s used)", fields[1], fields[2])
			}
		}
		if memStr != "" {
			if swapStr != "" {
				env.MemorySummary = memStr + ", " + swapStr
			} else {
				env.MemorySummary = memStr
			}
		}
	}

	// Disk summary from df -hT
	if it := idx.get("Filesystem Disk Space"); it != nil && it.Status == model.StatusOK {
		var mounts []string
		for i, line := range splitLines(it.Output) {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 7 {
				continue
			}
			usePct := fields[5]
			avail := fields[4]
			mp := fields[6]
			mounts = append(mounts, fmt.Sprintf("%s %s (%s free)", mp, usePct, avail))
			if len(mounts) >= 4 {
				break
			}
		}
		env.DiskSummary = strings.Join(mounts, ", ")
	}

	// Load average
	if it := idx.get("Proc Loadavg"); it != nil && it.Status == model.StatusOK {
		fields := strings.Fields(it.Output)
		if len(fields) >= 3 {
			env.LoadAverage = fmt.Sprintf("%s, %s, %s (1m/5m/15m)", fields[0], fields[1], fields[2])
		}
	} else if it := idx.get("Uptime & Load Average"); it != nil && it.Status == model.StatusOK {
		if idxLoad := strings.Index(it.Output, "load average:"); idxLoad >= 0 {
			env.LoadAverage = strings.TrimSpace(it.Output[idxLoad+len("load average:"):])
		}
	}

	// Primary IPs
	env.PrimaryIPs = detectPrimaryIPs(idx)

	// Init system
	if it := idx.get("Systemd System State"); it != nil && it.Status == model.StatusOK && it.Output != "" {
		env.InitSystem = fmt.Sprintf("systemd (%s)", strings.TrimSpace(it.Output))
	}

	// Firewall
	env.Firewall = detectFirewallSummary(idx)

	// Time sync
	env.TimeSync = detectTimeSyncSummary(idx)

	// Containers (Docker / Podman)
	env.Containers = detectContainerSummary(idx)

	// Kubernetes
	env.Kubernetes = detectK8sSummary(idx)

	// Middlewares
	env.Middlewares = detectMiddlewareNames(idx)

	// Database Connections (TCP outbound + Unix sockets + DSN in errors/logs + local listening DBs)
	env.Databases = detectDatabaseConnections(rep, idx)

	return env
}

func detectPrimaryIPs(idx *reportIndex) []string {
	var ips []string
	seen := make(map[string]bool)
	addIP := func(ip string) {
		if ip == "" || seen[ip] || strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "169.254.") {
			return
		}
		seen[ip] = true
		ips = append(ips, ip)
	}

	if it := idx.get("IP Addresses (ip -br addr)"); it != nil && it.Status == model.StatusOK {
		for _, line := range splitLines(it.Output) {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			nic := fields[0]
			if nic == "lo" || strings.HasPrefix(nic, "docker") || strings.HasPrefix(nic, "br-") ||
				strings.HasPrefix(nic, "cali") || strings.HasPrefix(nic, "veth") || strings.HasPrefix(nic, "tunl") ||
				strings.HasPrefix(nic, "flannel") || strings.HasPrefix(nic, "cni") {
				continue
			}
			for _, tok := range fields[2:] {
				if strings.Contains(tok, ":") {
					continue // skip IPv6 link-local for primary summary
				}
				ipOnly := strings.Split(tok, "/")[0]
				addIP(fmt.Sprintf("%s (%s)", ipOnly, nic))
			}
		}
	}
	return ips
}

func detectFirewallSummary(idx *reportIndex) string {
	var parts []string
	if it := idx.get("UFW Firewall Status"); it != nil && it.Status == model.StatusOK {
		first := firstLine(it.Output)
		parts = append(parts, "ufw: "+strings.TrimPrefix(first, "Status: "))
	}
	if it := idx.get("Firewalld State"); it != nil && it.Status == model.StatusOK {
		parts = append(parts, "firewalld: "+strings.TrimSpace(it.Output))
	}
	if it := idx.get("nftables Ruleset (Summary)"); it != nil && it.Status == model.StatusOK && strings.TrimSpace(it.Output) != "" {
		parts = append(parts, "nftables: active")
	}
	return strings.Join(parts, ", ")
}

func detectTimeSyncSummary(idx *reportIndex) string {
	if it := idx.get("Time Sync (chronyc tracking)"); it != nil && it.Status == model.StatusOK {
		low := strings.ToLower(it.Output)
		if strings.Contains(low, "not synchronised") || strings.Contains(low, "stratum         : 0") {
			return "chrony (unsynced)"
		}
		return "chrony (synced)"
	}
	if it := idx.get("Time Sync (timedatectl)"); it != nil && it.Status == model.StatusOK {
		low := strings.ToLower(it.Output)
		if strings.Contains(low, "synchronized: yes") || strings.Contains(low, "ntp synchronized: yes") {
			return "systemd-timesyncd/ntp (synced)"
		}
		if strings.Contains(low, "synchronized: no") {
			return "ntp (unsynced)"
		}
	}
	// Fallback from /var/log/messages chronyd warning.
	for _, ref := range idx.bySec["logs"] {
		if strings.Contains(ref.item.Output, "chronyd") && strings.Contains(ref.item.Output, "Can't synchronise") {
			return "chronyd (unsynced - no selectable sources)"
		}
	}
	return ""
}

func detectContainerSummary(idx *reportIndex) string {
	var parts []string
	if info := idx.get("Docker Info Summary"); info != nil && info.Status == model.StatusOK {
		kv := parseInlineKV(info.Output)
		ver := kv["ServerVersion"]
		if ver == "" {
			if vItem := idx.get("Docker Version"); vItem != nil {
				ver = parseInlineKV(vItem.Output)["Server"]
			}
		}
		parts = append(parts, fmt.Sprintf("Docker %s (running=%s, stopped=%s, images=%s)",
			ver, kv["Running"], kv["Stopped"], kv["Images"]))
	}
	if podman := idx.get("Podman Version"); podman != nil && podman.Status == model.StatusOK {
		parts = append(parts, strings.TrimSpace(podman.Output))
	}
	return strings.Join(parts, "; ")
}

func detectK8sSummary(idx *reportIndex) string {
	nodes := idx.get("Cluster Nodes")
	daemons := idx.get("Node Daemons (kubelet/containerd)")

	cni := ""
	if ps := idx.get("Top CPU Processes"); ps != nil && strings.Contains(ps.Output, "calico") {
		cni = "Calico"
	} else if ipOut := idx.get("IP Addresses (ip -br addr)"); ipOut != nil {
		low := strings.ToLower(ipOut.Output)
		switch {
		case strings.Contains(low, "cali"):
			cni = "Calico"
		case strings.Contains(low, "flannel"):
			cni = "Flannel"
		case strings.Contains(low, "cilium"):
			cni = "Cilium"
		}
	}

	if nodes != nil && nodes.Status == model.StatusOK {
		lines := splitLines(nodes.Output)
		total, ready := 0, 0
		var version, role string
		for i, line := range lines {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			total++
			if fields[1] == "Ready" {
				ready++
			}
			if version == "" {
				version = fields[4]
			}
			if strings.Contains(fields[2], "control-plane") || strings.Contains(fields[2], "master") {
				role = "Control Plane"
			}
		}
		if role == "" {
			role = "Cluster"
		}
		extra := ""
		if cni != "" {
			extra = ", CNI: " + cni
		}
		return fmt.Sprintf("Kubernetes %s %s (%d/%d nodes Ready%s)", role, version, ready, total, extra)
	}

	if daemons != nil && strings.Contains(daemons.Output, "active") {
		return "Kubernetes Node (local kubelet/containerd active)"
	}
	return ""
}

func detectMiddlewareNames(idx *reportIndex) []string {
	mwItem := idx.get("Detected Middleware Processes")
	if mwItem == nil || mwItem.Status != model.StatusOK || strings.Contains(mwItem.Output, "no common middleware") {
		return nil
	}
	candidates := []string{
		"nginx", "haproxy", "envoy", "caddy",
		"redis-server", "valkey-server", "memcached",
		"mysqld", "mariadbd", "postgres", "mongod",
		"pgbouncer", "proxysql", "maxscale",
		"rabbitmq", "kafka", "zookeeper",
		"elasticsearch", "etcd", "consul", "nats-server", "clickhouse",
	}
	low := strings.ToLower(mwItem.Output)
	var found []string
	for _, c := range candidates {
		if strings.Contains(low, c) {
			found = append(found, c)
		}
	}
	return found
}

// --- Database Connection Detector ---

var knownDBPorts = map[string]string{
	"3306":  "MySQL/MariaDB",
	"33060": "MySQL X",
	"5432":  "PostgreSQL",
	"6432":  "PgBouncer (PostgreSQL Proxy)",
	"6033":  "ProxySQL (MySQL Proxy)",
	"6379":  "Redis/Valkey",
	"26379": "Redis Sentinel",
	"27017": "MongoDB",
	"1433":  "SQL Server",
	"1521":  "Oracle DB",
	"9000":  "ClickHouse",
	"8123":  "ClickHouse HTTP",
	"9200":  "Elasticsearch",
	"9092":  "Kafka",
	"5672":  "RabbitMQ",
	"2379":  "Etcd",
}

var dsnRegex = regexp.MustCompile(`(?i)\b(jdbc:)?(postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|clickhouse|sqlserver|mssql)://([^\s"'<>()]+)`)
var ssProcRegex = regexp.MustCompile(`"([^"]+)",pid=\d+`)

func detectDatabaseConnections(rep *model.Report, idx *reportIndex) []model.DatabaseConn {
	conns := make(map[string]*model.DatabaseConn)
	getOrCreate := func(dbType, mode, target, source string) *model.DatabaseConn {
		key := dbType + "|" + mode + "|" + target
		if c, ok := conns[key]; ok {
			return c
		}
		c := &model.DatabaseConn{
			Type:   dbType,
			Mode:   mode,
			Target: target,
			Source: source,
		}
		conns[key] = c
		return c
	}

	// 1. Outbound TCP connections from `ss -tnp`.
	if tcpItem := idx.get("TCP Connections (ss -tnp)"); tcpItem != nil && tcpItem.Status == model.StatusOK {
		for _, line := range splitLines(tcpItem.Output) {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			state := strings.ToUpper(fields[0])
			if state == "STATE" || state == "NETID" {
				continue
			}
			// ss -tnp (without -a/netid column) has columns: State Recv-Q Send-Q Local Peer [Process]
			// Some ss versions include Netid as col 0.
			peerIdx := 4
			if state == "TCP" || state == "UDP" {
				if len(fields) < 6 {
					continue
				}
				state = strings.ToUpper(fields[1])
				peerIdx = 5
			}
			peer := fields[peerIdx]
			host, port := splitHostPortLoose(peer)
			dbType, ok := knownDBPorts[port]
			if !ok {
				continue
			}
			mode := classifyTCPMode(host)
			target := fmt.Sprintf("%s:%s", host, port)
			c := getOrCreate(dbType, mode, target, "tcp-socket")
			switch state {
			case "ESTAB", "ESTABLISHED":
				c.Established++
			case "SYN-SENT":
				c.SynSent++
			case "CLOSE-WAIT":
				c.CloseWait++
			case "TIME-WAIT":
				c.TimeWait++
			}
			for _, m := range ssProcRegex.FindAllStringSubmatch(line, -1) {
				if len(m) > 1 && !containsStr(c.Processes, m[1]) {
					c.Processes = append(c.Processes, m[1])
				}
			}
		}
	}

	// 2. Unix domain sockets (`ss -xnp`).
	if unixItem := idx.get("Unix Domain Sockets (ss -xnp)"); unixItem != nil && unixItem.Status == model.StatusOK {
		for _, line := range splitLines(unixItem.Output) {
			low := strings.ToLower(line)
			var dbType string
			switch {
			case strings.Contains(low, "mysql") || strings.Contains(low, "mariadb"):
				dbType = "MySQL/MariaDB"
			case strings.Contains(low, "pgsql") || strings.Contains(low, "postgres"):
				dbType = "PostgreSQL"
			case strings.Contains(low, "redis") || strings.Contains(low, "valkey"):
				dbType = "Redis/Valkey"
			case strings.Contains(low, "mongo"):
				dbType = "MongoDB"
			case strings.Contains(low, "pgbouncer"):
				dbType = "PgBouncer"
			default:
				continue
			}
			sockPath := extractUnixSocketPath(line)
			if sockPath == "" {
				continue
			}
			c := getOrCreate(dbType, "unix-socket", sockPath, "unix-socket")
			if strings.Contains(low, "estab") {
				c.Established++
			}
		}
	}

	// 3. DSN strings in user-supplied errors & log items (metadata only, credentials stripped).
	var textSources []string
	for _, e := range rep.Errors {
		textSources = append(textSources, e.Content)
	}
	for _, ref := range idx.bySec["logs"] {
		textSources = append(textSources, ref.item.Output)
	}
	for _, txt := range textSources {
		for _, m := range dsnRegex.FindAllStringSubmatch(txt, -1) {
			if len(m) < 4 {
				continue
			}
			scheme := strings.ToLower(m[2])
			raw := scheme + "://" + m[3]
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" {
				continue
			}
			dbType := mapSchemeToDBType(scheme)
			mode := "dsn-tcp"
			tls := false
			if strings.HasSuffix(scheme, "+srv") {
				mode = "dsn-srv"
				tls = true
			}
			if scheme == "rediss" || strings.Contains(strings.ToLower(u.RawQuery), "sslmode=require") ||
				strings.Contains(strings.ToLower(u.RawQuery), "sslmode=verify") ||
				strings.Contains(strings.ToLower(u.RawQuery), "tls=true") {
				tls = true
			}
			c := getOrCreate(dbType, mode, u.Host, "dsn")
			c.TLS = c.TLS || tls
		}
	}

	// 4. Local listening DB ports from `ss -tulnp` if not already captured above.
	if listen := idx.get("Listening Ports (ss -tulnp)"); listen != nil && listen.Status == model.StatusOK {
		for _, line := range splitLines(listen.Output) {
			fields := strings.Fields(line)
			if len(fields) < 5 || strings.ToUpper(fields[1]) != "LISTEN" {
				continue
			}
			host, port := splitHostPortLoose(fields[4])
			dbType, ok := knownDBPorts[port]
			if !ok {
				continue
			}
			target := fmt.Sprintf("%s:%s", host, port)
			c := getOrCreate(dbType, "local-listener", target, "listening-port")
			for _, m := range ssProcRegex.FindAllStringSubmatch(line, -1) {
				if len(m) > 1 && !containsStr(c.Processes, m[1]) {
					c.Processes = append(c.Processes, m[1])
				}
			}
		}
	}

	out := make([]model.DatabaseConn, 0, len(conns))
	for _, c := range conns {
		sort.Strings(c.Processes)
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Target < out[j].Target
	})
	return out
}

func mapSchemeToDBType(scheme string) string {
	switch {
	case strings.HasPrefix(scheme, "postgres"):
		return "PostgreSQL"
	case scheme == "mysql" || scheme == "mariadb":
		return "MySQL/MariaDB"
	case scheme == "redis" || scheme == "rediss":
		return "Redis/Valkey"
	case strings.HasPrefix(scheme, "mongodb"):
		return "MongoDB"
	case scheme == "clickhouse":
		return "ClickHouse"
	case scheme == "sqlserver" || scheme == "mssql":
		return "SQL Server"
	default:
		return scheme
	}
}

func classifyTCPMode(host string) string {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "remote-tcp"
	}
	if ip.IsLoopback() {
		return "loopback-tcp"
	}
	if ip.IsPrivate() {
		return "private-tcp"
	}
	return "external-tcp"
}

func splitHostPortLoose(addr string) (string, string) {
	addr = strings.TrimSpace(addr)
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr, ""
	}
	return addr[:idx], addr[idx+1:]
}

func extractUnixSocketPath(line string) string {
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "/") && strings.Contains(f, ".sock") || strings.Contains(f, ".s.PGSQL.") {
			return f
		}
	}
	return ""
}

// --- Rule-Based Anomaly Engine ("准" & "狠") ---

func evaluateFindings(rep *model.Report, idx *reportIndex) []model.Finding {
	var findings []model.Finding
	add := func(sev model.Severity, cat, title, detail, suggestion string) {
		findings = append(findings, model.Finding{
			Severity:   sev,
			Category:   cat,
			Title:      title,
			Detail:     strings.TrimSpace(detail),
			Suggestion: suggestion,
		})
	}

	// 1. Disk Space (>=85% WARN, >=95% CRITICAL)
	if it := idx.get("Filesystem Disk Space"); it != nil && it.Status == model.StatusOK {
		for i, line := range splitLines(it.Output) {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 7 {
				continue
			}
			pct := parsePercent(fields[5])
			if pct >= 95 {
				it.HasIssue = true
				add(model.SeverityCritical, "disk",
					fmt.Sprintf("Disk partition %s critically full (%d%%, avail %s)", fields[6], pct, fields[4]),
					line,
					fmt.Sprintf("sudo du -xh --max-depth=2 %s | sort -hr | head -n 20", fields[6]))
			} else if pct >= 85 {
				it.HasIssue = true
				add(model.SeverityWarn, "disk",
					fmt.Sprintf("Disk partition %s high usage (%d%%, avail %s)", fields[6], pct, fields[4]),
					line,
					fmt.Sprintf("sudo du -xh --max-depth=2 %s | sort -hr | head -n 20", fields[6]))
			}
		}
	}

	// 2. Inode Usage (>=85% WARN, >=95% CRITICAL)
	if it := idx.get("Filesystem Inode Usage"); it != nil && it.Status == model.StatusOK {
		for i, line := range splitLines(it.Output) {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			pct := parsePercent(fields[4])
			mp := fields[len(fields)-1]
			if pct >= 95 {
				it.HasIssue = true
				add(model.SeverityCritical, "disk",
					fmt.Sprintf("Inode exhaustion on %s (%d%% used)", mp, pct),
					line,
					fmt.Sprintf("sudo find %s -xdev -printf '%%h\\n' | sort | uniq -c | sort -rn | head -n 15", mp))
			} else if pct >= 85 {
				it.HasIssue = true
				add(model.SeverityWarn, "disk",
					fmt.Sprintf("High inode usage on %s (%d%% used)", mp, pct),
					line,
					"")
			}
		}
	}

	// 3. Read-Only Local Mounts (blind spot)
	if it := idx.get("Read-Only Local Mounts Check"); it != nil && it.HasIssue {
		add(model.SeverityCritical, "disk",
			"Local filesystem remounted Read-Only (ro)",
			it.Output,
			"dmesg -T | grep -iE 'ext4|xfs|i/o error|remount'")
	}

	// 4. Deleted Open Files >100MB (blind spot)
	if it := idx.get("Deleted Open Files (>100MB)"); it != nil && it.HasIssue {
		sev := model.SeverityWarn
		if strings.Contains(it.Output, "GiB") {
			sev = model.SeverityCritical
		}
		add(sev, "disk",
			"Deleted files still held open by running processes (reclaiming disk space blocked)",
			it.Output,
			"Inspect the listed PIDs and gracefully reload/restart them to release unlinked file handles")
	}

	// 5. Memory Pressure (available <=15% WARN, <=8% CRITICAL)
	if it := idx.get("Proc Meminfo (Top Lines)"); it != nil && it.Status == model.StatusOK {
		totalKB, availKB := parseMeminfoKB(it.Output)
		if totalKB > 0 && availKB > 0 {
			availPct := float64(availKB) * 100.0 / float64(totalKB)
			if availPct <= 8.0 {
				it.HasIssue = true
				idx.markIssue("Memory Usage")
				idx.markIssue("Top Memory Processes")
				add(model.SeverityCritical, "memory",
					fmt.Sprintf("Critically low available memory (%.1f%% free: %d MiB / %d MiB)", availPct, availKB/1024, totalKB/1024),
					it.Output,
					"ps -eo pid,user,%mem,rss,comm --sort=-%mem | head -n 15")
			} else if availPct <= 15.0 {
				it.HasIssue = true
				idx.markIssue("Memory Usage")
				add(model.SeverityWarn, "memory",
					fmt.Sprintf("Low available memory (%.1f%% free: %d MiB / %d MiB)", availPct, availKB/1024, totalKB/1024),
					"",
					"ps -eo pid,user,%mem,rss,comm --sort=-%mem | head -n 15")
			}
		}
	}

	// 6. High Load Average
	if it := idx.get("Proc Loadavg"); it != nil && it.Status == model.StatusOK && rep.Host.NumCPU > 0 {
		fields := strings.Fields(it.Output)
		if len(fields) >= 3 {
			if load1, err := strconv.ParseFloat(fields[0], 64); err == nil {
				ratio := load1 / float64(rep.Host.NumCPU)
				if ratio >= 3.0 {
					it.HasIssue = true
					idx.markIssue("Top CPU Processes")
					add(model.SeverityCritical, "system",
						fmt.Sprintf("Severe CPU/IO load overload (load1=%.2f on %d CPUs)", load1, rep.Host.NumCPU),
						it.Output,
						"vmstat 1 5")
				} else if ratio >= 1.5 {
					it.HasIssue = true
					idx.markIssue("Top CPU Processes")
					add(model.SeverityWarn, "system",
						fmt.Sprintf("Elevated system load (load1=%.2f on %d CPUs)", load1, rep.Host.NumCPU),
						it.Output,
						"vmstat 1 5")
				}
			}
		}
	}

	// 7. Abnormal Process States (D/Z)
	if it := idx.get("Abnormal Process States (D/Z)"); it != nil && it.HasIssue {
		add(model.SeverityWarn, "system",
			"Abnormal uninterruptible (D) or zombie (Z) processes detected",
			it.Output,
			"ps -eo pid,ppid,stat,wchan:24,comm | grep -E '^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[DZ]'")
	}

	// 8. Single-process FD Exhaustion (>=80%)
	if it := idx.get("Process FD Exhaustion (>=80%)"); it != nil && it.HasIssue {
		sev := model.SeverityWarn
		if strings.Contains(it.Output, "(9") || strings.Contains(it.Output, "(100.") {
			sev = model.SeverityCritical
		}
		add(sev, "system",
			"Process file descriptor usage approaching soft limit",
			it.Output,
			"ls -l /proc/<pid>/fd | wc -l")
	}

	// 9. Kernel Errors (OOM, I/O errors, FS errors, panic — ignoring benign VMware Bluetooth/SMBus noise)
	if it := idx.get("Kernel Errors (dmesg)"); it != nil && it.Status == model.StatusOK && strings.TrimSpace(it.Output) != "" {
		var oomLines, fsIOLines []string
		for _, line := range splitLines(it.Output) {
			low := strings.ToLower(line)
			switch {
			case strings.Contains(low, "out of memory") || strings.Contains(low, "killed process") || strings.Contains(low, "oom-killer"):
				oomLines = append(oomLines, line)
			case strings.Contains(low, "i/o error") || strings.Contains(low, "ext4-fs error") ||
				strings.Contains(low, "xfs_error") || strings.Contains(low, "read-only file system") ||
				strings.Contains(low, "kernel panic") || strings.Contains(low, "segfault"):
				fsIOLines = append(fsIOLines, line)
			}
		}
		if len(oomLines) > 0 {
			it.HasIssue = true
			add(model.SeverityCritical, "memory",
				fmt.Sprintf("Kernel OOM Killer triggered (%d events in dmesg)", len(oomLines)),
				strings.Join(oomLines, "\n"),
				"dmesg -T | grep -iE 'oom|killed process'")
		}
		if len(fsIOLines) > 0 {
			it.HasIssue = true
			add(model.SeverityCritical, "system",
				fmt.Sprintf("Severe kernel/disk/filesystem errors in dmesg (%d lines)", len(fsIOLines)),
				strings.Join(fsIOLines, "\n"),
				"dmesg -T --level=err,crit,alert,emerg | tail -n 30")
		}
	}

	// 10. TLS & Kubernetes Certificate Expiry (blind spot)
	if it := idx.get("TLS & Kubernetes Certificate Expiry"); it != nil && it.HasIssue {
		sev := model.SeverityWarn
		if strings.Contains(it.Output, "[EXPIRED]") || hasUrgentCertExpiry(it.Output) {
			sev = model.SeverityCritical
		}
		add(sev, "cert",
			"TLS or Kubernetes PKI certificate expired or expiring within 30 days",
			it.Output,
			"kubeadm certs check-expiration (for K8s PKI) or inspect listed PEM files")
	}

	// 11. Time Synchronization
	if strings.Contains(rep.Environment.TimeSync, "unsynced") {
		idx.markIssue("Time Sync (chronyc tracking)")
		idx.markIssue("Time Sync (timedatectl)")
		add(model.SeverityWarn, "time",
			"System clock is not synchronized ("+rep.Environment.TimeSync+")",
			"Time drift can break TLS validation, JWT tokens, etcd consensus, and DB replication.",
			"chronyc sources -v")
	}

	// 12. Conntrack & TCP Listen Drops (blind spot)
	if it := idx.get("Conntrack & TCP Listen Queue Health"); it != nil && it.HasIssue {
		sev := model.SeverityWarn
		if strings.Contains(it.Output, "(9") || strings.Contains(it.Output, "(100.") {
			sev = model.SeverityCritical
		}
		add(sev, "network",
			"Netfilter conntrack exhaustion or TCP listen queue drops detected",
			it.Output,
			"sysctl net.netfilter.nf_conntrack_max net.core.somaxconn")
	}

	// 13. Database Connection Anomalies (SYN-SENT unreachable / CLOSE_WAIT leak)
	for _, db := range rep.Environment.Databases {
		if db.SynSent > 0 {
			idx.markIssue("TCP Connections (ss -tnp)")
			add(model.SeverityCritical, "database",
				fmt.Sprintf("Database %s (%s) has %d stuck SYN-SENT connection(s) — unreachable or blocked", db.Type, db.Target, db.SynSent),
				fmt.Sprintf("mode=%s processes=%s estab=%d syn_sent=%d close_wait=%d", db.Mode, strings.Join(db.Processes, ","), db.Established, db.SynSent, db.CloseWait),
				fmt.Sprintf("Verify routing/firewall and DB bind address for %s", db.Target))
		}
		if db.CloseWait >= 20 {
			idx.markIssue("TCP Connections (ss -tnp)")
			add(model.SeverityWarn, "database",
				fmt.Sprintf("Database %s (%s) has %d CLOSE_WAIT sockets — possible connection leak", db.Type, db.Target, db.CloseWait),
				fmt.Sprintf("mode=%s processes=%s estab=%d close_wait=%d", db.Mode, strings.Join(db.Processes, ","), db.Established, db.CloseWait),
				"Inspect application DB connection pool closing/idle-timeout settings")
		}
	}

	// 14. Systemd Failed Units
	if it := idx.get("Failed Systemd Units"); it != nil && it.HasIssue && strings.TrimSpace(it.Output) != "" {
		lines := splitLines(it.Output)
		nonCriticalOnly := true
		for _, l := range lines {
			low := strings.ToLower(l)
			if !strings.Contains(low, "kdump.service") && !strings.Contains(low, "plymouth") {
				nonCriticalOnly = false
				break
			}
		}
		sev := model.SeverityCritical
		if nonCriticalOnly {
			sev = model.SeverityWarn
		}
		add(sev, "systemd",
			fmt.Sprintf("%d failed systemd unit(s)", len(lines)),
			it.Output,
			"journalctl -u <unit> -n 50 --no-pager")
	}

	// 15. Docker Abnormal Containers & Bloated Logs
	if ps := idx.get("Containers (docker ps -a)"); ps != nil && ps.Status == model.StatusOK {
		var recentBad, staleBad []string
		for _, line := range splitLines(ps.Output) {
			parts := strings.Split(line, "\t")
			if len(parts) < 4 {
				continue
			}
			name, status := parts[1], parts[3]
			low := strings.ToLower(status)
			isBad := strings.Contains(low, "unhealthy") || strings.Contains(low, "restarting") ||
				strings.Contains(low, "dead") || (strings.Contains(low, "exited") && !strings.Contains(low, "exited (0)"))
			if !isBad {
				continue
			}
			entry := fmt.Sprintf("%s: %s", name, status)
			if strings.Contains(low, "months ago") || strings.Contains(low, "years ago") {
				staleBad = append(staleBad, entry)
			} else {
				recentBad = append(recentBad, entry)
			}
		}
		if len(recentBad) > 0 {
			ps.HasIssue = true
			add(model.SeverityCritical, "docker",
				fmt.Sprintf("%d abnormal Docker container(s) (unhealthy / restarting / recent crash)", len(recentBad)),
				strings.Join(recentBad, "\n"),
				"docker inspect <container> && docker logs --tail 50 <container>")
		}
		if len(staleBad) > 0 {
			add(model.SeverityInfo, "docker",
				fmt.Sprintf("%d historical exited Docker container(s) (non-zero exit, >1 month old)", len(staleBad)),
				strings.Join(staleBad, "\n"),
				"docker ps -a --filter status=exited")
		}
	}
	if bl := idx.get("Docker Bloated Container Logs (>500MB)"); bl != nil && bl.HasIssue {
		add(model.SeverityWarn, "docker",
			"Oversized Docker container json-file log(s) >500MB detected",
			bl.Output,
			"Configure log-opts max-size/max-file in /etc/docker/daemon.json")
	}

	// 16. Kubernetes Nodes, Pods, and Warning Events
	if nodes := idx.get("Cluster Nodes"); nodes != nil && nodes.Status == model.StatusOK {
		var notReady []string
		for i, line := range splitLines(nodes.Output) {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.Contains(strings.ToLower(fields[1]), "notready") {
				notReady = append(notReady, fmt.Sprintf("%s (%s)", fields[0], fields[1]))
			}
		}
		if len(notReady) > 0 {
			nodes.HasIssue = true
			add(model.SeverityCritical, "k8s",
				fmt.Sprintf("%d Kubernetes node(s) NotReady: %s", len(notReady), strings.Join(notReady, ", ")),
				nodes.Output,
				"kubectl describe node <node-name> && check kubelet/network on the node")
		}
	}
	if pods := idx.get("Abnormal & Unready Pods"); pods != nil && pods.HasIssue {
		add(model.SeverityCritical, "k8s",
			"Abnormal, unready, or high-restart Kubernetes pod(s) detected",
			pods.Output,
			"kubectl describe pod <pod> -n <ns> && kubectl logs <pod> -n <ns> --previous")
	}
	if ev := idx.get("Recent Warning Events"); ev != nil && ev.Status == model.StatusOK &&
		strings.TrimSpace(ev.Output) != "" && !strings.Contains(ev.Output, "No resources found") {
		fresh, stale := classifyK8sEvents(ev.Output)
		if len(fresh) > 0 {
			ev.HasIssue = true
			add(model.SeverityWarn, "k8s",
				fmt.Sprintf("%d recent Kubernetes Warning event(s) (<7d)", len(fresh)),
				strings.Join(fresh, "\n"),
				"kubectl get events -A --field-selector=type=Warning --sort-by=.lastTimestamp")
		} else if len(stale) > 0 {
			add(model.SeverityInfo, "k8s",
				fmt.Sprintf("%d historical Kubernetes Warning event(s) (>7d old)", len(stale)),
				strings.Join(stale[:minInt(5, len(stale))], "\n"),
				"")
		}
	}

	// 17. Middleware Checks (Nginx, Redis, Postgres)
	if ng := idx.get("Nginx Config Check (nginx -t)"); ng != nil && ng.Status == model.StatusError {
		ng.HasIssue = true
		add(model.SeverityCritical, "middleware", "Nginx configuration syntax check failed", ng.Output, "nginx -t")
	}
	if rm := idx.get("Redis INFO (memory)"); rm != nil && rm.Status == model.StatusOK {
		if msg, sev := checkRedisMemory(rm.Output); msg != "" {
			rm.HasIssue = true
			add(sev, "middleware", msg, rm.Output, "redis-cli INFO memory && redis-cli CONFIG GET maxmemory*")
		}
	}
	if rs := idx.get("Redis INFO (stats)"); rs != nil && rs.Status == model.StatusOK {
		for _, line := range splitLines(rs.Output) {
			if strings.HasPrefix(line, "rejected_connections:") {
				if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "rejected_connections:"))); err == nil && v > 0 {
					rs.HasIssue = true
					add(model.SeverityWarn, "middleware",
						fmt.Sprintf("Redis has rejected %d client connections (maxclients limit)", v),
						line, "redis-cli INFO clients")
				}
			}
		}
	}

	// 18. High-Signal Fatal Log Lines
	for _, ref := range idx.bySec["logs"] {
		it := ref.item
		if it.Status != model.StatusOK || it.Output == "" {
			continue
		}
		if strings.HasPrefix(it.Output, "[no error-pattern matches;") {
			continue
		}
		var criticalHits []string
		for _, line := range splitLines(it.Output) {
			low := strings.ToLower(line)
			if strings.Contains(low, "no space left on device") ||
				strings.Contains(low, "read-only file system") ||
				strings.Contains(low, "out of memory") ||
				strings.Contains(low, "connection refused") ||
				strings.Contains(low, "too many open files") ||
				strings.Contains(low, "fatal") ||
				strings.Contains(low, "panic:") {
				criticalHits = append(criticalHits, line)
				if len(criticalHits) >= 8 {
					break
				}
			}
		}
		if len(criticalHits) > 0 {
			it.HasIssue = true
			add(model.SeverityWarn, "logs",
				fmt.Sprintf("Critical error pattern(s) found in %s (%d matching lines)", it.SourcePath, len(criticalHits)),
				strings.Join(criticalHits, "\n"),
				fmt.Sprintf("tail -n 100 %s", it.SourcePath))
		}
	}

	return findings
}

func classifyK8sEvents(raw string) (fresh []string, stale []string) {
	lines := splitLines(raw)
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		age := fields[1]
		if isStaleK8sAge(age) {
			stale = append(stale, line)
		} else {
			fresh = append(fresh, line)
		}
	}
	return fresh, stale
}

func isStaleK8sAge(age string) bool {
	// e.g. "125d", "30d", "8d" -> stale (>7d); "5m", "2h", "3d" -> fresh.
	if strings.HasSuffix(age, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(age, "d")); err == nil && n > 7 {
			return true
		}
	}
	return false
}

func checkRedisMemory(out string) (string, model.Severity) {
	var used, maxMem int64
	var usedHuman, maxHuman, policy string
	for _, line := range splitLines(out) {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "used_memory":
			used, _ = strconv.ParseInt(v, 10, 64)
		case "maxmemory":
			maxMem, _ = strconv.ParseInt(v, 10, 64)
		case "used_memory_human":
			usedHuman = v
		case "maxmemory_human":
			maxHuman = v
		case "maxmemory_policy":
			policy = v
		}
	}
	if maxMem > 0 && used > 0 {
		pct := float64(used) * 100.0 / float64(maxMem)
		if pct >= 95 {
			return fmt.Sprintf("Redis memory critically near maxmemory (%.1f%%: %s / %s, policy=%s)", pct, usedHuman, maxHuman, policy), model.SeverityCritical
		}
		if pct >= 85 {
			return fmt.Sprintf("Redis memory approaching maxmemory (%.1f%%: %s / %s, policy=%s)", pct, usedHuman, maxHuman, policy), model.SeverityWarn
		}
	}
	if usedHuman != "" && maxHuman != "" && used == 0 {
		// Handle mocked INFO output with only human-readable fields.
		uVal := parseHumanBytesApprox(usedHuman)
		mVal := parseHumanBytesApprox(maxHuman)
		if mVal > 0 && uVal > 0 {
			pct := uVal * 100.0 / mVal
			if pct >= 95 {
				return fmt.Sprintf("Redis memory critically near maxmemory (%.1f%%: %s / %s, policy=%s)", pct, usedHuman, maxHuman, policy), model.SeverityCritical
			}
			if pct >= 85 {
				return fmt.Sprintf("Redis memory approaching maxmemory (%.1f%%: %s / %s, policy=%s)", pct, usedHuman, maxHuman, policy), model.SeverityWarn
			}
		}
	}
	return "", model.SeverityOK
}

func parseHumanBytesApprox(s string) float64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0B" {
		return 0
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "G") || strings.HasSuffix(s, "GB") || strings.HasSuffix(s, "GIB"):
		mult = 1024 * 1024 * 1024
	case strings.HasSuffix(s, "M") || strings.HasSuffix(s, "MB") || strings.HasSuffix(s, "MIB"):
		mult = 1024 * 1024
	case strings.HasSuffix(s, "K") || strings.HasSuffix(s, "KB") || strings.HasSuffix(s, "KIB"):
		mult = 1024
	}
	numStr := strings.TrimRight(s, "BKMGTI")
	v, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0
	}
	return v * mult
}

func hasUrgentCertExpiry(out string) bool {
	re := regexp.MustCompile(`days_left=(-?\d+)`)
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		if len(m) > 1 {
			if d, err := strconv.Atoi(m[1]); err == nil && d <= 7 {
				return true
			}
		}
	}
	return false
}

func parseMeminfoKB(out string) (totalKB, availKB int64) {
	for _, line := range splitLines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseInt(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseInt(fields[1], 10, 64)
		}
	}
	return totalKB, availKB
}

func parsePercent(s string) int {
	s = strings.TrimSpace(strings.TrimSuffix(s, "%"))
	v, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return v
}

func parseInlineKV(s string) map[string]string {
	m := make(map[string]string)
	for _, tok := range strings.Fields(s) {
		if k, v, ok := strings.Cut(tok, "="); ok {
			m[k] = v
		}
	}
	return m
}

func afterColon(s string) string {
	for _, sep := range []string{":", "："} {
		if _, after, ok := strings.Cut(s, sep); ok {
			return strings.TrimSpace(after)
		}
	}
	return ""
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	raw := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	var out []string
	for _, l := range raw {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
