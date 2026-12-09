package collector

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// collectVirtualization identifies whether the host is bare-metal, a VM, a Docker container, or a K8s Pod.
func collectVirtualization(cfg *Config) model.Item {
	start := time.Now()
	var hints []string

	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		hints = append(hints, "Kubernetes Pod")
	}
	if _, _, err := cfg.ReadFile("/.dockerenv", 64); err == nil {
		hints = append(hints, "Docker Container")
	}
	if cg, _, err := cfg.ReadFile("/proc/1/cgroup", 4096); err == nil {
		low := strings.ToLower(cg)
		if strings.Contains(low, "kubepods") && !containsString(hints, "Kubernetes Pod") {
			hints = append(hints, "Kubernetes Pod")
		} else if (strings.Contains(low, "docker") || strings.Contains(low, "containerd")) && !containsString(hints, "Docker Container") {
			hints = append(hints, "Container")
		}
	}

	vendor, _, _ := cfg.ReadFile("/sys/class/dmi/id/sys_vendor", 256)
	product, _, _ := cfg.ReadFile("/sys/class/dmi/id/product_name", 256)
	v := strings.TrimSpace(vendor)
	p := strings.TrimSpace(product)
	combined := strings.ToLower(v + " " + p)

	switch {
	case strings.Contains(combined, "vmware"):
		hints = append(hints, "VMware VM")
	case strings.Contains(combined, "kvm") || strings.Contains(combined, "qemu"):
		hints = append(hints, "KVM/QEMU VM")
	case strings.Contains(combined, "virtualbox"):
		hints = append(hints, "VirtualBox VM")
	case strings.Contains(combined, "microsoft corporation") && strings.Contains(combined, "virtual"):
		hints = append(hints, "Hyper-V / Azure VM")
	case strings.Contains(combined, "amazon ec2") || strings.Contains(combined, "xen"):
		hints = append(hints, "AWS EC2 / Xen VM")
	case strings.Contains(combined, "alibaba") || strings.Contains(combined, "aliyun"):
		hints = append(hints, "Alibaba Cloud ECS")
	case strings.Contains(combined, "tencent"):
		hints = append(hints, "Tencent Cloud CVM")
	case strings.Contains(combined, "huawei"):
		hints = append(hints, "Huawei Cloud ECS")
	case strings.Contains(combined, "google"):
		hints = append(hints, "GCP Compute Engine")
	case v != "" || p != "":
		hints = append(hints, strings.TrimSpace(v+" "+p))
	}

	if len(hints) == 0 {
		return model.Item{
			Title:      "Virtualization & Container Runtime Context",
			Status:     model.StatusSkipped,
			Error:      "no virtualization or container metadata detected",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	return model.Item{
		Title:      "Virtualization & Container Runtime Context",
		Status:     model.StatusOK,
		Output:     strings.Join(hints, " | "),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

// collectReadOnlyMounts detects local writable filesystems unexpectedly remounted read-only.
func collectReadOnlyMounts(cfg *Config) model.Item {
	start := time.Now()
	raw, _, err := cfg.ReadFile("/proc/mounts", 64*1024)
	if err != nil {
		return model.Item{
			Title:      "Read-Only Local Mounts Check",
			SourcePath: "/proc/mounts",
			Status:     model.StatusSkipped,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	localFS := map[string]bool{
		"ext2": true, "ext3": true, "ext4": true,
		"xfs": true, "btrfs": true, "zfs": true, "jfs": true, "reiserfs": true,
	}

	var roMounts []string
	for _, line := range splitLines(raw) {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dev, mp, fsType, opts := fields[0], fields[1], fields[2], fields[3]
		if !localFS[fsType] {
			continue
		}
		if strings.HasPrefix(mp, "/boot") || strings.HasPrefix(mp, "/snap") || strings.Contains(mp, "/kubelet/") {
			continue
		}
		for _, opt := range strings.Split(opts, ",") {
			if opt == "ro" {
				roMounts = append(roMounts, fmt.Sprintf("%s on %s (%s, ro)", dev, mp, fsType))
				break
			}
		}
	}

	out := "none"
	hasIssue := false
	if len(roMounts) > 0 {
		out = strings.Join(roMounts, "\n")
		hasIssue = true
	}
	return model.Item{
		Title:      "Read-Only Local Mounts Check",
		SourcePath: "/proc/mounts",
		Status:     model.StatusOK,
		HasIssue:   hasIssue,
		Output:     out,
		DurationMs: time.Since(start).Milliseconds(),
	}
}

// collectDeletedOpenFiles scans /proc/<pid>/fd on Linux for unlinked files >= 100MB still held open.
func collectDeletedOpenFiles() model.Item {
	start := time.Now()
	if runtime.GOOS != "linux" {
		return model.Item{
			Title:      "Deleted Open Files (>100MB)",
			Status:     model.StatusSkipped,
			Error:      "supported on linux /proc only",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	const minBytes = 100 * 1024 * 1024
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return model.Item{
			Title:      "Deleted Open Files (>100MB)",
			Status:     model.StatusSkipped,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	type hit struct {
		pid  string
		comm string
		path string
		size int64
	}
	var hits []hit
	seen := make(map[string]bool)

	for _, e := range entries {
		if !e.IsDir() || !isNumeric(e.Name()) {
			continue
		}
		pid := e.Name()
		fdDir := filepath.Join("/proc", pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var comm string
		for _, fd := range fds {
			fdPath := filepath.Join(fdDir, fd.Name())
			target, err := os.Readlink(fdPath)
			if err != nil || !strings.HasSuffix(target, " (deleted)") {
				continue
			}
			// Ignore pseudo files like memfd / SYSV / anon_inode.
			if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "/memfd:") || strings.HasPrefix(target, "/SYSV") {
				continue
			}
			fi, err := os.Stat(fdPath)
			if err != nil || fi.Size() < minBytes {
				continue
			}
			key := pid + ":" + target
			if seen[key] {
				continue
			}
			seen[key] = true
			if comm == "" {
				b, _ := os.ReadFile(filepath.Join("/proc", pid, "comm"))
				comm = strings.TrimSpace(string(b))
			}
			hits = append(hits, hit{pid: pid, comm: comm, path: target, size: fi.Size()})
		}
	}

	sort.Slice(hits, func(i, j int) bool { return hits[i].size > hits[j].size })
	if len(hits) > 15 {
		hits = hits[:15]
	}

	if len(hits) == 0 {
		return model.Item{
			Title:      "Deleted Open Files (>100MB)",
			Status:     model.StatusOK,
			Output:     "none",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var b strings.Builder
	for _, h := range hits {
		fmt.Fprintf(&b, "pid=%s comm=%s size=%s path=%s\n", h.pid, h.comm, formatBytesIEC(h.size), h.path)
	}
	return model.Item{
		Title:      "Deleted Open Files (>100MB)",
		Status:     model.StatusOK,
		HasIssue:   true,
		Output:     strings.TrimSpace(b.String()),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

// collectProcessFDExhaustion checks /proc/<pid>/fd count against each process's soft Max open files limit.
func collectProcessFDExhaustion() model.Item {
	start := time.Now()
	if runtime.GOOS != "linux" {
		return model.Item{
			Title:      "Process FD Exhaustion (>=80%)",
			Status:     model.StatusSkipped,
			Error:      "supported on linux /proc only",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return model.Item{
			Title:      "Process FD Exhaustion (>=80%)",
			Status:     model.StatusSkipped,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var alerts []string
	for _, e := range entries {
		if !e.IsDir() || !isNumeric(e.Name()) {
			continue
		}
		pid := e.Name()
		fds, err := os.ReadDir(filepath.Join("/proc", pid, "fd"))
		if err != nil || len(fds) < 64 {
			continue
		}
		limBytes, err := os.ReadFile(filepath.Join("/proc", pid, "limits"))
		if err != nil {
			continue
		}
		soft := parseMaxOpenFilesSoftLimit(string(limBytes))
		if soft <= 0 {
			continue
		}
		pct := float64(len(fds)) * 100.0 / float64(soft)
		if pct >= 80.0 {
			commB, _ := os.ReadFile(filepath.Join("/proc", pid, "comm"))
			comm := strings.TrimSpace(string(commB))
			alerts = append(alerts, fmt.Sprintf("pid=%s comm=%s fds=%d/%d (%.1f%%)", pid, comm, len(fds), soft, pct))
		}
	}

	if len(alerts) == 0 {
		return model.Item{
			Title:      "Process FD Exhaustion (>=80%)",
			Status:     model.StatusOK,
			Output:     "none",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	return model.Item{
		Title:      "Process FD Exhaustion (>=80%)",
		Status:     model.StatusOK,
		HasIssue:   true,
		Output:     strings.Join(alerts, "\n"),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func parseMaxOpenFilesSoftLimit(limitsText string) int {
	for _, line := range splitLines(limitsText) {
		if strings.HasPrefix(line, "Max open files") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "Max open files"))
			fields := strings.Fields(rest)
			if len(fields) >= 1 && fields[0] != "unlimited" {
				if v, err := strconv.Atoi(fields[0]); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

// collectConntrackAndTCPDrops inspects netfilter conntrack table utilization and TCP listen queue drops.
func collectConntrackAndTCPDrops(cfg *Config) model.Item {
	start := time.Now()
	var lines []string
	hasIssue := false

	cntRaw, _, cntErr := cfg.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count", 128)
	maxRaw, _, maxErr := cfg.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max", 128)
	if cntErr == nil && maxErr == nil {
		cnt, err1 := strconv.Atoi(strings.TrimSpace(cntRaw))
		maxV, err2 := strconv.Atoi(strings.TrimSpace(maxRaw))
		if err1 == nil && err2 == nil && maxV > 0 {
			pct := float64(cnt) * 100.0 / float64(maxV)
			lines = append(lines, fmt.Sprintf("nf_conntrack: %d / %d (%.1f%%)", cnt, maxV, pct))
			if pct >= 80.0 {
				hasIssue = true
			}
		}
	}

	netstatRaw, _, nsErr := cfg.ReadFile("/proc/net/netstat", 64*1024)
	if nsErr == nil {
		overflows, drops := parseTCPListenDrops(netstatRaw)
		if overflows >= 0 || drops >= 0 {
			lines = append(lines, fmt.Sprintf("TcpExt: ListenOverflows=%d ListenDrops=%d", overflows, drops))
			if overflows > 0 || drops > 0 {
				hasIssue = true
			}
		}
	}

	if len(lines) == 0 {
		return model.Item{
			Title:      "Conntrack & TCP Listen Queue Health",
			Status:     model.StatusSkipped,
			Error:      "conntrack/netstat proc files unavailable",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	return model.Item{
		Title:      "Conntrack & TCP Listen Queue Health",
		Status:     model.StatusOK,
		HasIssue:   hasIssue,
		Output:     strings.Join(lines, "\n"),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func parseTCPListenDrops(netstat string) (int64, int64) {
	lines := splitLines(netstat)
	for i := 0; i+1 < len(lines); i++ {
		if strings.HasPrefix(lines[i], "TcpExt:") && strings.HasPrefix(lines[i+1], "TcpExt:") {
			keys := strings.Fields(lines[i])
			vals := strings.Fields(lines[i+1])
			if len(keys) != len(vals) {
				continue
			}
			var overflows, drops int64 = -1, -1
			for idx := 1; idx < len(keys); idx++ {
				switch keys[idx] {
				case "ListenOverflows":
					if v, err := strconv.ParseInt(vals[idx], 10, 64); err == nil {
						overflows = v
					}
				case "ListenDrops":
					if v, err := strconv.ParseInt(vals[idx], 10, 64); err == nil {
						drops = v
					}
				}
			}
			return overflows, drops
		}
	}
	return -1, -1
}

var defaultCertGlobs = []string{
	"/etc/kubernetes/pki/*.crt",
	"/etc/kubernetes/pki/etcd/*.crt",
	"/var/lib/kubelet/pki/*.crt",
	"/etc/nginx/ssl/*.crt",
	"/etc/nginx/ssl/*.pem",
	"/etc/ssl/private/*.crt",
}

// collectExpiringCertificates inspects PEM certificates using pure Go crypto/x509 (no openssl binary needed).
func collectExpiringCertificates(cfg *Config) model.Item {
	start := time.Now()
	globs := append([]string{}, cfg.CertPaths...)
	globs = append(globs, defaultCertGlobs...)

	seen := make(map[string]bool)
	var paths []string
	for _, g := range globs {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if strings.ContainsAny(g, "*?[") {
			matches, err := cfg.Glob(g)
			if err == nil {
				for _, m := range matches {
					if !seen[m] {
						seen[m] = true
						paths = append(paths, m)
					}
				}
			}
		} else if !seen[g] {
			seen[g] = true
			paths = append(paths, g)
		}
	}

	if len(paths) == 0 {
		return model.Item{
			Title:      "TLS & Kubernetes Certificate Expiry",
			Status:     model.StatusSkipped,
			Error:      "no standard PKI/TLS certificate files found",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	now := time.Now().UTC()
	var alerts []string
	scanned := 0

	for _, p := range paths {
		raw, _, err := cfg.ReadFile(p, 64*1024)
		if err != nil {
			continue
		}
		data := []byte(raw)
		for {
			block, rest := pem.Decode(data)
			if block == nil {
				break
			}
			data = rest
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			scanned++
			daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
			if daysLeft <= 30 {
				state := "EXPIRING"
				if cert.NotAfter.Before(now) {
					state = "EXPIRED"
				}
				alerts = append(alerts, fmt.Sprintf("[%s] %s cn=%q expires=%s (days_left=%d)",
					state, p, cert.Subject.CommonName, cert.NotAfter.UTC().Format("2006-01-02"), daysLeft))
			}
			break // Check leaf cert in file.
		}
	}

	if scanned == 0 {
		return model.Item{
			Title:      "TLS & Kubernetes Certificate Expiry",
			Status:     model.StatusSkipped,
			Error:      "no readable X.509 certificates parsed",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	if len(alerts) == 0 {
		return model.Item{
			Title:      "TLS & Kubernetes Certificate Expiry",
			Status:     model.StatusOK,
			Output:     fmt.Sprintf("checked %d certificates: all valid (>30 days remaining)", scanned),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	sort.Strings(alerts)
	return model.Item{
		Title:      "TLS & Kubernetes Certificate Expiry",
		Status:     model.StatusOK,
		HasIssue:   true,
		Output:     strings.Join(alerts, "\n"),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

// collectDockerBloatedLogs flags any single Docker *-json.log file exceeding 500MB.
func collectDockerBloatedLogs(cfg *Config) model.Item {
	start := time.Now()
	const threshold = 500 * 1024 * 1024
	matches, err := cfg.Glob("/var/lib/docker/containers/*/*-json.log")
	if err != nil || len(matches) == 0 {
		return model.Item{
			Title:      "Docker Bloated Container Logs (>500MB)",
			Status:     model.StatusSkipped,
			Error:      "no readable docker json-log files found",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var big []string
	for _, p := range matches {
		fi, err := os.Stat(p)
		if err != nil || fi.Size() < threshold {
			continue
		}
		big = append(big, fmt.Sprintf("%s (%s)", p, formatBytesIEC(fi.Size())))
	}
	if len(big) == 0 {
		return model.Item{
			Title:      "Docker Bloated Container Logs (>500MB)",
			Status:     model.StatusOK,
			Output:     fmt.Sprintf("checked %d container log files: none >500MB", len(matches)),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	return model.Item{
		Title:      "Docker Bloated Container Logs (>500MB)",
		Status:     model.StatusOK,
		HasIssue:   true,
		Output:     strings.Join(big, "\n"),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func formatBytesIEC(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
