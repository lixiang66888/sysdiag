package analyzer

import (
	"strings"
	"testing"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

func TestAnalyzeEnvironmentDatabasesAndBlindSpots(t *testing.T) {
	rep := &model.Report{
		Version:     "0.2.0",
		GeneratedAt: time.Now().UTC(),
		Host:        model.HostInfo{Hostname: "k8s-master", OS: "linux", Arch: "amd64", NumCPU: 4},
		Errors: []model.ErrorInput{
			{Source: "inline", Content: "connect failed rediss://:secret@redis.prod.internal:6379/0"},
		},
		Sections: []model.Section{
			{
				Name:   "system",
				Status: model.StatusOK,
				Items: []model.Item{
					{Title: "OS Release", Status: model.StatusOK, Output: `PRETTY_NAME="CentOS Linux 7 (Core)"`},
					{Title: "Kernel & Architecture", Status: model.StatusOK, Output: "Linux k8s-master 6.2.1-1.el7.elrepo.x86_64 #1 SMP x86_64 GNU/Linux"},
					{Title: "Virtualization & Container Runtime Context", Status: model.StatusOK, Output: "VMware VM"},
					{Title: "Memory Usage", Status: model.StatusOK, Output: "total used free shared buff/cache available\nMem: 3.8G 3.5G 80M 4M 220M 250M\nSwap: 0B 0B 0B"},
					{Title: "Proc Meminfo (Top Lines)", Status: model.StatusOK, Output: "MemTotal: 4000000 kB\nMemAvailable: 250000 kB"},
					{Title: "Filesystem Disk Space", Status: model.StatusOK, Output: "Filesystem Type Size Used Avail Use% Mounted on\n/dev/sda1 xfs 100G 96G 4G 96% /"},
					{Title: "Read-Only Local Mounts Check", Status: model.StatusOK, HasIssue: true, Output: "/dev/sdb1 on /data (ext4, ro)"},
					{Title: "Deleted Open Files (>100MB)", Status: model.StatusOK, HasIssue: true, Output: "pid=2210 comm=java size=2.4GiB path=/var/log/app.log (deleted)"},
					{Title: "TLS & Kubernetes Certificate Expiry", Status: model.StatusOK, HasIssue: true, Output: "[EXPIRING] /etc/kubernetes/pki/apiserver.crt cn=\"kube-apiserver\" expires=2026-12-12 (days_left=3)"},
					{Title: "Kernel Errors (dmesg)", Status: model.StatusOK, Output: "[Wed] Bluetooth: hci0: Opcode 0x c12 failed: -38\n[Wed] Out of memory: Killed process 2841 (worker)"},
				},
			},
			{
				Name:   "network",
				Status: model.StatusOK,
				Items: []model.Item{
					{Title: "IP Addresses (ip -br addr)", Status: model.StatusOK, Output: "lo UNKNOWN 127.0.0.1/8\nens33 UP 192.168.100.200/24"},
					{Title: "TCP Connections (ss -tnp)", Status: model.StatusOK, Output: "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nSYN-SENT 0 1 192.168.100.200:41200 10.0.1.20:3306 users:((\"api-svc\",pid=999,fd=11))\nESTAB 0 0 127.0.0.1:41201 127.0.0.1:5432 users:((\"api-svc\",pid=999,fd=12))"},
					{Title: "Unix Domain Sockets (ss -xnp)", Status: model.StatusOK, Output: "u_str ESTAB 0 0 /var/lib/mysql/mysql.sock 12345"},
					{Title: "Conntrack & TCP Listen Queue Health", Status: model.StatusOK, HasIssue: true, Output: "nf_conntrack: 240000 / 262144 (91.6%)\nTcpExt: ListenOverflows=4 ListenDrops=4"},
					{Title: "Firewalld State", Status: model.StatusOK, Output: "not running"},
				},
			},
			{
				Name:   "systemd",
				Status: model.StatusOK,
				Items: []model.Item{
					{Title: "Systemd System State", Status: model.StatusOK, HasIssue: true, Output: "degraded"},
					{Title: "Failed Systemd Units", Status: model.StatusOK, HasIssue: true, Output: "kdump.service loaded failed failed Crash recovery"},
				},
			},
			{
				Name:   "k8s",
				Status: model.StatusOK,
				Items: []model.Item{
					{Title: "Cluster Nodes", Status: model.StatusOK, Output: "NAME STATUS ROLES AGE VERSION\nk8s-master Ready control-plane,master 216d v1.23.7\nk8s-node1 NotReady <none> 216d v1.23.7"},
					{Title: "Recent Warning Events", Status: model.StatusOK, Output: "NAMESPACE LAST SEEN TYPE REASON OBJECT MESSAGE\ndefault 125d Warning NodeNotReady pod/x Node is not ready"},
				},
			},
		},
	}

	Analyze(rep)

	if rep.Environment.OSPretty != "CentOS Linux 7 (Core)" || rep.Environment.Virtualization != "VMware VM" {
		t.Fatalf("unexpected environment profile: %+v", rep.Environment)
	}
	if !strings.Contains(rep.Environment.Kubernetes, "1/2 nodes Ready") {
		t.Errorf("expected K8s summary with 1/2 nodes Ready, got %q", rep.Environment.Kubernetes)
	}
	if rep.Environment.Firewall != "firewalld: not running" {
		t.Errorf("unexpected firewall summary: %q", rep.Environment.Firewall)
	}

	// Verify 4 database connections detected (MySQL TCP SYN-SENT, Postgres loopback TCP, MySQL unix socket, Redis TLS DSN).
	if len(rep.Environment.Databases) < 4 {
		t.Fatalf("expected >=4 detected database connections, got %+v", rep.Environment.Databases)
	}

	if rep.Health.Status != model.SeverityCritical {
		t.Fatalf("expected CRITICAL health status, got %s", rep.Health.Status)
	}

	// Check specific findings exist and kdump.service is WARN (not CRITICAL), stale 125d event is INFO.
	seenTitles := make(map[string]model.Severity)
	for _, f := range rep.Findings {
		seenTitles[f.Category+":"+f.Title] = f.Severity
	}
	foundRO, foundDeleted, foundCert, foundDBSyn, foundKdumpWarn, foundNotReady := false, false, false, false, false, false
	for _, f := range rep.Findings {
		switch {
		case strings.Contains(f.Title, "Read-Only") && f.Severity == model.SeverityCritical:
			foundRO = true
		case strings.Contains(f.Title, "Deleted files") && f.Severity == model.SeverityCritical:
			foundDeleted = true
		case strings.Contains(f.Title, "certificate") && f.Severity == model.SeverityCritical:
			foundCert = true
		case strings.Contains(f.Title, "SYN-SENT") && f.Severity == model.SeverityCritical:
			foundDBSyn = true
		case f.Category == "systemd" && f.Severity == model.SeverityWarn:
			foundKdumpWarn = true
		case strings.Contains(f.Title, "NotReady") && f.Severity == model.SeverityCritical:
			foundNotReady = true
		}
	}
	if !foundRO || !foundDeleted || !foundCert || !foundDBSyn || !foundKdumpWarn || !foundNotReady {
		t.Fatalf("missing expected findings: ro=%v del=%v cert=%v dbSyn=%v kdumpWarn=%v notReady=%v\nall=%+v",
			foundRO, foundDeleted, foundCert, foundDBSyn, foundKdumpWarn, foundNotReady, rep.Findings)
	}
}

func TestAnalyzeHealthyHostIsCleanOK(t *testing.T) {
	rep := &model.Report{
		Version:     "0.2.0",
		GeneratedAt: time.Now().UTC(),
		Host:        model.HostInfo{Hostname: "healthy-01", OS: "linux", Arch: "amd64", NumCPU: 4},
		Sections: []model.Section{
			{
				Name:   "system",
				Status: model.StatusOK,
				Items: []model.Item{
					{Title: "Filesystem Disk Space", Status: model.StatusOK, Output: "Filesystem Type Size Used Avail Use% Mounted on\n/dev/sda1 xfs 100G 11G 89G 11% /"},
					{Title: "Proc Meminfo (Top Lines)", Status: model.StatusOK, Output: "MemTotal: 4000000 kB\nMemAvailable: 2500000 kB"},
					{Title: "Proc Loadavg", Status: model.StatusOK, Output: "0.20 0.25 0.30 1/200 1234"},
					{Title: "Kernel Errors (dmesg)", Status: model.StatusOK, Output: "[Wed] Bluetooth: hci0: Opcode 0x c12 failed: -38"},
				},
			},
		},
	}

	Analyze(rep)

	if rep.Health.Status != model.SeverityOK || len(rep.Findings) != 0 {
		t.Fatalf("expected healthy host to have OK status and 0 findings, got status=%s findings=%+v", rep.Health.Status, rep.Findings)
	}
	if rep.Health.IssueChecks != 0 || rep.Health.NormalChecks != 4 {
		t.Fatalf("unexpected health check counts: %+v", rep.Health)
	}
}
