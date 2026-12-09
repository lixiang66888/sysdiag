package collector

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// NetworkCollector gathers strictly read-only network interface, routing, DNS, socket, outbound DB/TCP, conntrack, and firewall state.
type NetworkCollector struct{}

func (NetworkCollector) Name() string { return "network" }

func (NetworkCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	// 1. Pure Go interface & address inventory (cross-platform).
	items = append(items, collectGoNetInterfaces())

	// 2. Linux IP addresses and routing table.
	items = append(items, runCommandItem(ctx, cfg.Runner, "IP Addresses (ip -br addr)", "ip", "-br", "addr"))
	items = append(items, runCommandItem(ctx, cfg.Runner, "Routing Table (ip route)", "ip", "route", "show"))

	// 3. DNS & hosts configuration.
	items = append(items, readFileItem(cfg, "DNS Configuration (/etc/resolv.conf)", "/etc/resolv.conf"))
	if hosts := readFileItem(cfg, "Hosts File (/etc/hosts)", "/etc/hosts"); hosts.Status == model.StatusOK {
		out, trunc := headLines(hosts.Output, 50)
		hosts.Output = out
		hosts.Truncated = hosts.Truncated || trunc
		items = append(items, hosts)
	} else {
		items = append(items, hosts)
	}

	// 4. Listening sockets and socket summary (prefer ss, fall back to netstat).
	ssSummary := runCommandItem(ctx, cfg.Runner, "Socket Summary (ss -s)", "ss", "-s")
	items = append(items, ssSummary)

	ssListen := runCommandItem(ctx, cfg.Runner, "Listening Ports (ss -tulnp)", "ss", "-tulnp")
	if ssListen.Status == model.StatusSkipped {
		netstat := runCommandItem(ctx, cfg.Runner, "Listening Ports (netstat -tulnp)", "netstat", "-tulnp")
		items = append(items, netstat)
	} else {
		out, trunc := headLines(ssListen.Output, 80)
		ssListen.Output = out
		ssListen.Truncated = ssListen.Truncated || trunc
		items = append(items, ssListen)
	}

	// 5. Active & problematic TCP connections + Unix sockets (feeds Database Connection Detection & CLOSE_WAIT/SYN-SENT checks).
	if _, err := cfg.Runner.LookPath("ss"); err == nil {
		ssTCP := runCommandItem(ctx, cfg.Runner, "TCP Connections (ss -tnp)", "ss", "-tnp", "state", "established", "state", "syn-sent", "state", "close-wait", "state", "time-wait")
		if ssTCP.Status == model.StatusError {
			// Fallback for older ss versions that don't accept multiple state filters.
			ssTCP = runCommandItem(ctx, cfg.Runner, "TCP Connections (ss -tnp)", "ss", "-tnp")
		}
		if ssTCP.Status == model.StatusOK || ssTCP.Status == model.StatusPartial {
			out, trunc := headLines(ssTCP.Output, 200)
			ssTCP.Output = out
			ssTCP.Truncated = ssTCP.Truncated || trunc
		}
		items = append(items, ssTCP)

		ssUnix := runCommandItem(ctx, cfg.Runner, "Unix Domain Sockets (ss -xnp)", "ss", "-xnp")
		if ssUnix.Status == model.StatusOK || ssUnix.Status == model.StatusPartial {
			ssUnix.Output = filterRelevantUnixSockets(ssUnix.Output)
		}
		items = append(items, ssUnix)
	}

	// 6. Netfilter conntrack & TCP listen queue overflow blind-spot check.
	items = append(items, collectConntrackAndTCPDrops(cfg))

	// 7. Read-only firewall state (normalize "not running" as StatusOK rather than an error).
	if _, err := cfg.Runner.LookPath("ufw"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "UFW Firewall Status", "ufw", "status"))
	}
	if _, err := cfg.Runner.LookPath("firewall-cmd"); err == nil {
		fw := runCommandItem(ctx, cfg.Runner, "Firewalld State", "firewall-cmd", "--state")
		if strings.Contains(strings.ToLower(fw.Output), "not running") {
			fw.Status = model.StatusOK
			fw.Error = ""
		}
		items = append(items, fw)
	}
	if _, err := cfg.Runner.LookPath("nft"); err == nil {
		nft := runCommandItem(ctx, cfg.Runner, "nftables Ruleset (Summary)", "nft", "list", "tables")
		items = append(items, nft)
	}

	return finalizeSection("network", start, items)
}

func filterRelevantUnixSockets(raw string) string {
	keywords := []string{
		"mysql", "mariadb", "pgsql", "postgres", "redis", "valkey",
		"mongo", "docker.sock", "containerd.sock", "crio.sock", "dockershim",
		"pgbouncer", "proxysql", "php-fpm",
	}
	lines := splitLines(raw)
	if len(lines) == 0 {
		return ""
	}
	var out []string
	for _, line := range lines {
		low := strings.ToLower(line)
		for _, kw := range keywords {
			if strings.Contains(low, kw) {
				out = append(out, line)
				break
			}
		}
		if len(out) >= 60 {
			break
		}
	}
	if len(out) == 0 {
		return "no database/runtime unix sockets matched"
	}
	return strings.Join(out, "\n")
}

func collectGoNetInterfaces() model.Item {
	start := time.Now()
	ifaces, err := net.Interfaces()
	if err != nil {
		return model.Item{
			Title:      "Network Interfaces (Go net)",
			Status:     model.StatusError,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var b strings.Builder
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		addrStrs := make([]string, 0, len(addrs))
		for _, a := range addrs {
			addrStrs = append(addrStrs, a.String())
		}
		fmt.Fprintf(&b, "%s mtu=%d flags=[%s] addrs=[%s]\n",
			iface.Name, iface.MTU, iface.Flags.String(), strings.Join(addrStrs, ", "))
	}

	return model.Item{
		Title:      "Network Interfaces (Go net)",
		Status:     model.StatusOK,
		Output:     strings.TrimSpace(b.String()),
		DurationMs: time.Since(start).Milliseconds(),
	}
}
