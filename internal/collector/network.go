package collector

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// NetworkCollector gathers strictly read-only network interface, routing, DNS, socket, and firewall state.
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

	// 5. Read-only firewall state (only run commands that exist).
	if _, err := cfg.Runner.LookPath("ufw"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "UFW Firewall Status", "ufw", "status"))
	}
	if _, err := cfg.Runner.LookPath("firewall-cmd"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Firewalld State", "firewall-cmd", "--state"))
	}
	if _, err := cfg.Runner.LookPath("nft"); err == nil {
		nft := runCommandItem(ctx, cfg.Runner, "nftables Ruleset (Summary)", "nft", "list", "tables")
		items = append(items, nft)
	}

	return finalizeSection("network", start, items)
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
