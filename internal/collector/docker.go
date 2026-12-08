package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// DockerCollector inspects Docker engine status, containers, resource usage, and abnormal container logs (read-only).
type DockerCollector struct{}

func (DockerCollector) Name() string { return "docker" }

func (DockerCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	if _, err := cfg.Runner.LookPath("docker"); err != nil {
		items = append(items, model.Item{
			Title:  "Docker CLI Availability",
			Status: model.StatusSkipped,
			Error:  "docker not found",
		})
		return finalizeSection("docker", start, items)
	}

	// 1. Docker engine version & basic daemon reachability.
	ver := runCommandItem(ctx, cfg.Runner, "Docker Version", "docker", "version", "--format", "Client={{.Client.Version}} Server={{if .Server}}{{.Server.Version}}{{else}}unreachable{{end}}")
	items = append(items, ver)

	// 2. Daemon info summary.
	items = append(items, runCommandItem(
		ctx, cfg.Runner, "Docker Info Summary",
		"docker", "info", "--format",
		"Containers={{.Containers}} Running={{.ContainersRunning}} Paused={{.ContainersPaused}} Stopped={{.ContainersStopped}} Images={{.Images}} Driver={{.Driver}} ServerVersion={{.ServerVersion}}",
	))

	// 3. Disk usage.
	items = append(items, runCommandItem(ctx, cfg.Runner, "Docker Disk Usage", "docker", "system", "df"))

	// 4. All containers inventory.
	psItem := runCommandItem(
		ctx, cfg.Runner, "Containers (docker ps -a)",
		"docker", "ps", "-a", "--format",
		"{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}",
	)
	if psItem.Status == model.StatusOK || psItem.Status == model.StatusPartial {
		out, trunc := headLines(psItem.Output, 60)
		psItem.Output = out
		psItem.Truncated = psItem.Truncated || trunc
	}
	items = append(items, psItem)

	// 5. Point-in-time container resource snapshot.
	stats := runCommandItem(
		ctx, cfg.Runner, "Container Resource Stats",
		"docker", "stats", "--no-stream", "--format",
		"table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.PIDs}}",
	)
	if stats.Status == model.StatusOK || stats.Status == model.StatusPartial {
		out, trunc := headLines(stats.Output, 30)
		stats.Output = out
		stats.Truncated = stats.Truncated || trunc
	}
	items = append(items, stats)

	// 6. Tail logs of up to 5 unhealthy / restarting / non-zero exited containers.
	if psItem.Status == model.StatusOK {
		abnormal := findAbnormalContainers(psItem.Output, 5)
		for _, c := range abnormal {
			items = append(items, runCommandItem(
				ctx, cfg.Runner,
				fmt.Sprintf("Abnormal Container Logs: %s (%s)", c.name, c.status),
				"docker", "logs", "--tail", "30", "--timestamps", c.id,
			))
		}
	}

	return finalizeSection("docker", start, items)
}

type containerRef struct {
	id     string
	name   string
	status string
}

func findAbnormalContainers(psOutput string, limit int) []containerRef {
	var out []containerRef
	for _, line := range splitLines(psOutput) {
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		id, name, status := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[3])
		lower := strings.ToLower(status)
		isAbnormal := strings.Contains(lower, "unhealthy") ||
			strings.Contains(lower, "restarting") ||
			strings.Contains(lower, "dead") ||
			(strings.Contains(lower, "exited") && !strings.Contains(lower, "exited (0)"))
		if isAbnormal {
			out = append(out, containerRef{id: id, name: name, status: status})
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}
