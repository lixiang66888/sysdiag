package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// DockerCollector inspects Docker engine status, containers (filtering pause sandboxes),
// abnormal container inspect/logs drill-down, and bloated json logs (strictly read-only).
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

	// 3. Disk usage & bloated container log blind-spot check.
	items = append(items, runCommandItem(ctx, cfg.Runner, "Docker Disk Usage", "docker", "system", "df"))
	items = append(items, collectDockerBloatedLogs(cfg))

	// 4. All containers inventory (filter out K8s pause sandboxes for readability).
	psItem := runCommandItem(
		ctx, cfg.Runner, "Containers (docker ps -a)",
		"docker", "ps", "-a", "--format",
		"{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}",
	)
	rawPS := psItem.Output
	if psItem.Status == model.StatusOK || psItem.Status == model.StatusPartial {
		filtered, pauseCount := filterPauseContainers(psItem.Output)
		out, trunc := headLines(filtered, 60)
		if pauseCount > 0 {
			out = fmt.Sprintf("%s\n[filtered %d k8s pause sandbox containers]", out, pauseCount)
		}
		psItem.Output = strings.TrimSpace(out)
		psItem.Truncated = psItem.Truncated || trunc
	}
	items = append(items, psItem)

	// 5. Point-in-time container resource snapshot (optional skip for fast cron runs; filter pause containers).
	if !cfg.SkipDockerStats {
		stats := runCommandItem(
			ctx, cfg.Runner, "Container Resource Stats",
			"docker", "stats", "--no-stream", "--format",
			"table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.PIDs}}",
		)
		if stats.Status == model.StatusOK || stats.Status == model.StatusPartial {
			filtered, _ := filterPauseStats(stats.Output)
			out, trunc := headLines(filtered, 30)
			stats.Output = out
			stats.Truncated = stats.Truncated || trunc
		}
		items = append(items, stats)
	}

	// 6. Auto drill-down on up to 5 abnormal containers (inspect OOMKilled/ExitCode/RestartCount + logs).
	if psItem.Status == model.StatusOK {
		abnormal := findAbnormalContainers(rawPS, 5)
		for _, c := range abnormal {
			insp := runCommandItem(
				ctx, cfg.Runner,
				fmt.Sprintf("Abnormal Container Inspect: %s (%s)", c.name, c.status),
				"docker", "inspect", "--format",
				"Status={{.State.Status}} ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} RestartCount={{.RestartCount}} MemLimit={{.HostConfig.Memory}} FinishedAt={{.State.FinishedAt}} Error={{.State.Error}}",
				c.id,
			)
			insp.HasIssue = true
			items = append(items, insp)

			logItem := runCommandItem(
				ctx, cfg.Runner,
				fmt.Sprintf("Abnormal Container Logs: %s (%s)", c.name, c.status),
				"docker", "logs", "--tail", "30", "--timestamps", c.id,
			)
			if strings.Contains(strings.ToLower(logItem.Output), "configured logging driver does not support reading") {
				logItem.Status = model.StatusSkipped
				logItem.Error = "logging driver does not support docker logs"
				logItem.Output = ""
			} else {
				logItem.HasIssue = true
			}
			items = append(items, logItem)
		}
	}

	return finalizeSection("docker", start, items)
}

type containerRef struct {
	id     string
	name   string
	status string
}

func filterPauseContainers(psOutput string) (string, int) {
	var kept []string
	paused := 0
	for _, line := range splitLines(psOutput) {
		parts := strings.Split(line, "\t")
		if len(parts) >= 3 && (strings.HasPrefix(parts[1], "k8s_POD_") || strings.Contains(parts[2], "/pause:")) {
			paused++
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n"), paused
}

func filterPauseStats(statsOutput string) (string, int) {
	lines := splitLines(statsOutput)
	if len(lines) <= 1 {
		return statsOutput, 0
	}
	kept := []string{lines[0]}
	paused := 0
	for _, line := range lines[1:] {
		if strings.HasPrefix(strings.TrimSpace(line), "k8s_POD_") {
			paused++
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n"), paused
}

func findAbnormalContainers(psOutput string, limit int) []containerRef {
	var out []containerRef
	for _, line := range splitLines(psOutput) {
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		id, name, status := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[3])
		if strings.HasPrefix(name, "k8s_POD_") {
			continue
		}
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
