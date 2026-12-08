package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// SystemdCollector inspects systemd health, failed units, targeted unit statuses, and recent error journal entries.
type SystemdCollector struct{}

func (SystemdCollector) Name() string { return "systemd" }

func (SystemdCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	if _, err := cfg.Runner.LookPath("systemctl"); err != nil {
		items = append(items, model.Item{
			Title:  "Systemd Availability",
			Status: model.StatusSkipped,
			Error:  "systemctl not found",
		})
		return finalizeSection("systemd", start, items)
	}

	// 1. Overall systemd health (note: returns non-zero when "degraded", which is informative!).
	items = append(items, runCommandItem(ctx, cfg.Runner, "Systemd System State", "systemctl", "is-system-running"))

	// 2. Failed units.
	items = append(items, runCommandItem(ctx, cfg.Runner, "Failed Systemd Units", "systemctl", "--failed", "--no-pager", "--no-legend"))

	// 3. Running services count/list (capped).
	running := runCommandItem(ctx, cfg.Runner, "Active Services (Top 50)", "systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend")
	if running.Status == model.StatusOK || running.Status == model.StatusPartial {
		out, trunc := headLines(running.Output, 50)
		running.Output = out
		running.Truncated = running.Truncated || trunc
	}
	items = append(items, running)

	// 4. User-specified target units.
	for _, u := range cfg.SystemdUnits {
		unit := strings.TrimSpace(u)
		if unit == "" {
			continue
		}
		items = append(items, runCommandItem(
			ctx,
			cfg.Runner,
			fmt.Sprintf("Unit Status: %s", unit),
			"systemctl", "status", unit, "--no-pager", "-n", "20",
		))
	}

	// 5. Recent journald error entries.
	if _, err := cfg.Runner.LookPath("journalctl"); err == nil {
		lines := fmt.Sprintf("%d", minInt(cfg.LogLines, 60))
		items = append(items, runCommandItem(
			ctx,
			cfg.Runner,
			"Journalctl Recent Errors (err..emerg)",
			"journalctl", "-p", "err..emerg", "-n", lines, "--no-pager",
		))
	}

	return finalizeSection("systemd", start, items)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
