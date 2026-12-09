package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// SystemdCollector inspects systemd health, failed units (with automatic drill-down), targeted units, and journal errors.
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

	// 1. Overall systemd health (returns exit 1 when "degraded", which is informative, not a collection failure).
	stateItem := runCommandItem(ctx, cfg.Runner, "Systemd System State", "systemctl", "is-system-running")
	if strings.TrimSpace(stateItem.Output) != "" {
		stateItem.Status = model.StatusOK
		stateItem.Error = ""
		if strings.TrimSpace(stateItem.Output) != "running" {
			stateItem.HasIssue = true
		}
	}
	items = append(items, stateItem)

	// 2. Failed units + automatic drill-down for up to 3 failed units.
	failedItem := runCommandItem(ctx, cfg.Runner, "Failed Systemd Units", "systemctl", "--failed", "--no-pager", "--no-legend")
	var failedUnits []string
	if failedItem.Status == model.StatusOK && strings.TrimSpace(failedItem.Output) != "" {
		failedItem.HasIssue = true
		for _, line := range splitLines(failedItem.Output) {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			unit := strings.TrimLeft(fields[0], "●*×")
			if unit == "" && len(fields) > 1 {
				unit = fields[1]
			}
			if unit != "" {
				failedUnits = append(failedUnits, unit)
			}
		}
	}
	items = append(items, failedItem)

	// 3. Running services count/list (capped).
	running := runCommandItem(ctx, cfg.Runner, "Active Services (Top 50)", "systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend")
	if running.Status == model.StatusOK || running.Status == model.StatusPartial {
		out, trunc := headLines(running.Output, 50)
		running.Output = out
		running.Truncated = running.Truncated || trunc
	}
	items = append(items, running)

	// 4. User-specified target units + auto drill-down on failed units (deduplicated).
	inspected := make(map[string]bool)
	for _, u := range cfg.SystemdUnits {
		unit := strings.TrimSpace(u)
		if unit == "" || inspected[unit] {
			continue
		}
		inspected[unit] = true
		st := runCommandItem(ctx, cfg.Runner, fmt.Sprintf("Unit Status: %s", unit), "systemctl", "status", unit, "--no-pager", "-n", "20")
		if strings.TrimSpace(st.Output) != "" && st.Status == model.StatusPartial {
			st.HasIssue = true
		}
		items = append(items, st)
	}

	drilled := 0
	for _, unit := range failedUnits {
		if inspected[unit] {
			continue
		}
		inspected[unit] = true
		st := runCommandItem(ctx, cfg.Runner, fmt.Sprintf("Failed Unit Detail: %s", unit), "systemctl", "status", unit, "--no-pager", "-n", "15")
		st.HasIssue = true
		if strings.TrimSpace(st.Output) != "" {
			st.Status = model.StatusOK
			st.Error = ""
		}
		items = append(items, st)
		drilled++
		if drilled >= 3 {
			break
		}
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
