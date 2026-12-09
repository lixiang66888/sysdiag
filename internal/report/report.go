package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// Format represents a supported report rendering format.
type Format string

const (
	FormatMarkdown Format = "markdown"
	FormatJSON     Format = "json"
	FormatText     Format = "text"
)

// Options controls report rendering verbosity.
type Options struct {
	Verbose bool
}

// ParseFormat validates a user-provided format string.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "md", "markdown":
		return FormatMarkdown, nil
	case "json":
		return FormatJSON, nil
	case "txt", "text":
		return FormatText, nil
	default:
		return "", fmt.Errorf("unsupported format %q (valid: markdown, json, text)", s)
	}
}

// Render renders a Report with default concise options.
func Render(rep *model.Report, format Format) (string, error) {
	return RenderWithOptions(rep, format, Options{})
}

// RenderWithOptions renders a Report in concise (default) or verbose mode.
func RenderWithOptions(rep *model.Report, format Format, opts Options) (string, error) {
	switch format {
	case FormatJSON:
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	case FormatText:
		return renderText(rep, opts), nil
	case FormatMarkdown:
		return renderMarkdown(rep, opts), nil
	default:
		return "", fmt.Errorf("unsupported format %q", format)
	}
}

func renderMarkdown(rep *model.Report, opts Options) string {
	var b strings.Builder

	healthStatus := rep.Health.Status
	if healthStatus == "" {
		healthStatus = model.SeverityOK
	}

	fmt.Fprintf(&b, "# sysdiag Diagnostic Report (`%s`)\n\n", healthStatus)
	fmt.Fprintf(&b, "- **Version**: `%s` | **Generated At**: `%s`\n", rep.Version, rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "- **Health**: `%s` (critical=%d, warn=%d, info=%d)\n",
		healthStatus, rep.Health.CriticalCount, rep.Health.WarnCount, rep.Health.InfoCount)
	if rep.Redaction.Enabled {
		fmt.Fprintf(&b, "- **Redaction**: enabled (`%d` sensitive items redacted%s)\n",
			rep.Redaction.TotalMatches, formatRedactionCategories(rep.Redaction.ByCategory))
	} else {
		fmt.Fprintf(&b, "- **Redaction**: disabled\n")
	}
	b.WriteString("\n")

	// 1. Current Server Environment (ALWAYS at the very top!).
	b.WriteString("## Current Server Environment\n\n")
	b.WriteString("| Dimension | Value |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(&b, "| Host | `%s` (`%s/%s`, `%d` CPUs) |\n", rep.Host.Hostname, rep.Host.OS, rep.Host.Arch, rep.Host.NumCPU)
	writeEnvRow(&b, "OS", rep.Environment.OSPretty)
	writeEnvRow(&b, "Kernel", rep.Environment.Kernel)
	writeEnvRow(&b, "Virtualization", rep.Environment.Virtualization)
	writeEnvRow(&b, "CPU", rep.Environment.CPUModel)
	writeEnvRow(&b, "Memory", rep.Environment.MemorySummary)
	writeEnvRow(&b, "Disk", rep.Environment.DiskSummary)
	writeEnvRow(&b, "Load", rep.Environment.LoadAverage)
	if len(rep.Environment.PrimaryIPs) > 0 {
		writeEnvRow(&b, "Primary IP(s)", strings.Join(rep.Environment.PrimaryIPs, ", "))
	}
	writeEnvRow(&b, "Init / Services", rep.Environment.InitSystem)
	writeEnvRow(&b, "Firewall", rep.Environment.Firewall)
	writeEnvRow(&b, "Time Sync", rep.Environment.TimeSync)
	writeEnvRow(&b, "Containers", rep.Environment.Containers)
	writeEnvRow(&b, "Kubernetes", rep.Environment.Kubernetes)
	if len(rep.Environment.Middlewares) > 0 {
		writeEnvRow(&b, "Middlewares", strings.Join(rep.Environment.Middlewares, ", "))
	}
	b.WriteString("\n")

	// Detected Database Connections (if any).
	if len(rep.Environment.Databases) > 0 {
		b.WriteString("### Detected Database Connections\n\n")
		b.WriteString("| Type | Mode | Target | TLS | Processes | Socket States |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, db := range rep.Environment.Databases {
			tlsStr := "no"
			if db.TLS {
				tlsStr = "yes"
			}
			procs := "-"
			if len(db.Processes) > 0 {
				procs = strings.Join(db.Processes, ", ")
			}
			states := formatDBStates(db)
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s | %s | %s |\n",
				db.Type, db.Mode, db.Target, tlsStr, procs, states)
		}
		b.WriteString("\n")
	}

	// 2. Findings & Anomalies (Exception-Driven!).
	b.WriteString("## Findings & Anomalies\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("All routine checks passed — **no anomalies detected**.\n\n")
	} else {
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "- **[%s] [%s]** %s\n", f.Severity, f.Category, f.Title)
			if f.Detail != "" {
				b.WriteString("\n```text\n")
				b.WriteString(strings.TrimRight(f.Detail, "\n"))
				b.WriteString("\n```\n")
			}
			if f.Suggestion != "" {
				fmt.Fprintf(&b, "  - Next check: `%s`\n", f.Suggestion)
			}
			b.WriteString("\n")
		}
	}

	// 3. Reported Error Context (only when user supplied errors).
	if len(rep.Errors) > 0 {
		b.WriteString("## Reported Error Context\n\n")
		for _, e := range rep.Errors {
			truncNote := ""
			if e.Truncated {
				truncNote = " *(truncated)*"
			}
			fmt.Fprintf(&b, "### Source: `%s`%s\n\n", e.Source, truncNote)
			b.WriteString("```text\n")
			b.WriteString(strings.TrimRight(e.Content, "\n"))
			b.WriteString("\n```\n\n")
		}
	}

	// 4. AI Diagnostic Analysis (only when requested).
	if rep.AI != nil {
		b.WriteString("## AI Diagnostic Analysis\n\n")
		fmt.Fprintf(&b, "- **Provider**: `%s` | **Model**: `%s` | **Duration**: `%dms`\n", rep.AI.Provider, rep.AI.Model, rep.AI.DurationMs)
		if rep.AI.TotalTokens > 0 {
			fmt.Fprintf(&b, "- **Tokens**: prompt=`%d`, completion=`%d`, total=`%d`\n", rep.AI.PromptTokens, rep.AI.OutputTokens, rep.AI.TotalTokens)
		}
		b.WriteString("\n")
		if rep.AI.Error != "" {
			fmt.Fprintf(&b, "> **AI Analysis Error**: %s\n\n", rep.AI.Error)
		} else if rep.AI.DryRun {
			b.WriteString("### AI Dry-Run Prompt Preview\n\n```text\n")
			b.WriteString(rep.AI.PromptPreview)
			b.WriteString("\n```\n\n")
		} else if rep.AI.Content != "" {
			b.WriteString(strings.TrimSpace(rep.AI.Content))
			b.WriteString("\n\n")
		}
	}

	// 5. Evidence Details (concise: ONLY items with issues/errors; verbose: all collected sections).
	if opts.Verbose {
		b.WriteString("## Collected Diagnostics (Verbose)\n\n")
		for _, sec := range rep.Sections {
			fmt.Fprintf(&b, "### Module: `%s` (%s, %dms)\n\n", sec.Name, sec.Status, sec.DurationMs)
			if sec.Summary != "" {
				fmt.Fprintf(&b, "_Summary: %s_\n\n", sec.Summary)
			}
			for _, it := range sec.Items {
				renderMarkdownItem(&b, it)
			}
		}
	} else {
		issueSections := collectIssueSections(rep.Sections)
		if len(issueSections) > 0 {
			b.WriteString("## Issue Evidence Details\n\n")
			for _, sec := range issueSections {
				fmt.Fprintf(&b, "### Module: `%s` (%dms)\n\n", sec.Name, sec.DurationMs)
				for _, it := range sec.Items {
					renderMarkdownItem(&b, it)
				}
			}
		}
		fmt.Fprintf(&b, "_Concise mode: %d healthy check(s) and %d skipped check(s) omitted. Re-run with `--verbose` for full raw output._\n",
			rep.Health.NormalChecks, rep.Health.SkippedChecks)
	}

	return b.String()
}

func renderMarkdownItem(b *strings.Builder, it model.Item) {
	fmt.Fprintf(b, "#### %s [`%s`]\n\n", it.Title, it.Status)
	if it.Command != "" {
		fmt.Fprintf(b, "- Command: `%s`\n", it.Command)
	}
	if it.SourcePath != "" {
		fmt.Fprintf(b, "- File: `%s`\n", it.SourcePath)
	}
	if it.Error != "" {
		fmt.Fprintf(b, "- Note: `%s`\n", it.Error)
	}
	if it.Truncated {
		b.WriteString("- Output truncated to configured byte/line limit.\n")
	}
	if strings.TrimSpace(it.Output) != "" {
		b.WriteString("\n```text\n")
		b.WriteString(strings.TrimRight(it.Output, "\n"))
		b.WriteString("\n```\n")
	}
	b.WriteString("\n")
}

func renderText(rep *model.Report, opts Options) string {
	var b strings.Builder
	healthStatus := rep.Health.Status
	if healthStatus == "" {
		healthStatus = model.SeverityOK
	}

	fmt.Fprintf(&b, "=== sysdiag Report %s [%s] ===\n", rep.Version, healthStatus)
	fmt.Fprintf(&b, "Generated: %s | Critical=%d Warn=%d Info=%d\n",
		rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"),
		rep.Health.CriticalCount, rep.Health.WarnCount, rep.Health.InfoCount)
	if rep.Redaction.Enabled {
		fmt.Fprintf(&b, "Redaction: enabled (%d redacted%s)\n",
			rep.Redaction.TotalMatches, formatRedactionCategories(rep.Redaction.ByCategory))
	}
	b.WriteString("\n--- Current Server Environment ---\n")
	fmt.Fprintf(&b, "Host:           %s (%s/%s, %d CPUs)\n", rep.Host.Hostname, rep.Host.OS, rep.Host.Arch, rep.Host.NumCPU)
	writeTextKV(&b, "OS", rep.Environment.OSPretty)
	writeTextKV(&b, "Kernel", rep.Environment.Kernel)
	writeTextKV(&b, "Virtualization", rep.Environment.Virtualization)
	writeTextKV(&b, "Memory", rep.Environment.MemorySummary)
	writeTextKV(&b, "Disk", rep.Environment.DiskSummary)
	writeTextKV(&b, "Load", rep.Environment.LoadAverage)
	if len(rep.Environment.PrimaryIPs) > 0 {
		writeTextKV(&b, "Primary IP(s)", strings.Join(rep.Environment.PrimaryIPs, ", "))
	}
	writeTextKV(&b, "Init", rep.Environment.InitSystem)
	writeTextKV(&b, "Firewall", rep.Environment.Firewall)
	writeTextKV(&b, "Time Sync", rep.Environment.TimeSync)
	writeTextKV(&b, "Containers", rep.Environment.Containers)
	writeTextKV(&b, "Kubernetes", rep.Environment.Kubernetes)
	if len(rep.Environment.Middlewares) > 0 {
		writeTextKV(&b, "Middlewares", strings.Join(rep.Environment.Middlewares, ", "))
	}
	if len(rep.Environment.Databases) > 0 {
		b.WriteString("Databases:\n")
		for _, db := range rep.Environment.Databases {
			fmt.Fprintf(&b, "  - %s [%s] %s (%s)\n", db.Type, db.Mode, db.Target, formatDBStates(db))
		}
	}
	b.WriteString("\n")

	b.WriteString("--- Findings & Anomalies ---\n")
	if len(rep.Findings) == 0 {
		b.WriteString("OK: No anomalies detected.\n\n")
	} else {
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "[%s] [%s] %s\n", f.Severity, f.Category, f.Title)
			if f.Detail != "" {
				fmt.Fprintf(&b, "%s\n", strings.TrimRight(f.Detail, "\n"))
			}
			if f.Suggestion != "" {
				fmt.Fprintf(&b, "  -> Next: %s\n", f.Suggestion)
			}
			b.WriteString("\n")
		}
	}

	if len(rep.Errors) > 0 {
		b.WriteString("--- Reported Error Context ---\n")
		for _, e := range rep.Errors {
			fmt.Fprintf(&b, "[%s]\n%s\n\n", e.Source, strings.TrimRight(e.Content, "\n"))
		}
	}

	if rep.AI != nil {
		fmt.Fprintf(&b, "--- AI Diagnostic Analysis (%s / %s, %dms) ---\n", rep.AI.Provider, rep.AI.Model, rep.AI.DurationMs)
		if rep.AI.Error != "" {
			fmt.Fprintf(&b, "ERROR: %s\n\n", rep.AI.Error)
		} else if rep.AI.DryRun {
			fmt.Fprintf(&b, "[DRY-RUN PROMPT PREVIEW]\n%s\n\n", rep.AI.PromptPreview)
		} else {
			fmt.Fprintf(&b, "%s\n\n", strings.TrimSpace(rep.AI.Content))
		}
	}

	sections := rep.Sections
	if !opts.Verbose {
		sections = collectIssueSections(rep.Sections)
	}
	for _, sec := range sections {
		fmt.Fprintf(&b, "=== MODULE: %s [%s, %dms] ===\n", sec.Name, sec.Status, sec.DurationMs)
		for _, it := range sec.Items {
			fmt.Fprintf(&b, "-- %s [%s]", it.Title, it.Status)
			if it.Command != "" {
				fmt.Fprintf(&b, " cmd=%q", it.Command)
			}
			if it.SourcePath != "" {
				fmt.Fprintf(&b, " file=%q", it.SourcePath)
			}
			b.WriteString("\n")
			if it.Error != "" {
				fmt.Fprintf(&b, "   note: %s\n", it.Error)
			}
			if strings.TrimSpace(it.Output) != "" {
				b.WriteString(strings.TrimRight(it.Output, "\n"))
				b.WriteString("\n")
			}
		}
		b.WriteString("\n")
	}

	if !opts.Verbose {
		fmt.Fprintf(&b, "(Concise mode: %d healthy and %d skipped checks omitted; use --verbose for full output)\n",
			rep.Health.NormalChecks, rep.Health.SkippedChecks)
	}

	return b.String()
}

func collectIssueSections(sections []model.Section) []model.Section {
	var out []model.Section
	for _, sec := range sections {
		var issueItems []model.Item
		for _, it := range sec.Items {
			if it.HasIssue || it.Status == model.StatusError {
				issueItems = append(issueItems, it)
			}
		}
		if len(issueItems) > 0 {
			cp := sec
			cp.Items = issueItems
			out = append(out, cp)
		}
	}
	return out
}

func writeEnvRow(b *strings.Builder, key, val string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	fmt.Fprintf(b, "| %s | %s |\n", key, val)
}

func writeTextKV(b *strings.Builder, key, val string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	fmt.Fprintf(b, "%-15s %s\n", key+":", val)
}

func formatDBStates(db model.DatabaseConn) string {
	var parts []string
	if db.Established > 0 {
		parts = append(parts, fmt.Sprintf("estab=%d", db.Established))
	}
	if db.SynSent > 0 {
		parts = append(parts, fmt.Sprintf("syn_sent=%d", db.SynSent))
	}
	if db.CloseWait > 0 {
		parts = append(parts, fmt.Sprintf("close_wait=%d", db.CloseWait))
	}
	if db.TimeWait > 0 {
		parts = append(parts, fmt.Sprintf("time_wait=%d", db.TimeWait))
	}
	if len(parts) == 0 {
		if db.Source != "" {
			return db.Source
		}
		return "detected"
	}
	return strings.Join(parts, ", ")
}

func formatRedactionCategories(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return ": " + strings.Join(parts, ", ")
}
