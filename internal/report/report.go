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

// Render renders a Report into the requested output format.
func Render(rep *model.Report, format Format) (string, error) {
	switch format {
	case FormatJSON:
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	case FormatText:
		return renderText(rep), nil
	case FormatMarkdown:
		return renderMarkdown(rep), nil
	default:
		return "", fmt.Errorf("unsupported format %q", format)
	}
}

func renderMarkdown(rep *model.Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# sysdiag Diagnostic Report\n\n")
	fmt.Fprintf(&b, "- **Version**: `%s`\n", rep.Version)
	fmt.Fprintf(&b, "- **Generated At**: `%s`\n", rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "- **Host**: `%s` (`%s/%s`, `%d` CPUs)\n", rep.Host.Hostname, rep.Host.OS, rep.Host.Arch, rep.Host.NumCPU)
	fmt.Fprintf(&b, "- **Modules**: `%s`\n", strings.Join(rep.Modules, ", "))
	if rep.Redaction.Enabled {
		fmt.Fprintf(&b, "- **Redaction**: enabled (`%d` sensitive items redacted%s)\n",
			rep.Redaction.TotalMatches, formatRedactionCategories(rep.Redaction.ByCategory))
	} else {
		fmt.Fprintf(&b, "- **Redaction**: disabled\n")
	}
	b.WriteString("\n")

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

	b.WriteString("## Collected Diagnostics\n\n")
	for _, sec := range rep.Sections {
		fmt.Fprintf(&b, "### Module: `%s` (%s, %dms)\n\n", sec.Name, sec.Status, sec.DurationMs)
		if sec.Summary != "" {
			fmt.Fprintf(&b, "_Summary: %s_\n\n", sec.Summary)
		}
		for _, it := range sec.Items {
			fmt.Fprintf(&b, "#### %s [`%s`]\n\n", it.Title, it.Status)
			if it.Command != "" {
				fmt.Fprintf(&b, "- Command: `%s`\n", it.Command)
			}
			if it.SourcePath != "" {
				fmt.Fprintf(&b, "- File: `%s`\n", it.SourcePath)
			}
			if it.Error != "" {
				fmt.Fprintf(&b, "- Note: `%s`\n", it.Error)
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
	}

	return b.String()
}

func renderText(rep *model.Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "=== sysdiag Diagnostic Report (%s) ===\n", rep.Version)
	fmt.Fprintf(&b, "Generated: %s\n", rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "Host:      %s (%s/%s, %d CPUs)\n", rep.Host.Hostname, rep.Host.OS, rep.Host.Arch, rep.Host.NumCPU)
	fmt.Fprintf(&b, "Modules:   %s\n", strings.Join(rep.Modules, ", "))
	if rep.Redaction.Enabled {
		fmt.Fprintf(&b, "Redaction: enabled (%d redacted%s)\n",
			rep.Redaction.TotalMatches, formatRedactionCategories(rep.Redaction.ByCategory))
	} else {
		fmt.Fprintf(&b, "Redaction: disabled\n")
	}
	b.WriteString("\n")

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

	for _, sec := range rep.Sections {
		fmt.Fprintf(&b, "=== MODULE: %s [%s, %dms, %s] ===\n", sec.Name, sec.Status, sec.DurationMs, sec.Summary)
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

	return b.String()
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
