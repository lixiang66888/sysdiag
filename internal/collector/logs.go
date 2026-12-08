package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

const defaultLogErrorPattern = `(?i)\b(error|err|fatal|panic|crit|critical|emerg|alert|exception|traceback|fail|failed|failure|oom|out of memory|killed process|timeout|timed out|refused|denied|segfault)\b`

var defaultLogCandidates = []string{
	"/var/log/syslog",
	"/var/log/messages",
	"/var/log/auth.log",
	"/var/log/secure",
	"/var/log/nginx/error.log",
	"/var/log/mysql/error.log",
	"/var/log/mysqld.log",
	"/var/log/mariadb/mariadb.log",
	"/var/log/redis/redis-server.log",
	"/var/log/postgresql/postgresql-*.log",
	"/var/log/mongodb/mongod.log",
}

// LogsCollector inspects recent error-relevant lines from standard server log files and user-provided paths.
type LogsCollector struct{}

func (LogsCollector) Name() string { return "logs" }

func (LogsCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	pattern := cfg.LogFilter
	if strings.TrimSpace(pattern) == "" {
		pattern = defaultLogErrorPattern
	}
	filterRe, err := regexp.Compile(pattern)
	if err != nil {
		items = append(items, model.Item{
			Title:  "Log Filter Compilation",
			Status: model.StatusError,
			Error:  fmt.Sprintf("invalid --log-filter regex: %v", err),
		})
		return finalizeSection("logs", start, items)
	}

	paths := resolveLogPaths(cfg)
	for _, p := range paths {
		select {
		case <-ctx.Done():
			items = append(items, model.Item{
				Title:      fmt.Sprintf("Log: %s", p),
				SourcePath: p,
				Status:     model.StatusError,
				Error:      ctx.Err().Error(),
			})
			return finalizeSection("logs", start, items)
		default:
		}

		itemStart := time.Now()
		// Read a wider tail window (up to 4x LogLines) before error filtering so signal isn't missed.
		windowLines := cfg.LogLines * 4
		if windowLines < 200 {
			windowLines = 200
		}
		raw, truncated, readErr := cfg.TailFile(p, windowLines, cfg.MaxBytes)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				// Skip absent default paths quietly unless user explicitly requested this path.
				if isExplicitPath(p, cfg.LogPaths) {
					items = append(items, model.Item{
						Title:      fmt.Sprintf("Log: %s", p),
						SourcePath: p,
						Status:     model.StatusSkipped,
						Error:      readErr.Error(),
						DurationMs: time.Since(itemStart).Milliseconds(),
					})
				}
				continue
			}
			items = append(items, model.Item{
				Title:      fmt.Sprintf("Log: %s", p),
				SourcePath: p,
				Status:     model.StatusError,
				Error:      readErr.Error(),
				DurationMs: time.Since(itemStart).Milliseconds(),
			})
			continue
		}

		filtered, filterTrunc := filterLogLines(raw, filterRe, cfg.LogLines)
		items = append(items, model.Item{
			Title:      fmt.Sprintf("Log: %s", p),
			SourcePath: p,
			Status:     model.StatusOK,
			Output:     filtered,
			Truncated:  truncated || filterTrunc,
			DurationMs: time.Since(itemStart).Milliseconds(),
		})
	}

	if len(items) == 0 {
		items = append(items, model.Item{
			Title:  "Log Discovery",
			Status: model.StatusSkipped,
			Error:  "no readable default or user-specified log files found",
		})
	}

	return finalizeSection("logs", start, items)
}

func resolveLogPaths(cfg *Config) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	// Explicit user paths come first.
	for _, p := range cfg.LogPaths {
		if strings.ContainsAny(p, "*?[") {
			if matches, err := cfg.Glob(p); err == nil && len(matches) > 0 {
				for _, m := range matches {
					add(m)
				}
				continue
			}
		}
		add(p)
	}

	// Standard system/middleware log paths.
	for _, candidate := range defaultLogCandidates {
		if strings.ContainsAny(candidate, "*?[") {
			if matches, err := cfg.Glob(candidate); err == nil {
				for _, m := range matches {
					add(m)
				}
			}
			continue
		}
		add(candidate)
	}
	return out
}

func isExplicitPath(p string, explicit []string) bool {
	for _, e := range explicit {
		if strings.TrimSpace(e) == p {
			return true
		}
	}
	return false
}

func filterLogLines(raw string, re *regexp.Regexp, maxLines int) (string, bool) {
	lines := splitLines(raw)
	if len(lines) == 0 {
		return "(empty log)", false
	}

	var matched []string
	for _, l := range lines {
		if re.MatchString(l) {
			matched = append(matched, l)
		}
	}

	// If no lines matched the error filter, include the last 20 raw lines for context.
	if len(matched) == 0 {
		tailN := minInt(20, maxLines)
		start := len(lines) - tailN
		if start < 0 {
			start = 0
		}
		return "[no error-pattern matches; showing recent tail]\n" + strings.Join(lines[start:], "\n"), start > 0
	}

	truncated := false
	if maxLines > 0 && len(matched) > maxLines {
		matched = matched[len(matched)-maxLines:]
		truncated = true
	}
	return strings.Join(matched, "\n"), truncated
}
