package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

func TestRenderConciseAndVerboseFormats(t *testing.T) {
	rep := &model.Report{
		Version:     "0.2.0",
		GeneratedAt: time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC),
		Host:        model.HostInfo{Hostname: "prod-01", OS: "linux", Arch: "amd64", NumCPU: 8},
		Environment: model.EnvironmentProfile{
			OSPretty:       "Ubuntu 24.04 LTS",
			Virtualization: "VMware VM",
			Kubernetes:     "Kubernetes Control Plane v1.23.7 (1/3 nodes Ready)",
			Databases: []model.DatabaseConn{
				{Type: "MySQL/MariaDB", Mode: "private-tcp", Target: "10.0.1.8:3306", Established: 12, Processes: []string{"api"}},
			},
		},
		Health: model.HealthSummary{
			Status:        model.SeverityCritical,
			CriticalCount: 1,
			TotalChecks:   2,
			NormalChecks:  1,
			IssueChecks:   1,
		},
		Findings: []model.Finding{
			{Severity: model.SeverityCritical, Category: "memory", Title: "OOM killed worker", Detail: "Killed process 123"},
		},
		Modules:   []string{"system"},
		Errors:    []model.ErrorInput{{Source: "stdin (pipe)", Content: "OOM killed"}},
		Redaction: model.RedactionReport{Enabled: true, TotalMatches: 2, ByCategory: map[string]int{"api_key": 2}},
		AI: &model.AIResult{
			Provider: "openai", Model: "gpt-4o-mini", Content: "### Root Cause\nMemory exhaustion.", TotalTokens: 150, DurationMs: 420,
		},
		Sections: []model.Section{
			{
				Name:    "system",
				Status:  model.StatusOK,
				Summary: "ok=2 partial=0 skipped=0 error=0",
				Items: []model.Item{
					{Title: "Uptime", Command: "uptime", Status: model.StatusOK, HasIssue: false, Output: "up 10 days"},
					{Title: "Kernel Errors (dmesg)", Command: "dmesg", Status: model.StatusOK, HasIssue: true, Output: "Out of memory: Killed process 123"},
				},
			},
		},
	}

	// Concise mode (default): top Environment + Findings + Issue item ONLY; healthy Uptime omitted!
	md, err := Render(rep, FormatMarkdown)
	if err != nil {
		t.Fatalf("markdown render failed: %v", err)
	}
	for _, want := range []string{"## Current Server Environment", "VMware VM", "MySQL/MariaDB", "## Findings & Anomalies", "OOM killed worker", "Out of memory: Killed process 123", "1 healthy check(s)"} {
		if !strings.Contains(md, want) {
			t.Errorf("concise markdown missing %q", want)
		}
	}
	if strings.Contains(md, "up 10 days") {
		t.Errorf("concise mode should omit healthy check output:\n%s", md)
	}

	// Verbose mode: includes healthy Uptime as well.
	mdVerbose, err := RenderWithOptions(rep, FormatMarkdown, Options{Verbose: true})
	if err != nil {
		t.Fatalf("verbose markdown render failed: %v", err)
	}
	if !strings.Contains(mdVerbose, "up 10 days") {
		t.Errorf("verbose mode should include healthy check output")
	}

	txt, err := Render(rep, FormatText)
	if err != nil {
		t.Fatalf("text render failed: %v", err)
	}
	if !strings.Contains(txt, "--- Current Server Environment ---") || !strings.Contains(txt, "OOM killed worker") {
		t.Errorf("unexpected text output:\n%s", txt)
	}

	js, err := Render(rep, FormatJSON)
	if err != nil {
		t.Fatalf("json render failed: %v", err)
	}
	var decoded model.Report
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if decoded.Host.Hostname != "prod-01" || decoded.Health.Status != model.SeverityCritical || len(decoded.Environment.Databases) != 1 {
		t.Fatalf("decoded json mismatch: %+v", decoded)
	}
}
