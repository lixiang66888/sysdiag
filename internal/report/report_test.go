package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

func TestRenderFormats(t *testing.T) {
	rep := &model.Report{
		Version:     "0.1.0",
		GeneratedAt: time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC),
		Host:        model.HostInfo{Hostname: "prod-01", OS: "linux", Arch: "amd64", NumCPU: 8},
		Modules:     []string{"system"},
		Errors:      []model.ErrorInput{{Source: "stdin (pipe)", Content: "OOM killed"}},
		Redaction:   model.RedactionReport{Enabled: true, TotalMatches: 2, ByCategory: map[string]int{"api_key": 2}},
		AI: &model.AIResult{
			Provider: "openai", Model: "gpt-4o-mini", Content: "### Root Cause\nMemory exhaustion.", TotalTokens: 150, DurationMs: 420,
		},
		Sections: []model.Section{
			{
				Name:    "system",
				Status:  model.StatusOK,
				Summary: "ok=1 partial=0 skipped=0 error=0",
				Items: []model.Item{
					{Title: "Uptime", Command: "uptime", Status: model.StatusOK, Output: "up 10 days"},
				},
			},
		},
	}

	md, err := Render(rep, FormatMarkdown)
	if err != nil {
		t.Fatalf("markdown render failed: %v", err)
	}
	for _, want := range []string{"# sysdiag Diagnostic Report", "OOM killed", "Memory exhaustion.", "api_key=2", "up 10 days"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	txt, err := Render(rep, FormatText)
	if err != nil {
		t.Fatalf("text render failed: %v", err)
	}
	if !strings.Contains(txt, "=== MODULE: system") || !strings.Contains(txt, "Memory exhaustion.") {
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
	if decoded.Host.Hostname != "prod-01" || decoded.AI == nil || decoded.AI.TotalTokens != 150 {
		t.Fatalf("decoded json mismatch: %+v", decoded)
	}
}
