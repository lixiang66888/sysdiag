package model

import "time"

// ItemStatus describes the outcome of a single diagnostic check.
type ItemStatus string

const (
	StatusOK      ItemStatus = "ok"
	StatusSkipped ItemStatus = "skipped"
	StatusError   ItemStatus = "error"
	StatusPartial ItemStatus = "partial"
)

// Report is the top-level diagnostic collection output.
type Report struct {
	Version     string          `json:"version"`
	GeneratedAt time.Time       `json:"generated_at"`
	Host        HostInfo        `json:"host"`
	Modules     []string        `json:"modules"`
	Errors      []ErrorInput    `json:"errors,omitempty"`
	Sections    []Section       `json:"sections"`
	Redaction   RedactionReport `json:"redaction"`
	AI          *AIResult       `json:"ai_analysis,omitempty"`
}

// HostInfo captures lightweight host metadata gathered via pure Go stdlib.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	NumCPU   int    `json:"num_cpu"`
}

// ErrorInput represents user-supplied error context from flags or stdin pipe.
type ErrorInput struct {
	Source    string `json:"source"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Section groups diagnostic items for one collector module.
type Section struct {
	Name       string        `json:"name"`
	Status     ItemStatus    `json:"status"`
	DurationMs int64         `json:"duration_ms"`
	Items      []Item        `json:"items"`
	Summary    string        `json:"summary,omitempty"`
}

// Item holds one read-only diagnostic check result.
type Item struct {
	Title      string     `json:"title"`
	Command    string     `json:"command,omitempty"`
	SourcePath string     `json:"source_path,omitempty"`
	Status     ItemStatus `json:"status"`
	Output     string     `json:"output,omitempty"`
	Error      string     `json:"error,omitempty"`
	Truncated  bool       `json:"truncated,omitempty"`
	DurationMs int64      `json:"duration_ms"`
}

// RedactionReport summarizes automatic secret/PII redaction performed on the report.
type RedactionReport struct {
	Enabled      bool           `json:"enabled"`
	TotalMatches int            `json:"total_matches"`
	ByCategory   map[string]int `json:"by_category,omitempty"`
}

// AIResult stores the optional AI analysis response and metadata.
type AIResult struct {
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	Endpoint      string `json:"endpoint"`
	DryRun        bool   `json:"dry_run,omitempty"`
	PromptPreview string `json:"prompt_preview,omitempty"`
	Content       string `json:"content,omitempty"`
	PromptTokens  int    `json:"prompt_tokens,omitempty"`
	OutputTokens  int    `json:"output_tokens,omitempty"`
	TotalTokens   int    `json:"total_tokens,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
	Error         string `json:"error,omitempty"`
}
