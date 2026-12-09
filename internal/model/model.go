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

// Severity classifies a detected diagnostic finding or overall host health.
type Severity string

const (
	SeverityOK       Severity = "OK"
	SeverityInfo     Severity = "INFO"
	SeverityWarn     Severity = "WARN"
	SeverityCritical Severity = "CRITICAL"
)

// Report is the top-level diagnostic collection output.
type Report struct {
	Version     string             `json:"version"`
	GeneratedAt time.Time          `json:"generated_at"`
	Host        HostInfo           `json:"host"`
	Environment EnvironmentProfile `json:"environment"`
	Health      HealthSummary      `json:"health"`
	Findings    []Finding          `json:"findings,omitempty"`
	Modules     []string           `json:"modules"`
	Errors      []ErrorInput       `json:"errors,omitempty"`
	Sections    []Section          `json:"sections"`
	Redaction   RedactionReport    `json:"redaction"`
	AI          *AIResult          `json:"ai_analysis,omitempty"`
}

// HostInfo captures lightweight host metadata gathered via pure Go stdlib.
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	NumCPU   int    `json:"num_cpu"`
}

// EnvironmentProfile summarizes the host environment at the very top of the report.
type EnvironmentProfile struct {
	OSPretty       string         `json:"os_pretty,omitempty"`
	Kernel         string         `json:"kernel,omitempty"`
	Virtualization string         `json:"virtualization,omitempty"`
	CPUModel       string         `json:"cpu_model,omitempty"`
	MemorySummary  string         `json:"memory_summary,omitempty"`
	DiskSummary    string         `json:"disk_summary,omitempty"`
	LoadAverage    string         `json:"load_average,omitempty"`
	PrimaryIPs     []string       `json:"primary_ips,omitempty"`
	InitSystem     string         `json:"init_system,omitempty"`
	Firewall       string         `json:"firewall,omitempty"`
	TimeSync       string         `json:"time_sync,omitempty"`
	Containers     string         `json:"containers,omitempty"`
	Kubernetes     string         `json:"kubernetes,omitempty"`
	Middlewares    []string       `json:"middlewares,omitempty"`
	Databases      []DatabaseConn `json:"databases,omitempty"`
}

// DatabaseConn describes a detected local or outbound database connection.
type DatabaseConn struct {
	Type        string   `json:"type"`
	Mode        string   `json:"mode"` // unix-socket, loopback-tcp, private-tcp, external-tcp, dsn, local-service
	Target      string   `json:"target"`
	Processes   []string `json:"processes,omitempty"`
	TLS         bool     `json:"tls,omitempty"`
	Established int      `json:"established,omitempty"`
	SynSent     int      `json:"syn_sent,omitempty"`
	CloseWait   int      `json:"close_wait,omitempty"`
	TimeWait    int      `json:"time_wait,omitempty"`
	Source      string   `json:"source,omitempty"` // socket, dsn, process
}

// HealthSummary provides the top-level health verdict and check accounting.
type HealthSummary struct {
	Status        Severity `json:"status"`
	CriticalCount int      `json:"critical_count"`
	WarnCount     int      `json:"warn_count"`
	InfoCount     int      `json:"info_count"`
	TotalChecks   int      `json:"total_checks"`
	NormalChecks  int      `json:"normal_checks"`
	IssueChecks   int      `json:"issue_checks"`
	SkippedChecks int      `json:"skipped_checks"`
}

// Finding represents one concrete, verified anomaly discovered by local rules.
type Finding struct {
	Severity   Severity `json:"severity"`
	Category   string   `json:"category"`
	Title      string   `json:"title"`
	Detail     string   `json:"detail,omitempty"`
	Suggestion string   `json:"suggestion,omitempty"`
}

// ErrorInput represents user-supplied error context from flags or stdin pipe.
type ErrorInput struct {
	Source    string `json:"source"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Section groups diagnostic items for one collector module.
type Section struct {
	Name       string     `json:"name"`
	Status     ItemStatus `json:"status"`
	DurationMs int64      `json:"duration_ms"`
	Items      []Item     `json:"items"`
	Summary    string     `json:"summary,omitempty"`
}

// Item holds one read-only diagnostic check result.
type Item struct {
	Title      string     `json:"title"`
	Command    string     `json:"command,omitempty"`
	SourcePath string     `json:"source_path,omitempty"`
	Status     ItemStatus `json:"status"`
	HasIssue   bool       `json:"has_issue,omitempty"`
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
