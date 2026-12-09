package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/ai"
	"github.com/lixiang66888/sysdiag/internal/analyzer"
	"github.com/lixiang66888/sysdiag/internal/collector"
	"github.com/lixiang66888/sysdiag/internal/model"
	"github.com/lixiang66888/sysdiag/internal/redact"
	"github.com/lixiang66888/sysdiag/internal/report"
	"github.com/lixiang66888/sysdiag/internal/runner"
)

// Version is overridden at build time via -ldflags "-X github.com/lixiang66888/sysdiag/internal/cli.Version=...".
var Version = "0.2.0"

// Exit codes used when --exit-code is enabled (for cron / monitoring integration).
const (
	ExitHealthOK       = 0
	ExitHealthWarn     = 10
	ExitHealthCritical = 20
)

// Deps allows injecting I/O streams, environment lookup, HTTP client, and runner in tests.
type Deps struct {
	Stdin        io.Reader
	StdinIsPipe  bool
	Stdout       io.Writer
	Stderr       io.Writer
	Getenv       func(string) string
	Runner       runner.Runner
	Registry     *collector.Registry
	ConfigHook   func(*collector.Config)
	AIHTTPClient *http.Client
}

// Run executes the sysdiag CLI and returns a process exit code.
func Run(ctx context.Context, args []string, deps Deps) int {
	if deps.Stdout == nil {
		deps.Stdout = os.Stdout
	}
	if deps.Stderr == nil {
		deps.Stderr = os.Stderr
	}
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	if deps.Stdin == nil {
		deps.Stdin = os.Stdin
		deps.StdinIsPipe = isPipeStdin(os.Stdin)
	}
	if deps.Registry == nil {
		deps.Registry = collector.NewDefaultRegistry()
	}

	opts, showVersion, err := parseFlags(args, deps.Stderr, deps.Getenv)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintf(deps.Stderr, "sysdiag: %v\n", err)
		return 2
	}
	if showVersion {
		fmt.Fprintf(deps.Stdout, "sysdiag %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	format, err := report.ParseFormat(opts.Format)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "sysdiag: %v\n", err)
		return 2
	}

	// Collect any user-supplied error inputs (--error, --error-file, piped stdin).
	errInputs, err := readErrorInputs(opts, deps.Stdin, deps.StdinIsPipe)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "sysdiag: %v\n", err)
		return 1
	}

	var rep *model.Report
	if strings.TrimSpace(opts.FromReport) != "" {
		// Two-stage offline workflow: load previously collected JSON report without touching local host!
		loaded, loadErr := loadReportJSON(opts.FromReport)
		if loadErr != nil {
			fmt.Fprintf(deps.Stderr, "sysdiag: load --from-report %q: %v\n", opts.FromReport, loadErr)
			return 1
		}
		rep = loaded
		if len(errInputs) > 0 {
			rep.Errors = append(rep.Errors, errInputs...)
		}
	} else {
		selectedModules, modErr := deps.Registry.ResolveModules(splitCSV(opts.Modules), splitCSV(opts.Exclude))
		if modErr != nil {
			fmt.Fprintf(deps.Stderr, "sysdiag: %v\n", modErr)
			return 2
		}

		cmdRunner := deps.Runner
		if cmdRunner == nil {
			cmdRunner = runner.NewExecRunner(opts.Timeout, opts.MaxBytes)
		}
		colCfg := &collector.Config{
			Runner:          cmdRunner,
			MaxBytes:        opts.MaxBytes,
			LogLines:        opts.LogLines,
			LogPaths:        opts.LogPaths,
			LogFilter:       opts.LogFilter,
			SystemdUnits:    splitCSV(opts.Units),
			K8sNamespace:    opts.K8sNamespace,
			CertPaths:       opts.CertPaths,
			SkipDockerStats: opts.SkipDockerStats,
			Concurrency:     opts.Concurrency,
		}
		if deps.ConfigHook != nil {
			deps.ConfigHook(colCfg)
		}

		sections := deps.Registry.CollectAll(ctx, selectedModules, colCfg)

		hostName, _ := os.Hostname()
		if hostName == "" {
			hostName = "unknown"
		}

		rep = &model.Report{
			Version:     Version,
			GeneratedAt: time.Now().UTC(),
			Host: model.HostInfo{
				Hostname: hostName,
				OS:       runtime.GOOS,
				Arch:     runtime.GOARCH,
				NumCPU:   runtime.NumCPU(),
			},
			Modules:  selectedModules,
			Errors:   errInputs,
			Sections: sections,
		}
	}

	// Run offline environment profiler, DB connection detector, and rule-based anomaly engine.
	analyzer.Analyze(rep)

	// Always run redaction BEFORE printing, writing to disk, or calling AI endpoints.
	red := redact.New(redact.Options{
		Enabled:     opts.Redact,
		RedactIPs:   opts.RedactIP,
		RedactEmail: opts.RedactEmail,
	})
	red.ApplyToReport(rep)

	// In --only-on-issue mode (for cron / lightweight monitoring), stay silent when healthy and no user errors provided.
	if opts.OnlyOnIssue && rep.Health.Status == model.SeverityOK && len(rep.Errors) == 0 {
		return healthExitCode(opts.ExitCode, rep.Health.Status)
	}

	// Optional AI analysis (OpenAI-compatible or Azure OpenAI).
	if opts.Analyze || opts.AIDryRun {
		az, aErr := ai.NewAnalyzer(ai.Config{
			Provider:        ai.Provider(opts.AIProvider),
			APIKey:          opts.AIAPIKey,
			BaseURL:         opts.AIBaseURL,
			Model:           opts.AIModel,
			AzureEndpoint:   opts.AzureEndpoint,
			AzureDeployment: opts.AzureDeployment,
			AzureAPIVersion: opts.AzureAPIVersion,
			Language:        opts.Lang,
			MaxInputBytes:   opts.AIMaxInputBytes,
			Timeout:         opts.AITimeout,
			DryRun:          opts.AIDryRun,
			HTTPClient:      deps.AIHTTPClient,
		})
		if aErr != nil {
			fmt.Fprintf(deps.Stderr, "sysdiag: AI configuration error: %v\n", aErr)
			return 2
		}
		rep.AI = az.Analyze(ctx, rep)
	}

	rendered, err := report.RenderWithOptions(rep, format, report.Options{Verbose: opts.Verbose})
	if err != nil {
		fmt.Fprintf(deps.Stderr, "sysdiag: render report: %v\n", err)
		return 1
	}

	if opts.OutputFile != "" {
		if err := os.WriteFile(opts.OutputFile, []byte(rendered), 0o600); err != nil {
			fmt.Fprintf(deps.Stderr, "sysdiag: write output file %q: %v\n", opts.OutputFile, err)
			return 1
		}
		fmt.Fprintf(deps.Stderr, "sysdiag: report written to %s (health=%s, critical=%d, warn=%d)\n",
			opts.OutputFile, rep.Health.Status, rep.Health.CriticalCount, rep.Health.WarnCount)
		// If AI ran and user wrote full report to a file, still echo concise AI analysis to stdout.
		if rep.AI != nil && rep.AI.Content != "" && format != report.FormatJSON {
			fmt.Fprintln(deps.Stdout, rep.AI.Content)
		}
		return healthExitCode(opts.ExitCode, rep.Health.Status)
	}

	_, _ = io.WriteString(deps.Stdout, rendered)
	return healthExitCode(opts.ExitCode, rep.Health.Status)
}

func healthExitCode(enabled bool, status model.Severity) int {
	if !enabled {
		return 0
	}
	switch status {
	case model.SeverityCritical:
		return ExitHealthCritical
	case model.SeverityWarn:
		return ExitHealthWarn
	default:
		return ExitHealthOK
	}
}

func loadReportJSON(path string) (*model.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep model.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("invalid JSON report: %w", err)
	}
	return &rep, nil
}

type cliOptions struct {
	Modules         string
	Exclude         string
	Units           string
	K8sNamespace    string
	LogPaths        stringSliceFlag
	CertPaths       stringSliceFlag
	LogLines        int
	LogFilter       string
	SkipDockerStats bool

	ErrorInline string
	ErrorFile   string
	ErrorMax    int

	FromReport  string
	Format      string
	OutputFile  string
	Verbose     bool
	ExitCode    bool
	OnlyOnIssue bool

	Redact      bool
	RedactIP    bool
	RedactEmail bool

	Timeout     time.Duration
	MaxBytes    int
	Concurrency int

	Analyze         bool
	AIDryRun        bool
	AIProvider      string
	AIBaseURL       string
	AIModel         string
	AIAPIKey        string
	AzureEndpoint   string
	AzureDeployment string
	AzureAPIVersion string
	AIMaxInputBytes int
	AITimeout       time.Duration
	Lang            string
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(val string) error {
	for _, p := range strings.Split(val, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func parseFlags(args []string, stderr io.Writer, getenv func(string) string) (cliOptions, bool, error) {
	var opts cliOptions
	var showVersion bool

	fs := flag.NewFlagSet("sysdiag", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&opts.Modules, "modules", "all", "Comma-separated modules to collect (all or subset of: system,network,systemd,docker,k8s,middleware,logs)")
	fs.StringVar(&opts.Exclude, "exclude", "", "Comma-separated modules to skip")
	fs.StringVar(&opts.Units, "units", "", "Comma-separated systemd unit names to inspect in detail")
	fs.StringVar(&opts.K8sNamespace, "k8s-namespace", "", "Limit Kubernetes pod/event collection to a single namespace (default: all namespaces)")
	fs.Var(&opts.LogPaths, "log-path", "Additional log file path or glob to inspect (repeatable or comma-separated)")
	fs.Var(&opts.CertPaths, "cert-path", "Additional TLS/PKI certificate path or glob to check expiry (repeatable or comma-separated)")
	fs.IntVar(&opts.LogLines, "log-lines", 100, "Maximum matching lines to retain per log source")
	fs.StringVar(&opts.LogFilter, "log-filter", "", "Custom regular expression for filtering log lines")
	fs.BoolVar(&opts.SkipDockerStats, "skip-docker-stats", false, "Skip docker stats sampling for ultra-fast (<1s) scheduled checks")

	fs.StringVar(&opts.ErrorInline, "error", "", "Inline error message or stack trace to include in the diagnostic report")
	fs.StringVar(&opts.ErrorFile, "error-file", "", "Path to a file containing error logs/stack trace")
	fs.IntVar(&opts.ErrorMax, "error-max-bytes", 64*1024, "Maximum bytes to read from error-file or stdin pipe")

	fs.StringVar(&opts.FromReport, "from-report", "", "Load a previously collected JSON report for offline two-stage re-rendering or AI analysis")
	fs.StringVar(&opts.Format, "format", "markdown", "Output format: markdown, json, text")
	fs.StringVar(&opts.OutputFile, "output", "", "Write report to file (mode 0600) instead of stdout")
	fs.BoolVar(&opts.Verbose, "verbose", false, "Include all raw healthy and skipped checks (default: concise exception-driven report)")
	fs.BoolVar(&opts.ExitCode, "exit-code", false, "Return health status exit code for cron/monitoring (0=OK, 10=WARN, 20=CRITICAL)")
	fs.BoolVar(&opts.OnlyOnIssue, "only-on-issue", false, "Stay silent and skip writing --output when host health is OK (ideal for cron monitoring)")

	fs.BoolVar(&opts.Redact, "redact", true, "Automatically redact passwords, tokens, keys, and credentials")
	fs.BoolVar(&opts.RedactIP, "redact-ip", false, "Also redact non-loopback IPv4 addresses")
	fs.BoolVar(&opts.RedactEmail, "redact-email", true, "Also redact email addresses (excluding systemd template units)")

	fs.DurationVar(&opts.Timeout, "timeout", 5*time.Second, "Per-command read-only execution timeout")
	fs.IntVar(&opts.MaxBytes, "max-bytes", 64*1024, "Maximum output bytes captured per diagnostic item")
	fs.IntVar(&opts.Concurrency, "concurrency", 4, "Maximum number of modules collected concurrently")

	// AI flags (OpenAI-compatible & Azure OpenAI).
	fs.BoolVar(&opts.Analyze, "analyze", false, "Run AI root-cause analysis on the redacted diagnostic report")
	fs.BoolVar(&opts.Analyze, "ai", false, "Alias for --analyze")
	fs.BoolVar(&opts.AIDryRun, "ai-dry-run", false, "Build and display the redacted AI prompt without making any network call")
	fs.StringVar(&opts.AIProvider, "ai-provider", firstNonEmpty(getenv("SYSDIAG_AI_PROVIDER")), "AI provider: openai (OpenAI-compatible) or azure (Azure OpenAI)")
	fs.StringVar(&opts.AIBaseURL, "ai-base-url", firstNonEmpty(getenv("SYSDIAG_AI_BASE_URL"), getenv("OPENAI_BASE_URL"), "https://api.openai.com/v1"), "OpenAI-compatible API base URL")
	fs.StringVar(&opts.AIModel, "ai-model", firstNonEmpty(getenv("SYSDIAG_AI_MODEL"), getenv("OPENAI_MODEL"), "gpt-4o-mini"), "Model name (OpenAI-compatible) or fallback deployment name")
	fs.StringVar(&opts.AIAPIKey, "ai-api-key", "", "API key (defaults to OPENAI_API_KEY / AZURE_OPENAI_API_KEY / SYSDIAG_AI_API_KEY)")
	fs.StringVar(&opts.AzureEndpoint, "azure-endpoint", firstNonEmpty(getenv("AZURE_OPENAI_ENDPOINT")), "Azure OpenAI endpoint (e.g. https://<resource>.openai.azure.com)")
	fs.StringVar(&opts.AzureDeployment, "azure-deployment", firstNonEmpty(getenv("AZURE_OPENAI_DEPLOYMENT")), "Azure OpenAI deployment name")
	fs.StringVar(&opts.AzureAPIVersion, "azure-api-version", firstNonEmpty(getenv("AZURE_OPENAI_API_VERSION"), "2024-10-21"), "Azure OpenAI api-version query parameter")
	fs.IntVar(&opts.AIMaxInputBytes, "ai-max-input-bytes", 48*1024, "Maximum diagnostic payload bytes sent to AI")
	fs.DurationVar(&opts.AITimeout, "ai-timeout", 60*time.Second, "Timeout for AI API request")
	fs.StringVar(&opts.Lang, "lang", "zh", "Language for AI analysis output: zh or en")

	fs.BoolVar(&showVersion, "version", false, "Print sysdiag version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, `sysdiag %s - Single-host read-only server diagnostics collector, profiler & AI analyzer (pure Go stdlib)

Usage:
  sysdiag [flags]
  <error command> | sysdiag [flags]

Examples:
  # Concise exception-driven report (environment profile at top, healthy checks hidden)
  sysdiag --output report.md

  # Full raw diagnostic report including healthy & skipped checks
  sysdiag --verbose --output full-report.md

  # Air-gapped two-stage workflow:
  #   1) On offline server (zero network, zero API key):
  sysdiag --error-file crash.log --format json --output diag.json
  #   2) On workstation with network access:
  sysdiag --from-report diag.json --redact-ip --analyze --output analysis.md

  # Lightweight cron monitoring (silent when healthy; writes report & returns 10/20 on WARN/CRITICAL)
  sysdiag --only-on-issue --exit-code --skip-docker-stats --output /var/log/sysdiag-alert.md

Flags:
`, Version)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return opts, false, err
	}

	// Resolve API key from provider-appropriate environment variables if not passed via flag.
	if strings.TrimSpace(opts.AIAPIKey) == "" {
		provider := strings.ToLower(strings.TrimSpace(opts.AIProvider))
		if provider == "azure" || (provider == "" && (opts.AzureEndpoint != "" || opts.AzureDeployment != "")) {
			opts.AIAPIKey = firstNonEmpty(getenv("AZURE_OPENAI_API_KEY"), getenv("SYSDIAG_AI_API_KEY"), getenv("OPENAI_API_KEY"))
		} else {
			opts.AIAPIKey = firstNonEmpty(getenv("OPENAI_API_KEY"), getenv("SYSDIAG_AI_API_KEY"))
		}
	}

	return opts, showVersion, nil
}

func readErrorInputs(opts cliOptions, stdin io.Reader, stdinIsPipe bool) ([]model.ErrorInput, error) {
	maxBytes := opts.ErrorMax
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	var inputs []model.ErrorInput

	if strings.TrimSpace(opts.ErrorInline) != "" {
		content, trunc := truncateUTF8(opts.ErrorInline, maxBytes)
		inputs = append(inputs, model.ErrorInput{
			Source:    "inline (--error)",
			Content:   content,
			Truncated: trunc,
		})
	}

	if strings.TrimSpace(opts.ErrorFile) != "" {
		f, err := os.Open(opts.ErrorFile)
		if err != nil {
			return nil, fmt.Errorf("read --error-file %q: %w", opts.ErrorFile, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
		_ = f.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read --error-file %q: %w", opts.ErrorFile, readErr)
		}
		trunc := false
		if len(data) > maxBytes {
			data = data[:maxBytes]
			trunc = true
		}
		if strings.TrimSpace(string(data)) != "" {
			inputs = append(inputs, model.ErrorInput{
				Source:    "file:" + opts.ErrorFile,
				Content:   string(data),
				Truncated: trunc,
			})
		}
	}

	if stdinIsPipe && stdin != nil {
		data, err := io.ReadAll(io.LimitReader(stdin, int64(maxBytes)+1))
		if err != nil {
			return nil, fmt.Errorf("read piped stdin: %w", err)
		}
		trunc := false
		if len(data) > maxBytes {
			data = data[:maxBytes]
			trunc = true
		}
		if strings.TrimSpace(string(data)) != "" {
			inputs = append(inputs, model.ErrorInput{
				Source:    "stdin (pipe)",
				Content:   string(data),
				Truncated: trunc,
			})
		}
	}

	return inputs, nil
}

func isPipeStdin(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	raw := strings.Split(s, ",")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncateUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	return s[:maxBytes], true
}
