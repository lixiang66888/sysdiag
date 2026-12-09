package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// Provider identifies a supported LLM API backend.
type Provider string

const (
	ProviderOpenAI Provider = "openai"
	ProviderAzure  Provider = "azure"
)

// Config holds settings for OpenAI-compatible and Azure OpenAI analysis.
type Config struct {
	Provider        Provider
	APIKey          string
	BaseURL         string // OpenAI-compatible base URL (default: https://api.openai.com/v1)
	Model           string // Model name (OpenAI) or fallback deployment name
	AzureEndpoint   string // Azure OpenAI resource endpoint (e.g. https://my-res.openai.azure.com)
	AzureDeployment string // Azure OpenAI deployment name
	AzureAPIVersion string // Azure OpenAI api-version (default: 2024-10-21)
	Language        string // "zh" (default) or "en"
	MaxInputBytes   int    // Max diagnostic context bytes sent to the model (default: 48KB)
	Temperature     float64
	Timeout         time.Duration
	DryRun          bool
	HTTPClient      *http.Client
}

// Analyzer submits a redacted diagnostic Report to an LLM endpoint and returns structured findings.
type Analyzer struct {
	cfg Config
}

// NewAnalyzer validates cfg and returns an Analyzer.
func NewAnalyzer(cfg Config) (*Analyzer, error) {
	p := Provider(strings.ToLower(strings.TrimSpace(string(cfg.Provider))))
	if p == "" {
		if cfg.AzureEndpoint != "" || cfg.AzureDeployment != "" {
			p = ProviderAzure
		} else {
			p = ProviderOpenAI
		}
	}
	switch p {
	case ProviderOpenAI, ProviderAzure:
		cfg.Provider = p
	default:
		return nil, fmt.Errorf("unsupported ai provider %q (valid: openai, azure)", cfg.Provider)
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if cfg.MaxInputBytes <= 0 {
		cfg.MaxInputBytes = 48 * 1024
	}
	if strings.TrimSpace(cfg.Language) == "" {
		cfg.Language = "zh"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}

	switch cfg.Provider {
	case ProviderOpenAI:
		if strings.TrimSpace(cfg.BaseURL) == "" {
			cfg.BaseURL = "https://api.openai.com/v1"
		}
		if strings.TrimSpace(cfg.Model) == "" {
			cfg.Model = "gpt-4o-mini"
		}
		if !cfg.DryRun && strings.TrimSpace(cfg.APIKey) == "" {
			return nil, fmt.Errorf("missing API key for OpenAI-compatible provider (set --ai-api-key or OPENAI_API_KEY / SYSDIAG_AI_API_KEY)")
		}
	case ProviderAzure:
		if strings.TrimSpace(cfg.AzureEndpoint) == "" {
			return nil, fmt.Errorf("missing Azure OpenAI endpoint (set --azure-endpoint or AZURE_OPENAI_ENDPOINT)")
		}
		if strings.TrimSpace(cfg.AzureDeployment) == "" {
			cfg.AzureDeployment = cfg.Model
		}
		if strings.TrimSpace(cfg.AzureDeployment) == "" {
			return nil, fmt.Errorf("missing Azure OpenAI deployment name (set --azure-deployment or AZURE_OPENAI_DEPLOYMENT)")
		}
		if strings.TrimSpace(cfg.AzureAPIVersion) == "" {
			cfg.AzureAPIVersion = "2024-10-21"
		}
		if !cfg.DryRun && strings.TrimSpace(cfg.APIKey) == "" {
			return nil, fmt.Errorf("missing API key for Azure OpenAI (set --ai-api-key or AZURE_OPENAI_API_KEY / SYSDIAG_AI_API_KEY)")
		}
	}

	return &Analyzer{cfg: cfg}, nil
}

// EndpointURL resolves the exact chat completions URL for the configured provider.
func (a *Analyzer) EndpointURL() (string, error) {
	switch a.cfg.Provider {
	case ProviderOpenAI:
		base := strings.TrimRight(strings.TrimSpace(a.cfg.BaseURL), "/")
		if strings.HasSuffix(base, "/chat/completions") {
			return base, nil
		}
		return base + "/chat/completions", nil
	case ProviderAzure:
		ep := strings.TrimRight(strings.TrimSpace(a.cfg.AzureEndpoint), "/")
		if strings.Contains(ep, "/chat/completions") {
			u, err := url.Parse(ep)
			if err != nil {
				return "", fmt.Errorf("invalid azure endpoint URL: %w", err)
			}
			q := u.Query()
			if q.Get("api-version") == "" {
				q.Set("api-version", a.cfg.AzureAPIVersion)
				u.RawQuery = q.Encode()
			}
			return u.String(), nil
		}
		u, err := url.Parse(ep)
		if err != nil {
			return "", fmt.Errorf("invalid azure endpoint URL: %w", err)
		}
		u.Path = strings.TrimRight(u.Path, "/") + "/openai/deployments/" + url.PathEscape(a.cfg.AzureDeployment) + "/chat/completions"
		q := u.Query()
		q.Set("api-version", a.cfg.AzureAPIVersion)
		u.RawQuery = q.Encode()
		return u.String(), nil
	default:
		return "", fmt.Errorf("unsupported provider %q", a.cfg.Provider)
	}
}

// Analyze sends the redacted diagnostic report to the configured OpenAI-compatible or Azure OpenAI endpoint.
func (a *Analyzer) Analyze(ctx context.Context, rep *model.Report) *model.AIResult {
	start := time.Now()
	endpoint, err := a.EndpointURL()
	modelName := a.cfg.Model
	if a.cfg.Provider == ProviderAzure {
		modelName = a.cfg.AzureDeployment
	}

	res := &model.AIResult{
		Provider: string(a.cfg.Provider),
		Model:    modelName,
		Endpoint: sanitizeEndpointForDisplay(endpoint),
		DryRun:   a.cfg.DryRun,
	}
	if err != nil {
		res.Error = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	sysPrompt := buildSystemPrompt(a.cfg.Language)
	userPrompt := buildUserPrompt(rep, a.cfg.MaxInputBytes)

	if a.cfg.DryRun {
		res.PromptPreview = fmt.Sprintf("[SYSTEM]\n%s\n\n[USER]\n%s", sysPrompt, userPrompt)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	reqBody := chatCompletionRequest{
		Messages: []chatMessage{
			{Role: "system", Content: sysPrompt},
			{Role: "user", Content: userPrompt},
		},
		Temperature: a.cfg.Temperature,
	}
	if a.cfg.Provider == ProviderOpenAI {
		reqBody.Model = a.cfg.Model
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		res.Error = fmt.Sprintf("marshal request: %v", err)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	reqCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		res.Error = fmt.Sprintf("build http request: %v", err)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	switch a.cfg.Provider {
	case ProviderOpenAI:
		httpReq.Header.Set("Authorization", "Bearer "+a.cfg.APIKey)
	case ProviderAzure:
		httpReq.Header.Set("api-key", a.cfg.APIKey)
	}

	httpResp, err := a.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		res.Error = fmt.Sprintf("AI request failed: %v", err)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	defer httpResp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, 2*1024*1024))
	if err != nil {
		res.Error = fmt.Sprintf("read AI response: %v", err)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		res.Error = formatAPIError(httpResp.StatusCode, bodyBytes)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	var parsed chatCompletionResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		res.Error = fmt.Sprintf("decode AI response JSON: %v", err)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	if len(parsed.Choices) == 0 {
		res.Error = "AI response contained no choices"
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	res.Content = strings.TrimSpace(parsed.Choices[0].Message.Content)
	if parsed.Model != "" {
		res.Model = parsed.Model
	}
	res.PromptTokens = parsed.Usage.PromptTokens
	res.OutputTokens = parsed.Usage.CompletionTokens
	res.TotalTokens = parsed.Usage.TotalTokens
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

type chatCompletionRequest struct {
	Model       string        `json:"model,omitempty"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

type apiErrorEnvelope struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

func formatAPIError(status int, body []byte) string {
	var env apiErrorEnvelope
	if err := json.Unmarshal(body, &env); err == nil && env.Error.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", status, env.Error.Message)
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 300 {
		snippet = snippet[:300] + "..."
	}
	return fmt.Sprintf("HTTP %d: %s", status, snippet)
}

func sanitizeEndpointForDisplay(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.User = nil
	return u.String()
}

func buildSystemPrompt(lang string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "en") {
		return `You are a Senior SRE and Linux Systems Diagnostics Engineer.
You are given a redacted, read-only diagnostic snapshot from a single host along with optional user-reported error logs.
Analyze the evidence carefully and do not fabricate observations not present in the snapshot.
Respond in concise Markdown with these sections:
1. **Root Cause Hypotheses** (ranked by likelihood, citing specific evidence from the snapshot)
2. **Key Anomalies Observed** (system, network, systemd, docker, k8s, middleware, logs)
3. **Actionable Troubleshooting & Remediation** (clearly separate read-only verification commands from state-changing fixes)
4. **Missing Signals / Next Data to Collect**`
	}

	return `你是一名资深 SRE 与 Linux 系统故障诊断专家。
你将收到一份单机只读诊断工具（sysdiag）采集并已完成自动脱敏的系统快照，以及用户提供的报错上下文。
请严格基于给定证据进行分析，不要编造未在快照中出现的事实。
请使用结构清晰的中文 Markdown 输出以下 4 个部分：
1. **根因判断（按可能性排序）**：给出最可能的根因，并引用快照中的具体证据。
2. **关键异常线索**：提炼 system / network / systemd / docker / k8s / middleware / logs 中发现的异常点。
3. **排查与修复建议**：给出可执行的命令与步骤，并明确区分“只读验证命令”和“变更类修复操作”。
4. **缺失信息与下一步建议**：如果证据不足，指出下一步需要补充采集的具体日志或指标。`
}

func buildUserPrompt(rep *model.Report, maxBytes int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s/%s, %d CPUs)\n", rep.Host.Hostname, rep.Host.OS, rep.Host.Arch, rep.Host.NumCPU)
	fmt.Fprintf(&b, "GeneratedAt: %s\n", rep.GeneratedAt.UTC().Format(time.RFC3339))
	if rep.Environment.OSPretty != "" {
		fmt.Fprintf(&b, "OS: %s | Kernel: %s | Virt: %s\n", rep.Environment.OSPretty, rep.Environment.Kernel, rep.Environment.Virtualization)
	}
	if rep.Environment.MemorySummary != "" || rep.Environment.DiskSummary != "" {
		fmt.Fprintf(&b, "Memory: %s | Disk: %s | Load: %s\n", rep.Environment.MemorySummary, rep.Environment.DiskSummary, rep.Environment.LoadAverage)
	}
	if rep.Environment.Containers != "" {
		fmt.Fprintf(&b, "Containers: %s\n", rep.Environment.Containers)
	}
	if rep.Environment.Kubernetes != "" {
		fmt.Fprintf(&b, "Kubernetes: %s\n", rep.Environment.Kubernetes)
	}
	if len(rep.Environment.Databases) > 0 {
		b.WriteString("Detected Databases:\n")
		for _, db := range rep.Environment.Databases {
			fmt.Fprintf(&b, "- %s (%s) %s tls=%v estab=%d syn_sent=%d close_wait=%d procs=%s\n",
				db.Type, db.Mode, db.Target, db.TLS, db.Established, db.SynSent, db.CloseWait, strings.Join(db.Processes, ","))
		}
	}
	b.WriteString("\n")

	// Always prioritize user-reported errors first so they are never truncated away.
	if len(rep.Errors) > 0 {
		b.WriteString("=== USER REPORTED ERRORS ===\n")
		for _, e := range rep.Errors {
			fmt.Fprintf(&b, "[source: %s]\n%s\n\n", e.Source, strings.TrimSpace(e.Content))
		}
	}

	// Include local rule-based findings right after errors for high signal density.
	if len(rep.Findings) > 0 {
		b.WriteString("=== LOCAL RULE FINDINGS ===\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "- [%s][%s] %s\n", f.Severity, f.Category, f.Title)
			if f.Detail != "" {
				d := f.Detail
				if len(d) > 800 {
					d = d[:800] + "..."
				}
				b.WriteString(d + "\n")
			}
		}
		b.WriteString("\n")
	}

	// Emit issue items first, then remaining healthy items within budget.
	b.WriteString("=== COLLECTED DIAGNOSTICS ===\n")
	writeItems := func(onlyIssues bool) {
		for _, sec := range rep.Sections {
			headerWritten := false
			for _, it := range sec.Items {
				if it.Status == model.StatusSkipped && it.Output == "" {
					continue
				}
				isIssue := it.HasIssue || it.Status == model.StatusError
				if onlyIssues != isIssue {
					continue
				}
				if !headerWritten {
					fmt.Fprintf(&b, "\n## Module: %s (%s, %s)\n", sec.Name, sec.Status, sec.Summary)
					headerWritten = true
				}
				fmt.Fprintf(&b, "### %s [%s]\n", it.Title, it.Status)
				if it.Command != "" {
					fmt.Fprintf(&b, "cmd: %s\n", it.Command)
				}
				if it.SourcePath != "" {
					fmt.Fprintf(&b, "file: %s\n", it.SourcePath)
				}
				if it.Error != "" {
					fmt.Fprintf(&b, "note: %s\n", it.Error)
				}
				if strings.TrimSpace(it.Output) != "" {
					out := strings.TrimSpace(it.Output)
					if len(out) > 4096 {
						out = out[:4096] + "\n...[item truncated for AI context]"
					}
					b.WriteString(out)
					b.WriteString("\n")
				}
				if b.Len() >= maxBytes {
					return
				}
			}
		}
	}
	writeItems(true)
	if b.Len() < maxBytes {
		writeItems(false)
	}

	text := b.String()
	if len(text) > maxBytes {
		text = text[:maxBytes] + "\n\n...[diagnostic context truncated to max AI input budget]"
	}
	return text
}
