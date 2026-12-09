package redact

import (
	"net"
	"regexp"
	"strings"
	"sync"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// Options controls automatic redaction behavior.
type Options struct {
	Enabled     bool
	RedactIPs   bool
	RedactEmail bool
}

// DefaultOptions returns safe production defaults (secrets & emails redacted; IPs preserved unless requested).
func DefaultOptions() Options {
	return Options{
		Enabled:     true,
		RedactIPs:   false,
		RedactEmail: true,
	}
}

type rule struct {
	category string
	re       *regexp.Regexp
	replace  func(match string, submatches []string) string
}

// Redactor applies ordered redaction rules and records per-category hit counts.
type Redactor struct {
	opts   Options
	rules  []rule
	mu     sync.Mutex
	counts map[string]int
}

// New creates a Redactor configured with opts.
func New(opts Options) *Redactor {
	r := &Redactor{
		opts:   opts,
		counts: make(map[string]int),
	}
	if !opts.Enabled {
		return r
	}
	r.rules = buildRules(opts)
	return r
}

func buildRules(opts Options) []rule {
	rules := []rule{
		// 1. PEM private keys (multi-line).
		{
			category: "private_key",
			re:       regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
			replace: func(string, []string) string {
				return "[REDACTED_PRIVATE_KEY]"
			},
		},
		// 2. Authorization / Proxy-Authorization headers.
		{
			category: "auth_header",
			re:       regexp.MustCompile(`(?im)^(\s*(?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)\s+)([^\r\n]+)$`),
			replace: func(_ string, m []string) string {
				return m[1] + "[REDACTED_TOKEN]"
			},
		},
		// 3. Inline Bearer tokens.
		{
			category: "bearer_token",
			re:       regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)`),
			replace: func(_ string, m []string) string {
				if len(m[2]) < 8 || strings.HasPrefix(m[2], "[REDACTED") {
					return m[0]
				}
				return m[1] + "[REDACTED_TOKEN]"
			},
		},
		// 4. Cookie / Set-Cookie headers.
		{
			category: "cookie",
			re:       regexp.MustCompile(`(?im)^(\s*(?:Set-)?Cookie\s*:\s*)([^\r\n]+)$`),
			replace: func(_ string, m []string) string {
				return m[1] + "[REDACTED_COOKIE]"
			},
		},
		// 5. JWT tokens (header.payload.signature).
		{
			category: "jwt",
			re:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
			replace: func(string, []string) string {
				return "[REDACTED_JWT]"
			},
		},
		// 6. Credentials embedded in URLs / DSNs (e.g. postgres://user:pass@host, redis://:pass@host).
		{
			category: "url_credential",
			re:       regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]*):([^/\s@]+)@`),
			replace: func(_ string, m []string) string {
				if strings.HasPrefix(m[3], "[REDACTED") {
					return m[0]
				}
				return m[1] + m[2] + ":[REDACTED_PASSWORD]@"
			},
		},
		// 7. GitHub tokens.
		{
			category: "github_token",
			re:       regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
			replace: func(string, []string) string {
				return "[REDACTED_GITHUB_TOKEN]"
			},
		},
		// 8. OpenAI / Anthropic / Stripe-style sk- keys.
		{
			category: "api_key",
			re:       regexp.MustCompile(`\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b`),
			replace: func(string, []string) string {
				return "[REDACTED_API_KEY]"
			},
		},
		// 9. AWS Access Key IDs.
		{
			category: "aws_key",
			re:       regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`),
			replace: func(string, []string) string {
				return "[REDACTED_AWS_KEY_ID]"
			},
		},
		// 10. Slack tokens.
		{
			category: "slack_token",
			re:       regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
			replace: func(string, []string) string {
				return "[REDACTED_SLACK_TOKEN]"
			},
		},
		// 11. Azure Storage / SAS signatures.
		{
			category: "azure_secret",
			re:       regexp.MustCompile(`(?i)\b(AccountKey=|SharedAccessKey=|sig=)([^;\s&"']+)`),
			replace: func(_ string, m []string) string {
				if strings.HasPrefix(m[2], "[REDACTED") {
					return m[0]
				}
				return m[1] + "[REDACTED_SECRET]"
			},
		},
		// 12. Generic sensitive key=value, key: value, JSON "key": "value", CLI --password=...
		{
			category: "secret_kv",
			re: regexp.MustCompile(
				`(?i)(["']?(?:[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|secret[-_]?key|private[-_]?key|client[-_]?secret|auth[-_]?token|refresh[-_]?token|session[-_]?id|requirepass|masterauth|db_pass|mysql_pwd))["']?\s*(?:=|:)\s*)(["']?)([^\s,"'&;}\])]+)(["']?)`,
			),
			replace: func(_ string, m []string) string {
				val := m[3]
				if val == "" || strings.HasPrefix(val, "[REDACTED") || isBenignPlaceholder(val) {
					return m[0]
				}
				return m[1] + m[2] + "[REDACTED_SECRET]" + m[4]
			},
		},
		// 13. CLI flags with space separator (e.g. -p mypass, --password mypass, --api-key mykey).
		{
			category: "cli_secret_flag",
			re:       regexp.MustCompile(`(?i)(--?(?:password|passwd|api-key|apikey|token|secret|auth-token|client-secret)\s+)([^\s"'-][^\s"']*)`),
			replace: func(_ string, m []string) string {
				if strings.HasPrefix(m[2], "[REDACTED") {
					return m[0]
				}
				return m[1] + "[REDACTED_SECRET]"
			},
		},
	}

	if opts.RedactEmail {
		rules = append(rules, rule{
			category: "email",
			re:       regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
			replace: func(match string, _ []string) string {
				if isNonEmailIdentifier(match) {
					return match
				}
				return "[REDACTED_EMAIL]"
			},
		})
	}

	if opts.RedactIPs {
		rules = append(rules, rule{
			category: "ip_address",
			re:       regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
			replace: func(match string, _ []string) string {
				ip := net.ParseIP(match)
				if ip == nil {
					return match
				}
				if ip.IsLoopback() || match == "0.0.0.0" {
					return match
				}
				return "[REDACTED_IP]"
			},
		})
	}

	return rules
}

func isBenignPlaceholder(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	switch lower {
	case "true", "false", "null", "none", "nil", "yes", "no", "0", "1", "enabled", "disabled", "required", "optional":
		return true
	}
	return false
}

// isNonEmailIdentifier prevents redacting systemd template units (e.g. getty@tty1.service)
// or container/service tags that contain '@' and a dot suffix.
func isNonEmailIdentifier(s string) bool {
	lower := strings.ToLower(s)
	unitSuffixes := []string{
		".service", ".socket", ".target", ".timer",
		".mount", ".automount", ".slice", ".scope",
		".path", ".device", ".swap",
	}
	for _, suf := range unitSuffixes {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

// String redacts sensitive patterns from input and increments match stats.
func (r *Redactor) String(input string) string {
	if !r.opts.Enabled || input == "" {
		return input
	}

	out := input
	for _, rl := range r.rules {
		matches := 0
		out = rl.re.ReplaceAllStringFunc(out, func(m string) string {
			sub := rl.re.FindStringSubmatch(m)
			replaced := rl.replace(m, sub)
			if replaced != m {
				matches++
			}
			return replaced
		})
		if matches > 0 {
			r.mu.Lock()
			r.counts[rl.category] += matches
			r.mu.Unlock()
		}
	}
	return out
}

// ApplyToReport redacts every text field of a Report in place and populates Redaction stats.
func (r *Redactor) ApplyToReport(rep *model.Report) {
	if rep == nil {
		return
	}
	if !r.opts.Enabled {
		rep.Redaction = model.RedactionReport{Enabled: false}
		return
	}

	for i := range rep.Errors {
		rep.Errors[i].Content = r.String(rep.Errors[i].Content)
	}
	for i := range rep.Findings {
		rep.Findings[i].Title = r.String(rep.Findings[i].Title)
		rep.Findings[i].Detail = r.String(rep.Findings[i].Detail)
		rep.Findings[i].Suggestion = r.String(rep.Findings[i].Suggestion)
	}
	for i := range rep.Environment.PrimaryIPs {
		rep.Environment.PrimaryIPs[i] = r.String(rep.Environment.PrimaryIPs[i])
	}
	for i := range rep.Environment.Databases {
		rep.Environment.Databases[i].Target = r.String(rep.Environment.Databases[i].Target)
	}
	for i := range rep.Sections {
		rep.Sections[i].Summary = r.String(rep.Sections[i].Summary)
		for j := range rep.Sections[i].Items {
			rep.Sections[i].Items[j].Command = r.String(rep.Sections[i].Items[j].Command)
			rep.Sections[i].Items[j].Output = r.String(rep.Sections[i].Items[j].Output)
			rep.Sections[i].Items[j].Error = r.String(rep.Sections[i].Items[j].Error)
		}
	}

	rep.Redaction = r.Summary()
}

// Summary returns a snapshot of redaction counts.
func (r *Redactor) Summary() model.RedactionReport {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.opts.Enabled {
		return model.RedactionReport{Enabled: false}
	}

	byCat := make(map[string]int, len(r.counts))
	total := 0
	for k, v := range r.counts {
		byCat[k] = v
		total += v
	}
	return model.RedactionReport{
		Enabled:      true,
		TotalMatches: total,
		ByCategory:   byCat,
	}
}
