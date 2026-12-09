package redact

import (
	"strings"
	"testing"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

func TestRedactorSecretsAndTokens(t *testing.T) {
	r := New(DefaultOptions())

	sample := strings.Join([]string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Cookie: session=abc123def456; csrf=xyz",
		"DATABASE_URL=postgres://admin:SuperSecretPass99@10.0.1.25:5432/prod?sslmode=disable",
		"REDIS_URL=redis://:redisPass123@127.0.0.1:6379/0",
		"OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnopQRSTUV",
		"GITHUB_TOKEN=ghp_1234567890abcdefghij1234567890abcdef",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"SLACK_TOKEN=xoxb-1234567890-1234567890123-abcdefGHIJKL",
		`{"password": "my-json-password", "enabled": true, "api_key": "tok_9876543210"}`,
		"mysql -u root --password myclipass -h 10.0.0.2",
		"contact: ops-alert@example.com",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeymaterial\n-----END RSA PRIVATE KEY-----",
	}, "\n")

	out := r.String(sample)

	mustNotContain := []string{
		"dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"session=abc123def456",
		"SuperSecretPass99",
		"redisPass123",
		"sk-proj-1234567890abcdefghijklmnopQRSTUV",
		"ghp_1234567890abcdefghij1234567890abcdef",
		"AKIAIOSFODNN7EXAMPLE",
		"xoxb-1234567890-1234567890123-abcdefGHIJKL",
		"my-json-password",
		"tok_9876543210",
		"myclipass",
		"ops-alert@example.com",
		"MIIEpAIBAAKCAQEAtestkeymaterial",
	}
	for _, secret := range mustNotContain {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked in redacted output:\n%s", secret, out)
		}
	}

	// Benign boolean values and IP addresses (when RedactIPs=false) must be preserved.
	if !strings.Contains(out, `"enabled": true`) {
		t.Errorf("expected benign boolean to be preserved:\n%s", out)
	}
	if !strings.Contains(out, "10.0.1.25") {
		t.Errorf("expected IP to be preserved when RedactIPs=false:\n%s", out)
	}

	summary := r.Summary()
	if !summary.Enabled || summary.TotalMatches < 10 {
		t.Errorf("expected >=10 redactions, got %+v", summary)
	}
}

func TestRedactorOptionalIPRedaction(t *testing.T) {
	opts := DefaultOptions()
	opts.RedactIPs = true
	r := New(opts)

	in := "local=127.0.0.1 any=0.0.0.0 peer=10.24.5.8 pub=203.0.113.42"
	out := r.String(in)

	if !strings.Contains(out, "127.0.0.1") || !strings.Contains(out, "0.0.0.0") {
		t.Errorf("loopback/wildcard IPs should be preserved, got: %s", out)
	}
	if strings.Contains(out, "10.24.5.8") || strings.Contains(out, "203.0.113.42") {
		t.Errorf("non-loopback IPs should be redacted, got: %s", out)
	}
}

func TestApplyToReportRedactsErrorsAndSections(t *testing.T) {
	r := New(DefaultOptions())
	rep := &model.Report{
		GeneratedAt: time.Now(),
		Errors: []model.ErrorInput{
			{Source: "inline", Content: "connect failed: postgres://app:TopSecret1@db.internal:5432/app"},
		},
		Sections: []model.Section{
			{
				Name: "logs",
				Items: []model.Item{
					{
						Title:   "App Log",
						Command: "curl --token secret_val_999",
						Output:  "token=xyz_super_secret_888",
						Error:   "auth failed for admin@corp.io",
					},
				},
			},
		},
	}

	r.ApplyToReport(rep)

	if strings.Contains(rep.Errors[0].Content, "TopSecret1") {
		t.Fatalf("error input was not redacted: %s", rep.Errors[0].Content)
	}
	it := rep.Sections[0].Items[0]
	if strings.Contains(it.Command, "secret_val_999") || strings.Contains(it.Output, "xyz_super_secret_888") || strings.Contains(it.Error, "admin@corp.io") {
		t.Fatalf("section item fields were not fully redacted: %+v", it)
	}
	if rep.Redaction.TotalMatches < 4 {
		t.Fatalf("expected >=4 total matches, got %+v", rep.Redaction)
	}
}

func TestRedactorDisabled(t *testing.T) {
	r := New(Options{Enabled: false})
	in := "password=keepme"
	if got := r.String(in); got != in {
		t.Fatalf("expected unchanged string when disabled, got %q", got)
	}
}

func TestRedactorPreservesSystemdTemplateUnits(t *testing.T) {
	r := New(DefaultOptions())
	in := "getty@tty1.service loaded active running\nuser@0.slice active\ncontact=ops@example.com"
	out := r.String(in)
	if !strings.Contains(out, "getty@tty1.service") || !strings.Contains(out, "user@0.slice") {
		t.Fatalf("systemd template unit was wrongly redacted:\n%s", out)
	}
	if strings.Contains(out, "ops@example.com") {
		t.Fatalf("real email should still be redacted:\n%s", out)
	}
}
