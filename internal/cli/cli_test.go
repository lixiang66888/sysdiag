package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lixiang66888/sysdiag/internal/model"
	"github.com/lixiang66888/sysdiag/internal/runner"
)

type stubRunner struct{}

func (stubRunner) LookPath(string) (string, error) { return "", errors.New("not found") }
func (stubRunner) Run(_ context.Context, name string, args ...string) runner.Result {
	return runner.Result{Command: name, NotFound: true, Err: errors.New("command not found")}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCLIEndToEndErrorInputsRedactionAndOpenAI(t *testing.T) {
	errFile := filepath.Join(t.TempDir(), "crash.log")
	if err := os.WriteFile(errFile, []byte("FATAL DB connect failed: postgres://svc:FileSecret99@10.0.0.5:5432/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var receivedPrompt string
	aiClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			receivedPrompt = string(raw)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"DB connection issue detected."}}],"usage":{"prompt_tokens":50,"completion_tokens":10,"total_tokens":60}}`)),
			}, nil
		}),
	}

	var stdout, stderr bytes.Buffer
	pipeIn := strings.NewReader("2026-12-08 ERROR token=PipeSecret777 failed handshake\n")

	code := Run(context.Background(), []string{
		"--modules", "system,network",
		"--format", "json",
		"--error", "Inline error with key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		"--error-file", errFile,
		"--analyze",
		"--ai-provider", "openai",
		"--ai-base-url", "https://example.invalid/v1",
		"--ai-api-key", "dummy-key",
	}, Deps{
		Stdin:        pipeIn,
		StdinIsPipe:  true,
		Stdout:       &stdout,
		Stderr:       &stderr,
		Runner:       stubRunner{},
		Getenv:       func(string) string { return "" },
		AIHTTPClient: aiClient,
	})

	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, stderr.String())
	}

	var rep model.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json output: %v\nraw=%s", err, stdout.String())
	}

	if len(rep.Errors) != 3 {
		t.Fatalf("expected 3 error inputs (inline + file + stdin), got %d: %+v", len(rep.Errors), rep.Errors)
	}

	// Ensure NO secrets leaked into the rendered report OR into the AI HTTP request body!
	for _, secret := range []string{"FileSecret99", "PipeSecret777", "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"} {
		if strings.Contains(stdout.String(), secret) {
			t.Errorf("secret %q leaked into report JSON", secret)
		}
		if strings.Contains(receivedPrompt, secret) {
			t.Errorf("secret %q leaked into AI API payload", secret)
		}
	}

	if rep.AI == nil || rep.AI.Content != "DB connection issue detected." {
		t.Fatalf("unexpected AI analysis result: %+v", rep.AI)
	}
	if !rep.Redaction.Enabled || rep.Redaction.TotalMatches < 3 {
		t.Fatalf("expected redaction stats >=3, got %+v", rep.Redaction)
	}
}

func TestCLIAzureOpenAIAutoDetectionFromEnv(t *testing.T) {
	var gotHeaderKey, gotURL string
	aiClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotHeaderKey = r.Header.Get("api-key")
			gotURL = r.URL.String()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":"Azure analysis OK"}}],"usage":{"prompt_tokens":40,"completion_tokens":8,"total_tokens":48}}`)),
			}, nil
		}),
	}

	env := map[string]string{
		"AZURE_OPENAI_ENDPOINT":    "https://contoso.openai.azure.com",
		"AZURE_OPENAI_DEPLOYMENT":  "sre-gpt4o",
		"AZURE_OPENAI_API_VERSION": "2024-10-21",
		"AZURE_OPENAI_API_KEY":     "az-test-key",
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--modules", "system",
		"--format", "json",
		"--ai",
	}, Deps{
		Stdin:        strings.NewReader(""),
		Stdout:       &stdout,
		Stderr:       &stderr,
		Runner:       stubRunner{},
		Getenv:       func(k string) string { return env[k] },
		AIHTTPClient: aiClient,
	})

	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, stderr.String())
	}
	if gotHeaderKey != "az-test-key" {
		t.Errorf("expected api-key header %q, got %q", "az-test-key", gotHeaderKey)
	}
	if gotURL != "https://contoso.openai.azure.com/openai/deployments/sre-gpt4o/chat/completions?api-version=2024-10-21" {
		t.Errorf("unexpected Azure URL: %q", gotURL)
	}
}

func TestCLIVersionAndInvalidModule(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"--version"}, Deps{Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader("")}); code != 0 {
		t.Fatalf("expected 0 for --version, got %d", code)
	}
	if !strings.Contains(stdout.String(), "sysdiag ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{"--modules", "nonexistent"}, Deps{Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader("")}); code != 2 {
		t.Fatalf("expected 2 for invalid module, got %d", code)
	}
}

func TestCLIOfflineTwoStageFromReportAndCronFlags(t *testing.T) {
	// Stage 1: offline server creates a JSON diagnostic bundle (no AI, no network).
	bundlePath := filepath.Join(t.TempDir(), "offline-diag.json")
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--modules", "system",
		"--format", "json",
		"--output", bundlePath,
	}, Deps{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		Runner: stubRunner{},
		Getenv: func(string) string { return "" },
	})
	if code != 0 {
		t.Fatalf("stage 1 offline collection failed: code=%d stderr=%s", code, stderr.String())
	}

	// Stage 2: workstation loads --from-report and runs AI dry-run + concise markdown rendering.
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"--from-report", bundlePath,
		"--ai-dry-run",
		"--format", "markdown",
	}, Deps{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
	})
	if code != 0 {
		t.Fatalf("stage 2 --from-report failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "## Current Server Environment") || !strings.Contains(stdout.String(), "AI Dry-Run Prompt Preview") {
		t.Fatalf("expected environment profile and AI preview in stage 2 output:\n%s", stdout.String())
	}

	// Cron mode: --only-on-issue + --exit-code on healthy host stays silent and returns 0.
	cronOut := filepath.Join(t.TempDir(), "should-not-exist.md")
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"--from-report", bundlePath,
		"--only-on-issue",
		"--exit-code",
		"--output", cronOut,
	}, Deps{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
	})
	if code != ExitHealthOK {
		t.Fatalf("expected ExitHealthOK (0), got %d", code)
	}
	if _, err := os.Stat(cronOut); !os.IsNotExist(err) {
		t.Fatalf("expected --only-on-issue to skip writing file when host is healthy")
	}
}
