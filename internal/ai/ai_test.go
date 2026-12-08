package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func sampleReport() *model.Report {
	return &model.Report{
		Version:     "0.1.0",
		GeneratedAt: time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC),
		Host:        model.HostInfo{Hostname: "web-01", OS: "linux", Arch: "amd64", NumCPU: 4},
		Modules:     []string{"system", "network"},
		Errors:      []model.ErrorInput{{Source: "inline (--error)", Content: "dial tcp 10.0.0.8:3306: connection refused"}},
		Sections: []model.Section{
			{
				Name:   "network",
				Status: model.StatusOK,
				Items:  []model.Item{{Title: "Listening Ports", Status: model.StatusOK, Output: "tcp LISTEN 0 128 127.0.0.1:3306"}},
			},
		},
	}
}

func TestOpenAICompatibleAnalyzer(t *testing.T) {
	var gotAuth, gotURL string
	var gotReq chatCompletionRequest

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotAuth = r.Header.Get("Authorization")
			gotURL = r.URL.String()
			if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
				t.Errorf("decode body: %v", err)
			}
			return jsonResponse(http.StatusOK, `{
				"model": "deepseek-chat",
				"choices": [{"message": {"role": "assistant", "content": "MySQL is bound to 127.0.0.1 only."}}],
				"usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150}
			}`), nil
		}),
	}

	an, err := NewAnalyzer(Config{
		Provider:   ProviderOpenAI,
		APIKey:     "test-openai-key",
		BaseURL:    "https://api.deepseek.com/v1",
		Model:      "deepseek-chat",
		Language:   "zh",
		HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("NewAnalyzer: %v", err)
	}

	res := an.Analyze(context.Background(), sampleReport())
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if gotAuth != "Bearer test-openai-key" {
		t.Errorf("expected Bearer auth header, got %q", gotAuth)
	}
	if gotURL != "https://api.deepseek.com/v1/chat/completions" {
		t.Errorf("unexpected endpoint URL: %q", gotURL)
	}
	if gotReq.Model != "deepseek-chat" || len(gotReq.Messages) != 2 {
		t.Errorf("unexpected request payload: %+v", gotReq)
	}
	if res.Content != "MySQL is bound to 127.0.0.1 only." || res.TotalTokens != 150 {
		t.Errorf("unexpected AI result: %+v", res)
	}
}

func TestAzureOpenAIAnalyzer(t *testing.T) {
	var gotAPIKey, gotPath, gotVersion string
	var gotReq chatCompletionRequest

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotAPIKey = r.Header.Get("api-key")
			gotPath = r.URL.Path
			gotVersion = r.URL.Query().Get("api-version")
			if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
				t.Errorf("decode body: %v", err)
			}
			return jsonResponse(http.StatusOK, `{
				"model": "gpt-4o",
				"choices": [{"message": {"role": "assistant", "content": "Check MySQL bind-address."}}],
				"usage": {"prompt_tokens": 90, "completion_tokens": 20, "total_tokens": 110}
			}`), nil
		}),
	}

	an, err := NewAnalyzer(Config{
		Provider:        ProviderAzure,
		APIKey:          "azure-secret-key",
		AzureEndpoint:   "https://my-resource.openai.azure.com",
		AzureDeployment: "my-gpt4o-deploy",
		AzureAPIVersion: "2024-10-21",
		Language:        "en",
		HTTPClient:      client,
	})
	if err != nil {
		t.Fatalf("NewAnalyzer azure: %v", err)
	}

	res := an.Analyze(context.Background(), sampleReport())
	if res.Error != "" {
		t.Fatalf("unexpected azure error: %s", res.Error)
	}
	if gotAPIKey != "azure-secret-key" {
		t.Errorf("expected api-key header, got %q", gotAPIKey)
	}
	if gotPath != "/openai/deployments/my-gpt4o-deploy/chat/completions" {
		t.Errorf("unexpected azure path: %q", gotPath)
	}
	if gotVersion != "2024-10-21" {
		t.Errorf("unexpected api-version: %q", gotVersion)
	}
	if gotReq.Model != "" {
		t.Errorf("expected empty model field in Azure deployment request, got %q", gotReq.Model)
	}
	if res.Content != "Check MySQL bind-address." || res.TotalTokens != 110 {
		t.Errorf("unexpected azure result: %+v", res)
	}
}

func TestAnalyzerDryRunAndHTTPError(t *testing.T) {
	dry, err := NewAnalyzer(Config{
		Provider: ProviderOpenAI,
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("NewAnalyzer dry-run should not require api key: %v", err)
	}
	res := dry.Analyze(context.Background(), sampleReport())
	if !res.DryRun || !strings.Contains(res.PromptPreview, "USER REPORTED ERRORS") {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}

	errClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusUnauthorized, `{"error":{"message":"Invalid API key"}}`), nil
		}),
	}

	an, err := NewAnalyzer(Config{
		Provider:   ProviderOpenAI,
		APIKey:     "bad-key",
		BaseURL:    "https://api.openai.com/v1",
		HTTPClient: errClient,
	})
	if err != nil {
		t.Fatalf("NewAnalyzer: %v", err)
	}
	errRes := an.Analyze(context.Background(), sampleReport())
	if !strings.Contains(errRes.Error, "HTTP 401: Invalid API key") {
		t.Fatalf("expected structured HTTP 401 error, got %q", errRes.Error)
	}
}
