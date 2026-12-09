package collector

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
	"github.com/lixiang66888/sysdiag/internal/runner"
)

// DefaultModules defines the canonical ordering of all built-in diagnostic modules.
var DefaultModules = []string{
	"system",
	"network",
	"systemd",
	"docker",
	"k8s",
	"middleware",
	"logs",
}

// Config configures collector execution and allows dependency injection in tests.
type Config struct {
	Runner          runner.Runner
	MaxBytes        int
	LogLines        int
	LogPaths        []string
	LogFilter       string
	SystemdUnits    []string
	K8sNamespace    string
	CertPaths       []string
	SkipDockerStats bool
	Concurrency     int
	HTTPClient      *http.Client

	ReadFile func(path string, maxBytes int) (string, bool, error)
	TailFile func(path string, maxLines int, maxBytes int) (string, bool, error)
	Glob     func(pattern string) ([]string, error)
}

func (c *Config) normalize() {
	if c.MaxBytes <= 0 {
		c.MaxBytes = 64 * 1024
	}
	if c.LogLines <= 0 {
		c.LogLines = 100
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 4
	}
	if c.Runner == nil {
		c.Runner = runner.NewExecRunner(5*time.Second, c.MaxBytes)
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 2 * time.Second}
	}
	if c.ReadFile == nil {
		c.ReadFile = readFileBounded
	}
	if c.TailFile == nil {
		c.TailFile = tailFileBounded
	}
	if c.Glob == nil {
		c.Glob = filepath.Glob
	}
}

// Collector gathers strictly read-only diagnostics for a single domain.
type Collector interface {
	Name() string
	Collect(ctx context.Context, cfg *Config) model.Section
}

// Registry maps module names to Collector implementations.
type Registry struct {
	collectors map[string]Collector
}

// NewDefaultRegistry registers all 7 built-in read-only collectors.
func NewDefaultRegistry() *Registry {
	r := &Registry{collectors: make(map[string]Collector)}
	r.Register(SystemCollector{})
	r.Register(NetworkCollector{})
	r.Register(SystemdCollector{})
	r.Register(DockerCollector{})
	r.Register(K8sCollector{})
	r.Register(MiddlewareCollector{})
	r.Register(LogsCollector{})
	return r
}

// Register adds or replaces a collector by its Name().
func (r *Registry) Register(c Collector) {
	r.collectors[c.Name()] = c
}

// ResolveModules validates and resolves module selection against DefaultModules.
func (r *Registry) ResolveModules(selected, excluded []string) ([]string, error) {
	var base []string
	if len(selected) == 0 {
		base = append(base, DefaultModules...)
	} else {
		seen := make(map[string]bool)
		for _, m := range selected {
			name := strings.ToLower(strings.TrimSpace(m))
			if name == "" {
				continue
			}
			if name == "all" {
				base = append([]string{}, DefaultModules...)
				break
			}
			if _, ok := r.collectors[name]; !ok {
				return nil, fmt.Errorf("unknown module %q (valid: %s)", name, strings.Join(DefaultModules, ", "))
			}
			if !seen[name] {
				seen[name] = true
				base = append(base, name)
			}
		}
	}

	if len(excluded) == 0 {
		return base, nil
	}

	excl := make(map[string]bool, len(excluded))
	for _, m := range excluded {
		name := strings.ToLower(strings.TrimSpace(m))
		if name == "" {
			continue
		}
		if _, ok := r.collectors[name]; !ok {
			return nil, fmt.Errorf("unknown excluded module %q (valid: %s)", name, strings.Join(DefaultModules, ", "))
		}
		excl[name] = true
	}

	out := make([]string, 0, len(base))
	for _, m := range base {
		if !excl[m] {
			out = append(out, m)
		}
	}
	return out, nil
}

// CollectAll executes the chosen modules concurrently (bounded by cfg.Concurrency)
// while preserving the deterministic order of modules in the returned slice.
func (r *Registry) CollectAll(ctx context.Context, modules []string, cfg *Config) []model.Section {
	if cfg == nil {
		cfg = &Config{}
	}
	cfg.normalize()

	sections := make([]model.Section, len(modules))
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup

	for i, name := range modules {
		col, ok := r.collectors[name]
		if !ok {
			sections[i] = model.Section{
				Name:    name,
				Status:  model.StatusError,
				Summary: "collector not registered",
			}
			continue
		}
		wg.Add(1)
		go func(idx int, c Collector) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				sections[idx] = model.Section{
					Name:    c.Name(),
					Status:  model.StatusError,
					Summary: ctx.Err().Error(),
				}
				return
			}
			sections[idx] = c.Collect(ctx, cfg)
		}(i, col)
	}

	wg.Wait()
	return sections
}

func runCommandItem(ctx context.Context, r runner.Runner, title, name string, args ...string) model.Item {
	res := r.Run(ctx, name, args...)
	item := model.Item{
		Title:      title,
		Command:    res.Command,
		Output:     res.CombinedOutput(),
		Truncated:  res.Truncated,
		DurationMs: res.Duration.Milliseconds(),
	}
	switch {
	case res.NotFound:
		item.Status = model.StatusSkipped
		item.Error = res.Err.Error()
	case res.TimedOut:
		item.Status = model.StatusError
		item.Error = res.Err.Error()
	case res.Err != nil:
		if strings.TrimSpace(res.Stdout) != "" {
			item.Status = model.StatusPartial
		} else {
			item.Status = model.StatusError
		}
		item.Error = res.Err.Error()
	default:
		item.Status = model.StatusOK
	}
	return item
}

func readFileItem(cfg *Config, title, path string) model.Item {
	start := time.Now()
	content, truncated, err := cfg.ReadFile(path, cfg.MaxBytes)
	item := model.Item{
		Title:      title,
		SourcePath: path,
		Output:     strings.TrimSpace(content),
		Truncated:  truncated,
		DurationMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			item.Status = model.StatusSkipped
		} else {
			item.Status = model.StatusError
		}
		item.Error = err.Error()
		return item
	}
	item.Status = model.StatusOK
	return item
}

func finalizeSection(name string, start time.Time, items []model.Item) model.Section {
	okCount, partialCount, skipCount, errCount := 0, 0, 0, 0
	for _, it := range items {
		switch it.Status {
		case model.StatusOK:
			okCount++
		case model.StatusPartial:
			partialCount++
		case model.StatusSkipped:
			skipCount++
		case model.StatusError:
			errCount++
		}
	}

	status := model.StatusOK
	switch {
	case len(items) == 0 || skipCount == len(items):
		status = model.StatusSkipped
	case okCount == 0 && partialCount == 0 && errCount > 0:
		status = model.StatusError
	case errCount > 0 || partialCount > 0:
		status = model.StatusPartial
	default:
		status = model.StatusOK
	}

	return model.Section{
		Name:       name,
		Status:     status,
		DurationMs: time.Since(start).Milliseconds(),
		Items:      items,
		Summary:    fmt.Sprintf("ok=%d partial=%d skipped=%d error=%d", okCount, partialCount, skipCount, errCount),
	}
}

func readFileBounded(path string, maxBytes int) (string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return "", false, err
	}
	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	return string(data), truncated, nil
}

// tailFileBounded reads up to the last maxLines lines (capped at maxBytes) without loading huge files into RAM.
func tailFileBounded(path string, maxLines int, maxBytes int) (string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	size := info.Size()
	if size == 0 {
		return "", false, nil
	}

	readWindow := int64(maxBytes)
	if readWindow <= 0 {
		readWindow = 64 * 1024
	}
	// Read up to 2x maxBytes from the end so line filtering has headroom, then bound strictly.
	seekBytes := readWindow * 2
	startOffset := int64(0)
	truncated := false
	if size > seekBytes {
		startOffset = size - seekBytes
		truncated = true
	}

	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return "", false, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", false, err
	}

	// If we jumped into the middle of a file, drop the leading partial line.
	if startOffset > 0 {
		if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
			raw = raw[idx+1:]
		}
	}

	lines := splitLines(string(raw))
	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
		truncated = true
	}

	out := strings.Join(lines, "\n")
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
		if idx := strings.IndexByte(out, '\n'); idx >= 0 {
			out = out[idx+1:]
		}
		truncated = true
	}
	return out, truncated, nil
}

func splitLines(s string) []string {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

func headLines(s string, n int) (string, bool) {
	if n <= 0 || s == "" {
		return s, false
	}
	lines := splitLines(s)
	if len(lines) <= n {
		return strings.Join(lines, "\n"), false
	}
	return strings.Join(lines[:n], "\n"), true
}

func tailLines(s string, n int) (string, bool) {
	if n <= 0 || s == "" {
		return s, false
	}
	lines := splitLines(s)
	if len(lines) <= n {
		return strings.Join(lines, "\n"), false
	}
	return strings.Join(lines[len(lines)-n:], "\n"), true
}
