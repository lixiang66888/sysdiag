package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Result holds the captured output of a read-only command execution.
type Result struct {
	Command    string
	Stdout     string
	Stderr     string
	ExitCode   int
	NotFound   bool
	TimedOut   bool
	Truncated  bool
	Duration   time.Duration
	Err        error
}

// CombinedOutput returns stdout and stderr merged cleanly.
func (r Result) CombinedOutput() string {
	out := strings.TrimSpace(r.Stdout)
	errOut := strings.TrimSpace(r.Stderr)
	if out == "" {
		return errOut
	}
	if errOut == "" {
		return out
	}
	return out + "\n[stderr]\n" + errOut
}

// Runner executes strictly read-only host commands with timeouts and size bounds.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) Result
	LookPath(name string) (string, error)
}

// ExecRunner is the production Runner backed by os/exec.
type ExecRunner struct {
	Timeout  time.Duration
	MaxBytes int
}

// NewExecRunner constructs an ExecRunner with safe defaults.
func NewExecRunner(timeout time.Duration, maxBytes int) *ExecRunner {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	return &ExecRunner{
		Timeout:  timeout,
		MaxBytes: maxBytes,
	}
}

// LookPath checks whether an executable exists on PATH.
func (e *ExecRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// Run executes name with args directly (never via a shell) under timeout and output caps.
func (e *ExecRunner) Run(ctx context.Context, name string, args ...string) Result {
	start := time.Now()
	cmdLine := formatCommand(name, args)

	path, err := exec.LookPath(name)
	if err != nil {
		return Result{
			Command:  cmdLine,
			NotFound: true,
			Duration: time.Since(start),
			Err:      fmt.Errorf("command not found: %s", name),
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, path, args...)
	// Ensure no interactive prompt can hang waiting on stdin.
	cmd.Stdin = nil
	// Force C locale so table headers & messages are consistent across localized Linux hosts.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")

	stdoutBuf := newLimitedBuffer(e.MaxBytes)
	stderrBuf := newLimitedBuffer(e.MaxBytes / 2)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	res := Result{
		Command:   cmdLine,
		Stdout:    stdoutBuf.String(),
		Stderr:    stderrBuf.String(),
		Truncated: stdoutBuf.Truncated() || stderrBuf.Truncated(),
		Duration:  time.Since(start),
	}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.Err = fmt.Errorf("command timed out after %s", e.Timeout)
		return res
	}

	if runErr != nil {
		res.Err = runErr
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}

	return res
}

func formatCommand(name string, args []string) string {
	if len(args) == 0 {
		return name
	}
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, name)
	for _, a := range args {
		if strings.ContainsAny(a, " \t\n\"'") {
			parts = append(parts, fmt.Sprintf("%q", a))
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = 32 * 1024
	}
	return &limitedBuffer{limit: limit}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	total := len(p)
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return total, nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.truncated = true
		return total, nil
	}
	_, _ = l.buf.Write(p)
	return total, nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *limitedBuffer) Truncated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncated
}
