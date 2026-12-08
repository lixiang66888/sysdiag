package runner

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestLimitedBufferTruncation(t *testing.T) {
	b := newLimitedBuffer(10)
	n, err := b.Write([]byte("123456"))
	if err != nil || n != 6 {
		t.Fatalf("unexpected first write: n=%d err=%v", n, err)
	}
	if b.Truncated() {
		t.Fatal("should not be truncated yet")
	}

	n, err = b.Write([]byte("7890abcdef"))
	if err != nil || n != 10 {
		t.Fatalf("unexpected second write: n=%d err=%v", n, err)
	}
	if !b.Truncated() {
		t.Fatal("expected buffer to report truncated")
	}
	if got := b.String(); got != "1234567890" {
		t.Fatalf("expected %q, got %q", "1234567890", got)
	}
}

func TestExecRunnerNotFound(t *testing.T) {
	r := NewExecRunner(2*time.Second, 1024)
	res := r.Run(context.Background(), "sysdiag-definitely-nonexistent-binary-xyz")
	if !res.NotFound {
		t.Fatalf("expected NotFound=true, got %+v", res)
	}
	if res.Err == nil || !strings.Contains(res.Err.Error(), "command not found") {
		t.Fatalf("unexpected error: %v", res.Err)
	}
}

func TestFormatCommand(t *testing.T) {
	got := formatCommand("docker", []string{"ps", "-a", "--format", "{{.ID}}\t{{.Names}}"})
	if !strings.Contains(got, "docker ps -a --format") {
		t.Fatalf("unexpected formatted command: %s", got)
	}
}
