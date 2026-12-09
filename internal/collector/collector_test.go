package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
	"github.com/lixiang66888/sysdiag/internal/runner"
)

type fakeRunner struct {
	available map[string]bool
	outputs   map[string]runner.Result
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.available[name] {
		return "/usr/bin/" + name, nil
	}
	return "", errors.New("not found")
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) runner.Result {
	key := name
	if len(args) > 0 {
		key = name + " " + strings.Join(args, " ")
	}
	if res, ok := f.outputs[key]; ok {
		res.Command = key
		return res
	}
	if !f.available[name] {
		return runner.Result{
			Command:  key,
			NotFound: true,
			Err:      fmt.Errorf("command not found: %s", name),
		}
	}
	return runner.Result{
		Command:  key,
		Stdout:   "mock output for " + key,
		Duration: time.Millisecond,
	}
}

func TestResolveModules(t *testing.T) {
	reg := NewDefaultRegistry()

	mods, err := reg.ResolveModules(nil, nil)
	if err != nil || len(mods) != len(DefaultModules) {
		t.Fatalf("expected all %d default modules, got %v err=%v", len(DefaultModules), mods, err)
	}

	mods, err = reg.ResolveModules([]string{"system", "docker", "k8s"}, []string{"docker"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Join(mods, ",") != "system,k8s" {
		t.Fatalf("expected system,k8s, got %v", mods)
	}

	if _, err := reg.ResolveModules([]string{"invalid_mod"}, nil); err == nil {
		t.Fatal("expected error for unknown module")
	}
}

func TestAllSevenCollectorsWithMocks(t *testing.T) {
	tmpDir := t.TempDir()
	appLog := filepath.Join(tmpDir, "app.log")
	logLines := strings.Join([]string{
		"2026-12-08 01:00:00 INFO server started",
		"2026-12-08 01:00:05 ERROR dial tcp 10.0.0.5:6379: connection refused",
		"2026-12-08 01:00:06 FATAL worker panic: out of memory",
	}, "\n")
	if err := os.WriteFile(appLog, []byte(logLines), 0o600); err != nil {
		t.Fatal(err)
	}

	fr := &fakeRunner{
		available: map[string]bool{
			"uname": true, "uptime": true, "lscpu": true, "free": true, "df": true, "ps": true, "dmesg": true,
			"ip": true, "ss": true, "ufw": true,
			"systemctl": true, "journalctl": true,
			"docker": true,
			"kubectl": true, "crictl": true,
			"nginx": true, "redis-server": true, "redis-cli": true, "psql": true, "pg_isready": true,
		},
		outputs: map[string]runner.Result{
			"docker ps -a --format {{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}": {
				Stdout: "abc123\tapi-web\tmyapp:1.0\tUp 2 hours (unhealthy)\t8080/tcp\ndef456\tworker\tmyapp:1.0\tExited (137) 5 minutes ago\t\nghi789\tok-job\tbusybox\tExited (0) 1 hour ago\t",
			},
			"ps -eo pid,user,%cpu,%mem,comm,args": {
				Stdout: "101 nginx 0.2 1.0 nginx nginx: worker process\n202 redis 1.5 2.0 redis-server redis-server 127.0.0.1:6379",
			},
			"redis-cli PING": {
				Stdout: "PONG",
			},
		},
	}

	cfg := &Config{
		Runner:       fr,
		MaxBytes:     32 * 1024,
		LogLines:     50,
		LogPaths:     []string{appLog},
		SystemdUnits: []string{"nginx"},
		Concurrency:  4,
		ReadFile: func(path string, _ int) (string, bool, error) {
			if path == "/etc/os-release" {
				return "PRETTY_NAME=\"Ubuntu 24.04 LTS\"", false, nil
			}
			return "", false, os.ErrNotExist
		},
	}

	reg := NewDefaultRegistry()
	sections := reg.CollectAll(context.Background(), DefaultModules, cfg)
	if len(sections) != 7 {
		t.Fatalf("expected 7 sections, got %d", len(sections))
	}

	byName := make(map[string]model.Section)
	for _, s := range sections {
		byName[s.Name] = s
	}

	// Verify docker collector picked up the 2 abnormal containers (unhealthy + exited 137) and skipped Exited (0).
	dockerSec := byName["docker"]
	abnormalLogs := 0
	for _, it := range dockerSec.Items {
		if strings.HasPrefix(it.Title, "Abnormal Container Logs:") {
			abnormalLogs++
			if strings.Contains(it.Title, "ok-job") {
				t.Errorf("should not fetch logs for Exited (0) container: %s", it.Title)
			}
		}
	}
	if abnormalLogs != 2 {
		t.Errorf("expected 2 abnormal container log items, got %d", abnormalLogs)
	}

	// Verify systemd inspected target unit nginx.
	foundNginxUnit := false
	for _, it := range byName["systemd"].Items {
		if it.Title == "Unit Status: nginx" {
			foundNginxUnit = true
		}
	}
	if !foundNginxUnit {
		t.Error("expected systemd collector to inspect target unit nginx")
	}

	// Verify middleware collected Redis INFO after PONG.
	foundRedisMem := false
	for _, it := range byName["middleware"].Items {
		if it.Title == "Redis INFO (memory)" {
			foundRedisMem = true
		}
	}
	if !foundRedisMem {
		t.Error("expected middleware collector to gather Redis INFO memory after PONG")
	}

	// Verify logs collector filtered error/fatal lines from app.log.
	logsSec := byName["logs"]
	foundAppLog := false
	for _, it := range logsSec.Items {
		if it.SourcePath == appLog {
			foundAppLog = true
			if !strings.Contains(it.Output, "connection refused") || !strings.Contains(it.Output, "out of memory") {
				t.Errorf("expected error/fatal lines in log output, got: %s", it.Output)
			}
			if strings.Contains(it.Output, "INFO server started") {
				t.Errorf("expected non-matching INFO line to be filtered out, got: %s", it.Output)
			}
		}
	}
	if !foundAppLog {
		t.Errorf("expected app.log in logs section items: %+v", logsSec.Items)
	}
}

func TestTailFileBoundedLargeFile(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "big.log")
	var b strings.Builder
	for i := 1; i <= 500; i++ {
		fmt.Fprintf(&b, "line-%04d some diagnostic payload text\n", i)
	}
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	out, trunc, err := tailFileBounded(tmp, 10, 4096)
	if err != nil {
		t.Fatalf("tailFileBounded error: %v", err)
	}
	if !trunc {
		t.Error("expected truncated=true when limiting to last 10 lines")
	}
	lines := splitLines(out)
	if len(lines) != 10 {
		t.Fatalf("expected 10 lines, got %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], "line-0491") || !strings.HasPrefix(lines[9], "line-0500") {
		t.Fatalf("unexpected tail range: first=%q last=%q", lines[0], lines[9])
	}
}

func TestV02FiltersAndCertExpiry(t *testing.T) {
	// 1. Virtual DF mount filter drops overlay/shm/kubelet tmpfs while keeping real disks.
	dfRaw := strings.Join([]string{
		"Filesystem Type Size Used Avail Use% Mounted on",
		"/dev/mapper/centos-root xfs 95G 10G 85G 11% /",
		"overlay overlay 95G 10G 85G 11% /var/lib/docker/overlay2/abc/merged",
		"shm tmpfs 64M 0 64M 0% /var/lib/docker/containers/abc/mounts/shm",
	}, "\n")
	dfFiltered := filterVirtualDFMounts(dfRaw)
	if strings.Contains(dfFiltered, "overlay2") || strings.Contains(dfFiltered, "mounts/shm") {
		t.Fatalf("virtual mounts should be filtered:\n%s", dfFiltered)
	}
	if !strings.Contains(dfFiltered, "/dev/mapper/centos-root") {
		t.Fatalf("real root partition should be preserved:\n%s", dfFiltered)
	}

	// 2. Fake Running K8s pod detection (0/1 Ready or restarts >= 3).
	podsOut := strings.Join([]string{
		"NAMESPACE NAME READY STATUS RESTARTS AGE IP NODE",
		"default web-ok 1/1 Running 0 2d 10.0.0.1 node1",
		"default web-unready 0/1 Running 2 10m 10.0.0.2 node1",
		"prod worker-flap 1/1 Running 7 1h 10.0.0.3 node1",
		"kube-system job-done 0/1 Completed 0 1d 10.0.0.4 node1",
	}, "\n")
	filteredPods, refs := filterAbnormalPods(podsOut, false)
	if len(refs) != 2 {
		t.Fatalf("expected 2 abnormal pods (0/1 Running + restarts=7), got %d: %+v", len(refs), refs)
	}
	if strings.Contains(filteredPods, "web-ok") || strings.Contains(filteredPods, "job-done") {
		t.Fatalf("healthy/completed pods should be excluded:\n%s", filteredPods)
	}

	// 3. Docker pause sandbox filtering.
	psOut := "111\tk8s_POD_coredns\tregistry/pause:3.6\tUp 5d\t\n222\tapp-web\tmyapp:1\tUp 5d\t80/tcp"
	psFiltered, pauseCnt := filterPauseContainers(psOut)
	if pauseCnt != 1 || strings.Contains(psFiltered, "k8s_POD_coredns") || !strings.Contains(psFiltered, "app-web") {
		t.Fatalf("pause filter failed: cnt=%d out=%q", pauseCnt, psFiltered)
	}
}
