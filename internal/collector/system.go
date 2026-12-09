package collector

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// SystemCollector gathers OS, kernel, CPU, memory, disk, top process, limits, OOM, and blind-spot diagnostics.
type SystemCollector struct{}

func (SystemCollector) Name() string { return "system" }

func (SystemCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	// 1. Always-available pure Go host overview & virtualization context.
	items = append(items, collectGoRuntimeHost())
	items = append(items, collectVirtualization(cfg))

	// 2. OS & kernel metadata.
	items = append(items, readFileItem(cfg, "OS Release", "/etc/os-release"))
	items = append(items, runCommandItem(ctx, cfg.Runner, "Kernel & Architecture", "uname", "-a"))
	items = append(items, runCommandItem(ctx, cfg.Runner, "Uptime & Load Average", "uptime"))
	items = append(items, readFileItem(cfg, "Proc Loadavg", "/proc/loadavg"))

	// 3. CPU & Memory.
	items = append(items, runCommandItem(ctx, cfg.Runner, "CPU Summary", "lscpu"))
	items = append(items, runCommandItem(ctx, cfg.Runner, "Memory Usage", "free", "-h"))
	if memItem := readFileItem(cfg, "Proc Meminfo (Top Lines)", "/proc/meminfo"); memItem.Status == model.StatusOK {
		out, trunc := headLines(memItem.Output, 20)
		memItem.Output = out
		memItem.Truncated = memItem.Truncated || trunc
		items = append(items, memItem)
	} else if memItem.Status != model.StatusSkipped {
		items = append(items, memItem)
	}

	// 4. Disk & Inode utilization (exclude noisy container overlay/tmpfs/devtmpfs mounts).
	dfSpace := runCommandItem(ctx, cfg.Runner, "Filesystem Disk Space", "df", "-hT", "-x", "overlay", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "iso9660")
	if dfSpace.Status == model.StatusError && !strings.Contains(dfSpace.Error, "command not found") {
		dfSpace = runCommandItem(ctx, cfg.Runner, "Filesystem Disk Space", "df", "-hT")
	}
	if dfSpace.Status == model.StatusOK || dfSpace.Status == model.StatusPartial {
		dfSpace.Output = filterVirtualDFMounts(dfSpace.Output)
	}
	items = append(items, dfSpace)

	dfInode := runCommandItem(ctx, cfg.Runner, "Filesystem Inode Usage", "df", "-hi", "-x", "overlay", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "iso9660")
	if dfInode.Status == model.StatusError && !strings.Contains(dfInode.Error, "command not found") {
		dfInode = runCommandItem(ctx, cfg.Runner, "Filesystem Inode Usage", "df", "-hi")
	}
	if dfInode.Status == model.StatusOK || dfInode.Status == model.StatusPartial {
		dfInode.Output = filterVirtualDFMounts(dfInode.Output)
	}
	items = append(items, dfInode)

	// 5. Top CPU & Memory processes and abnormal D (uninterruptible I/O) / Z (zombie) process states.
	topCPU := runCommandItem(ctx, cfg.Runner, "Top CPU Processes", "ps", "-eo", "pid,ppid,user,%cpu,%mem,stat,etime,comm", "--sort=-%cpu")
	if topCPU.Status == model.StatusOK || topCPU.Status == model.StatusPartial {
		out, trunc := headLines(topCPU.Output, 16)
		topCPU.Output = out
		topCPU.Truncated = topCPU.Truncated || trunc
	}
	items = append(items, topCPU)

	topMem := runCommandItem(ctx, cfg.Runner, "Top Memory Processes", "ps", "-eo", "pid,ppid,user,%cpu,%mem,stat,etime,comm", "--sort=-%mem")
	if topMem.Status == model.StatusOK || topMem.Status == model.StatusPartial {
		out, trunc := headLines(topMem.Output, 16)
		topMem.Output = out
		topMem.Truncated = topMem.Truncated || trunc
	}
	items = append(items, topMem)

	items = append(items, collectAbnormalProcStates(ctx, cfg))

	// 6. File descriptors, limits, and Linux blind-spot checks.
	items = append(items, readFileItem(cfg, "System File Descriptors (file-nr)", "/proc/sys/fs/file-nr"))
	items = append(items, readFileItem(cfg, "Process Resource Limits", "/proc/self/limits"))
	items = append(items, collectReadOnlyMounts(cfg))
	items = append(items, collectDeletedOpenFiles())
	items = append(items, collectProcessFDExhaustion())
	items = append(items, collectExpiringCertificates(cfg))

	// 7. Time synchronization (chrony / timedatectl).
	if _, err := cfg.Runner.LookPath("chronyc"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Time Sync (chronyc tracking)", "chronyc", "tracking"))
	} else if _, err := cfg.Runner.LookPath("timedatectl"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Time Sync (timedatectl)", "timedatectl", "status"))
	}

	// 8. Kernel errors & OOM signals.
	dmesgItem := runCommandItem(ctx, cfg.Runner, "Kernel Errors (dmesg)", "dmesg", "-T", "--level=err,crit,alert,emerg")
	if dmesgItem.Status == model.StatusOK || dmesgItem.Status == model.StatusPartial {
		out, trunc := tailLines(dmesgItem.Output, 40)
		dmesgItem.Output = out
		dmesgItem.Truncated = dmesgItem.Truncated || trunc
	}
	items = append(items, dmesgItem)

	return finalizeSection("system", start, items)
}

func collectAbnormalProcStates(ctx context.Context, cfg *Config) model.Item {
	start := time.Now()
	res := cfg.Runner.Run(ctx, "ps", "-eo", "pid,ppid,stat,user,etime,comm")
	if res.NotFound {
		return model.Item{
			Title:      "Abnormal Process States (D/Z)",
			Command:    res.Command,
			Status:     model.StatusSkipped,
			Error:      res.Err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	if res.Err != nil && strings.TrimSpace(res.Stdout) == "" {
		return model.Item{
			Title:      "Abnormal Process States (D/Z)",
			Command:    res.Command,
			Status:     model.StatusError,
			Error:      res.Err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var dProcs, zProcs []string
	lines := splitLines(res.Stdout)
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		stat := fields[2]
		if strings.HasPrefix(stat, "D") {
			dProcs = append(dProcs, line)
		} else if strings.HasPrefix(stat, "Z") {
			zProcs = append(zProcs, line)
		}
	}

	if len(dProcs) == 0 && len(zProcs) == 0 {
		return model.Item{
			Title:      "Abnormal Process States (D/Z)",
			Command:    res.Command,
			Status:     model.StatusOK,
			Output:     "none (D=0, Z=0)",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "summary: D(uninterruptible)=%d Z(zombie)=%d\n", len(dProcs), len(zProcs))
	if len(dProcs) > 0 {
		b.WriteString("[D-state]\n")
		for idx, l := range dProcs {
			if idx >= 15 {
				break
			}
			b.WriteString(l + "\n")
		}
	}
	if len(zProcs) > 0 {
		b.WriteString("[Z-state]\n")
		for idx, l := range zProcs {
			if idx >= 15 {
				break
			}
			b.WriteString(l + "\n")
		}
	}

	return model.Item{
		Title:      "Abnormal Process States (D/Z)",
		Command:    res.Command,
		Status:     model.StatusOK,
		HasIssue:   len(dProcs) >= 3 || len(zProcs) >= 10,
		Output:     strings.TrimSpace(b.String()),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func filterVirtualDFMounts(raw string) string {
	lines := splitLines(raw)
	if len(lines) <= 1 {
		return raw
	}
	out := []string{lines[0]}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		fs := strings.ToLower(fields[0])
		mp := fields[len(fields)-1]
		if fs == "overlay" || fs == "shm" || fs == "tmpfs" || fs == "devtmpfs" || fs == "squashfs" ||
			strings.HasPrefix(mp, "/var/lib/docker/overlay2/") ||
			strings.HasPrefix(mp, "/var/lib/docker/containers/") ||
			strings.HasPrefix(mp, "/var/lib/kubelet/pods/") ||
			strings.HasPrefix(mp, "/run/user/") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func collectGoRuntimeHost() model.Item {
	start := time.Now()
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "hostname: %s\n", host)
	fmt.Fprintf(&b, "os: %s\n", runtime.GOOS)
	fmt.Fprintf(&b, "arch: %s\n", runtime.GOARCH)
	fmt.Fprintf(&b, "num_cpu: %d\n", runtime.NumCPU())
	fmt.Fprintf(&b, "go_version: %s\n", runtime.Version())
	fmt.Fprintf(&b, "uid: %d gid: %d", os.Getuid(), os.Getgid())

	return model.Item{
		Title:      "Host Runtime Summary",
		Status:     model.StatusOK,
		Output:     b.String(),
		DurationMs: time.Since(start).Milliseconds(),
	}
}
