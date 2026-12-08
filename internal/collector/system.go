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

// SystemCollector gathers OS, kernel, CPU, memory, disk, top process, limits, and OOM diagnostics.
type SystemCollector struct{}

func (SystemCollector) Name() string { return "system" }

func (SystemCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	// 1. Always-available pure Go host overview.
	items = append(items, collectGoRuntimeHost())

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

	// 4. Disk & Inode utilization.
	items = append(items, runCommandItem(ctx, cfg.Runner, "Filesystem Disk Space", "df", "-hT"))
	items = append(items, runCommandItem(ctx, cfg.Runner, "Filesystem Inode Usage", "df", "-hi"))

	// 5. Top CPU and Memory processes (capped to 16 lines including header).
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

	// 6. Open file descriptor pressure & process limits.
	items = append(items, readFileItem(cfg, "System File Descriptors (file-nr)", "/proc/sys/fs/file-nr"))
	items = append(items, readFileItem(cfg, "Process Resource Limits", "/proc/self/limits"))

	// 7. Kernel errors & OOM signals.
	dmesgItem := runCommandItem(ctx, cfg.Runner, "Kernel Errors (dmesg)", "dmesg", "-T", "--level=err,crit,alert,emerg")
	if dmesgItem.Status == model.StatusOK || dmesgItem.Status == model.StatusPartial {
		out, trunc := tailLines(dmesgItem.Output, 40)
		dmesgItem.Output = out
		dmesgItem.Truncated = dmesgItem.Truncated || trunc
	}
	items = append(items, dmesgItem)

	return finalizeSection("system", start, items)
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
