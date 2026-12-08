package collector

import (
	"context"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// K8sCollector inspects Kubernetes cluster/node/pod/event health and local CRI/kubelet daemons (read-only).
type K8sCollector struct{}

func (K8sCollector) Name() string { return "k8s" }

func (K8sCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	hasKubectl := false
	if _, err := cfg.Runner.LookPath("kubectl"); err == nil {
		hasKubectl = true
	}
	hasCrictl := false
	if _, err := cfg.Runner.LookPath("crictl"); err == nil {
		hasCrictl = true
	}

	if !hasKubectl && !hasCrictl {
		items = append(items, model.Item{
			Title:  "Kubernetes CLI Availability",
			Status: model.StatusSkipped,
			Error:  "neither kubectl nor crictl found",
		})
		return finalizeSection("k8s", start, items)
	}

	if hasKubectl {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Kubectl Current Context", "kubectl", "config", "current-context"))
		items = append(items, runCommandItem(ctx, cfg.Runner, "Cluster Nodes", "kubectl", "get", "nodes", "-o", "wide", "--request-timeout=4s"))

		nsArgs := []string{"-A"}
		if cfg.K8sNamespace != "" {
			nsArgs = []string{"-n", cfg.K8sNamespace}
		}

		// Abnormal pods (not Running and not Succeeded).
		podArgs := append([]string{"get", "pods"}, nsArgs...)
		podArgs = append(podArgs, "--field-selector=status.phase!=Running,status.phase!=Succeeded", "-o", "wide", "--request-timeout=4s")
		abnormalPods := runCommandItem(ctx, cfg.Runner, "Non-Running Pods", "kubectl", podArgs...)
		if abnormalPods.Status == model.StatusOK || abnormalPods.Status == model.StatusPartial {
			out, trunc := headLines(abnormalPods.Output, 60)
			abnormalPods.Output = out
			abnormalPods.Truncated = abnormalPods.Truncated || trunc
		}
		items = append(items, abnormalPods)

		// Recent Warning events.
		evArgs := append([]string{"get", "events"}, nsArgs...)
		evArgs = append(evArgs, "--field-selector=type=Warning", "--sort-by=.lastTimestamp", "--request-timeout=4s")
		events := runCommandItem(ctx, cfg.Runner, "Recent Warning Events", "kubectl", evArgs...)
		if events.Status == model.StatusOK || events.Status == model.StatusPartial {
			out, trunc := tailLines(events.Output, 40)
			events.Output = out
			events.Truncated = events.Truncated || trunc
		}
		items = append(items, events)
	}

	if hasCrictl {
		cri := runCommandItem(ctx, cfg.Runner, "CRI Containers (crictl ps -a)", "crictl", "ps", "-a")
		if cri.Status == model.StatusOK || cri.Status == model.StatusPartial {
			out, trunc := headLines(cri.Output, 50)
			cri.Output = out
			cri.Truncated = cri.Truncated || trunc
		}
		items = append(items, cri)
	}

	// Local node daemon status via systemctl if present.
	if _, err := cfg.Runner.LookPath("systemctl"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Node Daemons (kubelet/containerd)", "systemctl", "is-active", "kubelet", "containerd"))
	}

	return finalizeSection("k8s", start, items)
}
