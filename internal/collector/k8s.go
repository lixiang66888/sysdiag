package collector

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// K8sCollector inspects Kubernetes cluster/node/pod/event health (including "Fake Running" pods
// and automatic describe/previous-log drill-down) as well as local worker node daemons (read-only).
type K8sCollector struct{}

func (K8sCollector) Name() string { return "k8s" }

func (K8sCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	_, kubectlErr := cfg.Runner.LookPath("kubectl")
	hasKubectl := kubectlErr == nil
	_, crictlErr := cfg.Runner.LookPath("crictl")
	hasCrictl := crictlErr == nil
	_, systemctlErr := cfg.Runner.LookPath("systemctl")
	hasSystemctl := systemctlErr == nil

	// Check local K8s worker/control-plane daemons even if kubectl/crictl are absent.
	hasLocalK8sDaemon := false
	var daemonItem model.Item
	if hasSystemctl {
		daemonItem = runCommandItem(ctx, cfg.Runner, "Node Daemons (kubelet/containerd)", "systemctl", "is-active", "kubelet", "containerd")
		if strings.Contains(daemonItem.Output, "active") {
			hasLocalK8sDaemon = true
			if !strings.Contains(daemonItem.Output, "inactive") && !strings.Contains(daemonItem.Output, "failed") {
				daemonItem.Status = model.StatusOK
				daemonItem.Error = ""
			}
		}
	}

	if !hasKubectl && !hasCrictl && !hasLocalK8sDaemon {
		items = append(items, model.Item{
			Title:  "Kubernetes Availability",
			Status: model.StatusSkipped,
			Error:  "no kubectl, crictl, or active kubelet detected",
		})
		return finalizeSection("k8s", start, items)
	}

	if hasKubectl {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Kubectl Current Context", "kubectl", "config", "current-context"))

		nodesItem := runCommandItem(ctx, cfg.Runner, "Cluster Nodes", "kubectl", "get", "nodes", "-o", "wide", "--request-timeout=4s")
		items = append(items, nodesItem)

		// Auto drill-down on up to 3 NotReady nodes (extract Conditions & Events only).
		if nodesItem.Status == model.StatusOK {
			notReady := findNotReadyNodes(nodesItem.Output, 3)
			if len(notReady) > 0 {
				items[len(items)-1].HasIssue = true
			}
			for _, node := range notReady {
				desc := runCommandItem(ctx, cfg.Runner, fmt.Sprintf("NotReady Node Detail: %s", node), "kubectl", "describe", "node", node, "--request-timeout=4s")
				if desc.Status == model.StatusOK {
					desc.Output = extractKubectlDescribeSummary(desc.Output)
					desc.HasIssue = true
				}
				items = append(items, desc)
			}
		}

		nsArgs := []string{"-A"}
		if cfg.K8sNamespace != "" {
			nsArgs = []string{"-n", cfg.K8sNamespace}
		}

		// Inspect ALL pods to catch both non-Running pods AND "Fake Running" (0/1 Ready, high restarts, CrashLoopBackOff).
		podArgs := append([]string{"get", "pods"}, nsArgs...)
		podArgs = append(podArgs, "-o", "wide", "--request-timeout=4s")
		allPods := runCommandItem(ctx, cfg.Runner, "Abnormal & Unready Pods", "kubectl", podArgs...)
		var abnormalPods []k8sPodRef
		if allPods.Status == model.StatusOK {
			var filtered string
			filtered, abnormalPods = filterAbnormalPods(allPods.Output, cfg.K8sNamespace != "")
			allPods.Output = filtered
			if len(abnormalPods) > 0 {
				allPods.HasIssue = true
			}
		}
		items = append(items, allPods)

		// Auto drill-down on up to 3 abnormal pods (describe + previous logs if restarted).
		for i, pod := range abnormalPods {
			if i >= 3 {
				break
			}
			desc := runCommandItem(ctx, cfg.Runner,
				fmt.Sprintf("Abnormal Pod Detail: %s/%s (%s)", pod.namespace, pod.name, pod.reason),
				"kubectl", "describe", "pod", pod.name, "-n", pod.namespace, "--request-timeout=4s",
			)
			if desc.Status == model.StatusOK {
				desc.Output = extractKubectlDescribeSummary(desc.Output)
				desc.HasIssue = true
			}
			items = append(items, desc)

			if pod.restarts > 0 {
				prevLogs := runCommandItem(ctx, cfg.Runner,
					fmt.Sprintf("Previous Crash Logs: %s/%s", pod.namespace, pod.name),
					"kubectl", "logs", pod.name, "-n", pod.namespace, "--previous", "--tail=25", "--request-timeout=4s",
				)
				if prevLogs.Status == model.StatusOK {
					prevLogs.HasIssue = true
				}
				items = append(items, prevLogs)
			}
		}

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
		if cri.Status == model.StatusError && isUnavailableCRIError(cri.Output) {
			cri.Status = model.StatusSkipped
			cri.Error = "CRI v1 socket not active on this node (e.g. dockershim/docker runtime)"
			cri.Output = ""
		} else if cri.Status == model.StatusOK || cri.Status == model.StatusPartial {
			out, trunc := headLines(cri.Output, 50)
			cri.Output = out
			cri.Truncated = cri.Truncated || trunc
		}
		items = append(items, cri)
	}

	if hasSystemctl && (hasLocalK8sDaemon || hasKubectl || hasCrictl) {
		items = append(items, daemonItem)
	}

	return finalizeSection("k8s", start, items)
}

type k8sPodRef struct {
	namespace string
	name      string
	reason    string
	restarts  int
}

func findNotReadyNodes(nodesOut string, limit int) []string {
	var out []string
	lines := splitLines(nodesOut)
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.Contains(strings.ToLower(fields[1]), "notready") {
			out = append(out, fields[0])
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

func filterAbnormalPods(podsOut string, singleNS bool) (string, []k8sPodRef) {
	lines := splitLines(podsOut)
	if len(lines) <= 1 {
		return podsOut, nil
	}

	header := lines[0]
	var badLines []string
	var refs []k8sPodRef

	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		// Columns with -A: NAMESPACE NAME READY STATUS RESTARTS ...
		// Columns with -n: NAME READY STATUS RESTARTS ...
		offset := 0
		ns := "default"
		if !singleNS {
			if len(fields) < 5 {
				continue
			}
			ns = fields[0]
			offset = 1
		} else if len(fields) < 4 {
			continue
		}

		name := fields[offset]
		ready := fields[offset+1]
		status := fields[offset+2]
		restarts := parseRestarts(fields[offset+3])

		if status == "Completed" || status == "Succeeded" {
			continue
		}

		notAllReady := false
		if parts := strings.Split(ready, "/"); len(parts) == 2 && parts[0] != parts[1] {
			notAllReady = true
		}

		isBad := status != "Running" || notAllReady || restarts >= 3
		if isBad {
			badLines = append(badLines, line)
			reason := status
			if notAllReady {
				reason = fmt.Sprintf("%s ready=%s", status, ready)
			}
			if restarts >= 3 {
				reason = fmt.Sprintf("%s restarts=%d", reason, restarts)
			}
			refs = append(refs, k8sPodRef{namespace: ns, name: name, reason: reason, restarts: restarts})
		}
	}

	if len(badLines) == 0 {
		return fmt.Sprintf("all %d pods healthy (Running & Ready, restarts < 3)", len(lines)-1), nil
	}
	out := header + "\n" + strings.Join(badLines, "\n")
	if len(badLines) > 50 {
		out = header + "\n" + strings.Join(badLines[:50], "\n")
	}
	return out, refs
}

func parseRestarts(field string) int {
	// Handles "3" or "3 (5m ago)".
	idx := strings.IndexByte(field, ' ')
	if idx > 0 {
		field = field[:idx]
	}
	v, _ := strconv.Atoi(field)
	return v
}

func extractKubectlDescribeSummary(raw string) string {
	lines := splitLines(raw)
	var out []string
	capture := false
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Name:"),
			strings.HasPrefix(line, "Namespace:"),
			strings.HasPrefix(line, "Node:"),
			strings.HasPrefix(line, "Status:"),
			strings.HasPrefix(line, "Taints:"):
			out = append(out, line)
			capture = false
		case strings.HasPrefix(line, "Conditions:"),
			strings.HasPrefix(line, "Events:"),
			strings.HasPrefix(trim, "State:"),
			strings.HasPrefix(trim, "Last State:"),
			strings.HasPrefix(trim, "Reason:"),
			strings.HasPrefix(trim, "Exit Code:"),
			strings.HasPrefix(trim, "Restart Count:"):
			out = append(out, line)
			capture = strings.HasPrefix(line, "Conditions:") || strings.HasPrefix(line, "Events:")
		case capture:
			if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
				capture = false
				continue
			}
			out = append(out, line)
		}
		if len(out) >= 45 {
			break
		}
	}
	if len(out) == 0 {
		s, _ := tailLines(raw, 30)
		return s
	}
	return strings.Join(out, "\n")
}

func isUnavailableCRIError(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "cri v1 runtime api is not implemented") ||
		strings.Contains(low, "connect: no such file or directory") ||
		strings.Contains(low, "unknown service runtime.v1")
}
