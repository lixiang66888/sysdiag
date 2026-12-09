package collector

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lixiang66888/sysdiag/internal/model"
)

// MiddlewareCollector auto-detects and performs strictly read-only inspections of common server middleware
// (Nginx, Redis, MySQL/MariaDB, PostgreSQL, MongoDB, RabbitMQ, Kafka, Elasticsearch, Etcd, HAProxy).
type MiddlewareCollector struct{}

func (MiddlewareCollector) Name() string { return "middleware" }

func (MiddlewareCollector) Collect(ctx context.Context, cfg *Config) model.Section {
	start := time.Now()
	var items []model.Item

	// 1. Scan process list for well-known middleware signatures (read-only).
	psRes := cfg.Runner.Run(ctx, "ps", "-eo", "pid,user,%cpu,%mem,comm,args")
	var detectedProcs []string
	var psLower string
	if !psRes.NotFound && psRes.Stdout != "" {
		psLower = strings.ToLower(psRes.Stdout)
		keywords := []string{
			"nginx", "haproxy", "envoy", "caddy",
			"redis-server", "valkey-server", "memcached",
			"mysqld", "mariadbd", "postgres", "mongod",
			"pgbouncer", "proxysql", "maxscale",
			"rabbitmq", "beam.smp", "kafka", "zookeeper",
			"elasticsearch", "etcd", "consul", "nats-server", "clickhouse",
			"podman", "k3s",
		}
		for _, line := range splitLines(psRes.Stdout) {
			low := strings.ToLower(line)
			for _, kw := range keywords {
				if strings.Contains(low, kw) {
					detectedProcs = append(detectedProcs, line)
					break
				}
			}
			if len(detectedProcs) >= 40 {
				break
			}
		}
		summaryOut := "no common middleware processes matched"
		if len(detectedProcs) > 0 {
			summaryOut = strings.Join(detectedProcs, "\n")
		}
		items = append(items, model.Item{
			Title:      "Detected Middleware Processes",
			Command:    psRes.Command,
			Status:     model.StatusOK,
			Output:     summaryOut,
			DurationMs: psRes.Duration.Milliseconds(),
		})
	}

	// 2. Nginx (version & read-only config syntax check).
	if _, err := cfg.Runner.LookPath("nginx"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Nginx Version", "nginx", "-v"))
		items = append(items, runCommandItem(ctx, cfg.Runner, "Nginx Config Check (nginx -t)", "nginx", "-t"))
	}

	// 3. HAProxy.
	if _, err := cfg.Runner.LookPath("haproxy"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "HAProxy Version", "haproxy", "-v"))
	}

	// 4. Redis / Valkey (strictly read-only PING & INFO).
	if _, err := cfg.Runner.LookPath("redis-server"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Redis Server Version", "redis-server", "--version"))
	}
	if _, err := cfg.Runner.LookPath("redis-cli"); err == nil {
		ping := runCommandItem(ctx, cfg.Runner, "Redis PING", "redis-cli", "PING")
		items = append(items, ping)
		if ping.Status == model.StatusOK && strings.Contains(strings.ToUpper(ping.Output), "PONG") {
			items = append(items, runCommandItem(ctx, cfg.Runner, "Redis INFO (server)", "redis-cli", "INFO", "server"))
			items = append(items, runCommandItem(ctx, cfg.Runner, "Redis INFO (memory)", "redis-cli", "INFO", "memory"))
			items = append(items, runCommandItem(ctx, cfg.Runner, "Redis INFO (clients)", "redis-cli", "INFO", "clients"))
			items = append(items, runCommandItem(ctx, cfg.Runner, "Redis INFO (stats)", "redis-cli", "INFO", "stats"))
		}
	}

	// 5. MySQL / MariaDB.
	if _, err := cfg.Runner.LookPath("mysqld"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "MySQL/MariaDB Server Version", "mysqld", "--version"))
	} else if _, err := cfg.Runner.LookPath("mysql"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "MySQL Client Version", "mysql", "--version"))
	}
	if _, err := cfg.Runner.LookPath("mysqladmin"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "MySQL Status (mysqladmin status)", "mysqladmin", "status"))
	}

	// 6. PostgreSQL.
	if _, err := cfg.Runner.LookPath("psql"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "PostgreSQL Version", "psql", "--version"))
	}
	if _, err := cfg.Runner.LookPath("pg_isready"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "PostgreSQL Readiness (pg_isready)", "pg_isready"))
	}

	// 7. MongoDB.
	if _, err := cfg.Runner.LookPath("mongod"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "MongoDB Version", "mongod", "--version"))
	}

	// 8. RabbitMQ.
	if _, err := cfg.Runner.LookPath("rabbitmqctl"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "RabbitMQ Node Health", "rabbitmqctl", "status"))
	}

	// 9. Etcd.
	if _, err := cfg.Runner.LookPath("etcdctl"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Etcdctl Version", "etcdctl", "version"))
		items = append(items, runCommandItem(ctx, cfg.Runner, "Etcd Endpoint Health", "etcdctl", "endpoint", "health"))
	}

	// 10. Podman (if installed alongside or instead of Docker).
	if _, err := cfg.Runner.LookPath("podman"); err == nil {
		items = append(items, runCommandItem(ctx, cfg.Runner, "Podman Version", "podman", "--version"))
		items = append(items, runCommandItem(ctx, cfg.Runner, "Podman Containers", "podman", "ps", "-a", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}"))
	}

	// 11. Elasticsearch local read-only health check if process detected.
	if strings.Contains(psLower, "elasticsearch") {
		items = append(items, probeLocalHTTP(ctx, cfg.HTTPClient, "Elasticsearch Local Cluster Health", "http://127.0.0.1:9200/_cluster/health?pretty"))
	}

	if len(items) == 0 {
		items = append(items, model.Item{
			Title:  "Middleware Detection",
			Status: model.StatusSkipped,
			Error:  "no supported middleware binaries or processes detected",
		})
	}

	return finalizeSection("middleware", start, items)
}

func probeLocalHTTP(ctx context.Context, client *http.Client, title, url string) model.Item {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return model.Item{
			Title:      title,
			Command:    "GET " + url,
			Status:     model.StatusError,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return model.Item{
			Title:      title,
			Command:    "GET " + url,
			Status:     model.StatusError,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	status := model.StatusOK
	var errMsg string
	if resp.StatusCode >= 400 {
		status = model.StatusPartial
		errMsg = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return model.Item{
		Title:      title,
		Command:    "GET " + url,
		Status:     status,
		Output:     strings.TrimSpace(string(body)),
		Error:      errMsg,
		DurationMs: time.Since(start).Milliseconds(),
	}
}
