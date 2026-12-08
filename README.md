# sysdiag

`sysdiag` 是一个**纯 Go 标准库实现**（零第三方依赖）的单机只读服务器诊断收集与 AI 辅助根因分析工具。

## 核心特性

- **纯 Go 标准库，零外部依赖**：仅依赖 Go 标准库，可轻松交叉编译为单文件静态二进制分发到任意 Linux 服务器。
- **严格只读、安全可控**：
  - 仅执行只读检查命令（直接通过 `exec.CommandContext` 调用，不经过 `sh -c`）与只读文件读取；
  - 支持单命令超时（`--timeout`）、单条输出字节上限（`--max-bytes`）、大日志文件尾部高效读取、并发度控制（`--concurrency`）；
  - 缺少命令或权限不足时优雅降级（标记为 `skipped` / `partial`），不会中断采集。
- **7 大诊断采集模块**：
  - `system`：主机运行时信息、OS/内核、负载与 uptime、CPU、内存、磁盘与 inode、Top CPU/内存进程、文件句柄与资源限制、`dmesg` 内核错误/OOM。
  - `network`：网卡与地址、路由表、`/etc/resolv.conf` 与 `/etc/hosts`、监听端口与 Socket 汇总（`ss`/`netstat`）、只读防火墙状态（`ufw`/`firewall-cmd`/`nft`）。
  - `systemd`：系统健康态、失败服务列表、运行中服务、`--units` 指定服务详情、`journalctl` 近期错误日志。
  - `docker`：引擎版本与信息、磁盘占用、全部容器列表、瞬时资源快照，以及自动抓取异常容器（unhealthy / restarting / 非 0 退出）近期日志。
  - `k8s`：`kubectl` 当前上下文、节点状态、异常 Pod（非 Running/Succeeded）、近期 Warning 事件、`crictl` 容器列表及本地 `kubelet`/`containerd` 状态。
  - `middleware`：自动发现常见中间件进程并执行只读检查（Nginx、HAProxy、Redis/Valkey、MySQL/MariaDB、PostgreSQL、MongoDB、RabbitMQ、Elasticsearch、Etcd 等）。
  - `logs`：自动扫描常见系统/中间件错误日志以及 `--log-path` 指定路径（支持 glob），按尾部窗口和正则过滤提取异常行。
- **多种报错上下文输入**：支持 `--error` 内联报错、`--error-file` 文件读取、以及标准输入管道传入（支持三者同时传入并标注来源）。
- **默认开启自动脱敏**：在输出报告、写入磁盘、或发送给 AI 之前，自动脱敏私钥块（PEM）、`Authorization`/`Cookie` 头、Bearer/JWT、URL/DSN 密码、GitHub/OpenAI/AWS/Slack 密钥、常见配置与 CLI 密码字段、邮箱，并可选开启 `--redact-ip` 对非回环 IP 脱敏，输出脱敏统计。
- **支持 OpenAI 兼容与 Azure OpenAI 分析**：
  - OpenAI 兼容接口（OpenAI、DeepSeek、Ollama、vLLM、OneAPI、OpenRouter、LiteLLM、DashScope 兼容模式等）；
  - Azure OpenAI 接口（`api-key` 认证、`deployments/{deployment}/chat/completions?api-version=...`）；
  - 支持 `--ai-dry-run` 在不发起网络请求的情况下审查脱敏后的完整 Prompt。

## 编译安装

```bash
# 直接通过 go install 安装
go install github.com/lixiang66888/sysdiag/cmd/sysdiag@latest

# 本地编译
go build -o sysdiag ./cmd/sysdiag

# 交叉编译为 Linux amd64 静态二进制
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o sysdiag-linux-amd64 ./cmd/sysdiag
```

## 使用示例

```bash
# 1. 采集全部模块，自动脱敏并保存为 Markdown 报告
./sysdiag --output report.md

# 2. 按模块采集并输出 JSON
./sysdiag --modules system,network,docker --format json

# 3. 携带内联报错，使用 OpenAI 兼容接口分析
export OPENAI_API_KEY="sk-..."
./sysdiag \
  --modules system,network,middleware,logs \
  --error "dial tcp 10.0.0.5:6379: i/o timeout" \
  --analyze \
  --ai-base-url https://api.openai.com/v1 \
  --ai-model gpt-4o-mini

# 4. 通过管道传入报错日志，并使用 Azure OpenAI 分析
export AZURE_OPENAI_ENDPOINT="https://your-resource.openai.azure.com"
export AZURE_OPENAI_DEPLOYMENT="gpt-4o"
export AZURE_OPENAI_API_KEY="..."
tail -n 100 /var/log/app/error.log | ./sysdiag \
  --modules system,systemd,docker,logs \
  --units nginx,redis-server \
  --analyze \
  --ai-provider azure

# 5. 从报错文件读取，先用 --ai-dry-run 检查脱敏后的 Prompt（不发出网络请求）
./sysdiag --error-file crash.log --log-path "/var/log/myapp/*.log" --redact-ip --ai-dry-run
```

## 常用参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--modules` | `all` | 指定采集模块（逗号分隔：`system,network,systemd,docker,k8s,middleware,logs`） |
| `--exclude` | `""` | 排除指定模块 |
| `--units` | `""` | 指定重点检查的 systemd 服务名（逗号分隔） |
| `--k8s-namespace` | `""` | 限制 Kubernetes 采集范围到单个命名空间（默认全命名空间） |
| `--log-path` | `""` | 追加自定义日志文件路径或通配符（可重复指定） |
| `--log-lines` | `100` | 每个日志文件最多保留的匹配行数 |
| `--error` | `""` | 内联报错信息 |
| `--error-file` | `""` | 报错日志文件路径 |
| `--format` | `markdown` | 输出格式：`markdown`、`json`、`text` |
| `--output` | `""` | 将报告写入文件（权限 `0600`） |
| `--redact` | `true` | 开启自动脱敏 |
| `--redact-ip` | `false` | 额外脱敏非回环 IPv4 地址 |
| `--redact-email` | `true` | 脱敏邮箱地址 |
| `--timeout` | `5s` | 单条只读命令执行超时 |
| `--max-bytes` | `65536` | 单条诊断项最大输出字节数 |
| `--analyze` / `--ai` | `false` | 启用 AI 根因分析 |
| `--ai-provider` | 自动推导 | `openai`（OpenAI 兼容）或 `azure`（Azure OpenAI） |
| `--ai-base-url` | `https://api.openai.com/v1` | OpenAI 兼容接口地址（支持 `OPENAI_BASE_URL` / `SYSDIAG_AI_BASE_URL`） |
| `--ai-model` | `gpt-4o-mini` | 模型名称（支持 `OPENAI_MODEL` / `SYSDIAG_AI_MODEL`） |
| `--ai-api-key` | 环境变量 | API Key（自动读取 `OPENAI_API_KEY` / `AZURE_OPENAI_API_KEY` / `SYSDIAG_AI_API_KEY`） |
| `--azure-endpoint` | `AZURE_OPENAI_ENDPOINT` | Azure OpenAI 资源地址 |
| `--azure-deployment` | `AZURE_OPENAI_DEPLOYMENT` | Azure OpenAI 部署名 |
| `--azure-api-version` | `2024-10-21` | Azure OpenAI `api-version` 参数 |
| `--ai-dry-run` | `false` | 仅预览脱敏后的 AI Prompt，不发送请求 |
| `--lang` | `zh` | AI 输出语言：`zh` 或 `en` |

## 运行测试

```bash
go test -v -race ./...
go vet ./...
```

## License

MIT
