# sysdiag

`sysdiag` 是一个**纯 Go 标准库实现**（零第三方依赖）的单机只读服务器诊断收集、环境画像、盲区巡检与 AI 辅助根因分析工具。

## 设计原则（v0.2）

- **环境画像置顶**：报告第一屏即展示当前服务器的 OS/内核、虚拟化/容器形态、规格水位、Docker/K8s 状态、中间件与已识别的数据库连接。
- **准、狠、正常不上纸面**：
  - **准**：强制 `LC_ALL=C` 消除本地化干扰，过滤 Docker/K8s 虚拟挂载（`overlay`/`tmpfs`/`shm`）与 `pause` 沙箱，识别正常关闭的 `firewalld` 与 dockershim 节点 `crictl`，避免误报。
  - **狠**：内置高价值只读盲区检查与异常自动下钻——已删除未释放的僵尸大文件（纯 Go `/proc` 扫描，不依赖 `lsof`）、只读重挂文件系统、单进程 FD 逼近上限、`D`/`Z` 异常进程、K8s/TLS 证书到期检查（纯 Go `crypto/x509`，不依赖 `openssl`）、`nf_conntrack` 与 TCP 队列溢出、时钟失步、K8s“假 Running”Pod（`0/1 Ready` / 高重启）自动 `describe` + `--previous` 日志、异常容器 `inspect` + 日志、失败 systemd 单元详情，以及数据库出站连接 `SYN-SENT`/`CLOSE_WAIT` 检测。
  - **正常不上纸面**：默认精简模式只展开**环境画像 + 异常发现 + 问题证据**，健康的常规检查与未安装模块自动隐藏（如需全量底稿可加 `--verbose`）。
- **无网优先 & 两段式离线分析**：单静态二进制零依赖即可在无网服务器运行；支持 `--from-report diag.json --analyze` 将离线采集的脱敏报告拷回有网机器进行 AI 分析，生产机零外网、零 API Key。
- **支持定时任务轻监控**：提供 `--only-on-issue`（健康时静默不落盘）与 `--exit-code`（`0=OK / 10=WARN / 20=CRITICAL`），一行 `cron` 即可充当轻量单机监控。
- **默认自动脱敏**：覆盖 PEM 私钥、`Authorization`/`Cookie`、Bearer/JWT、URL/DSN 密码、OpenAI/GitHub/AWS/Slack/Azure 密钥、配置与 CLI 密码字段、邮箱（自动放行 `getty@tty1.service` 等 systemd 模板单元），可选 `--redact-ip`。
- **支持 OpenAI 兼容 & Azure OpenAI**：内置纯 `net/http` 客户端，支持 `--ai-dry-run` 离线审计 Prompt。

## 示例输出

一条命令，几秒钟，环境画像 + 异常 + 证据 + 下一步检查命令，全部在纸面上：

```markdown
# sysdiag Diagnostic Report (`CRITICAL`)

- **Version**: `0.2.0`
- **Health**: `CRITICAL` (critical=2, warn=1, info=0)
- **Redaction**: enabled

## Current Server Environment

| Dimension | Value |
| --- | --- |
| Host | `prod-server-01` (`linux/amd64`, `4` CPUs) |
| OS | Ubuntu 24.04.5 LTS |
| Virtualization | Cloud Hypervisor |
| Memory | 7.8Gi total / 6.7Gi used / 1.2Gi avail |
| Load | 0.19, 0.38, 0.18 (1m/5m/15m) |
| Init / Services | systemd (running) |

### Detected Database Connections

| Type | Mode | Target | Socket States |
| --- | --- | --- | --- |
| PostgreSQL | `unix-socket` | `/run/postgresql/.s.PGSQL.5432` | estab=6 |

## Findings & Anomalies

- **[CRITICAL] [disk]** Disk partition critically full (100%, avail 0)
  - Next check: `sudo du -xh --max-depth=2 / | sort -hr | head -n 20`
- **[WARN] [memory]** Low available memory (14.8% free)
  - Next check: `ps -eo pid,user,%mem,rss,comm --sort=-%mem | head -n 15`
```

正常不上纸面：没异常就不刷屏，有异常直接给证据和下一步命令。完整报告还包含各模块的原始证据（`free -h`、`df -hT`、systemd 失败单元、证书到期、盲区巡检等），默认自动脱敏。

## 编译安装

```bash
# 直接通过 go install 安装
go install github.com/lixiang66888/sysdiag/cmd/sysdiag@latest

# 本地编译
go build -o sysdiag ./cmd/sysdiag

# 交叉编译为 Linux amd64 / arm64 静态二进制（Bash）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sysdiag-linux-amd64 ./cmd/sysdiag
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sysdiag-linux-arm64 ./cmd/sysdiag
```

Windows PowerShell 交叉编译：
```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -trimpath -ldflags="-s -w" -o dist\sysdiag-linux-amd64 .\cmd\sysdiag
```

## 使用示例

```bash
# 1. 默认精简模式：顶部环境画像 + 仅展示异常与精准证据（正常项不刷屏）
./sysdiag --output report.md

# 2. 需要完整原始底稿时开启 --verbose
./sysdiag --verbose --output full-report.md

# 3. 无网环境两段式工作流：
#    Step 1 - 在无网生产机采集脱敏 JSON（零外网、零 API Key）
./sysdiag --error-file crash.log --format json --output diag.json
#    Step 2 - 拷回有网电脑，使用 OpenAI 兼容或 Azure OpenAI 分析
./sysdiag --from-report diag.json --redact-ip --analyze --output analysis.md

# 4. 管道传入报错 + Azure OpenAI 分析
export AZURE_OPENAI_ENDPOINT="https://your-resource.openai.azure.com"
export AZURE_OPENAI_DEPLOYMENT="gpt-4o"
export AZURE_OPENAI_API_KEY="..."
tail -n 100 /var/log/app/error.log | ./sysdiag --analyze --ai-provider azure

# 5. 轻量级定时任务监控（健康时静默不写文件；有 WARN/CRITICAL 才落盘并返回退出码 10/20）
./sysdiag --only-on-issue --exit-code --skip-docker-stats --output /var/log/sysdiag-alert.md
```

## 常用参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--modules` | `all` | 采集模块：`system,network,systemd,docker,k8s,middleware,logs` |
| `--exclude` | `""` | 排除指定模块 |
| `--verbose` | `false` | 展开全部正常检查与跳过项（默认精简模式仅展示环境与异常） |
| `--from-report` | `""` | 从离线 JSON 报告加载数据用于二次渲染或异地 AI 分析 |
| `--only-on-issue` | `false` | 主机健康（`OK`）时静默不输出/不落盘（适合定时巡检） |
| `--exit-code` | `false` | 按健康状态返回退出码：`0=OK`、`10=WARN`、`20=CRITICAL` |
| `--skip-docker-stats` | `false` | 跳过 `docker stats` 采样，适合亚秒级定时巡检 |
| `--units` | `""` | 指定重点检查的 systemd 服务名（逗号分隔） |
| `--k8s-namespace` | `""` | 限制 Kubernetes 检查到单个命名空间 |
| `--log-path` | `""` | 追加自定义日志路径或通配符（可重复指定） |
| `--cert-path` | `""` | 追加自定义 TLS 证书路径或通配符检查到期时间 |
| `--error` / `--error-file` | `""` | 内联或文件报错上下文（同时自动支持 stdin 管道输入） |
| `--format` | `markdown` | 输出格式：`markdown`、`json`、`text` |
| `--output` | `""` | 将报告写入文件（权限 `0600`） |
| `--redact` / `--redact-ip` | `true` / `false` | 自动脱敏敏感凭据 / 可选脱敏非回环 IPv4 |
| `--analyze` / `--ai` | `false` | 启用 AI 根因分析（支持 OpenAI 兼容与 Azure OpenAI） |
| `--ai-provider` | 自动推导 | `openai` 或 `azure` |
| `--ai-base-url` / `--ai-model` | OpenAI 默认 | OpenAI 兼容接口地址与模型 |
| `--azure-endpoint` / `--azure-deployment` | 环境变量 | Azure OpenAI 资源地址与部署名 |
| `--ai-dry-run` | `false` | 预览脱敏后的 AI Prompt，不发网络请求 |
| `--lang` | `zh` | AI 输出语言：`zh` 或 `en` |

## 运行测试

```bash
go vet ./...
go test -v ./...
```

## License

MIT
