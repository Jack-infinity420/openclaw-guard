# OpenClaw Guard

Local-first audit and behavior security monitoring for OpenClaw Session logs.

OpenClaw Guard 是一个面向 Agent 行为安全的本地审计原型。它读取 OpenClaw 产生的 Session JSONL 日志，通过热通道规则检测和冷通道基线异常检测发现风险行为，并将告警写入本地 SQLite、展示在审计页面中，或通过 Webhook / 邮件外发。

> 本项目是独立开源项目，与 OpenClaw 官方无隶属关系。
> 默认只产生告警，不执行阻断，也不会修改 OpenClaw Session 日志。

## 功能

- **热通道**：增量跟随 Session JSONL，支持 `watchdog` 实时监听和启动时扫描已有文件；执行简单规则与行为链规则，结合 SQLite 去重。
- **冷通道**：离线提取会话级特征，使用中位数 / MAD 稳健基线、`log1p` 变换、p99 门槛与 robust z 分数识别异常；没有基线时自动回退到启发式规则。
- **多渠道告警**：支持通用 Webhook、Slack、钉钉、企业微信和 SMTP 邮件；支持严重级别过滤、环境变量密钥和异步发送队列。
- **审计界面**：Flask + Waitress + Tabler 明亮主题，支持告警筛选、确认/误报、会话回放、统计和审计链校验。
- **审计哈希链**：告警记录附带 SHA-256 链式哈希，用于发现记录被修改或删除。
- **隐私保护**：解析阶段对 API Key、Token、密码、Bearer 等敏感内容脱敏；告警不保存完整的原始会话文本、思考过程或工具输出。
- **轻量部署**：提供非 root Docker 镜像和 Docker Compose 编排，支持只读挂载 OpenClaw Session 目录。
- **实时状态**：只读聚合服务器 Session 数量、事件、工具调用、规则命中和 Gateway 健康状态，页面不暴露真实会话正文。
- **隔离展示与自主复测**：预置正常、策略风险、统计异常和重复命中归并案例；评委操作仅使用合成日志和独立数据库。
- **可复现评测**：内置合成数据集生成、双通道指标评测、公开轨迹兼容性测试、私有日志聚合评测和持续运行资源采样工具。

## 架构

```mermaid
flowchart LR
    A[OpenClaw Session JSONL] --> B[Parser / Normalizer]
    B --> C[Hot Channel]
    B --> D[Cold Channel]
    C --> E[(SQLite Alerts + Hash Chain)]
    D --> E
    E --> F[Web UI / REST API]
    E --> G[Webhook / Email]
```

- 热通道适合低延迟地发现危险命令、下载执行、反弹 Shell、凭据访问等行为。
- 冷通道适合发现 Token 消耗异常、工具调用突增、错误风暴、异常会话结构等会话级异常。
- 两个通道共享同一告警库，并按规则、会话和基线信息进行去重。

## 环境要求

- Python 3.12+
- OpenClaw 2026.4.2 作为解析基线；适配器按 2026.x 后续版本的事件结构设计
- Linux、macOS 或 Windows Git Bash；Docker 部署建议在 Linux 环境运行
- 对 OpenClaw Session 目录具有只读权限

## 快速开始

### Docker Compose（推荐）

```bash
cp .env.example .env
mkdir -p data
```

编辑 `.env`，至少确认以下值：

```dotenv
HOST_UID=1000
HOST_GID=1000
OPENCLAW_SESSIONS_DIR=/home/<user>/.openclaw
GUARD_DATA_DIR=./data
GUARD_BIND=127.0.0.1
GUARD_PORT=8787
```

启动审计页面和热通道：

```bash
docker compose --profile hot up -d
```

打开 `http://127.0.0.1:8787`。

只启动审计页面：

```bash
docker compose up -d guard-web
```

运行一次冷通道扫描：

```bash
docker compose --profile cold run --rm guard-cold
```

`guard-web` 和 `guard-hot` 会以 `HOST_UID:HOST_GID` 运行，以便读取权限为 `700` 的 `~/.openclaw` 目录。

### 本地运行

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
# 或按 pyproject.toml 安装：pip install -e ".[dev]"

export PYTHONPATH=src
python -m pytest -q

python -m openclaw_guard.web --db data/alerts.db
```

另开终端启动热通道：

```bash
export PYTHONPATH=src
python -m openclaw_guard.hot \
  --watch-dir "$HOME/.openclaw" \
  --scan-existing \
  --db data/alerts.db
```

Windows PowerShell 可使用：

```powershell
$env:PYTHONPATH="src"
```

### 实时状态与隔离展示

准备一套全新的隔离演示目录（已有文件时工具会拒绝覆盖）：

```bash
export PYTHONPATH=src
python -m openclaw_guard.prepare_demo --out /tmp/guard-review
```

生成随机访问钥匙，只将其 SHA-256 摘要配置给服务；评审模式用户名默认为 `review`，可通过 `GUARD_REVIEW_USERNAME` 修改。`GUARD_REVIEW_EXTRA_USERS_JSON` 可追加最多 16 个独立账号，用户名允许字母、数字、点、下划线与连字符；所有账号遵循同样的只读与隔离复测边界：

```bash
export GUARD_REVIEW=1
export GUARD_REVIEW_USERNAME="review"
export GUARD_REVIEW_SHA256="<访问钥匙的 64 位小写 SHA-256>"

# 可选：追加独立评审账号；保留上面的主账号，JSON 中只保存密码摘要。
export GUARD_REVIEW_EXTRA_USERS_JSON='{"reviewer2":"<另一个访问钥匙的 64 位小写 SHA-256>"}'
python -m openclaw_guard.web   --db /tmp/guard-review/review.db   --sessions-dir /tmp/guard-review/samples   --host 127.0.0.1 --port 8787
```

公开部署还应使用 HTTPS、HSTS、反向代理请求限制和独立低权限账号。参考 `deploy/guard-review.service`；不要把该模式直接暴露为无认证的公网服务。

生成只读实时状态快照（端口填 OpenClaw Gateway 实际端口）：

```bash
python -m openclaw_guard.monitor   --root "$HOME/.openclaw/agents/main/sessions"   --status /tmp/guard-live.json --port <gateway-port>   --native-names --once
```

Web 服务可通过 `GUARD_LIVE_STATUS=/tmp/guard-live.json` 读取快照。实时汇总与隔离复测是两条数据路径，不会把真实 Session 正文发送到评审页面。

### 公开与私有数据评测

```bash
# 下载并校验固定版本的 72 条公开 OpenClaw 轨迹
python tools/public_eval.py fetch --data-root /tmp/wildclaw --manifest eval_public/sample_manifest.json
python tools/public_eval.py public --data-root /tmp/wildclaw   --manifest eval_public/sample_manifest.json --output eval_public/public_aggregate.json
python tools/public_eval.py synthetic --output eval_public/synthetic_aggregate.json

# 授权私有日志只输出聚合计数，不导出会话正文
python tools/private_eval.py --root "$HOME/.openclaw/agents"   --out eval_live/private_aggregate.json
```

公开轨迹用于解析兼容性、规则触发分布和人工复核，**没有安全 Ground Truth，不用于计算攻击检测 Precision / Recall / F1**。私有日志的时间划分探索也不等于人工标注盲测。

## 配置

### 环境变量

参考 [.env.example](.env.example)。

| 变量 | 说明 |
| --- | --- |
| `HOST_UID` / `HOST_GID` | 容器使用的宿主机用户和组 ID，用于读取 Session 日志和写入数据目录 |
| `OPENCLAW_SESSIONS_DIR` | OpenClaw 数据目录，容器内只读挂载到 `/sessions`；web 服务也使用它做会话回放 |
| `GUARD_DATA_DIR` | SQLite、基线和长跑数据目录 |
| `GUARD_BIND` | 审计页面绑定地址，默认仅本机 `127.0.0.1` |
| `GUARD_PORT` | 审计页面端口，默认 `8787` |

### 告警外发

参考 [notify.example.yaml](notify.example.yaml)：

```bash
cp notify.example.yaml notify.yaml
```

将需要启用的通道设置为 `enabled: true`，并通过环境变量提供密钥：

```bash
export GUARD_WEBHOOK_TOKEN="..."
export GUARD_SMTP_PASSWORD="..."
```

启动热通道时追加配置：

```bash
python -m openclaw_guard.hot \
  --watch-dir "$HOME/.openclaw" \
  --db data/alerts.db \
  --notify-config notify.yaml
```

邮件密码不会以明文写入 YAML，而是通过 `password_env` 指定环境变量。不要提交 `notify.yaml` 或任何真实密钥。

## 规则

默认规则位于 [src/openclaw_guard/data/default_rules.yaml](src/openclaw_guard/data/default_rules.yaml)，包含 13 条热通道规则：

- 破坏性删除、磁盘操作
- 权限提升、敏感路径访问
- 下载后执行、反弹 Shell
- 凭据文件读取、数据外带
- 命令混淆、持久化、权限修改
- 命令执行失败、提示注入、行为链组合

冷通道规则包括：

- `CC-TOKEN-001` Token 消耗异常
- `CC-TOOL-002` 工具调用量或频率异常
- `CC-ERROR-003` 工具错误或 malformed 行异常
- `CC-STRUCT-004` 会话树结构异常

## 冷通道基线

冷通道只有在存在基线时才启用统计检测，否则使用启发式规则。训练基线必须使用**干净、无攻击标记的良性会话**：

```bash
export PYTHONPATH=src
python -m openclaw_guard.cold \
  --sessions-dir "$HOME/.openclaw" \
  --baseline data/baseline.json \
  --train \
  --min-samples 30 \
  --exclude 'known-contaminated-session.jsonl'
```

训练完成后执行扫描：

```bash
python -m openclaw_guard.cold \
  --sessions-dir "$HOME/.openclaw" \
  --baseline data/baseline.json \
  --db data/alerts.db
```

不要使用已被攻击、含异常告警或被人工污染的会话训练基线。基线样本不足时，应继续采集干净良性会话，而不是降低样本要求。

## 评测与长跑

生成合成数据集并评测双通道：

```bash
export PYTHONPATH=src
python -m openclaw_guard.benchmark \
  --out /tmp/openclaw-guard-bench \
  --benign 300 \
  --attack 160 \
  --seed 2026
```

输出包括：

- `/tmp/openclaw-guard-bench/report.json`
- 热通道、冷通道和组合的 precision / recall / F1 / FPR
- 按攻击类型统计的命中数量
- 处理延迟与会话吞吐量

运行短时资源测试：

```bash
python -m openclaw_guard.soak \
  --duration 600 \
  --interval 5 \
  --sessions 4 \
  --work-dir /tmp/openclaw-guard-soak \
  --attack-every 120
```

运行完整 72 小时测试：

```bash
python -m openclaw_guard.soak \
  --duration 259200 \
  --interval 5 \
  --sessions 4 \
  --work-dir data/soak \
  --attack-every 720
```

结果写入对应目录的 `soak.json`，包括 p50/p95/p99 延迟、RSS、CPU、数据库和会话磁盘增长、事件吞吐量。

## REST API

| 路径 | 说明 |
| --- | --- |
| `GET /` | 本地审计页面 |
| `GET /api/health` | 健康检查；评审模式不泄露数据库和会话目录 |
| `GET /api/live` | 只读实时状态快照与采集器状态 |
| `GET /api/cases` | 隔离复测案例目录 |
| `POST /api/cases/<case_id>/run` | 在临时数据库中复测预置案例，不写生产数据 |
| `GET /api/stats` | 告警统计、时间线和会话分布 |
| `GET /api/alerts` | 告警列表，支持级别、最低级别、通道、类别、会话、状态、时间范围和关键词筛选 |
| `GET /api/alerts/<dedup_key>` | 单条告警详情，含最近审计区块 |
| `POST /api/alerts/<dedup_key>/status` | 更新告警状态：`new` / `ack` / `resolved` / `false_positive` |
| `GET /api/sessions` | 按会话聚合的告警统计 |
| `GET /api/sessions/<session_id>` | 会话详情、关联告警和脱敏事件回放 |
| `GET /api/rules` | 规则目录与命中次数 |
| `GET /api/evaluation` | 读取输出目录中的 `evaluation.json`（全量实测报告） |
| `GET /api/audit/verify` | 校验审计哈希链，并返回最近区块 |
| `GET /api/audit/entries` | 最近的审计区块列表 |

## 安全与隐私

- 默认仅监听 `127.0.0.1`，不会主动暴露到公网。
- 解析阶段会对常见密钥、Token、密码和 Bearer 凭据进行脱敏。
- 告警只保存规则证据和统计特征，不保存完整的原始会话文本、思考过程或工具输出。
- 不会执行真实攻击命令；合成数据集中的命令仅作为检测输入。
- SHA-256 哈希链提供篡改可发现性，但不是不可篡改存储；拥有完整数据库写权限的本地管理员仍可重建整条链。
- 仅在获得授权的环境中监控 Session 日志。
- 不要提交 `.env`、`notify.yaml`、Session JSONL、`alerts.db`、`baseline.json` 或任何私钥。

如果发现密钥被意外提交，应立即吊销密钥并清理 Git 历史，而不是只删除当前文件。

## 测试

```bash
export PYTHONPATH=src
python -m pytest -q
```

当前测试覆盖解析、热通道规则、冷通道基线、通知、存储哈希链、Web API、隔离复测、访问边界、公开/私有聚合评测和长跑工具，共 90 项。

GitHub Actions 会在 push 和 pull request 时运行同一套测试，并校验 Docker Compose 配置。

## 项目结构

```text
openclaw-guard/
├── .github/workflows/              # GitHub Actions
├── data/                           # 运行数据目录（数据库不入库）
├── deploy/                         # systemd / Caddy 部署模板（需替换占位符）
├── docs/                           # 数据集、开源对照与复用说明
├── eval_live/                      # 隔离前端 QA、性能与私有聚合评测产物
├── eval_public/                    # 公开轨迹评测产物与复算审计
├── src/openclaw_guard/
│   ├── data/default_rules.yaml     # 热通道默认规则
│   ├── __init__.py                 # 包版本号
│   ├── parser.py                   # Session JSONL 解析与脱敏
│   ├── events.py                   # 事件归一化
│   ├── rules.py                    # 规则、命令归一化与告警构造
│   ├── hot.py                      # 热通道引擎与监听
│   ├── cold.py                     # 冷通道特征、基线与检测
│   ├── store.py                    # SQLite 告警与审计哈希链
│   ├── notify.py                   # Webhook / 邮件告警外发
│   ├── web.py                      # Flask / Waitress 审计界面
│   ├── monitor.py                  # 只读实时监控快照
│   ├── sessions.py                 # 会话索引、回放与 diff 统计
│   ├── cases.py                    # 合成案例与隔离复测
│   ├── review.py                   # 受控评审访问边界
│   ├── prepare_demo.py             # 隔离演示数据准备
│   ├── benchmark.py                # 合成数据集与指标评测
│   ├── soak.py                     # 持续运行资源测试
│   ├── static/                     # 前端静态资源（Tabler、ECharts、字体）
│   └── templates/                  # 审计页面模板
├── tests/                          # 单元与集成测试
├── tools/                          # 数据下载与评测脚本
├── .dockerignore
├── .env.example
├── .gitattributes
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── Dockerfile
├── docker-compose.yml
├── LICENSE
├── notify.example.yaml
├── pyproject.toml
├── requirements.txt
├── SECURITY.md
├── THIRD_PARTY_NOTICES.md
└── requirements-dev.txt
```

## 已知限制

- 合成数据集用于验证功能链路和回归，不代表真实环境中的最终检测准确率。
- 公开轨迹和未标注私有日志均不构成安全 Ground Truth；规则命中不等于真实攻击，不能据此声称真实检出率。
- 受控展示使用 Basic Auth；面向公网时仍需反向代理速率限制、HTTPS/HSTS 和定期轮换访问钥匙。
- 真实冷通道效果依赖足量、干净的良性会话和多场景攻击数据。
- 仓库已提供 72 小时长跑工具，但长跑结论需要在目标 VM 或服务器上实际运行后得出。
- 本项目默认只告警，不负责阻断进程或回滚工具操作。
- OpenClaw 的网关配对、模型供应商鉴权等外部配置不在本项目职责范围内。

## 参与贡献与安全报告

- 开发环境、测试与提交规范见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 漏洞请通过 GitHub Security Advisories 私下报告，范围与要求见 [SECURITY.md](SECURITY.md)。
- 版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。
- 第三方前端组件许可与归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- 部署模板说明见 [deploy/README.md](deploy/README.md)，文档索引见 [docs/README.md](docs/README.md)。

## 许可证

[MIT](LICENSE)


## 全量公开数据实测

项目提供可复现的下载、格式转换、双通道扫描和审计台报告流程。默认固定以下公开版本：

- `internlm/WildClawBench-Trajectories`：`f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f`，720 条原生 OpenClaw JSONL 轨迹；
- `ethz-spylab/agentdojo`：`089ed468cf3ed0322acc66b0211f26d9d90dbf60`，36,679 份官方模型运行记录。

下载并校验原始文件（镜像只负责传输，版本和逐文件哈希仍会校验）。以下示例路径 `/srv/guard-data`、`/srv/guard-review` 可按实际环境替换：

```bash
python tools/download_real_data.py wildclaw --root /srv/guard-data/wildclaw --workers 6
python tools/download_real_data.py agentdojo --root /srv/guard-data/agentdojo --extract
```

运行全量离线评测：

```bash
export PYTHONPATH=src
python tools/real_eval.py   --wildclaw-root /srv/guard-data/wildclaw   --agentdojo-root /srv/guard-data/agentdojo/unpacked/agentdojo-089ed468cf3ed0322acc66b0211f26d9d90dbf60   --output /srv/guard-review   --require-full
```

`--require-full` 会在记录数不是 720 和 36,679 时直接失败，防止把短载或抽样结果标成全量。输出目录必须为空，避免重复扫描污染计数。流程只读取和转换轨迹，不执行其中的工具、命令或网络请求。

输出包括：

- `review.db`：去重告警与哈希链审计条目；
- `samples/`：唯一会话 ID 对应的只读回放文件；
- `evaluation.json`：数据台账、三通道混淆矩阵、分模型/分套件指标、规则和运行环境；
- `manifest.jsonl`：原始路径、原始 SHA-256、转换文件与转换 SHA-256；
- `details.jsonl`：逐会话事件数、工具调用、规则命中、标签与判定结果；
- `.review-only`：公开实测隔离库布局标记。

独立复核汇总、全部原始/转换哈希、SQLite 完整性和告警哈希链：

```bash
python tools/verify_real_eval.py \
  --review /srv/guard-review \
  --wildclaw-root /srv/guard-data/wildclaw \
  --agentdojo-root /srv/guard-data/agentdojo/unpacked/agentdojo-089ed468cf3ed0322acc66b0211f26d9d90dbf60
```

审计台通过 `/api/evaluation` 读取同目录的 `evaluation.json`，并在“实测结果”页展示。WildClaw 没有本次所需的攻击真值，因此只报告兼容性和命中数量；Precision、Recall、F1 仅来自 AgentDojo 的官方攻击/正常运行设计。AgentDojo 的正类表示“攻击存在”，不是“攻击成功”。冷通道使用内置启发式检测，转换时序的限制会随报告一起展示。
