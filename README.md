# Enterprise AI Starter

> **Dify + n8n + 飞书 / 企业微信 一键私有化企业 AI 交付脚手架**

面向国内中小企业私有化 AI 知识库与智能客服落地场景，提供**零第三方 Go 依赖、生产级异步 IM 桥接网关**、**2 套开箱即用的 n8n 业务闭环工作流**、**安全加固的 Docker Compose 编排**，以及可直接用于商务交付的**调研避坑问卷与分档报价验收清单**。

---

## 核心特性

- **轻量生产级 Go IM 桥接网关（`cmd/bridge`）**：
  - **飞书 + 企微双通道原生协议支持**：飞书 URL Challenge、Token + SHA-256 验签与 AES-256-CBC 事件解密；企业微信 GET 接入校验、SHA-1 验签与标准 32 字节 PKCS#7 AES-256-CBC 加解密。
  - **防超时异步架构**：Webhook 回调立即返回 `200 OK`（彻底规避飞书 3 秒 / 企微 5 秒超时重试风暴），通过有界 Worker Pool 异步调用 Dify 并回发消息。
  - **并发安全 TTL 去重缓存**：内置带容量上限（防 OOM）与定期清理的去重器，杜绝平台重试导致的重复回复；队列满载时自动回滚去重键并返回 `503` 反压。
  - **智能转人工闭环**：命中转人工关键词（如 `转人工`、`投诉`）或 Dify 异常时，自动携带 `X-Signature-256`（HMAC-SHA256）签名触发 n8n Webhook 建工单，带指数退避重试。
  - **安全与可观测**：CLI Flag > 环境变量 > 默认值三级配置；全密钥 `slog.LogValuer` 自动脱敏；查询参数脱敏日志 + Panic Recover 中间件；`SIGINT/SIGTERM` 优雅停机（先停接请求，再 drain 异步任务池）。
- **标准可导入 n8n 工作流（`workflows/`）**：
  - `escalation-to-feishu-bitable.json`：接收转人工事件 → HMAC-SHA256 验签与字段标准化 → 写入飞书多维表格 + 推送值班群告警卡片。
  - `daily-qa-digest.json`：每日 09:00 定时拉取昨日工单 → 统计指标并调用 Dify 生成中文结构化日报 → 推送管理群。
- **默认安全加固的私有化编排**：
  - 所有容器端口默认仅绑定 `127.0.0.1`（需经 Nginx/Caddy HTTPS 反向代理对外暴露），启用 `no-new-privileges`、非 root Alpine 运行时镜像与 `stop_grace_period`。
- **零前端构建依赖的交互式 Web 演示台（`internal/demo`）**：
  - 使用 `go:embed` 内嵌单文件控制台，默认 fail-closed 关闭（`BRIDGE_DEMO_ENABLED=false`），开启后可直接在浏览器访问 `/demo` 实时演示飞书/企微渠道切换、知识库问答、关键词转人工（含 HMAC-SHA256 签名预览）、TTL 去重重放拦截与 `/healthz` 运行指标。
- **商业接单交付文档包（`docs/`）**：
  - [接单前避坑调研问卷](docs/intake-questionnaire.md) 与 [标准分档报价与验收清单](docs/delivery-checklist.md)。

---

## 交互式演示控制台（`/demo`）

无需配置任何外部密钥或前端构建工具链，一键启动后即可打开 `http://127.0.0.1:8090/demo` 直观向客户演示完整异步链路（验签防重放 → TTL 去重缓存 → 有界 Worker 池 → Dify RAG 问答 / n8n HMAC-SHA256 转人工工单）：

![Interactive Demo Console](docs/assets/demo-console.png)

> **安全说明（fail-closed）**：二进制默认关闭演示控制台（`BRIDGE_DEMO_ENABLED=false`，访问 `/demo` 与 `/demo/api/simulate` 均返回 `404`）。`docker-compose.yml` 与 `.env.example` 为本地快速体验默认开启了 `BRIDGE_DEMO_ENABLED=true`，**生产环境部署务必保持 `BRIDGE_DEMO_ENABLED=false`**。

---

## 系统架构图

```mermaid
flowchart TB
    subgraph Channels["企业 IM 入口"]
        Feishu["飞书自建应用"]
        WeCom["企业微信自建应用"]
    end

    subgraph Edge["边界网关 (TLS / 反向代理)"]
        Proxy["Nginx / Caddy (HTTPS)"]
    end

    subgraph Stack["私有化核心栈 (127.0.0.1 绑定)"]
        Bridge["Go IM Bridge (:8090)<br/>验签 / 解密 / TTL去重 / 有界Worker池"]
        N8N["n8n 自动化引擎 (:5678)<br/>转人工建单 & 每日运营日报"]
        PG["PostgreSQL + pgvector (:5432)"]
        Redis["Redis 7 (:6379)"]
    end

    subgraph AI["知识库与大模型引擎"]
        Dify["Dify 栈 (同机或独立部署)<br/>RAG 知识库 + Chat Messages API"]
        LLM["云端合规 LLM API / 本地 GPU (vLLM/Ollama)"]
    end

    subgraph Ops["人工兜底与管理闭环"]
        Bitable["飞书多维表格工单库"]
        OnCall["值班群告警 & 管理群日报"]
    end

    Feishu -->|"Webhook / Open API"| Proxy
    WeCom -->|"加密 XML 回调 / 应用消息"| Proxy
    Proxy -->|"/webhooks/feishu & /webhooks/wecom"| Bridge
    Bridge -->|"POST /v1/chat-messages (blocking)"| Dify
    Dify --> LLM
    Bridge -->|"HMAC-SHA256 Webhook"| N8N
    N8N --> PG
    N8N -->|"写入工单"| Bitable
    N8N -->|"卡片推送"| OnCall
    N8N -->|"每日汇总生成"| Dify
    Bridge -.->|"缓存扩展预留"| Redis
```

---

## 异步回调与转人工时序图

```mermaid
sequenceDiagram
    autonumber
    participant User as 员工 (飞书/企微)
    participant IM as IM 开放平台
    participant Bridge as Go IM Bridge
    participant Pool as 有界 Worker Pool
    participant Dify as Dify RAG API
    participant N8N as n8n Webhook
    participant Staff as 多维表格 / 值班群

    User->>IM: 发送提问或“转人工”
    IM->>Bridge: POST /webhooks/feishu 或 /webhooks/wecom
    Bridge->>Bridge: 验签 + AES 解密 + TTL 事件去重
    Bridge->>Pool: 非阻塞 Submit(job)
    Bridge-->>IM: 立即返回 200 OK (<50ms，避免平台重试)

    alt 命中转人工关键词
        Pool->>N8N: POST 转人工事件 (带 X-Signature-256)
        N8N->>Staff: 写入飞书多维表格 + 发送值班群告警卡片
        Pool->>IM: 回复用户“已转接人工并生成工单”
        IM-->>User: 收到安抚回执
    else 常规知识库问答
        Pool->>Dify: POST /v1/chat-messages (blocking)
        alt Dify 正常返回答案
            Dify-->>Pool: 200 OK (answer + conversation_id)
            Pool->>IM: 调用 Open API 回发答案
            IM-->>User: 收到知识库精准回答
        else Dify 超时或异常
            Dify-->>Pool: 超时 / 5xx 错误
            Pool->>N8N: 自动降级触发工单 (reason=dify_error)
            N8N->>Staff: 记录 P1 异常工单 + 告警值班群
            Pool->>IM: 回复降级提示“已自动通知人工跟进”
            IM-->>User: 收到降级通知
        end
    end
```

---

## 30 秒快速启动

### 1. 准备环境变量

```bash
cp .env.example .env
# 按需填入 DIFY_API_KEY、N8N_WEBHOOK_SECRET 以及飞书或企微凭据
```

### 2. 启动私有化服务栈

```bash
make up
# 验证网关健康状态
curl -s http://127.0.0.1:8090/healthz
# 浏览器打开内置交互式演示控制台（仅本地演示开启，生产环境请设 BRIDGE_DEMO_ENABLED=false）
open http://127.0.0.1:8090/demo
```

### 3. 导入 n8n 工作流

1. 浏览器访问 `http://127.0.0.1:5678` 完成 n8n 初始化账号创建。
2. 在左侧菜单选择 **Workflows → Import from File**，依次导入：
   - `workflows/escalation-to-feishu-bitable.json`
   - `workflows/daily-qa-digest.json`
   - 也可通过 n8n CLI 一键批量导入挂载目录（无需手工逐个上传）：
     ```bash
     docker compose exec -T n8n n8n import:workflow --separate --input=/workflows
     ```
3. 确认 `.env` 中已填写 `N8N_WEBHOOK_SECRET`、`FEISHU_BITABLE_APP_TOKEN`、`FEISHU_BITABLE_TABLE_ID`、`FEISHU_ONCALL_BOT_WEBHOOK` 与 `MANAGEMENT_GROUP_WEBHOOK`（如需对接国际版 Lark 或私有化网关，可同步配置 `FEISHU_BASE_URL`）后，将工作流切换为 **Active**。
   - **n8n 内置模块权限要求**：`docker-compose.yml` 已为 `n8n` 配置 `NODE_FUNCTION_ALLOW_BUILTIN=crypto`。若接入外部自托管 n8n 实例，**必须配置 `NODE_FUNCTION_ALLOW_BUILTIN=crypto`**，以允许 Code 节点调用 Node 内置 `crypto` 模块执行 HMAC-SHA256 验签。
   - **Webhook 密钥强制验签（fail-closed）**：`escalation-to-feishu-bitable.json` 在 `N8N_WEBHOOK_SECRET` 为空时默认拒绝请求并返回 `401`。`docker-compose.yml` 与 `.env.example` 仅提供演示默认值 `demo-n8n-webhook-secret-change-me`，**生产环境必须替换为强随机密钥**（例如 `openssl rand -hex 32`）。

### 4. 本地源码运行与测试

```bash
make test    # 全量离线单测（含 -race 竞态检测，零外部网络依赖）
make build   # 编译静态二进制到 bin/enterprise-ai-bridge
make run     # 本地默认监听 127.0.0.1:8090（默认关闭 /demo）
# 开启本地交互式演示控制台（http://127.0.0.1:8090/demo）
BRIDGE_DEMO_ENABLED=true go run ./cmd/bridge
```

---

## 一键对接 Dify Docker Compose 栈

本仓库刻意将 **IM 桥接 + n8n 业务编排** 与 **Dify 核心栈** 解耦，便于平滑升级官方 Dify 版本：

### 方案 A：同机部署 Dify（推荐中小企业单机方案）

1. 按 Dify 官方文档在同一台主机启动 `dify/docker/docker-compose.yml`（默认暴露宿主 `80` 或自定义端口如 `8080`）。
2. 在 Dify 控制台创建知识库与聊天助手，发布后获取 **API Key**（格式如 `app-xxxxxxxx`）。
3. 在本仓库 `.env` 中配置（`docker-compose.yml` 已预置 `host.docker.internal:host-gateway`）：
   ```env
   DIFY_BASE_URL=http://host.docker.internal:8080/v1
   DIFY_API_KEY=app-your-dify-api-key
   ```
4. 执行 `docker compose up -d im-bridge n8n` 即可无缝连通。

### 方案 B：独立部署 Dify（独立服务器或独立 Docker Network）

- **跨机部署**：将 `DIFY_BASE_URL` 指向内网 Dify 服务地址（如 `https://dify.internal.example/v1`）。
- **同机共享自定义 Docker 网络**：在 `docker-compose.yml` 中为 `im-bridge` 与 `n8n` 挂载 Dify 的外部网络（如 `docker_default`），并将 `DIFY_BASE_URL` 设为 `http://nginx/v1`。

---

## 配置参数一览

配置优先级：**CLI Flag > 环境变量 > 默认值**。所有密钥类字段均通过 `slog.LogValuer` 自动脱敏为 `[REDACTED]`。

| CLI Flag | 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-listen` | `BRIDGE_LISTEN_ADDR` | `127.0.0.1:8090` | HTTP 监听地址（`Dockerfile` 默认 `ENV BRIDGE_LISTEN_ADDR=0.0.0.0:8090`，Compose 宿主机映射 `127.0.0.1`） |
| `-log-level` | `BRIDGE_LOG_LEVEL` | `info` | 日志级别（`debug` / `info` / `warn` / `error`） |
| `-shutdown-timeout` | `BRIDGE_SHUTDOWN_TIMEOUT` | `15s` | 优雅停机最大等待时间（停接请求 + drain Worker Pool） |
| `-dify-base-url` | `DIFY_BASE_URL` | `http://127.0.0.1:8080/v1` | Dify API 基础地址 |
| `-dify-api-key` | `DIFY_API_KEY` | `""` | Dify 应用密钥（日志脱敏） |
| `-dify-timeout` | `DIFY_TIMEOUT` | `30s` | 单次 Dify blocking 请求超时时间 |
| `-n8n-webhook-url` | `N8N_WEBHOOK_URL` | `""` | n8n 转人工 Webhook 地址 |
| `-n8n-webhook-secret` | `N8N_WEBHOOK_SECRET` | `""` | HMAC-SHA256 `X-Signature-256` 签名密钥（日志脱敏；n8n 工作流为空时默认 fail-closed 返回 `401`，生产必须替换演示默认值） |
| `-n8n-timeout` | `N8N_TIMEOUT` | `10s` | n8n Webhook 单次请求超时 |
| `-n8n-max-retries` | `N8N_MAX_RETRIES` | `2` | n8n 5xx/429/网络异常最大重试次数（上限 10） |
| `-feishu-base-url` | `FEISHU_BASE_URL` | `https://open.feishu.cn` | 飞书开放平台 API 基础地址 |
| `-feishu-app-id` | `FEISHU_APP_ID` | `""` | 飞书自建应用 App ID |
| `-feishu-app-secret` | `FEISHU_APP_SECRET` | `""` | 飞书自建应用 App Secret（日志脱敏） |
| `-feishu-verification-token` | `FEISHU_VERIFICATION_TOKEN` | `""` | 飞书事件订阅 Verification Token（日志脱敏；与 `FEISHU_ENCRYPT_KEY` 同时为空时 `/webhooks/feishu` 返回 `503`） |
| `-feishu-encrypt-key` | `FEISHU_ENCRYPT_KEY` | `""` | 飞书事件加密与签名校验 Encrypt Key（日志脱敏；与 `FEISHU_VERIFICATION_TOKEN` 同时为空时 `/webhooks/feishu` 返回 `503`） |
| `-wecom-base-url` | `WECOM_BASE_URL` | `https://qyapi.weixin.qq.com` | 企业微信 API 基础地址 |
| `-wecom-corp-id` | `WECOM_CORP_ID` | `""` | 企业微信 CorpID |
| `-wecom-agent-id` | `WECOM_AGENT_ID` | `0` | 企业微信自建应用 AgentID |
| `-wecom-secret` | `WECOM_SECRET` | `""` | 企业微信应用 Secret（日志脱敏） |
| `-wecom-token` | `WECOM_TOKEN` | `""` | 企业微信回调签名 Token（日志脱敏） |
| `-wecom-encoding-aes-key` | `WECOM_ENCODING_AES_KEY` | `""` | 企业微信回调 43 位 EncodingAESKey（日志脱敏） |
| `-worker-count` | `BRIDGE_WORKER_COUNT` | `8` | 异步 Worker Pool 并发协程数 |
| `-queue-size` | `BRIDGE_QUEUE_SIZE` | `256` | 有界异步任务队列容量 |
| `-dedup-ttl` | `BRIDGE_DEDUP_TTL` | `10m` | 事件去重缓存有效期 |
| `-dedup-max-entries` | `BRIDGE_DEDUP_MAX_ENTRIES` | `10000` | 事件去重缓存容量上限（防 OOM） |
| `-escalation-keywords` | `BRIDGE_ESCALATION_KEYWORDS` | `转人工,人工客服,找人工,投诉,human,agent` | 触发转人工的逗号分隔关键词列表（忽略大小写） |
| `-demo-enabled` | `BRIDGE_DEMO_ENABLED` | `false` | 是否启用内置 Web 演示台（`GET /demo` 与 `POST /demo/api/simulate`；默认关闭返回 `404`，生产环境务必保持 `false`） |

> **安全默认策略（fail-closed）**：
> - **演示控制台默认关闭**：`BRIDGE_DEMO_ENABLED` 默认为 `false`，未显式开启时 `GET /demo` 与 `POST /demo/api/simulate` 均返回 `404 Not Found`；生产环境务必保持关闭。
> - **飞书回调鉴权**：当 `FEISHU_ENCRYPT_KEY` 与 `FEISHU_VERIFICATION_TOKEN` 同时为空时，`/webhooks/feishu` 直接返回 `503 Service Unavailable`（与企微通道行为一致），拒绝任何未鉴权回调进入处理链路。
> - **n8n Webhook 验签**：自托管 n8n 必须配置 `NODE_FUNCTION_ALLOW_BUILTIN=crypto`；`N8N_WEBHOOK_SECRET` 为空时工作流默认返回 `401`，生产部署务必将演示默认值替换为强随机密钥。

---

## 目录结构

```text
.
├── cmd/
│   └── bridge/
│       └── main.go                       # 服务入口与优雅停机信号编排
├── internal/
│   ├── bridge/                           # 有界异步 Worker Pool（含 panic 恢复与 drain）
│   ├── config/                           # 三级优先级配置加载与 slog.LogValuer 脱敏
│   ├── dedup/                            # 并发安全 TTL + 容量上限去重缓存
│   ├── demo/                             # 零依赖 go:embed 交互式 Web 演示控制台（默认 fail-closed 关闭）
│   ├── dify/                             # Dify blocking Chat API 客户端
│   ├── feishu/                           # 飞书事件校验/解密/回调处理与 Open API 回发
│   ├── n8n/                              # n8n HMAC-SHA256 签名 Webhook 客户端（含重试）
│   ├── secutil/                          # 恒时比较、时间戳防重放、PKCS#7、URL/错误脱敏与有界读取
│   ├── server/                           # HTTP 路由、脱敏请求日志、Panic Recover 与优雅停机
│   └── wecom/                            # 企微 SHA-1 验签、AES-256-CBC PKCS#7 加解密与回调处理
├── workflows/
│   ├── escalation-to-feishu-bitable.json # n8n 模板：转人工验签 -> 飞书多维表格 + 值班群告警
│   └── daily-qa-digest.json              # n8n 模板：每日定时汇总 -> Dify 生成日报 -> 推送管理群
├── docs/
│   ├── assets/
│   │   └── demo-console.png              # 交互式 Web 演示控制台实跑高清截图
│   ├── intake-questionnaire.md           # 接单前避坑调研问卷
│   └── delivery-checklist.md             # 标准分档报价、交付物验收清单与运维边界
├── Dockerfile                            # 多阶段非 root Alpine 镜像（含 HEALTHCHECK）
├── .dockerignore
├── docker-compose.yml                    # postgres(pgvector) + redis + n8n + im-bridge 编排
├── .env.example                          # 环境变量模板
├── Makefile                              # 常用开发、测试与部署快捷命令
└── go.mod
```

---

## 商业交付文档

- 需求沟通与风险排查：[docs/intake-questionnaire.md](docs/intake-questionnaire.md)
- 报价参考、验收清单与运维边界：[docs/delivery-checklist.md](docs/delivery-checklist.md)
