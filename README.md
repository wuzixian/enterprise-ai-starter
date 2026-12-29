# Enterprise AI Starter

**English** | [简体中文](README_ZH.md)

> **One-Command Self-Hosted Enterprise AI Starter Powered by Dify + n8n + Feishu / WeCom**

Built for self-hosted enterprise AI knowledge bases and intelligent customer support, this open-source starter ships a **zero-third-party-dependency, production-grade async Go IM bridge gateway**, **2 ready-to-import n8n closed-loop automation workflows**, **security-hardened Docker Compose orchestration**, and a **zero-frontend-build embedded interactive Web demo console**.

---

## Highlights

- **Lightweight Production-Grade Go IM Bridge Gateway (`cmd/bridge`)**:
  - **Native Dual-Channel IM Protocol Support (Feishu + WeCom)**: Feishu URL Challenge, Token + SHA-256 signature verification, and AES-256-CBC event decryption; WeCom GET verification, SHA-1 signature validation, and standard 32-byte PKCS#7 AES-256-CBC encryption/decryption.
  - **Timeout-Proof Asynchronous Architecture**: Webhook endpoints immediately respond with `200 OK` (eliminating Feishu 3s / WeCom 5s timeout retry storms) and dispatch Dify calls and outbound IM replies through a bounded worker pool.
  - **Concurrency-Safe TTL Deduplication Cache**: Built-in deduplicator with a hard entry cap (OOM protection) and periodic cleanup to prevent duplicate replies caused by platform retries; automatically rolls back the dedup key and returns `503` backpressure when the queue is full.
  - **Smart Human-Escalation Closed Loop**: Automatically triggers an n8n Webhook with `X-Signature-256` (HMAC-SHA256) signatures and exponential backoff retries to create support tickets whenever escalation keywords (e.g., `转人工`, `投诉`, `human`, `agent`) match or Dify errors out.
  - **Security & Observability**: Three-tier configuration precedence (CLI Flag > Environment Variable > Default); automatic secret redaction via `slog.LogValuer`; query-sanitized request logging + panic recovery middleware; graceful `SIGINT/SIGTERM` shutdown (stops accepting requests first, then drains the async worker pool).
- **Ready-to-Import n8n Workflows (`workflows/`)**:
  - `escalation-to-feishu-bitable.json`: Receives human-escalation events → verifies HMAC-SHA256 signatures and normalizes fields → writes tickets to Feishu Bitable and sends alert cards to the on-call group.
  - `daily-qa-digest.json`: Runs daily at 09:00 to fetch the previous day's tickets → aggregates metrics and invokes Dify to generate a structured daily digest → pushes the summary to the management group.
- **Security-Hardened Self-Hosted Orchestration**:
  - All container ports bind exclusively to `127.0.0.1` by default (designed to sit behind an Nginx/Caddy HTTPS reverse proxy), with `no-new-privileges`, a non-root Alpine runtime image, and `stop_grace_period`.
- **Zero-Frontend-Build Interactive Web Demo Console (`internal/demo`)**:
  - Single-file console embedded via `go:embed` and fail-closed by default (`BRIDGE_DEMO_ENABLED=false`). When enabled, open `/demo` in your browser to interactively test Feishu/WeCom channel switching, RAG Q&A, keyword-triggered human escalation (with HMAC-SHA256 signature preview), TTL dedup replay blocking, and live `/healthz` runtime metrics.

---

## Interactive Demo Console (`/demo`)

No external credentials or frontend build toolchain required. Start the stack and open `http://127.0.0.1:8090/demo` to walk through the complete asynchronous pipeline (signature & replay verification → TTL dedup cache → bounded worker pool → Dify RAG Q&A / n8n HMAC-SHA256 escalation ticketing):

![Interactive Demo Console](docs/assets/demo-console.png)

> **Security Note (fail-closed)**: The compiled binary disables the demo console by default (`BRIDGE_DEMO_ENABLED=false`, returning `404` for both `/demo` and `/demo/api/simulate`). `docker-compose.yml` and `.env.example` set `BRIDGE_DEMO_ENABLED=true` solely for quick local evaluation—**always keep `BRIDGE_DEMO_ENABLED=false` in production**.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Channels["Enterprise IM Channels"]
        Feishu["Feishu Custom App"]
        WeCom["WeCom Custom App"]
    end

    subgraph Edge["Edge Gateway (TLS / Reverse Proxy)"]
        Proxy["Nginx / Caddy (HTTPS)"]
    end

    subgraph Stack["Self-Hosted Core Stack (127.0.0.1 Bound)"]
        Bridge["Go IM Bridge (:8090)<br/>Signature / Decrypt / TTL Dedup / Bounded Worker Pool"]
        N8N["n8n Automation Engine (:5678)<br/>Escalation Ticketing & Daily Digest"]
        PG["PostgreSQL + pgvector (:5432)"]
        Redis["Redis 7 (:6379)"]
    end

    subgraph AI["Knowledge Base & LLM Engine"]
        Dify["Dify Stack (Co-Located or Standalone)<br/>RAG Knowledge Base + Chat Messages API"]
        LLM["Compliant Cloud LLM API / Local GPU (vLLM/Ollama)"]
    end

    subgraph Ops["Human Escalation & Management Loop"]
        Bitable["Feishu Bitable Ticket Store"]
        OnCall["On-Call Alert & Management Digest"]
    end

    Feishu -->|"Webhook / Open API"| Proxy
    WeCom -->|"Encrypted XML Callback / App Message"| Proxy
    Proxy -->|"/webhooks/feishu & /webhooks/wecom"| Bridge
    Bridge -->|"POST /v1/chat-messages (blocking)"| Dify
    Dify --> LLM
    Bridge -->|"HMAC-SHA256 Webhook"| N8N
    N8N --> PG
    N8N -->|"Create Ticket"| Bitable
    N8N -->|"Push Card"| OnCall
    N8N -->|"Daily Summary Generation"| Dify
    Bridge -.->|"Reserved Cache Extension"| Redis
```

---

## Async Callback & Human Escalation Sequence

```mermaid
sequenceDiagram
    autonumber
    participant User as Employee (Feishu/WeCom)
    participant IM as IM Open Platform
    participant Bridge as Go IM Bridge
    participant Pool as Bounded Worker Pool
    participant Dify as Dify RAG API
    participant N8N as n8n Webhook
    participant Staff as Bitable / On-Call Group

    User->>IM: Send question or escalation keyword
    IM->>Bridge: POST /webhooks/feishu or /webhooks/wecom
    Bridge->>Bridge: Verify signature + AES decrypt + TTL dedup
    Bridge->>Pool: Non-blocking Submit(job)
    Bridge-->>IM: Return 200 OK immediately (<50ms, prevents retries)

    alt Escalation keyword matched
        Pool->>N8N: POST escalation event (with X-Signature-256)
        N8N->>Staff: Write to Feishu Bitable + send on-call alert card
        Pool->>IM: Reply "Escalated to human support with ticket created"
        IM-->>User: Receive confirmation reply
    else Standard RAG Q&A
        Pool->>Dify: POST /v1/chat-messages (blocking)
        alt Dify returns answer normally
            Dify-->>Pool: 200 OK (answer + conversation_id)
            Pool->>IM: Send answer via Open API
            IM-->>User: Receive knowledge base answer
        else Dify timeout or error
            Dify-->>Pool: Timeout / 5xx error
            Pool->>N8N: Auto-fallback escalation ticket (reason=dify_error)
            N8N->>Staff: Log P1 error ticket + alert on-call group
            Pool->>IM: Reply fallback notice "Human follow-up notified"
            IM-->>User: Receive fallback notice
        end
    end
```

---

## 30-Second Quick Start

### 1. Prepare Environment Variables

```bash
cp .env.example .env
# Fill in DIFY_API_KEY, N8N_WEBHOOK_SECRET, and Feishu or WeCom credentials as needed
```

### 2. Start the Self-Hosted Stack

```bash
make up
# Verify gateway health
curl -s http://127.0.0.1:8090/healthz
# Open the embedded interactive demo console (local demo only; set BRIDGE_DEMO_ENABLED=false in production)
open http://127.0.0.1:8090/demo
```

### 3. Import n8n Workflows

1. Open `http://127.0.0.1:5678` in your browser and complete initial n8n account setup.
2. In the left sidebar, go to **Workflows → Import from File** and import:
   - `workflows/escalation-to-feishu-bitable.json`
   - `workflows/daily-qa-digest.json`
   - Or batch-import the mounted workflows directory via the n8n CLI (no manual upload needed):
     ```bash
     docker compose exec -T n8n n8n import:workflow --separate --input=/workflows
     ```
3. Verify that `.env` defines `N8N_WEBHOOK_SECRET`, `FEISHU_BITABLE_APP_TOKEN`, `FEISHU_BITABLE_TABLE_ID`, `FEISHU_ONCALL_BOT_WEBHOOK`, and `MANAGEMENT_GROUP_WEBHOOK` (if connecting to international Lark or a private gateway, also set `FEISHU_BASE_URL`), then toggle the workflows to **Active**.
   - **n8n Built-in Module Requirement**: `docker-compose.yml` already sets `NODE_FUNCTION_ALLOW_BUILTIN=crypto` for `n8n`. If you use an external self-hosted n8n instance, **you must configure `NODE_FUNCTION_ALLOW_BUILTIN=crypto`** so the Code node can use Node's built-in `crypto` module for HMAC-SHA256 verification.
   - **Mandatory Webhook Signature Enforcement (fail-closed)**: `escalation-to-feishu-bitable.json` rejects requests with `401` whenever `N8N_WEBHOOK_SECRET` is empty. `docker-compose.yml` and `.env.example` include a demo placeholder (`demo-n8n-webhook-secret-change-me`); **replace it with a strong random secret in production** (e.g., `openssl rand -hex 32`).

### 4. Local Development & Testing

```bash
make test    # Full offline unit test suite with -race detection (zero external network calls)
make build   # Build static binary to bin/enterprise-ai-bridge
make run     # Run locally on 127.0.0.1:8090 (/demo disabled by default)
# Enable the local interactive demo console (http://127.0.0.1:8090/demo)
BRIDGE_DEMO_ENABLED=true go run ./cmd/bridge
```

---

## Connecting to a Dify Docker Compose Stack

This repository intentionally decouples **IM bridging + n8n business orchestration** from the **Dify core stack**, making upstream Dify upgrades straightforward:

### Option A: Co-Located Dify on the Same Host (Recommended for Single-Host Deployments)

1. Start `dify/docker/docker-compose.yml` on the same host following the official Dify documentation (exposing host port `80` by default, or a custom port such as `8080`).
2. Create a Knowledge Base and Chat App in the Dify console, publish it, and copy the **API Key** (e.g., `app-xxxxxxxx`).
3. Configure `.env` in this repository (`docker-compose.yml` already includes `host.docker.internal:host-gateway`):
   ```env
   DIFY_BASE_URL=http://host.docker.internal:8080/v1
   DIFY_API_KEY=app-your-dify-api-key
   ```
4. Run `docker compose up -d im-bridge n8n` to connect seamlessly.

### Option B: Standalone Dify Deployment (Separate Host or Shared Docker Network)

- **Cross-host deployment**: Point `DIFY_BASE_URL` to your internal Dify endpoint (e.g., `https://dify.internal.example/v1`).
- **Shared custom Docker network on the same host**: Attach `im-bridge` and `n8n` in `docker-compose.yml` to Dify's external Docker network (e.g., `docker_default`) and set `DIFY_BASE_URL=http://nginx/v1`.

---

## Configuration Reference

Precedence order: **CLI Flag > Environment Variable > Default**. All secret fields are automatically redacted to `[REDACTED]` via `slog.LogValuer`.

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-listen` | `BRIDGE_LISTEN_ADDR` | `127.0.0.1:8090` | HTTP listen address (`Dockerfile` defaults `ENV BRIDGE_LISTEN_ADDR=0.0.0.0:8090`; Compose maps host port to `127.0.0.1`) |
| `-log-level` | `BRIDGE_LOG_LEVEL` | `info` | Log level (`debug` / `info` / `warn` / `error`) |
| `-shutdown-timeout` | `BRIDGE_SHUTDOWN_TIMEOUT` | `15s` | Maximum graceful shutdown timeout (stop intake + drain worker pool) |
| `-dify-base-url` | `DIFY_BASE_URL` | `http://127.0.0.1:8080/v1` | Dify API base URL |
| `-dify-api-key` | `DIFY_API_KEY` | `""` | Dify application API key (redacted in logs) |
| `-dify-timeout` | `DIFY_TIMEOUT` | `30s` | Per-request timeout for Dify blocking calls |
| `-n8n-webhook-url` | `N8N_WEBHOOK_URL` | `""` | n8n human-escalation webhook URL |
| `-n8n-webhook-secret` | `N8N_WEBHOOK_SECRET` | `""` | HMAC-SHA256 `X-Signature-256` signing secret (redacted in logs; n8n workflow fails closed with `401` if empty; replace demo default in production) |
| `-n8n-timeout` | `N8N_TIMEOUT` | `10s` | Per-request timeout for n8n webhook calls |
| `-n8n-max-retries` | `N8N_MAX_RETRIES` | `2` | Maximum retries on n8n 5xx/429/network errors (capped at 10) |
| `-feishu-base-url` | `FEISHU_BASE_URL` | `https://open.feishu.cn` | Feishu Open Platform API base URL |
| `-feishu-app-id` | `FEISHU_APP_ID` | `""` | Feishu custom app App ID |
| `-feishu-app-secret` | `FEISHU_APP_SECRET` | `""` | Feishu custom app App Secret (redacted in logs) |
| `-feishu-verification-token` | `FEISHU_VERIFICATION_TOKEN` | `""` | Feishu event subscription Verification Token (redacted in logs; `/webhooks/feishu` returns `503` if both this and `FEISHU_ENCRYPT_KEY` are empty) |
| `-feishu-encrypt-key` | `FEISHU_ENCRYPT_KEY` | `""` | Feishu event encryption & signature Encrypt Key (redacted in logs; `/webhooks/feishu` returns `503` if both this and `FEISHU_VERIFICATION_TOKEN` are empty) |
| `-wecom-base-url` | `WECOM_BASE_URL` | `https://qyapi.weixin.qq.com` | WeCom API base URL |
| `-wecom-corp-id` | `WECOM_CORP_ID` | `""` | WeCom CorpID |
| `-wecom-agent-id` | `WECOM_AGENT_ID` | `0` | WeCom custom app AgentID |
| `-wecom-secret` | `WECOM_SECRET` | `""` | WeCom app Secret (redacted in logs) |
| `-wecom-token` | `WECOM_TOKEN` | `""` | WeCom callback signature Token (redacted in logs) |
| `-wecom-encoding-aes-key` | `WECOM_ENCODING_AES_KEY` | `""` | WeCom 43-character callback EncodingAESKey (redacted in logs) |
| `-worker-count` | `BRIDGE_WORKER_COUNT` | `8` | Async worker pool concurrency (goroutine count) |
| `-queue-size` | `BRIDGE_QUEUE_SIZE` | `256` | Bounded async task queue capacity |
| `-dedup-ttl` | `BRIDGE_DEDUP_TTL` | `10m` | Event deduplication cache TTL |
| `-dedup-max-entries` | `BRIDGE_DEDUP_MAX_ENTRIES` | `10000` | Maximum entries in the dedup cache (OOM protection) |
| `-escalation-keywords` | `BRIDGE_ESCALATION_KEYWORDS` | `转人工,人工客服,找人工,投诉,human,agent` | Comma-separated keywords triggering human escalation (case-insensitive) |
| `-demo-enabled` | `BRIDGE_DEMO_ENABLED` | `false` | Enable the embedded Web demo console (`GET /demo` and `POST /demo/api/simulate`; disabled by default returning `404`; keep `false` in production) |

> **Security Defaults (fail-closed)**:
> - **Demo Console Disabled by Default**: `BRIDGE_DEMO_ENABLED` defaults to `false`. Unless explicitly enabled, both `GET /demo` and `POST /demo/api/simulate` return `404 Not Found`. Always keep it disabled in production.
> - **Feishu Webhook Authentication**: When both `FEISHU_ENCRYPT_KEY` and `FEISHU_VERIFICATION_TOKEN` are empty, `/webhooks/feishu` immediately returns `503 Service Unavailable` (consistent with the WeCom channel), preventing unauthenticated callbacks from entering the pipeline.
> - **n8n Webhook Signature Verification**: Self-hosted n8n instances must set `NODE_FUNCTION_ALLOW_BUILTIN=crypto`. When `N8N_WEBHOOK_SECRET` is empty, the workflow fails closed with `401`. Always replace the demo placeholder secret with a strong random secret in production.

---

## Directory Structure

```text
.
├── cmd/
│   └── bridge/
│       └── main.go                       # Entrypoint and graceful shutdown signal orchestration
├── internal/
│   ├── bridge/                           # Bounded async worker pool (panic recovery & drain)
│   ├── config/                           # 3-tier config loader and slog.LogValuer secret redaction
│   ├── dedup/                            # Concurrency-safe TTL + bounded-capacity dedup cache
│   ├── demo/                             # Zero-dependency go:embed Web demo console (fail-closed by default)
│   ├── dify/                             # Dify blocking Chat API client
│   ├── feishu/                           # Feishu verification, decryption, webhook handler & Open API sender
│   ├── n8n/                              # n8n HMAC-SHA256 signed webhook client with retries
│   ├── secutil/                          # Constant-time compare, replay window, PKCS#7, URL/error redaction & bounded reads
│   ├── server/                           # HTTP routing, sanitized request logging, panic recovery & graceful shutdown
│   └── wecom/                            # WeCom SHA-1 signature, AES-256-CBC PKCS#7 crypto & callback handler
├── workflows/
│   ├── escalation-to-feishu-bitable.json # n8n template: verify escalation -> Feishu Bitable + on-call alert
│   └── daily-qa-digest.json              # n8n template: daily aggregation -> Dify digest -> management group
├── docs/
│   └── assets/
│       └── demo-console.png              # High-resolution screenshot of the interactive Web demo console
├── Dockerfile                            # Multi-stage non-root Alpine image with HEALTHCHECK
├── .dockerignore
├── docker-compose.yml                    # postgres(pgvector) + redis + n8n + im-bridge orchestration
├── .env.example                          # Environment variable template
├── Makefile                              # Common dev, test, and deployment shortcuts
└── go.mod
```
