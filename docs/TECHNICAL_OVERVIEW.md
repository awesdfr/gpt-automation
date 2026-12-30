# gpt全流程注册机 · 技术说明文档

> 版本：2026-12-30  
> 仓库：https://github.com/awesdfr/gpt-automation  
> 性质：脱敏可部署源码；不包含真实账号、密钥、卡台凭据、数据库或运行日志。

---

## 1. 项目简介

**gpt全流程注册机**是一套面向 GPT/ChatGPT 账号生产与运营的自动化系统，把下面四类能力收敛在同一个仓库、同一套部署里：

1. **最新 GPT 协议注册**
   - 走邮箱 OTP / `passwordless` 协议链路，不需要 SMS 接码。
   - 核心注册引擎为 `register-engine-main/sms_tool`，由面板的 `grt_engine.py` 桥接执行。
2. **账号编排**
   - 邮箱池、账号池、单次注册、全自动批量、代理池、注册结果、运行记录、凭证归档。
3. **GPT 协议支付 / 退款 / 卡台对接**
   - `paycore/` 协议支付后端与控制台；
   - `support_refund/` 自动退款执行器；
   - `paycore/app/cardplatform.py` 提供通用卡台适配接口（公开仓库只含占位层）。
4. **多地区充值**
   - `paycore/modules/` 下的 `upgrade`、`business`、`redeem`、`shared`、`codex` 等充值、升级、兑换、Codex 额度链路。

项目同时支持两种部署目标：

| 部署目标 | 入口 | 运行方式 |
|---|---|---|
| Linux x86_64 服务器 | `deploy.sh` | systemd + nginx，默认安装到 `/opt/...` |
| Windows 10/11 / Windows Server x64 | `deploy_windows.ps1` | 本地进程模式，仓库内 venv，`127.0.0.1:8765/8787` |

此外，仓库内置 **AI Skill**（`skills/gpt-automation/`），AI 编程代理可以通过 `AGENTS.md` / `CLAUDE.md` 自动加载它，完成“检查环境 → 向人要材料 → 部署 → 验收 → 驱动业务”的流程。

---

## 2. 技术栈

| 层次 | 技术 |
|---|---|
| 面板后端 | Python 3.11+、FastAPI、Uvicorn、Pydantic |
| 面板前端 | Vue 3、Vite、Element Plus、Pinia、Vue Router |
| 注册引擎 | `register-engine-main/sms_tool`，`protocol + passwordless + 邮箱 OTP` |
| 网络/TLS | `curl_cffi`、`requests`、`httpx`；可按环境选择 HTTP/SOCKS5 代理 |
| 协议支付 | `paycore`（FastAPI + 任务调度 + 模块化 processor） |
| 数据存储 | SQLite；面板业务库、引擎账号库、PayCore 任务库分离 |
| Linux 部署 | Bash、systemd、nginx、venv |
| Windows 部署 | PowerShell、本地 venv、`start_windows.ps1` / `stop_windows.ps1` |
| AI 控制面 | `skills/gpt-automation/SKILL.md`、`capabilities.json`、`gptctl.py`（纯标准库 JSON CLI） |

---

## 3. 总体架构

```text
                         ┌────────────────────────────────────┐
                         │    gpt-automation（同一仓库）       │
                         └────────────────────────────────────┘
                                        │
        ┌───────────────────────────────┼────────────────────────────────┐
        │                               │                                │
        ▼                               ▼                                ▼
┌──────────────────────┐      ┌──────────────────────┐       ┌──────────────────────┐
│ outlook-register     │      │ register-engine-main │       │ paycore              │
│ (FastAPI + Vue3)     │─────▶│ sms_tool             │       │ (FastAPI + SQLite)   │
│ 面板 / 账号编排      │      │ GPT 协议注册引擎     │       │ 协议支付 / 卡台 /    │
│ 端口 8765 / 8891     │      │ protocol/passwordless│       │ 多地区充值           │
└──────────┬───────────┘      └──────────┬───────────┘       └──────────┬───────────┘
           │                             │                              │
           │ 调用退款执行器               │ 读回账号凭证                  │ 提供 HTTP API
           ▼                             ▼                              ▼
┌──────────────────────┐      ┌──────────────────────┐       ┌──────────────────────┐
│ support_refund       │      │ runtime/accounts.db  │       │ paycore/data/*.db    │
│ 自动退款执行器       │      │ 注册引擎账号库       │       │ 任务/设置/订单库     │
└──────────────────────┘      └──────────────────────┘       └──────────────────────┘
```

### 数据流摘要

- **注册**：面板 `registrar.start_registration()` → `grt_engine.start_registration()` → 启动 `sms_tool` 子进程 → 成功后 `_import_success()` 回写面板 `registered` 表。
- **编排**：`auto_loop.py` 负责并发 worker、代理池独占 lease、注册数量闸门、暂停/恢复/停止和 SSE 状态推送。
- **支付**：面板 `paycore_api` / 前端「PayCore 通道」调用本机 `paycore` 后端（默认 `127.0.0.1:8787/v1`），由 `paycore/app/scheduler.py` 调度各 processor。
- **退款**：面板 `/api/refund/*` → `support_refund/refund_processor.py` → `help_login` + ChatKit + AI/规则回复。
- **多地区充值**：PayCore 的 `upgrade`、`business`、`redeem`、`shared`、`codex` 模块按地区、币种、套餐和卡台能力执行。

---

## 4. 目录结构

```text
gpt-automation/
├─ outlook-register/              # 面板：FastAPI + Vue3 + 已构建 static
│  ├─ webui/app.py                # 后端主入口 / 路由
│  ├─ webui/registrar.py          # 注册编排薄层：委托 grt_engine
│  ├─ webui/grt_engine.py         # 注册引擎桥接（自动适配 Linux/Windows / 仓库相对路径）
│  ├─ webui/auto_loop.py          # 全自动批量调度与代理池 lease
│  ├─ webui/db.py                 # 面板 SQLite 业务库
│  ├─ webui/refund_api.py         # 自动退款 API
│  ├─ webui/paycore*.py           # PayCore 面板通道/API Key/额度封装
│  ├─ webui/qualification*.py     # 多地区支付资格检测
│  ├─ tools/quota_cli.py          # 额度查询 CLI
│  ├─ start_webui.py              # 面板启动器
│  ├─ run_webui.ps1               # Windows 辅助启动（按自身目录解析，无硬编码路径）
│  └─ webui/static/               # 已构建前端静态资源
├─ register-engine-main/          # GPT 协议注册引擎（sms_tool）
│  └─ sms_tool/                   # registration / auth_flow / providers / sentinel 等
├─ paycore/                       # 协议支付后端 + 控制台
│  ├─ app/                        # server / scheduler / config / db / cardplatform 等
│  ├─ modules/                    # shared / upgrade / business / redeem / codex 等
│  ├─ tools/                      # 可选工具：socks5_gateway / tempmail_bridge 等
│  ├─ requirements.txt            # Linux 依赖
│  └─ requirements-windows.txt    # Windows 依赖（去除 uvloop）
├─ support_refund/                # 自动退款执行器
├─ skills/gpt-automation/         # AI Skill + gptctl + references + 模板
├─ deploy/                        # systemd / nginx 模板
├─ deploy.sh                      # Linux 一键部署
├─ deploy_windows.ps1             # Windows 本地部署
├─ start_windows.ps1 / stop_windows.ps1
├─ AGENTS.md / CLAUDE.md          # AI 代理入口（自动加载 Skill）
└─ docs/TECHNICAL_OVERVIEW.md     # 本文档
```

---

## 5. 核心业务流程

### 5.1 GPT 协议注册

```text
邮箱池导入（Outlook 四件套） → 设置 mail_source=outlook
        │
        ▼
POST /api/register（单次） 或 /api/auto/start（全自动）
        │
        ▼
registrar.start_registration()
        │
        ▼
grt_engine.start_registration()
  ├─ _mailbox_line(account)：生成引擎可识别的邮箱行
  ├─ 写临时 mailbox 文件（权限 0600）
  ├─ 启动子进程：
  │    <grt-python> -u -m sms_tool
  │      --count 1 --workers 1
  │      --registration-driver protocol
  │      --registration-mode passwordless
  │      --mailbox-file <临时文件>
  │      --output-dir runtime
  │      [--proxy <代理>]
  ├─ 实时读取 stdout，写入面板 run 日志 + SSE 队列
  └─ 读取 runtime/accounts.sqlite3 新账号
        │
        ▼
_import_success() → db.save_registered()
        │
        ▼
面板 registered 表 / 注册结果页 / 导出 / 退款
```

**说明**

- 当前主业务为 GPT 协议注册，不需要 SMS 接码。
- 面板邮箱来源设置：`outlook`（Outlook 四件套：`email----password----client_id----refresh_token`）或 `icloud_relay`（取件链接；取决于引擎支持的邮箱来源）。
- 协议注册必须提供代理池，未配置代理时 `/api/register` 会拒绝启动。
- 成功凭证字段：`access_token`、`session_token`、`refresh_token`、`totp_secret`、`device_id`、Cookie 等，写入面板业务库；引擎自身也保存一份 `accounts.sqlite3` 索引。

### 5.2 账号编排

- `auto_loop.py`：多 worker 并发；按注册目标数/冷却/网络连续失败退避控制节奏。
- 代理池：每行一个代理（`http://` / `socks5://`），归一化后为每个 run 发放独占 lease；支持固定 ASN 配置。
- 任务状态：`stopped / running / paused`；提供 `/api/auto/start|pause|resume|stop|status|stream`。
- 运行记录：`runs` 表保存 `run_id / email / status / log_path / error_category / timing_json`；前端通过 SSE `/api/runs/{run_id}/stream` 查看实时日志。
- 工作区：面板支持多账号数据库（如 `webui.db`、`webui-account-2.db`），每个 `run` 绑定当前工作区，防止把凭证写错库。

### 5.3 GPT 协议支付 / 退款 / 卡台

**PayCore 后端**

- 入口：`paycore/app/server.py`（FastAPI，默认 `127.0.0.1:8787`）。
- 配置：`paycore/app/config.py`，Linux 默认 `/opt/paycore`，Windows 默认仓库内 `paycore/`，均支持 `PAYCORE_HOME`、`PAYCORE_MODULES`、`PAYCORE_DATA`、`PAYCORE_LOGS`、`PAYCORE_RUN`。
- 调度：`scheduler.py` 负责任务状态机、超时预算、任务日志、子进程 processor 调度。
- 主要 API：`/v1/plans`、`/v1/balance`、`/v1/orders`、`/v1/keys`、`/v1/catalog` 等；控制台静态页面由 `paycore/static/` 提供。
- 卡台：`paycore/app/cardplatform.py` 只定义 `CardPlatformClient` 调用约定，**不含具体卡台实现或凭据**；部署者需按自己的卡台文档实现 `CardPlatformClient`。
- 未实现卡台适配时，相关接口返回 `CARD_PLATFORM_NOT_CONFIGURED`。

**自动退款**

- 面板 API：`/api/refund/accounts`、`/api/refund/jobs`、`/api/refund/start` 等。
- 执行器：`support_refund/refund_processor.py` → `refund_agent.py`（help OAuth + ChatKit + AI 回复）。
- 配置：`support_refund/.env`（权限 600），常用字段：
  - `AI_API_KEY`：AI 回复 Key；留空时走规则兜底；
  - `REFUND_PROXY_TEMPLATE` 或 `REFUND_PROXY_URL`：help/OpenAI 住宅代理，避免数据中心 IP 被 Cloudflare 403。
- 退款账号列表默认读取引擎 `runtime/accounts.sqlite3`；首次安装无注册账号时返回空列表。

### 5.4 多地区充值

- 目录：`paycore/modules/upgrade`、`business`、`redeem`、`redeem_processor`、`shared`、`codex`、`codex_query`。
- 能力：
  - 多地区/多币种价格、税费、套餐、升级报价；
  - OpenAI Checkout / Stripe payment_pages / custom checkout / pure pay / plus checkout；
  - Business 团队套餐、Codex 额度、redeem 兑换、升级 PRO/GO/PLUS/PRO MAX 等；
  - 地区和代理出口按任务配置，支持固定 ASN、动态池等。
- 运行时路径不再写死 `/opt/dpr` 或 `/opt/paycore`：共享运行库默认解析到 `paycore/modules/shared`，外部 `turb-register` 目录通过 `TURB_ROOT` 配置。

---

## 6. 数据与配置

### 6.1 数据库

| 数据库 | 位置（Linux） | 位置（Windows 本地） | 内容 |
|---|---|---|---|
| 面板业务库 | `/opt/outlook-register/webui/webui.db` | `<repo>\outlook-register\webui\webui.db` | 邮箱池、settings、registered、runs、退款任务等 |
| 面板附加工作区 | `webui-account-2.db` | 同目录 | 独立账号工作区 |
| 注册引擎账号库 | `/opt/register-engine-main/runtime/accounts.sqlite3` | `<repo>\register-engine-main\runtime\accounts.sqlite3` | 注册引擎写入的账号、token、TOTP、session |
| PayCore 任务库 | `/opt/paycore/data/paycore.db` | `<repo>\paycore\data\paycore.db` | 设置、任务、订单、API Key、卡台操作记录 |
| 引擎配置 | `~/.config/RegisterEngine/config`（Windows 可用仓库内 `data\RegisterEngine\config`） | 同左或 `ENGINE_REGISTER_CONFIG_DIR` | proxy/runtime/payment 配置分片 |

### 6.2 真实配置的边界

公开仓库不包含真实配置和运行数据：

- 真实邮箱账号、密码、client_id、refresh_token；
- 真实代理 URL/账号密码；
- 真实 OpenAI access/session/refresh token、TOTP secret、Cookie；
- 真实 PayCore API Key、卡台 appKey/appSecret、AI Key；
- 数据库、日志、session 文件、Cookie 文件。

部署者在本地或服务器上维护真实配置；`deploy-inputs.local.env`、`.env`、数据库、日志不应提交 Git。

---

## 7. 部署方式

### 7.1 Linux 服务器

环境要求：Linux x86_64、root、Python 3.11+（含 `venv/ensurepip`，Ubuntu/Debian 需 `python3-venv`；`deploy.sh` 会尝试自动安装）、可访问外网；8891 端口建议有 nginx。

```bash
git clone https://github.com/awesdfr/gpt-automation.git
cd gpt-automation
sudo bash deploy.sh
```

`deploy.sh` 主要步骤：

1. 复制 `outlook-register/`、`support_refund/`、`register-engine-main/`、`paycore/` 到 `/opt/`，已有目录自动备份为 `.bak-<timestamp>`；
2. 创建 `/opt/grt-venv` 并安装注册引擎依赖，初始化默认配置；
3. 创建 `/opt/outlook-register/.venv` 并安装面板依赖；
4. 创建 `/opt/paycore/venv` 并安装 PayCore 依赖（Linux 使用 `paycore/requirements.txt`）；
5. 生成 `/opt/support_refund/.env` 模板；
6. 安装并启动 `paycore-console.service`（127.0.0.1:8787）和 `outlook-register.service`（127.0.0.1:8765）；
7. 如已安装 nginx，写入 8891 反代配置并重载。

访问：`http://<服务器IP>:8891/`。

### 7.2 Windows 本地/单机

环境要求：Windows 10/11 x64 或 Windows Server 2019+、64 位 Python 3.12+、可访问外网；不需要管理员/systemd/nginx。

```powershell
git clone https://github.com/awesdfr/gpt-automation.git "D:\注册机\九思 gpt注册机"
cd "D:\注册机\九思 gpt注册机"
python skills\gpt-automation\scripts\gptctl.py doctor --json
python skills\gpt-automation\scripts\gptctl.py deploy checklist --json
python skills\gpt-automation\scripts\gptctl.py deploy apply --repo-root . --confirm DEPLOY --json
```

也可以直接：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File deploy_windows.ps1 -InstallRoot . -ConfirmDeploy
```

Windows 部署细节：

- 在当前仓库目录创建 `grt-venv`、`outlook-register\.venv`、`paycore\venv`；
- 使用 `register-engine-main\requirements-windows.txt`、`paycore\requirements-windows.txt`（去除 Linux 专用 `uvloop`）；
- 初始化引擎配置到仓库 `data\RegisterEngine\config`（通过 `ENGINE_REGISTER_CONFIG_DIR` 传给引擎）；
- 启动 PayCore `http://127.0.0.1:8787/` 和面板 `http://127.0.0.1:8765/`；
- 停止/重启：`stop_windows.ps1` / `start_windows.ps1`；
- 所有路径按仓库相对位置/环境变量解析，`outlook-register\tools\quota_cli.py`、`refund_api.py`、`paycore_keys.py`、`support_refund`、`paycore/app` 与 `paycore/modules` 均已完成 Windows 路径适配。

### 7.3 默认端口

| 服务 | 本机监听 | 对外入口 |
|---|---|---|
| 面板 FastAPI | `127.0.0.1:8765` | Linux nginx `:8891`；Windows 本地直连 `:8765` |
| PayCore FastAPI | `127.0.0.1:8787` | 可选 nginx `:8788`；Windows 本地直连 `:8787` |
| 注册引擎 | 按需子进程，无固定端口 | — |
| 自动退款 | 面板内子进程 | — |

---

## 8. AI Skill 与控制面 CLI

### 8.1 Skill 入口

- `AGENTS.md`：通用 AI 编程代理入口；
- `CLAUDE.md` / `.claude/skills/gpt-automation/SKILL.md`：Claude Code 自动发现；
- `.agents/skills/gpt-automation/SKILL.md`：agents 目录约定；
- `skills/gpt-automation/SKILL.md`：完整流程规范；
- `skills/gpt-automation/capabilities.json`：机器可读能力、风险等级和确认参数；
- `skills/gpt-automation/scripts/gptctl.py`：统一 JSON CLI（Python 标准库，无第三方依赖）。

### 8.2 标准 AI 部署流程

```text
doctor → deploy checklist → 向人要材料 → deploy validate
       → deploy plan → 客户确认 → deploy apply --confirm DEPLOY
       → 配置支付/退款/导入业务材料 → deploy verify
```

常用命令：

```bash
# 只读
python3 skills/gpt-automation/scripts/gptctl.py doctor --json
python3 skills/gpt-automation/scripts/gptctl.py status --json
python3 skills/gpt-automation/scripts/gptctl.py deploy checklist --json
python3 skills/gpt-automation/scripts/gptctl.py deploy validate --inputs deploy-inputs.local.env --json
python3 skills/gpt-automation/scripts/gptctl.py deploy plan --json

# 部署（Linux 执行 deploy.sh；Windows 自动调用 deploy_windows.ps1）
python3 skills/gpt-automation/scripts/gptctl.py deploy apply --repo-root . --confirm DEPLOY --json
python3 skills/gpt-automation/scripts/gptctl.py deploy verify --json

# 业务驱动
python3 skills/gpt-automation/scripts/gptctl.py runs list --limit 20 --json
python3 skills/gpt-automation/scripts/gptctl.py register one --email <email> --proxy-pool-file proxies.txt --confirm REGISTER --json
python3 skills/gpt-automation/scripts/gptctl.py auto start --options-file auto-options.json --confirm START --json
python3 skills/gpt-automation/scripts/gptctl.py auto status --json
python3 skills/gpt-automation/scripts/gptctl.py paycore settings --json
python3 skills/gpt-automation/scripts/gptctl.py refund accounts --json
python3 skills/gpt-automation/scripts/gptctl.py refund start --data-file refund.json --confirm REFUND --json
python3 skills/gpt-automation/scripts/gptctl.py api GET /api/stats --json
```

### 8.3 安全与确认

- 读取类命令可直接运行；
- `deploy apply`（`DEPLOY`）、`register one`（`REGISTER`）、`auto start`（`START`）、`auto pause/resume/stop`（`AUTO`）、非 GET `api`（`API`）、`refund start`（`REFUND`）需要明确确认；
- 真实支付、退款、开卡、销卡等资金/账号高风险动作必须有客户明确指令；
- Skill 要求 AI 不回显密钥、不把真实 `.env`/数据库/日志提交 Git。

---

## 9. 主要 API 概览

### 面板 `outlook-register`

- 注册：`POST /api/register`、`POST /api/import`、`GET /api/stats`、`GET /api/accounts`、`GET /api/registered`、`GET /api/runs`、`GET /api/runs/{run_id}/stream`
- 自动编排：`POST /api/auto/start|pause|resume|stop`、`GET /api/auto/status|stream`
- 代理/邮箱：`POST /api/proxy/test`、`GET/POST /api/settings/mail`、`GET /api/mail/providers`
- PayCore 通道：`/api/paycore/...`（设置、套餐、余额、订单、卡台状态等）
- 退款：`/api/refund/accounts|reasons|jobs|jobs/{id}|jobs/{id}/log|start|jobs/{id}/cancel`
- 支付资格：`/api/qualification/...`
- 其他：`/api/health`、`/api/ready`、`/api/settings/export`

### PayCore 后端

- `GET/POST /v1/...`：套餐、余额、订单、卡台/密钥、任务、控制台设置、OpenAPI 等（具体以部署后 `paycore/app/server.py` 和 `paycore/static/` 为准）
- 控制台：`http://127.0.0.1:8787/`

---

## 10. 当前边界与注意事项

1. **卡台实现**：公开仓库的 `paycore/app/cardplatform.py` 是通用的接口占位层，不含任何具体卡台实现或商户凭据；支付/开卡前必须由部署者按自己的卡台文档实现 `CardPlatformClient`。未实现时相关接口返回 `CARD_PLATFORM_NOT_CONFIGURED`。
2. **真实业务材料**：客户需自备有效邮箱池（当前主推 Outlook 四件套）、注册代理池、PayCore API Key、退款 AI Key/住宅代理；没有邮箱池和代理，注册无法启动。
3. **`turb-register`**：旧的 `turb-register` 辅助组件未打包进公开仓库（Linux/Windows 都一样）；依赖 `TURB_ROOT` 的旧邮箱/账号适配功能需要客户自行提供目录并设置环境变量；核心 GPT 注册、账号编排、PayCore 订单/卡台、退款主流程不依赖它。
4. **浏览器**：`sms_tool --doctor` 在全新环境可能提示 Playwright Chromium 未安装；核心 `protocol + passwordless` 注册不需要浏览器；需要浏览器类支付/3DS/Codex 页面链路时再安装 `playwright install chromium` 或用 `CHROME_PATH`/`CODEX_CHROME_PATH` 指定 Chrome。
5. **Windows 本地模式**：默认监听 `127.0.0.1`，仅本机访问；如需局域网/公网访问，使用 Nginx for Windows 或端口转发，并自行做好认证与防火墙策略。
6. **脱敏边界**：仓库只包含代码、模板和文档；真实密钥、账号、数据库、日志留在本机/服务器，不进入 Git。
