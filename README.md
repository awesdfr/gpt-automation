# gpt全流程注册机 · 协议注册 + 协议支付源码（脱敏可部署版）

一套可部署的 **GPT 全流程注册机**：最新 GPT 协议注册（邮箱 OTP / passwordless，无需 SMS 接码）+ 账号编排 + PayCore 协议支付/退款/卡台对接 + 多地区充值源码。

> 本仓库只包含代码与部署模板，**不包含任何真实密钥、账号、邮箱池、代理、卡台凭据、个人或上游身份信息、运行数据**。部署者需自行填写自己的资源。

## 📘 技术说明文档

项目简介、总体架构、核心业务流程、目录结构、数据存储、Linux/Windows 部署、AI Skill 与 API 概览见：

- [docs/TECHNICAL_OVERVIEW.md](docs/TECHNICAL_OVERVIEW.md)

## 🤖 AI Skill：让 AI 自动部署并驱动本项目

仓库内置项目 Skill：`skills/gpt-automation/SKILL.md`，以及统一 JSON CLI：

```bash
python3 skills/gpt-automation/scripts/gptctl.py doctor --json
python3 skills/gpt-automation/scripts/gptctl.py deploy checklist --json
```

AI 代理打开仓库时会先读到 `AGENTS.md` / `CLAUDE.md`（以及 `.claude/skills/gpt-automation/`、`.agents/skills/gpt-automation/` 入口），自动加载本 Skill：

- **部署前**：`doctor` 体检 → `deploy checklist` 获取材料清单 → 客户按 `templates/deploy-inputs.example.env` 准备材料 → `deploy validate` → `deploy plan`
- **部署**：客户确认后 `deploy apply --confirm DEPLOY` → `deploy verify`
- **驱动**：`status`、`runs list`、`register one`、`auto start/status/pause/resume/stop`、`paycore ...`、`refund accounts/jobs/start`、`qualification ...`、通用 `api`
- **安全边界**：真实密钥永不回显/不提交；注册、支付、退款、删改、部署等动作必须客户明确确认

详见 [skills/gpt-automation/SKILL.md](skills/gpt-automation/SKILL.md) 与 [skills/gpt-automation/capabilities.json](skills/gpt-automation/capabilities.json)。

## ✅ 实测记录（2026-12-28，脱敏）

- 按本仓库清理版流程在 Linux 服务器上完成一次真实 GPT 协议 `passwordless` 注册测试
- 使用 **Outlook 邮箱池 + HTTP 代理池**
- 实测链路：代理预检 → passwordless 发送邮箱验证码 → Outlook IMAP 取码 → email OTP 校验 → 创建账号 → 获取 auth session → access token 校验 → TOTP 二验绑定 → 凭证回写
- 结果：`1/1 registered successfully`，注册结果、access/session/refresh token 与 TOTP 均已正常落库
- 本记录不含任何真实邮箱、密码、Token、TOTP secret、代理或服务器敏感信息

## 🪟 Windows 版本（同一仓库）

除 Linux 服务器（`deploy.sh`）外，现支持 **Windows 本地/单机模式**：把仓库克隆/解压到任意 Windows 目录（例如 `D:\注册机\九思 gpt注册机`），使用 64 位 **Python 3.12+**：

```powershell
python skills\gpt-automation\scripts\gptctl.py doctor --json
python skills\gpt-automation\scripts\gptctl.py deploy checklist --json
powershell -NoProfile -ExecutionPolicy Bypass -File deploy_windows.ps1 -InstallRoot . -ConfirmDeploy
```

- 脚本会在当前仓库目录创建 `grt-venv`、`outlook-register\.venv`、`paycore\venv`，不需要管理员、systemd 或 nginx
- 启动后：面板 `http://127.0.0.1:8765/`，PayCore `http://127.0.0.1:8787/`
- 停止/重启：`stop_windows.ps1` / `start_windows.ps1`
- AI 可以通过 `AGENTS.md`/Skill 自动识别 Windows 路径并走 Windows 流程；核心注册、账号编排、PayCore、退款、多地区充值代码与 Linux 版一致
- 依赖：Windows 专用 `paycore/requirements-windows.txt`（去除仅 Linux 的 `uvloop`）、`register-engine-main/requirements-windows.txt`
- 仍需要客户提供自己的邮箱池、代理、AI Key、PayCore API Key，并按自己的卡台实现 `cardplatform.py`
- Windows 下 `paycore` 的所有路径（模块目录、数据库、日志、共享运行库、退款子进程、临时邮箱桥、Chrome 路径）都会按仓库相对位置或环境变量解析，不再写死 `/opt/...`；`outlook-register/run_webui.ps1` 与两个 `.vbs` 快捷启动脚本也已改为按自身目录定位
- 说明：历史辅助组件 `turb-register` 未包含在公开仓库中（Linux/Windows 都一样）；需要用到依赖 `TURB_ROOT` 的旧账号/邮箱适配功能时，请自行提供该目录并设置 `TURB_ROOT`，不影响核心 GPT 协议注册、账号编排、PayCore 设置/订单/卡台和退款主流程
- 需要浏览器类支付/3DS 链路时，请安装 Playwright Chromium 或 Chrome；可用 `CHROME_PATH` 显式指定，核心协议注册不需要浏览器

---

## 🚀 项目交流 · 靠谱 IP 选购 · 限时充值福利

> 做项目，拼的是执行力和基础设施。**靠谱的 IP、实时的交流、及时的售后，这里一次配齐。**

### 🎁 限时加码｜每支付 500U 赠送 100U

- 💰 **真金白银加码**：每支付 **500U**，直接赠送 **100U**。
- ⏰ **活动截止：12 月 31 日**，窗口期有限，先到先得。

### 🌐 需要 IP？从这里入手

- 🛒 **IP 购买地址：** https://jiusihaoshang.com/
- 🛠 购买后不会用？遇到问题？**IP 售后群** 帮你及时答疑，少走弯路。

### 💬 加入交流群，跟上项目节奏

- **QQ 群：`1139072366`**
- 项目交流 / 使用答疑 / IP 售后，都在这里。
- 📧 **商务合作 / 批量采购 / 其他事宜：** `2373009083@qq.com`

**👉 现在就去选购 IP：** [https://jiusihaoshang.com/](https://jiusihaoshang.com/) **｜ 群号：`1139072366`**

---

## 功能总览

- **GPT 协议注册（邮箱 OTP / passwordless，无需 SMS 接码）**
  - 单次注册、全自动批量、代理池、邮箱池管理、注册结果、运行记录
  - 内置 `sms_tool v2026.12.24` 协议注册引擎，通过 `--registration-driver protocol --registration-mode passwordless --mailbox-file <临时邮箱文件> --output-dir runtime --proxy <面板代理>` 执行
  - 支持导入 Outlook 四件套（`email----password----client_id----refresh_token`）或 iCloud 取件链接（`email----https://有效链接`）
  - 成功自动回写面板 `registered` 表与凭证；失败记录 runs / 邮箱池状态；日志按 SSE 实时输出
- **注册结果管理**：凭证查看、导出等
- **自动退款**：`PayCore 通道` 内「自动退款」tab，`support_refund/` 执行器（help OAuth 登录 + ChatKit + AI 回复）
- **协议支付源码（`paycore/`）**
  - OpenAI Checkout / 自定义结账 / pure pay / plus checkout / Codex / upgrade / business 等 `modules/` 协议支付代码
  - OpenAPI v1、任务调度、自动开卡/销卡流程、控制台静态 UI
  - **通用卡台适配层占位** `paycore/app/cardplatform.py`：不含任何具体卡台实现，部署者按自己的卡台文档实现 `CardPlatformClient` 即可对接
- **支付资格检测**：多地区支付资格探测（`outlook-register/qualification`）

---

## 注册调用链

```
面板「单次注册 / 全自动批量」
  -> outlook-register/webui/registrar.py  start_registration()
  -> outlook-register/webui/grt_engine.py start_registration()
  -> /opt/grt-venv/bin/python -u -m sms_tool
       --count 1 --workers 1
       --registration-driver protocol
       --registration-mode passwordless
       --mailbox-file <临时邮箱文件>
       --output-dir runtime
       --proxy <面板代理>
  -> 读取 /opt/register-engine-main/runtime/accounts.sqlite3 回写面板 registered 表
```

面板各页面调用支付后端时走 `outlook-register/webui/paycore.py` → 默认 `http://127.0.0.1:8787/v1`（可通过环境变量 `PAYCORE_BASE_URL` 修改）。

---

## 目录结构

```text
outlook-register/              # gpt全流程注册机 WebUI（后端 FastAPI + 前端 Vue3 源码/已构建 static）
  webui/app.py                 # 后端入口
  webui/registrar.py           # 注册调度；唯一注册后端为 grt_engine（GPT 协议 passwordless）
  webui/grt_engine.py          # 注册引擎桥接
  webui/refund_api.py          # 自动退款 API
  webui/paycore.py, paycore_api.py, paycore_keys.py
  http_client.py               # 公共 HTTP 工具
  webui/frontend/src/          # 前端源码
  webui/static/                # 已构建静态资源（免 npm build）
paycore/                       # 协议支付后端（FastAPI，默认 127.0.0.1:8787）
  app/server.py, api_v1.py, scheduler.py, db.py
  app/cardplatform.py          # 通用卡台适配层占位（部署者自行实现）
  modules/shared/              # OpenAI Checkout 等协议支付核心
  modules/redeem_processor/, modules/codex/, modules/upgrade/, modules/business/
  static/app.js                # 支付控制台前端
support_refund/                # 自动退款执行器（登录代理从 .env 读取）
register-engine-main/          # 内置 sms_tool v2026.12.24 协议注册引擎源码 + Linux libsentinel_vm.so
deploy.sh                      # 一键部署脚本
deploy/                        # systemd 与 nginx 模板
README_DEPLOY.md               # 详细部署、配置与脱敏说明
READ_ME_FIRST.txt              # 快速索引
```

---

## 快速部署

环境要求：Linux x86_64、root、Python 3.11+ 且可用 `venv/ensurepip`（Ubuntu/Debian 需 `python3-venv`，`deploy.sh` 会尝试自动安装）、可访问外网；使用 8891 端口需安装 nginx。

```bash
git clone https://github.com/awesdfr/gpt-automation.git
cd gpt-automation
sudo bash deploy.sh
```

脚本会自动：
1. 复制四个项目目录到 `/opt/`（已存在会加时间戳备份）
2. 创建 `/opt/grt-venv`、`/opt/outlook-register/.venv`、`/opt/paycore/venv` 并安装依赖
3. 生成 `/opt/support_refund/.env` 模板（权限 600）
4. 安装并启动 `paycore-console.service`（127.0.0.1:8787）与 `outlook-register.service`（127.0.0.1:8765）
5. 如已安装 nginx，写入 8891 反代并重载

部署后访问：`http://<服务器IP>:8891/`（或本机 `http://127.0.0.1:8765/`）。

---

## 部署后需要配置

| 项目 | 位置 | 说明 |
|---|---|---|
| 邮箱池 | 面板「导入邮箱」 | 导入自己的 Outlook 四件套或 iCloud 取件链接；不导入无法注册 |
| 住宅代理 | 面板「代理池」 | 每行一条；纯协议注册强制需要代理 |
| AI Key | `/opt/support_refund/.env` | 用于自动退款对话回复，可留空走规则兜底；变量名见 `.env.example` |
| 退款登录代理 | `/opt/support_refund/.env` | 模板/固定代理 URL；变量名见 `.env.example` |
| 卡台适配 | `/opt/paycore/app/cardplatform.py` | 本仓库不含任何具体卡台实现；按文件顶部返回结构实现 `CardPlatformClient` 的 `create_card` / `cancel_card` / `query_card` / `account_balance` / `card_list` / `card_balance` / `increase_limit` / `trade_info` 等方法 |
| 支付后端 OpenAPI Key | 支付控制台设置项 `api_v1_keys` | 生成后填到面板「PayCore 通道 → 通道配置」，Base URL `http://127.0.0.1:8787/v1` |
| 高级支付链路公钥（可选） | 环境变量 `STRIPE_PUBLISHABLE_KEY` | 源码不含硬编码公钥；用到相关链路时由部署者自行设置 |
| 代理与其他设置 | 支付控制台设置 / 环境变量 | 使用自己的代理池配置，源码不含任何代理账号 |

> 注意：`paycore` 的支付/开卡相关接口在未实现自己的卡台适配前会返回 `CARD_PLATFORM_NOT_CONFIGURED`，这是预期行为；Outlook 邮箱注册与自动退款不依赖卡台适配。

---

## 脱敏说明

- 已移除所有真实密钥、卡台厂商实现与凭据、代理账号、AI Key、硬编码支付公钥、个人姓名/账单地址、真实邮箱、内部任务号、历史出口 IP、Cookie/会话/数据库/日志。
- 已移除任何具体卡台实现及厂商名称；`paycore/app/cardplatform.py` 为通用占位接口。
- 已移除任何上游仓库地址、账号名、个人网名、作者信息及内部链接。
- 未打包 `tests/`、`docs/`、`.github/`、`tools/`、`scripts/`、桌面端、原生构建工程、运行配置目录等含测试夹具/内部记录的目录。
- 详细清单见 [README_DEPLOY.md](README_DEPLOY.md)。

---

## 验证与已知限制

- `deploy.sh` 通过 `bash -n` 语法检查；核心 Python 模块通过 `compileall`。
- **Windows 本地模式已端到端实测**：在 Windows PowerShell 5.1 + 64 位 Python 3.13 隔离副本执行 `deploy_windows.ps1 -InstallRoot . -ConfirmDeploy`，成功创建 `grt-venv` / `outlook-register\.venv` / `paycore\venv`、安装三套依赖、初始化引擎配置（`data\RegisterEngine\config`）、启动 PayCore 与面板；面板 `/api/ready`、`/api/stats`、首页（`gpt全流程注册机`）与 PayCore 首页均返回 200，`stop_windows.ps1` 可停止；`grt_engine` 在 Windows 下自动解析仓库内引擎与 venv 路径。
- 已在 Ubuntu 24.04 / Python 3.12.3 隔离环境从 GitHub 最新源码重新克隆并创建全新 `grt-venv`、`outlook-register/.venv`、`paycore/venv`，三个 `requirements.txt` 安装成功（需要本次更新的 `curl_cffi==0.17.1` / `certifi==2026.11.20`）。
- 新 venv 下 `sms_tool --init-config`、`--help` 与模块导入成功；`outlook-register` 的 `/api/ready`、`/api/health`、首页和静态资源均返回 200；`paycore` 控制台首页返回 200；`support_refund` 导入成功。
- `sms_tool --doctor` 在全新环境会提示 Playwright Chromium 未安装；核心 `protocol + passwordless` 注册不依赖浏览器，如需浏览器相关附加链路再执行 `playwright install chromium`。
- 真实注册成功仍取决于部署者填入自己的有效邮箱池、代理池、AI Key、PayCore API Key 和卡台适配器；`paycore/app/cardplatform.py` 仅为通用占位层，未实现前支付/开卡返回 `CARD_PLATFORM_NOT_CONFIGURED`。Outlook 邮箱注册、账号编排和自动退款不依赖卡台适配。
- 首次安装依赖包较多，耗时取决于网络。

---


### 可选网关服务

- 支付后端可选网关：`paycore/tools/socks5_gateway.py`、`paycore/tools/tempmail_bridge.py`
- 服务模板：`deploy/paycore-gw-ca.service`、`deploy/paycore-gw-jp.service`、`deploy/paycore-tempmail.service`
- 配置模板：`paycore/config/gateway.env.example`（自行填写上游代理地址，仓库不含真实凭据）

---

> 本项目仅供学习、研究与已获授权的自动化测试使用；请遵守目标平台服务条款及当地法律法规。
