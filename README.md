# Outlook Register · 协议注册 + 协议支付源码（脱敏可部署版）

一套可部署的 **Outlook 邮箱协议注册 ChatGPT 账号** WebUI 源码，附带协议支付后端源码与通用卡台适配接口。

> 本仓库只包含代码与部署模板，**不包含任何真实密钥、账号、邮箱池、代理、卡台凭据、个人或上游身份信息、运行数据**。部署者需自行填写自己的资源。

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

- **Outlook 邮箱协议注册**
  - 单次注册、全自动批量、代理池、邮箱池管理、注册结果、运行记录
  - 内置 `sms_tool v2026.12.24` 协议注册引擎，通过 `--registration-driver protocol --registration-mode passwordless --mailbox-file <临时邮箱文件> --output-dir runtime --proxy <面板代理>` 执行
  - 支持导入 Outlook 四件套（`email----password----client_id----refresh_token`）或 iCloud 取件链接（`email----https://有效链接`）
  - 成功自动回写面板 `registered` 表与凭证；失败记录 runs / 邮箱池状态；日志按 SSE 实时输出
- **注册结果管理**：凭证查看、导出、换绑邮箱池/结果等
- **自动退款**：`PayCore 通道` 内「自动退款」tab，`support_refund/` 执行器（help OAuth 登录 + ChatKit + AI 回复）
- **协议支付源码（`paycore/`）**
  - OpenAI Checkout / 自定义结账 / pure pay / plus checkout / Codex / upgrade / business 等 `modules/` 协议支付代码
  - OpenAPI v1、任务调度、自动开卡/销卡流程、控制台静态 UI
  - **通用卡台适配层占位** `paycore/app/cardplatform.py`：不含任何具体卡台实现，部署者按自己的卡台文档实现 `CardPlatformClient` 即可对接
- **支付资格检测**：多地区支付资格探测（`outlook-register/qualification`、`webui/momo_checker.py`）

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
outlook-register/              # Outlook Register WebUI（后端 FastAPI + 前端 Vue3 源码/已构建 static）
  webui/app.py                 # 后端入口
  webui/registrar.py           # 注册调度；Outlook/iCloud 邮箱转交 grt_engine
  webui/grt_engine.py          # 注册引擎桥接
  webui/refund_api.py          # 自动退款 API
  webui/paycore.py, paycore_api.py, paycore_keys.py
  auth_flow.py, http_client.py, fingerprint.py, sms_provider.py, sentinel*.py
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

环境要求：Linux x86_64、root、Python 3.11+、可访问外网；使用 8891 端口需安装 nginx。

```bash
unzip outlook-register-SANITIZED-deployable-src-20261225.zip -d outlook-register-src
cd outlook-register-src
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
- 使用独立临时目录导入测试 `paycore.app.server` 成功（`IMPORT_OK`）；默认卡台配置为空，`create_card` 返回 `CARD_PLATFORM_NOT_CONFIGURED`。
- 源码脱敏后尚未在全新服务器/容器上完成 `deploy.sh` 全流程端到端实测；能否一次注册成功取决于部署者填写的邮箱池、代理、卡台/AI 配置以及目标机 Python/pip/网络环境。
- 首次安装依赖包较多，耗时取决于网络。

---

> 本项目仅供学习、研究与已获授权的自动化测试使用；请遵守目标平台服务条款及当地法律法规。
