Outlook Register 脱敏可部署源码包（2026-12-25）
==============================================

一键部署： sudo bash deploy.sh   （详见 README_DEPLOY.md）

目录：
1. outlook-register/          面板源码（含 grt_engine.py 桥接 + 前端源码/已构建 static）
2. paycore/                   协议支付后端源码（OpenAI/Checkout 等协议支付 + OpenAPI v1；app/cardplatform.py 为通用卡台适配占位）
3. support_refund/            自动退款执行器（代理/AI Key 从 .env 读取）
4. register-engine-main/      内置协议注册引擎源码（sms_tool v2026.12.24）
5. deploy.sh + deploy/        systemd(paycore/outlook) / nginx 模板
6. README_DEPLOY.md           部署、卡台适配与脱敏说明

调用链：
  outlook-register/webui/registrar.py
    -> outlook-register/webui/grt_engine.py
       -> /opt/grt-venv/bin/python -m sms_tool --registration-driver protocol
          --registration-mode passwordless --mailbox-file <临时邮箱> --output-dir runtime --proxy <面板代理>
  outlook-register/webui/paycore.py -> http://127.0.0.1:8787/v1 (本机协议支付后端)

部署后由使用方自行配置（本包不含任何真实凭据/卡台实现/代理/邮箱数据）：
  /opt/support_refund/.env
    AI_API_KEY=...                               （自动退款对话，可留空走规则兜底）
    REFUND_PROXY_TEMPLATE=http://USER:PASSWORD@HOST:PORT   （或 REFUND_PROXY_URL）
  paycore 控制台（127.0.0.1:8787）设置 / 环境变量：
    api_v1_keys                                  （OpenAPI Key）
    卡台对接：本包不含具体卡台实现；请编辑 /opt/paycore/app/cardplatform.py 的
    CardPlatformClient，按文件顶部返回结构实现自己卡台的 create_card/cancel_card 等方法
  面板「导入邮箱」：Outlook 四件套 email----password----client_id----refresh_token，或 iCloud URL email----https://...
  面板「代理池」：填入住宅代理（每行一条）供注册使用。
