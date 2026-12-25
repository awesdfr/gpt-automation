# ChatGPT 兑换协议（精简版 · GO / PLUS）

> 本目录分两部分：
> 1. **纯协议精简版**（本 README 与同级 `redeem_pay.py` / `dpr_lib.py` / `openai_net.py` /
>    `sentinel_pow.py` / `verify_server.py`）：纯标准库、零依赖，覆盖 external `cs_live_*` 全链路；
> 2. **生产处理器**（`生产处理器/`）：兑换站 Worker 实际调度的 `oaics_processor.py`
>    （oaics 优先，external 单自动转 DPR）与 `dpr_processor.py`（DPR 主链），含任务状态机、
>    journal 断点与金额护栏；`oaics_processor.py` 同时承载 Business（`chatgptteamplan`）建单。

纯协议完成 ChatGPT 兑换（GO / PLUS，以及同链路的 PRO5 / PRO20 / PRO MAX）
的 Stripe 支付页全链路：**refresh + Sentinel → 建单 → init → 免税账单 → 提交卡 → approve → 轮询终态**。
仅标准库，零第三方依赖；输入（会话 / 卡 / 代理）全部运行时注入。

包内**不含**任何真实账号 Session、卡号/CVV、代理账密、API Key、订单数据或运行产物。

```
redeem_pay.py        驱动：建单 → DPR 免税链 → 提交卡 → approve → 轮询（GO/PLUS 等）
dpr_lib.py           Stripe 支付页纯协议核心（init / tax_region / confirm / snapshot / poll）
openai_net.py        OpenAI 会话：refresh + Sentinel 证明 + 带代理的 HTTP
sentinel_pow.py      Sentinel PoW 纯算法复现（prepare → p → req）
verify_server.py     requires_action 时的浏览器验证页（Stripe.js handleNextAction）
session.example.json 会话 JSON 占位示例（非真实数据）
```

## 协议链路

```
refresh + sentinel
  → POST chatgpt.com/backend-api/payments/checkout     # direct_purchase_redirect + promo_code:''
  → 返回外部单 cs_live_*（family=external）
  → POST api.stripe.com/v1/payment_pages/{cs}/init
  → POST api.stripe.com/v1/payment_pages/{cs}          # tax_region=免税账单地址 → within due
  → POST api.stripe.com/v1/payment_pages/{cs}/confirm  # 完整页面模板 + payment_method_data
  → POST chatgpt.com/backend-api/payments/checkout/approve
  → GET  api.stripe.com/v1/payment_pages/{cs}?key=...  # 轮询 PI 状态
```

要点：

- 本链路只处理外部 `cs_live_*` / `cs_test_*` 单；`oaics_*` 内部单不是本包范围
  （生产上 PLUS 的 PH 主链是 oaics internal，内单不进 DPR 兜底链）。
- 建单固定 `entry_point=direct_purchase_redirect`、`promo_code:''`，
  压掉账号级首月免费促销，避免 0 元单。
- 免税账单地址（`tax_region` 与 `confirm` 必须同一地址）：
  - PH → MX CDMX（`BILLING_MX`）
  - EG / CL → US AK（`BILLING_US`）
- `confirm` 需完整页面模板：`js_checksum` / `rv_timestamp` / `version` /
  `elements_session_client` 及 `payment_method_data[...]` 全部字段；
  `passive_captcha_token` 可留空。
- 结果 `requires_approval` → 调 `approve`；`approve` 结构化拒绝
  （如 `{"result":"subscription_limit"}`）为终态、不重发。
- 结果 `requires_action`（hCaptcha/3DS）→ 人工浏览器验证，不做自动打码。

## 套餐与地区（免税应付，2026-10 生产金额表）

| 套餐 | 后端 plan_name | PH | EG | CL |
|---|---|---|---|---|
| GO | `chatgptgoplan` | 26,786 分 = ₱267.86 | 19,298 分 = E£192.98 | — |
| PLUS | `chatgptplusplan` | 98,214 分 = ₱982.14 | — | — |
| PRO5 | `chatgptprolite` | 579,464 分 | 473,684 分 | 86,365 CLP |
| PRO20 | `chatgptpro` | 891,964 分 | — | — |
| PRO MAX | `chatgptpromax` | 2,900,893 分 | — | 428,563 CLP |

脚本内置 due 护栏：`tax_region` 返回值与金额表不一致时在**提交卡之前**终止。
CLP 为 ISO 零小数货币，数值即实付金额。

## 用法

```bash
# 卡经 stdin：卡号|MM/YY|cvc（不落盘、不回显）
echo '4111111111111111|12/30|123' | python redeem_pay.py \
    --plan go --region eg \
    --session ./session.json \
    --proxy 'http://user:pass@host:port'

# PLUS（PH）/ 其他套餐同理
echo '411...|12/30|123' | python redeem_pay.py --plan plus --region ph \
    --session ./session.json --proxy 'http://...'
```

参数：

- `--plan go|plus|pro5|pro20|promax`：套餐（默认 `go`）。
- `--region ph|eg|cl`：建单国家/币种；代理出口国家需一致。
- `--session`：OpenAI 会话 JSON（含 `accessToken` + `sessionToken`）。脚本会先
  `?refresh=true&reason=token_expired` 续期，再做 Sentinel PoW。
- `--proxy`：`http(s)://user:pass@host:port`；也可用 `REDEEM_PROXY` 环境变量。
- `--tax mx|us`：覆盖免税账单地址（默认 ph→mx、eg/cl→us）。
- `--bill-name`：账单姓名（默认随机小写串；生产由订单固定后传入）。
- `--poll N`：轮询秒数（默认 60，PI 进入终态提前结束）。
- `--verify-dir`：需要人工验证时保存 Stripe `handleNextAction` 上下文（默认 `./verify`）。

## 人工验证（hCaptcha / 3DS）

`requires_action` 时 `redeem_pay.py` 会把 PI 的 `client_secret` / `next_action`
写入 `--verify-dir`（文件权限 0600），随后：

```bash
python verify_server.py --verify-dir ./verify --port 8099
# 浏览器打开 http://127.0.0.1:8099/<token>.html
```

验证页用 Stripe.js `handleNextAction` 在**本人浏览器**内完成挑战（本工具不含任何
打码/自动验证逻辑）；完成后页面轮询 `/status`，`succeeded` 即扣款成功。
验证完成后应删除 `verify/` 目录。

## 结果与日志

- 结果 JSON：`results/redeem-<plan>-<region>-<ts>.json`，不含卡号/CVV/`client_secret`。
- 退出状态：`0` 正常（含 `succeeded`/`requires_action`/拒付等终态）；`1` 建单/init/due 护栏失败。

## 注意事项

- 需要自备：目标区域的出口代理、可用的 OpenAI 会话、支付卡；卡号只进内存。
- `js_checksum` / `rv_timestamp` / `VERSION` 随 Stripe.js 更新会失效，失效表现为
  `generic_decline` 预拦截：从 `js.stripe.com/v3/.deploy_status.json` 与页面抓包更新即可。
- 免税金额随 Stripe/OpenAI 费率变化时以实际 `total_summary.due` 为准，
  同步更新 `redeem_pay.py` 的 `PRICES`。
- 输出目录 `results/`、`verify/` 与 `__pycache__/` 不应提交或分享。

## 隐私说明

- 包内**不含**真实卡号/CVV/Session/Cookie/邮箱/API Key/代理账密。
- `session.example.json` 仅为占位；运行所需会话由使用方自行注入。
- 验证上下文仅在 `requires_action` 时本地短暂落盘，用完即删。
- 代理凭据只通过 `--proxy` 或 `REDEEM_PROXY` 传入，不写入任何文件。

## 未包含（仅指本精简版）

站点业务代码（任务库 / 后台 / 卡池 / 发放）、`oaics_*` 内部单链路、浏览器链路、
Worker 状态机与 journal、代理池与卡台配置、测试与运营数据。
