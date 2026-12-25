# 订阅升级核心代码（PLUS/GO → PRO5 / PRO20 / PRO MAX）

纯协议升级链：把现有个人订阅升级到 Pro 系列，走 Stripe 差价账单 + OpenAI approve。
无浏览器运行时（`upgrade_3ds.py` 仅用于 requires_action 的人工验证）。

## 链路

```
refresh + Sentinel
  → POST /backend-api/payments/checkout/upgrade_preview      # 实时差价（授权金额护栏）
  → POST /backend-api/payments/checkout                      # 建升级单
  → Stripe init → tax_region（免税地址）→ confirm（绑卡/差价）
  → requires_approval → OpenAI approve → poll PI 终态
  → requires_action（hCaptcha / 3DS）→ upgrade_3ds.py 人工验证
```

## 文件

```
upgrade_processor.py   Worker 处理器：stdin 任务 JSON → stdout 单行结果 JSON
                       任务状态机、金额护栏、journal 断点（每任务至多一次绑卡/提交）
upgrade_pure.py        CLI：单笔跑通（--plan pro5|pro20|promax，可选 --confirm）
upgrade_lib.py         Stripe/OpenAI 底层：建单、init、税、卡确认、approve、轮询、
                       Sentinel、2captcha hCaptcha、代理轮换、账单档案
upgrade_3ds.py         浏览器人工验证（Stripe.js handleNextAction + Xvfb 运行）
proxy_pool_client.py   从回环代理池中继取/报出口（Worker 预取出口注入时使用）
proxy_pool_relay.py    回环-only 代理池中继服务（私网/反向隧道部署，无 Web UI）
```

## 安全不变量（与生产一致）

- 仅使用 Worker 预验收并注入的出口（`DPR_PREFETCH_PROXY`）；
- 实时差价必须与任务授权金额严格一致才允许绑卡；
- 每个任务至多绑定一次支付方式、提交一次升级（journal 断点恢复）；
- `requires_action` 时把原始 PaymentIntent 交给站内验证页，绝不重复建单；
- journal 只保存 PI/client_secret/stage/金额，绝不保存卡资料。

## 配置（环境变量）

| 变量 | 默认 | 说明 |
|---|---|---|
| `UPGRADE_CAPTCHA_CONFIG` | `/opt/dpr/config/config.json` | 2captcha key 配置文件路径 |
| `UPGRADE_POLL_SECONDS` | 180 | 轮询时长（30–600 秒） |
| `UPGRADE_TIME_BUDGET_SECONDS` | 480 | 单任务时间预算（180–540 秒） |
| `DPR_PROCESSOR_JOURNAL_DIR` | `/var/lib/dpr-worker/processor-journal` | journal 目录 |
| `DPR_PREFETCH_PROXY` / `DPR_PREFETCH_POOL` / `DPR_READ_PROXY` | 空 | Worker 注入的出口 |
| `DPR_PROXY_BRIDGE_URL` / `DPR_PROXY_BRIDGE_TOKEN_FILE` | `http://127.0.0.1:18766/v1/lease` / `/opt/dpr/config/proxy_pool_relay.token` | 代理池中继 |
| `PROXY_POOL_PATH` / `PROXY_POOL_RELAY_TOKEN_FILE` / `PROXY_POOL_RELAY_BIND` | `/data/proxy_pool.json` / `/run/secrets/proxy_pool_relay_token` / `127.0.0.1` | 中继服务端 |

## 输入契约

- Worker：stdin 任务 JSON（task_id / plan_type / 授权金额 / 卡资料 / session_json），
  stdout 恰好一个 `ProcessorResult` JSON 对象；会话、卡资料、代理 URL、client_secret
  与上游响应正文不进入日志。
- CLI：`--session 账号.json`、卡串经命令行/stdin、`--proxy` 可指定出口。

## 验证入口

```bash
# 人工验证页（requires_action 时看 CLI 输出）
xvfb-run -a python upgrade_3ds.py --client-secret pi_xxx_secret_yyy --out results/3ds.json
```
