# 订阅兑换 · 生产处理器

兑换站 Worker 实际调度的两个任务处理器（stdin 任务 JSON → stdout 单行结果 JSON）：

| 文件 | 角色 |
|---|---|
| `oaics_processor.py` | oaics 优先：refresh → sentinel → oaics 建单（all_plans_pricing_modal）→ confirmation_tokens → OpenAI confirm → PI confirm → poll；建单若返回 `cs_live_*` / `cs_test_*`，持久化同一 Checkout Session 后自动转 DPR 全链路（init → tax → confirm → approve → poll），恢复时禁止再次建单。含 2cap radar 软拒付第二轮、journal 断点、429/401/网络的分级重试语义。同时承载 Business（`chatgptteamplan`）建单（按席位的 `team_plan_data` 与金额护栏）。 |
| `dpr_processor.py` | DPR 主链：refresh → sentinel 纯算法 → 建单（`plan_name` + `promo_code:''`；按国家免税地址 PH=MX、EG/CL=US AK）→ init → tax → confirm → approve → poll。 |

## 依赖

- `DPR_MODULE_DIR`：共享运行库目录（默认 `/opt/dpr/菲区充值`；本包指向 `05-共享运行库/`）。
- `DPR_PROCESSOR_JOURNAL_DIR`：journal 断点目录（默认 `/var/lib/dpr-worker/processor-journal`）。
- `DPR_SESSION_CHECKPOINT_ENABLED=1` 时启用 `session_handoff` 加密会话断点。
- `DPR_FRONT=''`：纯协议链固定直连 Stripe。

## 状态映射

| 上游终态 | 处理器结果 |
|---|---|
| `succeeded` | completed |
| `requires_action`（3DS/hCaptcha） | manual_review（人工/浏览器验证） |
| `card_velocity_exceeded` | failed（已到发卡行，卡台 24h 限流） |
| `generic_decline` | failed（Stripe 预拦截/拒付） |
| `token_expired` (401) | manual_review（需重新抓 session） |
| `rate_limited` (429) | manual_review（建单频率限制） |
| 网络/超时/异常 | manual_review |

## 隐私边界

处理器不记录卡资料、Cookie、`client_secret` 与上游响应正文；日志只输出脱敏后的
阶段/形状/终态码。运行输入（session JSON、卡串、代理）由 Worker 在进程内存中注入。
