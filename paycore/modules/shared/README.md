# 共享运行库（02 / 03 / 04 依赖）

生产链共用的纯协议运行库，提取自 `菲区充值/` 与 `worker/`。
不含账号、卡资料、代理凭据；代理与 AdsPower 等运行参数经环境变量注入。

| 文件 | 用途 | 依赖方 |
|---|---|---|
| `dpr_lib.py` | HTTP/代理底层、Stripe 表单与支付页读取、免税账单档案、轮询 | 02 / 04 / 05 |
| `sentinel_pow.py` | OpenAI Sentinel 工作量证明（纯算法，无需浏览器） | 02 / 05 |
| `pure_pay.py` | 会话续期、Sentinel 轮换、建单/税/卡确认/确认/轮询、出口代理轮换 | 02 / 04 |
| `oaics_canary.py` | 出口代理提取/校验、oaics 建单与诊断（Business 脚本用它取 PH/EG 出口） | 04 |
| `payment_runtime.py` | 单次尝试的 httpx 连接池与步骤埋点（不落敏感信息） | 02 / 04 / 05 |
| `proxy_prefetch.py` | 代理池预取、健康探测、熔断/隔离、区域库存（供应商键：proxyhub/1024/b2proxy/novproxy） | 02 / 05 |
| `plus_checkout.py` | 旧版 ChatGPT checkout 库：CF cookie、checkout/CT 构造、浏览器回退 | 02 |
| `session_handoff.py` | 刷新后凭证的加密断点（Fernet、域绑定、24h 过期、终态清理） | 02（Worker） |

## 关键环境变量

| 变量 | 说明 |
|---|---|
| `DPR_MODULE_DIR` | 运行库目录（默认 `/opt/dpr/菲区充值`；本包指向 `05-共享运行库/`） |
| `DPR_FRONT` | 本地前置代理；纯协议链路固定为空（Stripe 直连） |
| `DPR_PREFETCH_PROXY` / `DPR_PREFETCH_POOL` | Worker 预取并注入的出口 URL / 池名 |
| `DPR_BILLING_REGION` | 出口区域（ph / eg / cl） |
| `DPR_ADSPOWER_ENV` | AdsPower 环境 ID（缺省为空，不调用 AdsPower） |
| `PROXY_1024_API_URL` / `PROXY_*_API_URL` 等 | 各代理池提取 API（配置文件/环境变量注入） |
| `DPR_SESSION_HANDOFF_DIR` | 会话断点目录（默认 `/var/lib/dpr-worker/session-handoff`） |

## 第三方依赖

`httpx`、`certifi`（`payment_runtime.py`）；`cryptography`（`session_handoff.py`）；
`curl_cffi` / `playwright`（`plus_checkout.py`、业务脚本按需）；见包根 `requirements.txt`。

## 注意事项

- 03-订阅升级自身可独立运行；本目录主要服务 Codex 额度与 Business 链。
- `01-订阅兑换/` 另有精简版 `dpr_lib.py` / `openai_net.py` / `sentinel_pow.py`
  （纯标准库、零依赖），与本目录的生产版相互独立，勿混用。
- 代理池供应商键仅为配置标识，真实主机/账号/密码不在包内。
