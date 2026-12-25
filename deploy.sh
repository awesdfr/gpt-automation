#!/usr/bin/env bash
# Outlook Register 一键部署脚本（Linux x86_64，Python 3.11+，root 运行）
# 用法： sudo bash deploy.sh
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE="/opt"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] 请用 root 运行（需要写入 /opt、/etc/systemd/system、/etc/nginx/conf.d）"
  exit 1
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "[!] 未找到 $PYTHON_BIN，请先安装 Python 3.11+"; exit 1
fi
"$PYTHON_BIN" - <<'PY'
import sys
assert sys.version_info >= (3, 11), "需要 Python 3.11+，当前 %s" % sys.version
print("[ok] python", sys.version.split()[0])
PY

echo "[1/10] 复制源码到 /opt ..."
for d in outlook-register support_refund register-engine-main paycore; do
  if [ -e "$BASE/$d" ]; then
    ts="$(date +%Y%m%d-%H%M%S)"
    mv "$BASE/$d" "$BASE/$d.bak-$ts"
    echo "    已有 $BASE/$d，已备份为 $BASE/$d.bak-$ts"
  fi
  cp -a "$REPO_DIR/$d" "$BASE/$d"
done
mkdir -p "$BASE/outlook-register/logs" "$BASE/outlook-register/webui/logs" "$BASE/outlook-register/webui/grt_runs" "$BASE/register-engine-main/runtime" "$BASE/paycore/data" "$BASE/paycore/logs" "$BASE/paycore/work"
chmod +x "$BASE/register-engine-main/sms_tool/sentinel/runtime/libsentinel_vm.so" 2>/dev/null || true

echo "[2/10] 准备退款引擎配置模板 ..."
if [ ! -f "$BASE/support_refund/.env" ]; then
  cp "$BASE/support_refund/.env.example" "$BASE/support_refund/.env"
  chmod 600 "$BASE/support_refund/.env"
  echo "    已生成 $BASE/support_refund/.env（请填写 AI Key 与住宅代理）"
fi

echo "[3/10] 安装 register-engine 依赖（/opt/grt-venv）..."
if [ ! -x "$BASE/grt-venv/bin/python" ]; then
  "$PYTHON_BIN" -m venv "$BASE/grt-venv"
fi
"$BASE/grt-venv/bin/pip" install -q --upgrade pip
"$BASE/grt-venv/bin/pip" install -q -r "$BASE/register-engine-main/requirements.txt"

echo "[4/10] 初始化 register-engine 默认配置（如缺失）..."
if [ ! -d /root/.config/RegisterEngine/config ]; then
  ( cd "$BASE/register-engine-main" && "$BASE/grt-venv/bin/python" -m sms_tool --init-config ) || \
    echo "    [warn] --init-config 未成功，首次运行时将尝试自动初始化"
fi

echo "[5/10] 安装 Outlook Register 依赖（/opt/outlook-register/.venv）..."
if [ ! -x "$BASE/outlook-register/.venv/bin/python" ]; then
  "$PYTHON_BIN" -m venv "$BASE/outlook-register/.venv"
fi
"$BASE/outlook-register/.venv/bin/pip" install -q --upgrade pip
"$BASE/outlook-register/.venv/bin/pip" install -q -r "$BASE/outlook-register/requirements.txt"

echo "[6/10] 安装 paycore（卡台对接/支付后端）依赖与配置 ..."
if [ ! -x "$BASE/paycore/venv/bin/python" ]; then
  "$PYTHON_BIN" -m venv "$BASE/paycore/venv"
fi
"$BASE/paycore/venv/bin/pip" install -q --upgrade pip
"$BASE/paycore/venv/bin/pip" install -q -r "$BASE/paycore/requirements.txt"
if [ ! -f "$BASE/paycore/app/config.py" ]; then
  echo "[!] paycore 源码复制异常，缺少 app/config.py"; exit 1
fi

echo "[7/10] 安装并启动 systemd 服务 paycore-console.service（127.0.0.1:8787）..."
cp "$REPO_DIR/deploy/paycore-console.service" /etc/systemd/system/paycore-console.service
systemctl daemon-reload
systemctl enable paycore-console.service >/dev/null 2>&1 || true
systemctl restart paycore-console.service
sleep 2
systemctl is-active --quiet paycore-console.service && echo "    paycore-console.service: active" || \
  echo "    [warn] paycore-console 未启动成功，可查看： journalctl -u paycore-console -n 50 --no-pager"

echo "[8/10] 安装并启动 systemd 服务 outlook-register.service ..."
cp "$REPO_DIR/deploy/outlook-register.service" /etc/systemd/system/outlook-register.service
systemctl daemon-reload
systemctl enable outlook-register.service >/dev/null 2>&1 || true
systemctl restart outlook-register.service
sleep 3
systemctl is-active --quiet outlook-register.service && echo "    outlook-register.service: active" || {
  echo "[!] 服务未启动，查看： journalctl -u outlook-register.service -n 50 --no-pager"; exit 1; }

echo "[9/10] 配置 nginx 8891 反代（如已安装 nginx）..."
if command -v nginx >/dev/null 2>&1 && [ -d /etc/nginx/conf.d ]; then
  cp "$REPO_DIR/deploy/outlook-register.nginx.conf" /etc/nginx/conf.d/outlook-register.conf
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || true
    echo "    nginx 已加载 8891 -> 127.0.0.1:8765"
  else
    echo "    [warn] nginx -t 失败，请手动检查 /etc/nginx/conf.d/outlook-register.conf"
  fi
else
  echo "    未检测到 nginx，直接访问 http://127.0.0.1:8765/ 即可"
fi

echo "[10/10] 完成自检 ..."
curl -s -m 5 http://127.0.0.1:8765/api/stats || true
echo
cat <<'EOF'
============================================================
部署完成。
面板地址：http://<服务器IP>:8891/   （本机 http://127.0.0.1:8765/）
首次使用前请做两件事：
  1) 编辑 /opt/support_refund/.env：填写 AI_API_KEY 与住宅代理
     （REFUND_PROXY_TEMPLATE=http://USER:PASSWORD@HOST:PORT，可含 %s 随机会话；
       或 REFUND_PROXY_URL=http://USER:PASSWORD@HOST:PORT）
  2) 打开面板「导入邮箱」，导入有效邮箱池：
       - Outlook 四件套：email----password----client_id----refresh_token
       - 或新 iCloud 取件链接：email----https://有效链接
     然后在「代理池」填入住宅代理（每行一条），即可在「单次注册 / 全自动批量」走
     register-engine v2026.12.24 协议注册。
说明：
  - PayCore 通道/支付资格检测走本机 paycore 后端（默认 http://127.0.0.1:8787/v1）。
    首次使用前请在 paycore 中生成/查看 API Key（设置项 api_v1_keys），
    然后在面板「PayCore 通道 → 通道配置」填入该 API Key（Base URL 保持 http://127.0.0.1:8787/v1）。
  - 具体卡台实现与凭据已全部移除：paycore/app/cardplatform.py 仅为通用卡台适配占位，
    使用 paycore 的支付/开卡功能前，请按文件顶部说明实现 CardPlatformClient 对接你自己的卡台。
    代理账号请在 paycore 控制台或环境变量中填写。
  - 自动退款依赖 AI Key + 住宅代理；未配置住宅代理时会提示，不会静默直连。
============================================================
EOF
