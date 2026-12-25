#!/usr/bin/env bash
# Business 候选镜像冒烟（独立端口 + 生产库副本；不影响生产容器）
set -euo pipefail
BASE=/root/exchange-site-candidates/business-20261002
IMAGE=exchange-site-app:business-20261002
cd "$BASE"
rm -rf smoke-data
mkdir -p smoke-data
cp /var/lib/docker/volumes/exchange-site_exchange_data/_data/exchange.db smoke-data/
chown -R 10001:10001 smoke-data
docker rm -f business-smoke >/dev/null 2>&1 || true
docker run -d --name business-smoke --env-file /opt/exchange-site/.env \
  -e EXCHANGE_DB_ROLE=app -e DATABASE_PATH=/data/exchange.db \
  -p 127.0.0.1:18080:8000 -v "$BASE/smoke-data:/data" "$IMAGE" >/dev/null
sleep 6
echo "--- health: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/health)"
echo "--- review 2 standard:"
curl -s -X POST http://127.0.0.1:18080/api/v1/recharge/review \
  -H 'Content-Type: application/json' \
  -d '{"plan_type":"business","business_standard_seats":2,"business_premium_seats":0}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d.get("payment_quote"),ensure_ascii=False))'
echo "--- review 1 standard + 1 premium:"
curl -s -X POST http://127.0.0.1:18080/api/v1/recharge/review \
  -H 'Content-Type: application/json' \
  -d '{"plan_type":"business","business_standard_seats":1,"business_premium_seats":1}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d.get("payment_quote"),ensure_ascii=False))'
echo "--- review invalid seats: HTTP $(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18080/api/v1/recharge/review -H 'Content-Type: application/json' -d '{"plan_type":"business","business_standard_seats":0,"business_premium_seats":0}')"
echo "--- review normal plan (plus) quote:"
curl -s -X POST http://127.0.0.1:18080/api/v1/recharge/review \
  -H 'Content-Type: application/json' -d '{"plan_type":"plus"}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d.get("payment_quote"),ensure_ascii=False))'
echo "--- files / migration:"
docker exec business-smoke sh -c 'grep -c businessSeats /srv/app/web/assets/app.js; grep -c business_country /srv/app/app/routes/admin_params.py; grep -c business_standard_seats /srv/app/app/card_pool_core/admission.py'
docker exec business-smoke python3 -c "import sqlite3; c=sqlite3.connect('/data/exchange.db'); print('seat columns:', [r[1] for r in c.execute('pragma table_info(tasks)') if 'business' in r[1]])"
echo "--- app.js asset hash inside image:"
docker exec business-smoke sha256sum /srv/app/web/assets/app.js /srv/app/web/assets/admin.js /srv/app/web/assets/workspace.css | cut -c1-16,66-200
echo "--- index refs:"
docker exec business-smoke sh -c 'grep -oE "/assets/(app|admin|workspace)\.(js|css)\?v=[0-9a-f]+" /srv/app/web/index.html /srv/app/web/admin.html'
docker rm -f business-smoke >/dev/null
echo "SMOKE DONE"
