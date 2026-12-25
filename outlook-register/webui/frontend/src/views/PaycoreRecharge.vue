<script setup>
import { computed, onActivated, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { copyText, fmtTime } from '@/api/request'
import { listRegistered } from '@/api/register'
import RefundPanel from '@/views/Refund.vue'
import {
  getPaycoreConfig,
  savePaycoreConfig,
  testPaycore,
  getPaycoreCards,
  getPaycoreAccounts,
  getPaycoreProxies,
  getPaycorePrice,
  createPaycoreOrder,
  createPaycoreFromRegistered,
  createPaycoreOpenAICredit,
  listPaycoreOrders,
  syncPaycoreOrder,
  cancelPaycoreOrder,
  syncPaycoreActive,
} from '@/api/paycore'

const route = useRoute()
const tab = ref(route.query.tab === 'refund' ? 'refund' : 'order')
const loading = ref(false)
const saving = ref(false)
const testing = ref(false)
const submitting = ref(false)
const syncing = ref(false)

const config = ref({})
const apiKey = ref('')
const apiKeyPh = ref('粘贴 paycore API Key')
const balances = ref([])
const online = ref(false)

const catalog = ref({ subscribe: {}, business: {} })
const accounts = ref([])
const proxies = ref([])
const orders = ref([])
const accountStatus = ref('free')
const accountSource = ref('registered')   // registered | pool | manual
const registeredList = ref([])
const registeredEmail = ref('')
const proxyCountry = ref('')
const proxyCountryCodes = ref([])
const proxyLoading = ref(false)
const priceText = ref('')
const pricing = ref(false)
const lastTaskId = ref('')

const domain = ref('subscribe')
const plan = ref('plus')
const country = ref('ph')
const standard = ref(2)
const premium = ref(0)
const accountId = ref(null)
const proxyId = ref(null)
const proxyUrl = ref('')
const sessionJson = ref('')

const PLAN_LABELS = {
  plus: 'ChatGPT Plus', go: 'ChatGPT Go', pro5: 'PRO 100', pro20: 'PRO 200', promax: 'PRO 500',
}
const DOMAIN_LABELS = {
  subscribe: '订阅充值（Plus / Go / Pro）',
  business: '团队版 Business',
  codex_credit: 'Codex 额度',
  upgrade_pro20: '升级 PRO 200',
  openai_credit: 'OpenAI API 充值（充 credits + 建 key）',
}

const DOMAINS = [
  { value: 'subscribe', label: DOMAIN_LABELS.subscribe },
  { value: 'business', label: DOMAIN_LABELS.business },
  { value: 'openai_credit', label: DOMAIN_LABELS.openai_credit },
]
const PROXY_COUNTRY_NAMES = {
  ca: '加拿大',
  cl: '智利',
  eg: '埃及',
  gb: '英国',
  jp: '日本',
  ph: '菲律宾',
  us: '美国',
}

const planOptions = computed(() => (catalog.value.subscribe?.plans || Object.keys(PLAN_LABELS)).map((value) => ({
  value, label: PLAN_LABELS[value] || value,
})))
const countryOptions = computed(() => {
  const src = domain.value === 'business' ? catalog.value.business?.countries : catalog.value.subscribe?.countries
  const list = src && src.length ? src : []
  return list.map((c) => ({ value: c.code, label: `${c.name} ${c.currency}`.trim() }))
})
const proxyCountryOptions = computed(() => {
  const catalogLabels = new Map(
    countryOptions.value.map((option) => [normalizeCountry(option.value), option.label]),
  )
  const codes = new Set(proxyCountryCodes.value)
  for (const code of catalogLabels.keys()) codes.add(code)
  return [...codes].filter(Boolean).sort().map((value) => ({
    value,
    label: `${value.toUpperCase()} · ${catalogLabels.get(value) || PROXY_COUNTRY_NAMES[value] || value.toUpperCase()}`,
  }))
})
const isBusiness = computed(() => domain.value === 'business')
// OpenAI API 充值走独立表单：邮箱 + 金额，密码与 2FA 由后端从账号池取
const isOpenAICredit = computed(() => domain.value === 'openai_credit')
const creditAmount = ref(5)
const creditKeyName = ref('paycore-auto')
const creditResult = ref(null)

function normalizeCountry(value) {
  return String(value || '').trim().toLowerCase()
}

function isHealthyProxy(proxy) {
  const status = String(proxy?.status || '').trim().toLowerCase()
  return !status || status === 'healthy'
}

function proxyLabel(proxy) {
  const code = normalizeCountry(proxy.country).toUpperCase() || '--'
  const exitIp = proxy.exit_ip || '-'
  const label = proxy.label && proxy.label !== exitIp ? ` · ${proxy.label}` : ''
  return `#${proxy.id} ${code} · ${exitIp}${label}`
}

function statusTag(row) {
  const s = String(row.status || '')
  const map = {
    completed: { type: 'success', text: '成功' },
    failed: { type: 'danger', text: '失败' },
    cancelled: { type: 'info', text: '已取消' },
    manual_review: { type: 'warning', text: '待人工核对' },
    running: { type: 'primary', text: '执行中' },
    queued: { type: 'info', text: '排队中' },
  }
  return map[s] || { type: 'info', text: s || '-' }
}

async function loadConfig() {
  try {
    const r = await getPaycoreConfig()
    config.value = r.config || {}
    apiKeyPh.value = config.value.configured ? '已设置（留空不修改）' : '粘贴 paycore API Key'
    plan.value = config.value.default_plan || 'plus'
    country.value = config.value.default_country || 'ph'
  } catch (e) { ElMessage.error(e.message) }
}

async function loadCatalog() {
  try {
    const r = await getPaycoreCards()
    catalog.value = { subscribe: r.subscribe || {}, business: r.business || {} }
  } catch (e) { /* 目录失败不打扰 */ }
}

async function loadOrders() {
  try {
    const r = await listPaycoreOrders({ limit: 200 })
    orders.value = r.items || []
  } catch (e) { ElMessage.error(e.message) }
}

async function loadAccounts() {
  try {
    const r = await getPaycoreAccounts({ status: accountStatus.value, limit: 200 })
    accounts.value = r.accounts || []
  } catch (e) { ElMessage.error(e.message) }
}

let proxyLoadVersion = 0
async function loadProxies() {
  const version = ++proxyLoadVersion
  const requestedCountry = normalizeCountry(proxyCountry.value)
  proxyLoading.value = true
  try {
    const r = await getPaycoreProxies(requestedCountry)
    if (version !== proxyLoadVersion) return
    const next = (r.proxies || []).filter((proxy) => {
      if (!isHealthyProxy(proxy)) return false
      return !requestedCountry || normalizeCountry(proxy.country) === requestedCountry
    })
    proxies.value = next
    if (proxyId.value != null && !next.some((proxy) => Number(proxy.id) === Number(proxyId.value))) {
      proxyId.value = null
    }
  } catch (e) {
    if (version === proxyLoadVersion) {
      proxies.value = []
      proxyId.value = null
      ElMessage.error(e.message)
    }
  } finally {
    if (version === proxyLoadVersion) proxyLoading.value = false
  }
}

async function loadProxyCountries() {
  try {
    const r = await getPaycoreProxies()
    proxyCountryCodes.value = [...new Set(
      (r.proxies || [])
        .filter(isHealthyProxy)
        .map((proxy) => normalizeCountry(proxy.country))
        .filter(Boolean),
    )]
  } catch (e) {
    // The active country list still works when the optional all-country refresh fails.
  }
}

async function onProxyCountryChange() {
  proxies.value = []
  proxyId.value = null
  await loadProxies()
}

async function onProxyDropdownVisible(visible) {
  if (visible) await Promise.all([loadProxyCountries(), loadProxies()])
}

async function onProxyCountryDropdownVisible(visible) {
  if (visible) await loadProxyCountries()
}

async function refreshAccountsAndProxies() {
  await Promise.all([loadAccounts(), loadProxyCountries(), loadProxies()])
}

async function runTest() {
  testing.value = true
  try {
    const r = await testPaycore()
    online.value = true
    balances.value = r.balances || []
    ElMessage.success(`连通正常：${r.ping?.service || 'paycore'} v${r.ping?.version || '?'}`)
  } catch (e) {
    online.value = false
    ElMessage.error(e.message)
  } finally { testing.value = false }
}

async function saveConfig() {
  saving.value = true
  try {
    await savePaycoreConfig({
      api_key: apiKey.value.trim(),
      base_url: config.value.base_url || '',
      default_plan: plan.value,
      default_country: country.value,
    })
    ElMessage.success('已保存')
    await loadConfig()
  } catch (e) { ElMessage.error(e.message) }
  finally { saving.value = false }
}

async function quotePrice() {
  pricing.value = true
  priceText.value = ''
  try {
    const params = { domain: domain.value }
    if (domain.value === 'subscribe') {
      params.plan = plan.value
      params.country = country.value
    } else if (domain.value === 'business') {
      params.country = country.value
      params.standard = Number(standard.value || 2)
      params.premium = Number(premium.value || 0)
    } else {
      params.country = country.value
    }
    const r = await getPaycorePrice(params)
    priceText.value = r.display || ''
    if (r.price?.pending) ElMessage.warning('该地区走价格优先，真实金额以建单返回为准')
  } catch (e) { ElMessage.error(e.message) }
  finally { pricing.value = false }
}

async function loadRegistered() {
  try {
    const r = await listRegistered({ limit: 300 })
    registeredList.value = r.items || []
  } catch (e) { ElMessage.error(e.message) }
}

async function submit() {
  // OpenAI API 充值走独立分支：只要邮箱 + 金额，凭证后端从账号池取
  if (isOpenAICredit.value) {
    if (!registeredEmail.value) { ElMessage.warning('先选一个我方已注册的号'); return }
    if (!(Number(creditAmount.value) > 0)) { ElMessage.warning('充值金额要大于 0'); return }
    submitting.value = true
    creditResult.value = null
    try {
      const r = await createPaycoreOpenAICredit({
        email: registeredEmail.value,
        amount_usd: Number(creditAmount.value),
        proxy_url: proxyUrl.value.trim(),
        key_name: creditKeyName.value.trim() || 'paycore-auto',
      })
      creditResult.value = r
      if (r.ok) {
        ElMessage.success(`充值完成，API Key 已生成`)
      } else {
        ElMessage.error(r.raw?.error || '充值失败，详情见结果区')
      }
      await loadOrders()
    } catch (e) { ElMessage.error(e.message) }
    finally { submitting.value = false }
    return
  }

  if (accountSource.value === 'registered' && !registeredEmail.value) {
    ElMessage.warning('先选一个我方已注册的号')
    return
  }
  if (accountSource.value === 'pool' && !accountId.value) {
    ElMessage.warning('先选对方账号池里的账号')
    return
  }
  if (accountSource.value === 'manual' && !sessionJson.value.trim()) {
    ElMessage.warning('先粘贴 Session JSON')
    return
  }
  submitting.value = true
  try {
    let r
    if (accountSource.value === 'registered') {
      r = await createPaycoreFromRegistered({
        email: registeredEmail.value,
        plan: plan.value,
        country: country.value,
        proxy_id: Number(proxyId.value || 0),
        proxy_url: proxyUrl.value.trim(),
        auto_start: true,
      })
    } else {
      r = await createPaycoreOrder({
        domain: domain.value,
        plan: plan.value,
        country: country.value,
        account_id: Number(accountId.value || 0),
        proxy_id: Number(proxyId.value || 0),
        proxy_url: proxyUrl.value.trim(),
        standard: Number(standard.value || 0),
        premium: Number(premium.value || 0),
        session_json: accountSource.value === 'manual' ? sessionJson.value.trim() : '',
        auto_start: true,
      })
    }
    lastTaskId.value = r.order?.task_id || r.raw?.task_id || ''
    ElMessage.success(`已下单：${lastTaskId.value}`)
    await loadOrders()
  } catch (e) { ElMessage.error(e.message) }
  finally { submitting.value = false }
}

async function syncOne(row) {
  try {
    const r = await syncPaycoreOrder(row.id)
    ElMessage.success(`已同步：${r.order?.status || '-'}`)
    await loadOrders()
  } catch (e) { ElMessage.error(e.message) }
}

async function cancelOne(row) {
  try {
    await ElMessageBox.confirm(`取消 ${row.task_id}？`, '确认', { type: 'warning' })
  } catch (e) { return }
  try {
    await cancelPaycoreOrder(row.id)
    ElMessage.success('已取消')
    await loadOrders()
  } catch (e) { ElMessage.error(e.message) }
}

async function syncAll() {
  syncing.value = true
  try {
    const r = await syncPaycoreActive()
    ElMessage.success(`同步 ${r.synced} 个订单`)
    await loadOrders()
  } catch (e) { ElMessage.error(e.message) }
  finally { syncing.value = false }
}

let timer = null
let countryProxySyncReady = false
watch(country, async (next) => {
  if (!countryProxySyncReady) return
  proxyCountry.value = normalizeCountry(next)
  proxies.value = []
  proxyId.value = null
  await loadProxies()
})

onActivated(async () => {
  countryProxySyncReady = false
  loading.value = true
  try {
    await Promise.all([loadConfig(), loadCatalog()])
    proxyCountry.value = normalizeCountry(country.value)
    proxyId.value = null
    await Promise.all([
      loadOrders(),
      loadAccounts(),
      loadProxyCountries(),
      loadProxies(),
      loadRegistered(),
    ])
  } finally { loading.value = false }
  countryProxySyncReady = true
  if (timer) clearInterval(timer)
  timer = setInterval(async () => {
    if (tab.value !== 'orders') return
    const active = orders.value.some((o) => Number(o.polling_required) === 1)
    if (!active) return
    try { await syncPaycoreActive(); await loadOrders() } catch (e) { /* 静默 */ }
  }, 15000)
})
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="page" v-loading="loading">
    <el-alert
      type="success" :closable="false" show-icon style="margin-bottom: 12px"
      title="三种账号来源：我方注册的号 / 对方账号池 / 手填 Session"
      description="选「我方注册的号」会从库里取出 access_token 解出 user.id、account.id、expires，组装成 session_json 直接下单，不经过对方账号池。对方建单前有只读体检：已有生效订阅返回 409，token 失效返回 400，都不扣款。"
    />

    <div class="stat-row">
      <div class="stat-card">
        <div class="stat-label">通道状态</div>
        <div class="stat-value" :class="online ? 'ok' : 'warn'">{{ online ? '在线' : '未检测' }}</div>
      </div>
      <div class="stat-card" v-for="b in balances" :key="b.currency">
        <div class="stat-label">卡台余额 · {{ b.name || b.currency }}</div>
        <div class="stat-value">{{ b.balance }} {{ b.currency }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">可下单账号 / 出口</div>
        <div class="stat-value">{{ accounts.length }} / {{ proxies.length }}</div>
      </div>
    </div>

    <el-card shadow="never" class="main-card">
      <el-tabs v-model="tab">
        <el-tab-pane label="提交订单" name="order">
          <el-form label-position="top">
            <el-row :gutter="16">
              <el-col :span="6">
                <el-form-item label="业务域">
                  <el-select v-model="domain" style="width: 100%">
                    <el-option v-for="o in DOMAINS" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="6" v-if="isOpenAICredit">
                <el-form-item label="充值金额（USD）">
                  <el-input v-model="creditAmount" type="number" min="1" step="1">
                    <template #append>USD</template>
                  </el-input>
                </el-form-item>
              </el-col>
              <el-col :span="6" v-else-if="!isBusiness">
                <el-form-item label="套餐">
                  <el-select v-model="plan" style="width: 100%">
                    <el-option v-for="o in planOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="6" v-else>
                <el-form-item label="标准席位">
                  <el-input v-model="standard" type="number" min="2" max="200" />
                </el-form-item>
              </el-col>
              <el-col :span="6" v-if="isBusiness">
                <el-form-item label="高级席位">
                  <el-input v-model="premium" type="number" min="0" max="200" />
                </el-form-item>
              </el-col>
              <el-col :span="6" v-if="isOpenAICredit">
                <el-form-item label="新建 Key 名称">
                  <el-input v-model="creditKeyName" placeholder="paycore-auto" />
                </el-form-item>
              </el-col>
              <el-col :span="6" v-else>
                <el-form-item label="国家">
                  <el-select v-model="country" style="width: 100%">
                    <el-option v-for="o in countryOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
            </el-row>

            <div class="quote-line" v-if="!isOpenAICredit">
              <el-button size="small" :loading="pricing" @click="quotePrice">取价格</el-button>
              <el-tag v-if="priceText" size="small" type="success">{{ priceText }}</el-tag>
              <span class="hint" v-if="!priceText">价格以对方 /v1/price 实时返回为准</span>
            </div>
            <div class="quote-line" v-else>
              <span class="hint">
                一条龙：登录 → 开卡 → 绑卡 → 充 credits → 解绑 → 销卡 → 建 API Key，单次约 40–120 秒。
                密码与 2FA 从账号池自动读取。
              </span>
            </div>

            <el-form-item label="账号来源" v-if="!isOpenAICredit">
              <el-radio-group v-model="accountSource">
                <el-radio-button value="registered">我方注册的号</el-radio-button>
                <el-radio-button value="pool">对方账号池</el-radio-button>
                <el-radio-button value="manual">手填 Session</el-radio-button>
              </el-radio-group>
            </el-form-item>

            <el-row :gutter="16">
              <el-col :span="12" v-if="accountSource === 'registered'">
                <el-form-item label="选我方「注册结果」里的号（自动组装 session_json）">
                  <el-select v-model="registeredEmail" filterable placeholder="搜索邮箱" style="width: 100%">
                    <el-option
                      v-for="r in registeredList" :key="r.email"
                      :label="`${r.email}${r.totp_secret ? ' · 2FA' : ''}`" :value="r.email"
                    />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="12" v-else-if="accountSource === 'pool'">
                <el-form-item label="对方账号池（account_id）">
                  <div class="inline">
                    <el-select v-model="accountStatus" style="width: 120px" @change="loadAccounts">
                      <el-option label="free" value="free" />
                      <el-option label="plus" value="plus" />
                      <el-option label="pro" value="pro" />
                      <el-option label="全部" value="" />
                    </el-select>
                    <el-select v-model="accountId" filterable clearable placeholder="选账号" style="flex: 1">
                      <el-option
                        v-for="a in accounts" :key="a.id"
                        :label="`#${a.id} ${a.email} · ${a.plan_type || '-'}`" :value="a.id"
                      />
                    </el-select>
                  </div>
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="出口池（proxy_id，留空自动选）">
                  <div class="inline">
                    <el-select
                      v-model="proxyCountry" style="width: 170px" clearable placeholder="全部国家"
                      :loading="proxyLoading" @change="onProxyCountryChange"
                      @visible-change="onProxyCountryDropdownVisible"
                    >
                      <el-option v-for="o in proxyCountryOptions" :key="o.value" :label="o.label" :value="o.value" />
                    </el-select>
                    <el-select
                      v-model="proxyId" filterable clearable placeholder="选出口" style="flex: 1"
                      :loading="proxyLoading" no-data-text="当前国家暂无健康出口"
                      @visible-change="onProxyDropdownVisible"
                    >
                      <el-option
                        v-for="p in proxies" :key="p.id"
                        :label="proxyLabel(p)" :value="p.id"
                      />
                    </el-select>
                  </div>
                </el-form-item>
              </el-col>
            </el-row>

            <el-form-item label="自定义出口（填了就走它，优先级高于上面的出口池，也高于账号注册期绑定）">
              <el-input
                v-model="proxyUrl" clearable
                placeholder="socks5h://user:pass@host:port 或 http://user:pass@host:port；留空则按出口池自动选"
              />
            </el-form-item>

            <el-form-item v-if="accountSource === 'manual'" label="粘贴 Session JSON（对象或字符串都行）">
              <el-input v-model="sessionJson" type="textarea" :rows="4" placeholder='{"accessToken":"...","sessionToken":"...","user":{"id":"user-xxx","email":"..."},"account":{"id":"uuid"},"expires":"2027-01-21T04:39:13.188Z"}' />
            </el-form-item>

            <div class="order-actions">
              <el-button type="primary" :loading="submitting" @click="submit">
                {{ isOpenAICredit ? '开始充值' : '提交订单' }}
              </el-button>
              <el-button text @click="refreshAccountsAndProxies">刷新账号/出口</el-button>
              <span class="hint" v-if="lastTaskId">最近单号：{{ lastTaskId }}</span>
            </div>

            <div v-if="creditResult" class="credit-result">
              <el-alert
                :type="creditResult.ok ? 'success' : 'error'"
                :title="creditResult.ok ? '充值成功，API Key 已生成' : '充值失败'"
                :closable="false" show-icon
              />
              <div v-if="creditResult.api_key" class="credit-key">
                <span class="credit-key-label">API Key</span>
                <code>{{ creditResult.api_key }}</code>
                <el-button size="small" @click="copyText(creditResult.api_key)">复制</el-button>
              </div>
              <el-descriptions v-if="creditResult.raw" :column="2" size="small" border>
                <el-descriptions-item label="邮箱">{{ creditResult.raw.email }}</el-descriptions-item>
                <el-descriptions-item label="金额">{{ creditResult.raw.amount_usd }} USD</el-descriptions-item>
                <el-descriptions-item label="发票号">{{ creditResult.raw.invoice || '-' }}</el-descriptions-item>
                <el-descriptions-item label="卡号">
                  {{ creditResult.raw.card?.pan ? creditResult.raw.card.pan.slice(0, 6) + '******' + creditResult.raw.card.pan.slice(-4) : '-' }}
                </el-descriptions-item>
                <el-descriptions-item label="卡台单">{{ creditResult.raw.card?.order_no || '-' }}</el-descriptions-item>
                <el-descriptions-item label="MCC 组">{{ creditResult.raw.card?.mcc || '-' }}</el-descriptions-item>
                <el-descriptions-item label="错误" :span="2">
                  {{ creditResult.raw.error || '-' }}
                </el-descriptions-item>
              </el-descriptions>
              <el-timeline v-if="creditResult.raw?.steps?.length" class="credit-steps">
                <el-timeline-item
                  v-for="(s, i) in creditResult.raw.steps" :key="i"
                  :timestamp="s.step" placement="top"
                >{{ s.info || '-' }}</el-timeline-item>
              </el-timeline>
            </div>
          </el-form>
        </el-tab-pane>

        <el-tab-pane label="订单" name="orders">
          <div class="toolbar">
            <el-button :loading="syncing" @click="syncAll">同步未完成</el-button>
            <el-button text @click="loadOrders">刷新</el-button>
          </div>
          <el-table :data="orders" size="small" height="520">
            <el-table-column label="时间" width="160">
              <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
            </el-table-column>
            <el-table-column prop="task_id" label="单号" min-width="230" show-overflow-tooltip />
            <el-table-column label="业务" width="140">
              <template #default="{ row }">{{ DOMAIN_LABELS[row.product === 'business' ? 'business' : 'subscribe'] || row.product }}</template>
            </el-table-column>
            <el-table-column label="套餐/国家" width="130">
              <template #default="{ row }">{{ PLAN_LABELS[row.plan] || row.plan }} · {{ row.country }}</template>
            </el-table-column>
            <el-table-column label="状态" width="110">
              <template #default="{ row }">
                <el-tag size="small" :type="statusTag(row).type">{{ statusTag(row).text }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="说明" min-width="240" show-overflow-tooltip>
              <template #default="{ row }">
                <span :class="{ bad: row.error_code }">
                  {{ row.error_code ? `${row.error_code} · ${row.error_message || ''}` : (row.message || '-') }}
                </span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="200" fixed="right">
              <template #default="{ row }">
                <el-button size="small" text type="primary" @click="syncOne(row)">同步</el-button>
                <el-button size="small" text type="danger" @click="cancelOne(row)">取消</el-button>
                <el-button size="small" text @click="copyText(row.task_id || '')">复制单号</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane label="自动退款" name="refund" lazy>
          <RefundPanel />
        </el-tab-pane>

        <el-tab-pane label="通道配置" name="config">
          <el-form label-position="top" style="max-width: 760px">
            <el-form-item label="paycore API Key">
              <el-input v-model="apiKey" type="password" show-password :placeholder="apiKeyPh" />
            </el-form-item>
            <el-form-item label="Base URL">
              <el-input v-model="config.base_url" placeholder="http://127.0.0.1:8787/v1" />
            </el-form-item>
            <el-row :gutter="16">
              <el-col :span="12">
                <el-form-item label="默认套餐">
                  <el-select v-model="plan" style="width: 100%">
                    <el-option v-for="o in planOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="默认国家">
                  <el-select v-model="country" style="width: 100%">
                    <el-option v-for="o in countryOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
            </el-row>
            <div class="toolbar">
              <el-button :loading="testing" @click="runTest">测试连通 + 查余额</el-button>
              <el-button type="primary" :loading="saving" @click="saveConfig">保存配置</el-button>
            </div>
          </el-form>
        </el-tab-pane>
      </el-tabs>
    </el-card>
  </div>
</template>

<style scoped>
.stat-row { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 14px; }
.stat-card { background: var(--el-bg-color-overlay, #fff); border: 1px solid var(--el-border-color-lighter, #ebeef5); border-radius: 10px; padding: 12px 14px; }
.stat-label { font-size: 12px; opacity: 0.65; }
.stat-value { font-size: 20px; font-weight: 700; margin-top: 4px; }
.stat-value.ok { color: #67c23a; }
.stat-value.warn { color: #e6a23c; }
.main-card { min-height: 560px; }
.toolbar { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; }
.order-actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.quote-line { display: flex; align-items: center; gap: 10px; margin: -4px 0 12px; flex-wrap: wrap; }
.inline { display: flex; gap: 8px; width: 100%; }
.bad { color: #f56c6c; }
@media (max-width: 900px) { .stat-row { grid-template-columns: repeat(2, minmax(0, 1fr)); } }

.credit-result {
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px dashed var(--el-border-color);
}
.credit-key {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 12px 0;
  padding: 10px 12px;
  background: var(--el-fill-color-light);
  border-radius: 6px;
}
.credit-key-label {
  font-weight: 600;
  font-size: 13px;
  white-space: nowrap;
}
.credit-key code {
  flex: 1;
  word-break: break-all;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
}
.credit-steps {
  margin-top: 16px;
  max-height: 300px;
  overflow-y: auto;
}
</style>
