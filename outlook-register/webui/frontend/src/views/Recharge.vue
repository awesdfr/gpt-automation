<script setup>
import { computed, onActivated, onBeforeUnmount, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { copyText, fmtTime } from '@/api/request'
import { listRegistered } from '@/api/register'
import {
  getPartnerConfig,
  savePartnerConfig,
  testPartner,
  getPartnerStats,
  getPartnerQuote,
  getPartnerCountries,
  listRechargeCards,
  importRechargeCards,
  deleteRechargeCards,
  createRechargeOrder,
  createRechargeBatch,
  listRechargeOrders,
  syncRechargeOrder,
  syncActiveRechargeOrders,
  getRechargeVerification,
  checkRechargeSession,
} from '@/api/partner'

// ─────────── 状态 ───────────
const tab = ref('order')
const loading = ref(false)
const saving = ref(false)
const testing = ref(false)

const config = ref({})
const stats = ref({ orders: {}, cards: {} })
const apiKey = ref('')
const apiKeyPh = ref('粘贴 Partner API Key')

const orders = ref([])
const cards = ref([])
const registered = ref([])
const selectedEmails = ref([])
const emailQuery = ref('')
const emailLoading = ref(false)

const plan = ref('plus')
const country = ref('us')
const product = ref('subscription')     // subscription | business
const standardSeats = ref(2)
const premiumSeats = ref(0)
const lastQuote = ref(null)
const quoting = ref(false)
const cardMode = ref('pool')       // pool | manual
const manual = ref({ card_number: '', exp_month: '', exp_year: '', cvv: '', bill_name: '' })
const submitting = ref(false)
const syncing = ref(false)
const cardText = ref('')

const PLAN_LABELS = {
  go: 'ChatGPT Go', plus: 'ChatGPT Plus', pro5: 'PRO 100', pro20: 'PRO 200', promax: 'PRO 500',
}
const COUNTRY_LABELS = {
  ph: '菲律宾 PHP', eg: '埃及 EGP', cl: '智利 CLP', us: '美国 USD',
  jp: '日本 JPY', gb: '英国 GBP', ca: '加拿大 CAD', id: '印度尼西亚 IDR',
  au: '澳大利亚 AUD', de: '德国 EUR', fr: '法国 EUR', sg: '新加坡 SGD',
}
// 远端实时国家目录（/api/partner/countries）。能不能下单一律以它为准，
// 本地表只负责显示中文名与币种。
const countryRows = ref([])
const unsupportedWanted = ref([])

function countryName(code) {
  const row = countryRows.value.find((r) => r.code === code)
  if (row && row.name) return row.currency ? `${row.name} ${row.currency}` : row.name
  return COUNTRY_LABELS[code] || String(code || '').toUpperCase()
}
// 文档 §5.3：Business 只在 ph / eg / cl 开放，美国固定 COUNTRY_NOT_OFFERED
const BUSINESS_COUNTRIES = ['ph', 'eg', 'cl']
// 本地参考单价（最小币种单位）—— 真实金额以下面的「取报价」为准
const BUSINESS_SEAT_MINOR = { ph: 145000, eg: 115000, cl: 21600 }
const BUSINESS_CURRENCY = { ph: 'PHP', eg: 'EGP', cl: 'CLP' }

const planOptions = computed(() => Object.entries(PLAN_LABELS).map(([value, label]) => ({ value, label })))
const countryOptions = computed(() => {
  if (product.value === 'business') {
    return BUSINESS_COUNTRIES.map((value) => ({ value, label: countryName(value) }))
  }
  const live = countryRows.value.filter((r) => r.accepting)
  if (live.length) {
    return live.map((r) => ({ value: r.code, label: countryName(r.code) }))
  }
  return Object.keys(COUNTRY_LABELS).map((value) => ({ value, label: countryName(value) }))
})
const isBusiness = computed(() => product.value === 'business')
const businessEstimate = computed(() => {
  if (!isBusiness.value) return ''
  const unit = BUSINESS_SEAT_MINOR[country.value]
  if (!unit) return ''
  const amount = Number(standardSeats.value || 0) * unit + Number(premiumSeats.value || 0) * unit * 5
  const currency = BUSINESS_CURRENCY[country.value] || ''
  const decimals = currency === 'CLP' ? 0 : 2
  return `${(amount / 10 ** decimals).toLocaleString('zh-CN', { minimumFractionDigits: decimals, maximumFractionDigits: decimals })} ${currency}`
})

function onProductChange() {
  lastQuote.value = null
  if (product.value === 'business') {
    if (!BUSINESS_COUNTRIES.includes(country.value)) country.value = 'ph'
    if (Number(standardSeats.value || 0) + Number(premiumSeats.value || 0) < 2) standardSeats.value = 2
  } else if (country.value === 'ph' || country.value === 'eg' || country.value === 'cl') {
    // 订阅默认回到美国（USD 计价最直观）
    country.value = 'us'
  }
}

const orderStats = computed(() => stats.value.orders || {})
const cardStats = computed(() => stats.value.cards || {})

function resultTag(row) {
  const result = String(row.recharge_result || '')
  const status = String(row.status || '')
  if (result === 'success') return { type: 'success', text: '开通成功' }
  if (result === 'uncertain') return { type: 'warning', text: '待核对' }
  if (result === 'failed') return { type: 'danger', text: '失败' }
  if (status === 'completed') return { type: 'success', text: '完成' }
  if (status === 'failed' || status === 'cancelled') return { type: 'danger', text: status === 'cancelled' ? '已取消' : '失败' }
  if (status === 'unknown') return { type: 'warning', text: '结果未确认' }
  if (row.requires_user_action) return { type: 'warning', text: '待人工验证' }
  if (!status) return { type: 'info', text: '-' }
  return { type: 'primary', text: status }
}

function amountText(row) {
  if (row.payment_amount) return `${(row.payment_amount / 100).toFixed(2)} ${row.payment_currency || ''}`.trim()
  if (row.authorized_amount_minor) {
    return `${(row.authorized_amount_minor / 100).toFixed(2)} ${row.authorized_currency || ''}`.trim()
  }
  return '-'
}

// ─────────── 加载 ───────────
async function loadCountries() {
  try {
    const r = await getPartnerCountries()
    countryRows.value = r.countries || []
    unsupportedWanted.value = r.requested_but_unsupported || []
    if (!isBusiness.value && countryRows.value.length) {
      const ok = countryRows.value.some((c) => c.code === country.value && c.accepting)
      if (!ok) {
        const first = countryRows.value.find((c) => c.accepting)
        if (first) country.value = first.code
      }
    }
  } catch (e) { /* 目录拉不到就退回内置四国 */ }
}

async function loadConfig() {
  try {
    const r = await getPartnerConfig()
    config.value = r.config || {}
    apiKey.value = ''
    apiKeyPh.value = config.value.configured ? '已设置（留空不修改）' : '粘贴 Partner API Key'
    plan.value = config.value.default_plan || 'plus'
    country.value = config.value.default_country || 'us'
    product.value = config.value.default_product || 'subscription'
    standardSeats.value = Number(config.value.default_standard_seats || 2) || 2
    premiumSeats.value = Number(config.value.default_premium_seats || 0) || 0
  } catch (e) { ElMessage.error(e.message) }
}

async function loadStats() {
  try {
    const r = await getPartnerStats()
    stats.value = { orders: r.orders || {}, cards: r.cards || {} }
  } catch (e) { /* 统计失败不打扰 */ }
}

async function loadOrders() {
  try {
    const r = await listRechargeOrders({ limit: 200 })
    orders.value = r.items || []
  } catch (e) { ElMessage.error(e.message) }
}

async function loadCards() {
  try {
    const r = await listRechargeCards({ limit: 300 })
    cards.value = r.items || []
  } catch (e) { ElMessage.error(e.message) }
}

async function loadRegistered(query = '') {
  emailLoading.value = true
  try {
    const r = await listRegistered({ limit: 200, query })
    registered.value = r.items || []
  } catch (e) { ElMessage.error(e.message) }
  finally { emailLoading.value = false }
}

async function refreshAll() {
  loading.value = true
  try {
    await Promise.all([loadConfig(), loadStats(), loadOrders(), loadCards(), loadRegistered(), loadCountries()])
  } finally { loading.value = false }
}

// ─────────── 配置 ───────────
async function saveConfig() {
  saving.value = true
  try {
    await savePartnerConfig({
      api_key: apiKey.value.trim(),
      base_url: config.value.base_url || '',
      default_product: product.value,
      default_plan: plan.value,
      default_country: country.value,
      default_standard_seats: String(standardSeats.value || 0),
      default_premium_seats: String(premiumSeats.value || 0),
      auto_cancel_renew: !!config.value.auto_cancel_renew,
      auto_recharge: !!config.value.auto_recharge,
      max_price_usd: config.value.max_price_usd || '',
    })
    ElMessage.success('已保存')
    await loadConfig()
  } catch (e) { ElMessage.error(e.message) }
  finally { saving.value = false }
}

async function runTest() {
  testing.value = true
  try {
    const r = await testPartner()
    const sub = r.subscription || {}
    ElMessage.success(
      `连通正常：${r.me?.name || 'key'} · 每分钟 ${r.me?.rate_limit_per_minute ?? '-'} 次 · ` +
      `未完成 ${r.me?.in_flight ?? 0}/${r.me?.max_in_flight ?? '-'}`
    )
    if (sub.accepting === false) ElMessage.warning('订阅业务当前未开放接单')
  } catch (e) { ElMessage.error(e.message) }
  finally { testing.value = false }
}

// ─────────── 卡池 ───────────
async function doImportCards() {
  const text = cardText.value.trim()
  if (!text) { ElMessage.warning('先粘贴卡'); return }
  try {
    const r = await importRechargeCards({ text })
    ElMessage.success(`导入 ${r.added} 张（解析 ${r.parsed} 行）`)
    cardText.value = ''
    await Promise.all([loadCards(), loadStats()])
  } catch (e) { ElMessage.error(e.message) }
}

async function removeCard(row) {
  try {
    await ElMessageBox.confirm(`删除卡 ${row.label || row.card_number}？`, '确认', { type: 'warning' })
  } catch (e) { return }
  try {
    await deleteRechargeCards({ ids: [row.id] })
    ElMessage.success('已删除')
    await Promise.all([loadCards(), loadStats()])
  } catch (e) { ElMessage.error(e.message) }
}

async function clearCardsByStatus(status) {
  const label = status === 'all' ? '全部卡' : `${status} 的卡`
  try {
    await ElMessageBox.confirm(`删除${label}？不可恢复。`, '确认', { type: 'warning' })
  } catch (e) { return }
  try {
    const r = await deleteRechargeCards({ status })
    ElMessage.success(`删除 ${r.deleted} 张`)
    await Promise.all([loadCards(), loadStats()])
  } catch (e) { ElMessage.error(e.message) }
}

// ─────────── 下单 ───────────
function manualCardPayload() {
  if (cardMode.value !== 'manual') return {}
  return {
    card_number: manual.value.card_number.trim(),
    exp_month: Number(manual.value.exp_month) || 0,
    exp_year: Number(manual.value.exp_year) || 0,
    cvv: manual.value.cvv.trim(),
    bill_name: manual.value.bill_name.trim(),
  }
}

function orderSpec() {
  const spec = { product: product.value, plan: plan.value, country: country.value }
  if (isBusiness.value) {
    spec.standard_seats = Number(standardSeats.value || 0)
    spec.premium_seats = Number(premiumSeats.value || 0)
  }
  return spec
}

function specLabel(row) {
  if (row.product === 'business') {
    return `团队版 · ${row.country}`
  }
  return `${PLAN_LABELS[row.plan] || row.plan} · ${row.country}`
}

async function doQuote() {
  quoting.value = true
  try {
    const r = await getPartnerQuote(orderSpec())
    lastQuote.value = r.quote || null
    const q = r.quote || {}
    if (q.display_amount) ElMessage.success(`报价：${q.display_amount}`)
    else ElMessage.success('报价已返回')
  } catch (e) { ElMessage.error(e.message) }
  finally { quoting.value = false }
}

async function submitOne(email) {
  submitting.value = true
  try {
    const r = await createRechargeOrder({ email, ...orderSpec(), ...manualCardPayload() })
    const row = r.order || {}
    if (row.recharge_result === 'failed') ElMessage.warning(`已提交但未成功：${row.error_code || ''} ${row.error_message || ''}`)
    else ElMessage.success(`已提交：${row.task_id || row.request_id || '-'}`)
    await Promise.all([loadOrders(), loadStats(), loadCards()])
  } catch (e) { ElMessage.error(e.message) }
  finally { submitting.value = false }
}

async function submitBatch() {
  if (!selectedEmails.value.length) { ElMessage.warning('先选账号'); return }
  submitting.value = true
  try {
    const r = await createRechargeBatch({
      emails: selectedEmails.value,
      ...orderSpec(),
      ...manualCardPayload(),
    })
    ElMessage.success(`提交 ${r.submitted} 个，失败 ${r.failed} 个`)
    const failed = (r.items || []).filter((i) => !i.ok)
    if (failed.length) ElMessage.warning(`失败示例：${failed[0].email} → ${failed[0].error}`)
    await Promise.all([loadOrders(), loadStats(), loadCards()])
  } catch (e) { ElMessage.error(e.message) }
  finally { submitting.value = false }
}

async function checkSession(email) {
  try {
    const r = await checkRechargeSession(email)
    if (r.ok) ElMessage.success(`Session 可组装：套餐 ${r.plan_type || '?'} · 到期 ${r.expires}`)
    else ElMessage.warning(r.error)
  } catch (e) { ElMessage.error(e.message) }
}

// ─────────── 订单同步 ───────────
async function syncOne(row) {
  try {
    const r = await syncRechargeOrder(row.id)
    const o = r.order || {}
    ElMessage.success(`已同步：${o.status || '-'} / ${o.recharge_result || '-'}`)
    await Promise.all([loadOrders(), loadStats(), loadCards()])
  } catch (e) { ElMessage.error(e.message) }
}

async function syncAll() {
  syncing.value = true
  try {
    const r = await syncActiveRechargeOrders()
    ElMessage.success(`同步 ${r.synced} 个未完成订单`)
    await Promise.all([loadOrders(), loadStats(), loadCards()])
  } catch (e) { ElMessage.error(e.message) }
  finally { syncing.value = false }
}

async function openVerification(row) {
  try {
    const r = await getRechargeVerification(row.id)
    if (r.verification_url) {
      await copyText(r.verification_url)
      window.open(r.verification_url, '_blank', 'noopener')
    } else {
      ElMessage.warning('没有拿到验证链接')
    }
  } catch (e) { ElMessage.error(e.message) }
}

// ─────────── 轮询未完成订单 ───────────
let timer = null
onActivated(async () => {
  await refreshAll()
  timer = setInterval(async () => {
    if (tab.value !== 'order') return
    const active = orders.value.some(
      (o) => o.task_id && Number(o.polling_required) === 1 && !['completed', 'failed', 'cancelled'].includes(o.status)
    )
    if (!active) return
    try { await syncActiveRechargeOrders(); await Promise.all([loadOrders(), loadStats()]) }
    catch (e) { /* 后台轮询失败静默 */ }
  }, 15000)
})
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="page" v-loading="loading">
    <div class="stat-row">
      <div class="stat-card">
        <div class="stat-label">未完成订单</div>
        <div class="stat-value">{{ orderStats.pending || 0 }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">开通成功</div>
        <div class="stat-value ok">{{ orderStats.success || 0 }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">失败</div>
        <div class="stat-value bad">{{ orderStats.failed || 0 }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">待人工验证/核对</div>
        <div class="stat-value warn">{{ (orderStats.needs_action || 0) + (orderStats.uncertain || 0) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">卡池可用</div>
        <div class="stat-value">{{ cardStats.available || 0 }}</div>
      </div>
    </div>

    <el-card shadow="never" class="main-card">
      <el-tabs v-model="tab">
        <!-- ══════ 下单 ══════ -->
        <el-tab-pane label="提交代充" name="order">
          <el-form label-position="top">
            <el-row :gutter="16">
              <el-col :span="6">
                <el-form-item label="业务">
                  <el-radio-group v-model="product" @change="onProductChange">
                    <el-radio-button value="subscription">订阅兑换</el-radio-button>
                    <el-radio-button value="business">团队版</el-radio-button>
                  </el-radio-group>
                </el-form-item>
              </el-col>
              <el-col :span="6" v-if="!isBusiness">
                <el-form-item label="套餐">
                  <el-select v-model="plan" style="width: 100%">
                    <el-option v-for="o in planOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="6" v-else>
                <el-form-item label="标准席位（月付）">
                  <el-input v-model="standardSeats" type="number" min="0" max="200" />
                </el-form-item>
              </el-col>
              <el-col :span="6" v-if="isBusiness">
                <el-form-item label="高级席位（= 标准 × 5 单价）">
                  <el-input v-model="premiumSeats" type="number" min="0" max="200" />
                </el-form-item>
              </el-col>
              <el-col :span="6">
                <el-form-item :label="isBusiness ? '执行国家（仅 ph/eg/cl）' : '执行国家（金额按该国计价）'">
                  <el-select v-model="country" style="width: 100%">
                    <el-option v-for="o in countryOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="6">
                <el-form-item label="卡来源">
                  <el-radio-group v-model="cardMode">
                    <el-radio value="pool">卡池取卡</el-radio>
                    <el-radio value="manual">手动填卡</el-radio>
                  </el-radio-group>
                </el-form-item>
              </el-col>
            </el-row>

            <div class="hint" v-if="!isBusiness && unsupportedWanted.length" style="margin: -4px 0 12px">
              远端当前未开通：{{ unsupportedWanted.map((c) => c.name).join('、') }}
              —— 这些国家要在 Partner 后台开线，开通后这里会自动出现，无需改程序。
            </div>

            <div class="quote-line" v-if="isBusiness || lastQuote">
              <span v-if="isBusiness" class="hint">
                席位合计 {{ Number(standardSeats || 0) + Number(premiumSeats || 0) }}/200 · 本地估算 {{ businessEstimate || '-' }}
              </span>
              <el-button size="small" :loading="quoting" @click="doQuote">取报价</el-button>
              <el-tag v-if="lastQuote" size="small" type="success">
                实际报价：{{ lastQuote.display_amount || lastQuote.amount_minor }}
                <template v-if="lastQuote.currency">（{{ lastQuote.currency }}）</template>
              </el-tag>
            </div>

            <el-row v-if="cardMode === 'manual'" :gutter="12">
              <el-col :span="7">
                <el-form-item label="卡号">
                  <el-input v-model="manual.card_number" placeholder="4242424242424242" />
                </el-form-item>
              </el-col>
              <el-col :span="4">
                <el-form-item label="月">
                  <el-input v-model="manual.exp_month" placeholder="12" />
                </el-form-item>
              </el-col>
              <el-col :span="4">
                <el-form-item label="年">
                  <el-input v-model="manual.exp_year" placeholder="2028" />
                </el-form-item>
              </el-col>
              <el-col :span="4">
                <el-form-item label="CVV">
                  <el-input v-model="manual.cvv" placeholder="123" show-password />
                </el-form-item>
              </el-col>
              <el-col :span="5">
                <el-form-item label="账单名（可选）">
                  <el-input v-model="manual.bill_name" placeholder="Ada Lovelace" />
                </el-form-item>
              </el-col>
            </el-row>

            <el-form-item label="选择账号（来自「注册结果」）">
              <el-select
                v-model="selectedEmails" multiple filterable remote :remote-method="loadRegistered"
                :loading="emailLoading" placeholder="搜索邮箱…" style="width: 100%"
              >
                <el-option
                  v-for="r in registered" :key="r.email"
                  :label="`${r.email}${r.totp_secret ? ' · 2FA' : ''}`" :value="r.email"
                />
              </el-select>
            </el-form-item>

            <div class="order-actions">
              <el-button type="primary" :loading="submitting" :disabled="!selectedEmails.length" @click="submitBatch">
                批量提交 {{ selectedEmails.length }} 个
              </el-button>
              <el-button :loading="submitting" @click="submitOne(selectedEmails[0])" :disabled="selectedEmails.length !== 1">
                只提交第一个
              </el-button>
              <el-button text @click="checkSession(selectedEmails[0])" :disabled="selectedEmails.length !== 1">
                预检 Session
              </el-button>
            </div>
            <div class="hint" style="margin-top: 10px">
              下单前会从 access_token 解出 user.id / account.id，拼成 Partner 要求的完整 Session；
              卡号与 CVV 只存在服务端，列表里永远脱敏。
            </div>
          </el-form>
        </el-tab-pane>

        <!-- ══════ 订单 ══════ -->
        <el-tab-pane label="订单记录" name="orders">
          <div class="toolbar">
            <el-button :loading="syncing" @click="syncAll">同步未完成</el-button>
            <el-button text @click="loadOrders">刷新</el-button>
          </div>
          <el-table :data="orders" size="small" height="520">
            <el-table-column label="时间" width="160">
              <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
            </el-table-column>
            <el-table-column prop="email" label="账号" min-width="210" show-overflow-tooltip />
            <el-table-column label="套餐/国家" width="150">
              <template #default="{ row }">{{ specLabel(row) }}</template>
            </el-table-column>
            <el-table-column label="状态" width="110">
              <template #default="{ row }">
                <el-tag size="small" :type="resultTag(row).type">{{ resultTag(row).text }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="结算" width="100">
              <template #default="{ row }">{{ row.settlement || '-' }}</template>
            </el-table-column>
            <el-table-column label="金额" width="130">
              <template #default="{ row }">{{ amountText(row) }}</template>
            </el-table-column>
            <el-table-column label="说明" min-width="240" show-overflow-tooltip>
              <template #default="{ row }">
                <span :class="{ bad: row.error_code }">
                  {{ row.error_code ? `${row.error_code} · ${row.error_message || ''}` : (row.message || row.processing_step_label || '-') }}
                </span>
              </template>
            </el-table-column>
            <el-table-column label="卡" width="110">
              <template #default="{ row }">{{ row.card_label || '-' }}</template>
            </el-table-column>
            <el-table-column label="操作" width="200" fixed="right">
              <template #default="{ row }">
                <el-button size="small" text type="primary" @click="syncOne(row)">同步</el-button>
                <el-button
                  v-if="Number(row.requires_user_action) === 1" size="small" text type="warning"
                  @click="openVerification(row)"
                >验证链接</el-button>
                <el-button size="small" text @click="copyText(row.task_id || row.request_id || '')">复制单号</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <!-- ══════ 卡池 ══════ -->
        <el-tab-pane label="卡池" name="cards">
          <el-form label-position="top">
            <el-form-item label="导入卡（每行：卡号----月----年----CVV[----账单名][----标签]）">
              <el-input v-model="cardText" type="textarea" :rows="5" placeholder="4242424242424242----12----2028----123" />
            </el-form-item>
          </el-form>
          <div class="toolbar">
            <el-button type="primary" @click="doImportCards">导入</el-button>
            <el-button text @click="clearCardsByStatus('used')">清 used</el-button>
            <el-button text @click="clearCardsByStatus('failed')">清 failed</el-button>
            <el-button text type="danger" @click="clearCardsByStatus('all')">清空卡池</el-button>
            <span class="hint" style="margin-left: auto">
              可用 {{ cardStats.available || 0 }} · 已用 {{ cardStats.used || 0 }} · 失败 {{ cardStats.failed || 0 }}
            </span>
          </div>
          <el-table :data="cards" size="small" height="420">
            <el-table-column prop="label" label="标签" min-width="140" show-overflow-tooltip />
            <el-table-column prop="card_number" label="卡号（脱敏）" min-width="200" class-name="mono" />
            <el-table-column prop="brand" label="卡组织" width="110" />
            <el-table-column label="有效期" width="110">
              <template #default="{ row }">{{ String(row.exp_month).padStart(2, '0') }}/{{ row.exp_year }}</template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="100" />
            <el-table-column prop="fail_reason" label="最近失败原因" min-width="200" show-overflow-tooltip />
            <el-table-column label="操作" width="90" fixed="right">
              <template #default="{ row }">
                <el-button size="small" text type="danger" @click="removeCard(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <!-- ══════ 配置 ══════ -->
        <el-tab-pane label="通道配置" name="config">
          <el-form label-position="top" style="max-width: 760px">
            <el-form-item label="Partner API Key">
              <el-input v-model="apiKey" type="password" show-password :placeholder="apiKeyPh" />
            </el-form-item>
            <el-form-item label="Base URL">
              <el-input v-model="config.base_url" placeholder="https://api.example.com/v1" />
            </el-form-item>
            <el-row :gutter="16">
              <el-col :span="12">
                <el-form-item label="默认业务">
                  <el-radio-group v-model="product" @change="onProductChange">
                    <el-radio value="subscription">订阅兑换</el-radio>
                    <el-radio value="business">团队版 Business</el-radio>
                  </el-radio-group>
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
            <el-row :gutter="16" v-if="!isBusiness">
              <el-col :span="12">
                <el-form-item label="默认套餐">
                  <el-select v-model="plan" style="width: 100%">
                    <el-option v-for="o in planOptions" :key="o.value" :label="o.label" :value="o.value" />
                  </el-select>
                </el-form-item>
              </el-col>
            </el-row>
            <el-row :gutter="16" v-else>
              <el-col :span="12">
                <el-form-item label="默认标准席位">
                  <el-input v-model="standardSeats" type="number" min="0" max="200" />
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="默认高级席位">
                  <el-input v-model="premiumSeats" type="number" min="0" max="200" />
                </el-form-item>
              </el-col>
            </el-row>
            <el-form-item label="美区金额上限（USD，空=不限）">
              <el-input v-model="config.max_price_usd" placeholder="20" />
            </el-form-item>
            <el-form-item>
              <el-checkbox v-model="config.auto_cancel_renew">
                <b>付款成功后自动关闭续费</b>（auto_cancel_renew）
              </el-checkbox>
            </el-form-item>
            <el-form-item>
              <el-checkbox v-model="config.auto_recharge">
                <b>注册成功后自动代充</b>（按上面的默认套餐/国家；失败只记日志，不影响注册）
              </el-checkbox>
            </el-form-item>
            <div class="toolbar">
              <el-button :loading="testing" @click="runTest">测试连通</el-button>
              <el-button type="primary" :loading="saving" @click="saveConfig">保存配置</el-button>
            </div>
          </el-form>
        </el-tab-pane>
      </el-tabs>
    </el-card>
  </div>
</template>

<style scoped>
.stat-row {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}
.stat-card {
  background: var(--el-bg-color-overlay, #fff);
  border: 1px solid var(--el-border-color-lighter, #ebeef5);
  border-radius: 10px;
  padding: 12px 14px;
}
.stat-label { font-size: 12px; opacity: 0.65; }
.stat-value { font-size: 22px; font-weight: 700; margin-top: 4px; }
.stat-value.ok { color: #67c23a; }
.stat-value.bad { color: #f56c6c; }
.stat-value.warn { color: #e6a23c; }
.main-card { min-height: 560px; }
.toolbar { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; }
.order-actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.quote-line { display: flex; align-items: center; gap: 10px; margin: -4px 0 12px; flex-wrap: wrap; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.bad { color: #f56c6c; }
@media (max-width: 900px) {
  .stat-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
