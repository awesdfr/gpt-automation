<template>
  <div class="refund-page">
    <el-card shadow="never" class="hero">
      <div class="hero-row">
        <div>
          <h2>OpenAI 客服自动退款</h2>
          <p class="sub">
            help 站独立 OAuth 自动登录（邮箱 OTP + TOTP）→ ChatKit 建线程 → AI 自动应答 → 客服批准并取消订阅。
            每次从 124 条理由池随机抽 1 条；仅对 register-engine 账号库中的账号生效，不占用 paycore 支付卡和出口。
          </p>
        </div>
        <el-button circle @click="refreshAll">
          <el-icon><Refresh /></el-icon>
        </el-button>
      </div>
      <el-alert v-if="loadError" :title="loadError" type="error" show-icon :closable="false" style="margin-top:10px" />
    </el-card>

    <el-card shadow="never" class="block">
      <template #header>
        <div class="card-head">
          <span class="title">退款参数</span>
          <span class="hint">留空理由 = 每次运行从全部理由中等概率随机抽 1 个</span>
        </div>
      </template>
      <div class="param-grid">
        <div class="param-item wide">
          <label>退款理由（可指定，默认随机）</label>
          <el-select v-model="reasonTag" filterable clearable placeholder="随机（124 条均匀抽取）" style="width:100%">
            <el-option value="" label="随机（124 条均匀抽取）" />
            <el-option v-for="r in reasons" :key="r.tag" :value="r.tag" :label="r.tag + ' · ' + r.text" />
          </el-select>
        </div>
        <div class="param-item">
          <label>最大对话轮数</label>
          <el-input-number v-model="maxTurns" :min="1" :max="20" :step="1" />
        </div>
        <div class="param-item">
          <label>登录方式</label>
          <el-checkbox v-model="forceLogin">强制重新走邮箱 OTP + TOTP</el-checkbox>
        </div>
        <div class="param-item">
          <label>登录/对话代理</label>
          <el-input v-model="proxy" placeholder="auto" style="width:240px" />
          <span class="hint-inline">auto = 住宅代理 美国住宅</span>
        </div>
        <div class="param-item">
          <label>重复提交</label>
          <el-checkbox v-model="allowAgain">允许对已退款成功的账号再次提交</el-checkbox>
        </div>
      </div>
      <div class="actions">
        <el-button type="primary" :loading="starting" :disabled="!selection.length" @click="startSelected">
          <el-icon><VideoPlay /></el-icon>
          批量退款所选（{{ selection.length }}）
        </el-button>
        <span v-if="activeJobs.length" class="hint">
          当前执行中/排队中：{{ activeJobs.length }} 个（串行执行，避免同一账号 OTP 互相顶掉）
        </span>
      </div>
    </el-card>

    <el-card shadow="never" class="block">
      <template #header>
        <div class="card-head">
          <span class="title">可退款账号（register-engine 账号库）</span>
          <span class="hint">共 {{ accounts.length }} 个</span>
        </div>
      </template>
      <el-table :data="accounts" size="small" row-key="email" @selection-change="onSelectionChange" v-loading="loadingAccounts">
        <el-table-column type="selection" width="44" />
        <el-table-column prop="id" label="ID" width="56" />
        <el-table-column prop="email" label="邮箱" min-width="220" />
        <el-table-column prop="plan_type" label="套餐" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="row.plan_type === 'free' ? 'info' : 'success'" effect="plain">{{ row.plan_type || '-' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="100" />
        <el-table-column label="2FA / 邮箱凭证" width="130">
          <template #default="{ row }">
            <el-tag size="small" :type="row.has_totp ? 'success' : 'danger'" effect="plain">TOTP {{ row.has_totp ? '✓' : '✗' }}</el-tag>
            <el-tag size="small" :type="row.has_mailbox ? 'success' : 'danger'" effect="plain" style="margin-left:4px">邮箱 {{ row.has_mailbox ? '✓' : '✗' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="上次退款" min-width="220">
          <template #default="{ row }">
            <template v-if="row.last_refund">
              <el-tag size="small" :type="statusType(row.last_refund.status)" effect="plain">{{ row.last_refund.status_label }}</el-tag>
              <span class="last-info">
                {{ row.last_refund.refund_amount || row.last_refund.outcome_step || row.last_refund.error_code || '' }}
                · {{ row.last_refund.reason_tag || '随机' }}
                · {{ fmtTime(row.last_refund.finished_at || row.last_refund.created_at) }}
              </span>
            </template>
            <span v-else class="hint">尚未退款</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="150" fixed="right">
          <template #default="{ row }">
            <el-button size="small" type="primary" plain @click="startOne(row)">一键退款</el-button>
            <el-button size="small" link @click="openLast(row)">记录</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card shadow="never" class="block">
      <template #header>
        <div class="card-head">
          <span class="title">退款任务记录</span>
          <span class="hint">共 {{ jobs.length }} 条，最新在前；点击「日志」查看每轮客服与 AI 回复</span>
        </div>
      </template>
      <el-table :data="jobs" size="small" row-key="id" max-height="360" v-loading="loadingJobs">
        <el-table-column prop="id" label="任务 ID" width="190" />
        <el-table-column prop="email" label="账号邮箱" min-width="220" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="statusType(row.status)" effect="plain">{{ row.status_label }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="理由" width="200">
          <template #default="{ row }">
            <span :title="reasonText(row.reason_tag)">{{ row.reason_tag || '随机' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="结果" min-width="200">
          <template #default="{ row }">
            <span v-if="row.status === 'completed' && row.outcome_step === 'refund_granted'" class="ok-text">
              退款成功 {{ row.refund_amount || '' }} · 现套餐 {{ row.plan_after && row.plan_after.plan_type || '-' }}
            </span>
            <span v-else-if="row.status === 'failed'" class="bad-text">{{ row.error_code || '失败' }}{{ row.outcome_step ? ' · ' + row.outcome_step : '' }}</span>
            <span v-else>{{ row.outcome_step || '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="线程" width="190">
          <template #default="{ row }"><span class="mono">{{ row.thread_id || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="耗时" width="80">
          <template #default="{ row }">{{ row.elapsed_seconds ? row.elapsed_seconds + 's' : '-' }}</template>
        </el-table-column>
        <el-table-column label="操作" width="190" fixed="right">
          <template #default="{ row }">
            <el-button size="small" link type="primary" @click="selectJob(row)">日志</el-button>
            <el-button v-if="row.can_cancel" size="small" link type="danger" @click="cancelJob(row)">取消</el-button>
            <el-button v-if="!row.can_cancel && row.status !== 'completed'" size="small" link @click="retryJob(row)">重试</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card v-if="activeJobId" shadow="never" class="block">
      <template #header>
        <div class="card-head">
          <span class="title">任务详情 <span class="mono">{{ activeJobId }}</span></span>
          <div class="head-actions">
            <el-tag v-if="activeJob" size="small" :type="statusType(activeJob.status)" effect="plain">{{ activeJob.status_label || activeJob.status }}</el-tag>
            <el-button size="small" link @click="closeLog">关闭</el-button>
          </div>
        </div>
      </template>
      <div v-if="activeJob" class="detail-grid">
        <div><span class="k">账号</span><span>{{ activeJob.email }}</span></div>
        <div><span class="k">退款理由</span><span>{{ activeJob.reason_tag || '随机' }}</span></div>
        <div><span class="k">退款金额</span><span>{{ activeJob.refund_amount || '-' }}</span></div>
        <div><span class="k">当前套餐</span><span>{{ activeJob.plan_after && activeJob.plan_after.plan_type || '-' }}</span></div>
        <div><span class="k">ChatKit 线程</span><span class="mono">{{ activeJob.thread_id || '-' }}</span></div>
        <div><span class="k">错误码</span><span>{{ activeJob.error_code || '-' }}</span></div>
        <div class="full"><span class="k">客服最后回复</span><span>{{ activeJob.support_final || '-' }}</span></div>
      </div>
      <div class="log-title">实时日志</div>
      <pre class="logbox">{{ logText || '（等待日志输出…）' }}</pre>
    </el-card>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { fmtTime } from '@/api/request'
import {
  listRefundAccounts,
  listRefundReasons,
  listRefundJobs,
  getRefundJob,
  getRefundLog,
  startRefund,
  cancelRefundJob,
} from '@/api/refund'

const accounts = ref([])
const reasons = ref([])
const jobs = ref([])
const selection = ref([])
const reasonTag = ref('')
const maxTurns = ref(8)
const forceLogin = ref(false)
const proxy = ref('auto')
const allowAgain = ref(false)
const loadingAccounts = ref(false)
const loadingJobs = ref(false)
const starting = ref(false)
const loadError = ref('')

const activeJobId = ref('')
const activeJob = ref(null)
const logText = ref('')
let logOffset = 0

let timer = null
let pollBusy = false
let ticks = 0

const activeJobs = computed(() => jobs.value.filter((j) => j.status === 'queued' || j.status === 'running'))

function statusType(status) {
  return ({ completed: 'success', failed: 'danger', manual_review: 'warning', running: 'primary', queued: 'info', canceled: 'info' })[status] || 'info'
}

function reasonText(tag) {
  if (!tag) return '随机（124 条均匀抽取）'
  const r = reasons.value.find((x) => x.tag === tag)
  return r ? r.text : tag
}

function onSelectionChange(rows) {
  selection.value = rows
}

async function loadAccounts() {
  loadingAccounts.value = true
  try {
    const res = await listRefundAccounts()
    accounts.value = res.accounts || []
  } catch (e) {
    loadError.value = '账号列表加载失败: ' + (e.message || e)
  } finally {
    loadingAccounts.value = false
  }
}

async function loadReasons() {
  try {
    const res = await listRefundReasons()
    reasons.value = res.reasons || []
  } catch (e) {
    loadError.value = '退款理由加载失败: ' + (e.message || e)
  }
}

async function loadJobs() {
  loadingJobs.value = true
  try {
    const res = await listRefundJobs(200)
    jobs.value = res.jobs || []
  } catch (e) {
    /* 静默：轮询失败不打断页面 */
  } finally {
    loadingJobs.value = false
  }
}

async function refreshAll() {
  loadError.value = ''
  await Promise.all([loadReasons(), loadJobs(), loadAccounts()])
}

async function loadSelectedLog(full = false) {
  if (!activeJobId.value) return
  try {
    if (full) { logOffset = 0; logText.value = '' }
    const lg = await getRefundLog(activeJobId.value, logOffset)
    if (lg.text) { logText.value += lg.text; logOffset = lg.next_offset || 0 }
  } catch (e) { /* ignore */ }
}

async function loadSelectedDetail() {
  if (!activeJobId.value) return
  try {
    const res = await getRefundJob(activeJobId.value)
    activeJob.value = res.job || null
  } catch (e) { /* ignore */ }
}

async function selectJob(row) {
  activeJobId.value = row.id
  activeJob.value = row
  logText.value = ''
  logOffset = 0
  await Promise.all([loadSelectedLog(true), loadSelectedDetail()])
}

async function openLast(row) {
  if (!row.last_refund) { ElMessage.info('该账号还没有退款记录'); return }
  await selectJob(row.last_refund)
}

function closeLog() {
  activeJobId.value = ''
  activeJob.value = null
  logText.value = ''
  logOffset = 0
}

async function doStart(emails, opts = {}) {
  if (!emails || !emails.length) { ElMessage.warning('请先勾选要退款的账号'); return }
  starting.value = true
  try {
    const res = await startRefund({
      emails,
      reason_tag: opts.reason_tag !== undefined ? opts.reason_tag : reasonTag.value,
      max_turns: opts.max_turns !== undefined ? opts.max_turns : maxTurns.value,
      force_login: opts.force_login !== undefined ? opts.force_login : forceLogin.value,
      proxy: (opts.proxy !== undefined ? opts.proxy : proxy.value || 'auto').trim() || 'auto',
      allow_again: opts.allow_again !== undefined ? opts.allow_again : allowAgain.value,
    })
    const n = (res.jobs || []).length
    ElMessage.success(`已创建 ${n} 个退款任务，开始串行执行`)
    if (res.skipped && res.skipped.length) {
      ElMessage.warning({ message: res.skipped.map((x) => `${x.email}: ${x.reason}`).join('；'), duration: 8000 })
    }
    await loadJobs()
    if (res.jobs && res.jobs[0]) await selectJob(res.jobs[0])
    loadAccounts()
  } catch (e) {
    ElMessage.error(e.message || String(e))
  } finally {
    starting.value = false
  }
}

async function startSelected() {
  const emails = selection.value.map((r) => r.email)
  if (!emails.length) { ElMessage.warning('请先勾选要退款的账号'); return }
  try {
    await ElMessageBox.confirm(
      `确认对 ${emails.length} 个账号发起自动退款？\n${emails.join('\n')}\n\n理由：${reasonTag.value || '随机'}；最多 ${maxTurns.value} 轮对话。`,
      '批量自动退款', { confirmButtonText: '确认下发', cancelButtonText: '取消', type: 'warning' })
  } catch (e) { return }
  await doStart(emails)
}

async function startOne(row) {
  const last = row.last_refund
  const warn = last && last.status === 'completed' && last.outcome_step === 'refund_granted'
    ? `\n\n注意：该账号上次已退款成功（${last.refund_amount || ''}，任务 ${last.id}）。`
    : ''
  try {
    await ElMessageBox.confirm(
      `确认对 ${row.email} 发起自动退款？\n理由：${reasonTag.value || '随机'}；最多 ${maxTurns.value} 轮对话。${warn}`,
      '一键退款', { confirmButtonText: '确认退款', cancelButtonText: '取消', type: warn ? 'warning' : 'info' })
  } catch (e) { return }
  await doStart([row.email], { allow_again: allowAgain.value || Boolean(warn) })
}

async function retryJob(row) {
  try {
    await ElMessageBox.confirm(`按原参数重试 ${row.email} 的退款任务（理由 ${row.reason_tag || '随机'}，最多 ${row.max_turns} 轮）？`,
      '重试退款', { confirmButtonText: '重试', cancelButtonText: '取消', type: 'info' })
  } catch (e) { return }
  await doStart([row.email], {
    reason_tag: row.reason_tag || '', max_turns: row.max_turns || 8,
    force_login: false, proxy: row.proxy || 'auto', allow_again: true,
  })
}

async function cancelJob(row) {
  try {
    await cancelRefundJob(row.id)
    ElMessage.success('已发送取消请求')
    await loadJobs()
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

async function pollOnce() {
  if (pollBusy) return
  pollBusy = true
  try {
    const prevActive = activeJobs.value.length
    let res
    try { res = await listRefundJobs(200) } catch (e) { return }
    jobs.value = res.jobs || []
    const nowActive = activeJobs.value.length
    if (activeJobId.value) {
      await loadSelectedLog(false)
      if (nowActive !== prevActive) {
        await loadSelectedDetail()
        if (nowActive === 0) await loadAccounts()
      }
    }
    ticks += 1
    if (nowActive === 0 && prevActive > 0) loadAccounts()
    else if (ticks % 6 === 0 && !nowActive) loadAccounts()
  } finally {
    pollBusy = false
  }
}

onMounted(async () => {
  await refreshAll()
  timer = setInterval(pollOnce, 2000)
})

onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})
</script>

<style scoped>
.refund-page { display: flex; flex-direction: column; gap: 14px; }
.hero-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; }
.hero h2 { margin: 0 0 6px; font-size: 18px; }
.hero .sub { margin: 0; color: var(--el-text-color-secondary); font-size: 13px; line-height: 1.7; }
.block :deep(.el-card__header) { padding: 12px 16px; }
.card-head { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.card-head .title { font-weight: 600; }
.card-head .hint, .hint { color: var(--el-text-color-secondary); font-size: 12px; }
.head-actions { margin-left: auto; display: flex; align-items: center; gap: 8px; }
.param-grid { display: flex; flex-wrap: wrap; gap: 14px 22px; align-items: flex-end; }
.param-item { display: flex; flex-direction: column; gap: 6px; }
.param-item.wide { flex: 1 1 520px; min-width: 360px; }
.param-item label { font-size: 12px; color: var(--el-text-color-secondary); }
.hint-inline { font-size: 11px; color: var(--el-text-color-secondary); margin-left: 6px; }
.actions { display: flex; align-items: center; gap: 12px; margin-top: 14px; flex-wrap: wrap; }
.last-info { margin-left: 6px; font-size: 12px; color: var(--el-text-color-secondary); }
.ok-text { color: var(--el-color-success); }
.bad-text { color: var(--el-color-danger); }
.mono { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px; }
.detail-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 8px 18px; font-size: 13px; margin-bottom: 10px; }
.detail-grid .full { grid-column: 1 / -1; }
.detail-grid .k { display: inline-block; width: 92px; color: var(--el-text-color-secondary); }
.log-title { font-size: 12px; color: var(--el-text-color-secondary); margin: 6px 0; }
.logbox { margin: 0; background: #0f172a; color: #dbe7ff; border-radius: 8px; padding: 12px; font-size: 12px; line-height: 1.6; max-height: 460px; overflow: auto; white-space: pre-wrap; word-break: break-all; font-family: ui-monospace, Menlo, Consolas, monospace; }
</style>
