export function plusCheckTimeout(emailCount) {
  const count = Math.max(1, Number(emailCount) || 1)
  // 后端按账号逐个检测，每个账号的网络超时上限是 15 秒。
  // 额外留 3 秒调度余量/号，再加 30 秒固定余量；页面一页最多 20 个号。
  return Math.min(600000, Math.max(120000, count * 18000 + 30000))
}
