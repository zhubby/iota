export type Metric = [id: string, label: string, value: string | number | undefined, danger?: boolean]
export const time = (ms: number) => new Date(ms).toLocaleString('zh-CN', { hour12: false })
const count = (n: number) => Number.isSafeInteger(n) && n >= 0
const positive = (n: number) => count(n) && n > 0
const optional = (n: number | null) => n === null || count(n)
const optionalTime = (n: number | null) => n === null ? '—' : time(n)
const toggle = (value: boolean) => value ? '已启用' : '未启用'

export function duration(seconds: number) {
  for (const [unit, name] of [[86400, '天'], [3600, '小时'], [60, '分钟']] as const) {
    if (seconds % unit === 0) return seconds / unit + ' ' + name
  }
  return seconds + ' 秒'
}

function threshold(seconds: number, failures: number) {
  return duration(seconds) + '内 ' + failures + ' 次失败'
}

function elapsed(ms: number | null) {
  if (ms === null) return '—'
  if (!Number.isFinite(ms) || ms < 0) throw new Error('无效的耗时')
  if (ms < 1000) return Math.round(ms) + ' 毫秒'
  const seconds = Math.floor(ms / 1000)
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor(seconds / 60) % 60
  return [hours && hours + ' 小时', minutes && minutes + ' 分钟',
    seconds % 60 && (seconds % 60) + ' 秒'].filter(Boolean).join(' ')
}

type Status = {
  queue: Record<'total' | 'due' | 'in_flight' | 'waiting' | 'paused' | 'retried' | 'dead_letters' | 'max_attempts', number> &
    { oldest_at_ms: number | null, next_due_at_ms: number | null }
  archive: { consecutive_failures: number, last_success_at_ms: number | null, last_failure_at_ms: number | null }
  escalation: {high_ack_secs: number, warning_ack_secs: number, resolution_secs: number, notify: boolean}
}

export function statusMetrics(data?: Status) {
  const q = data?.queue
  const a = data?.archive
  const p = data?.escalation
  if (data && (!q || !a || !p || ![q.total, q.due, q.in_flight, q.waiting, q.paused, q.retried,
    q.dead_letters, q.max_attempts, a.consecutive_failures].every(count)
    || ![p.high_ack_secs, p.warning_ack_secs, p.resolution_secs].every(positive)
    || typeof p.notify !== 'boolean'
    || ![q.oldest_at_ms, q.next_due_at_ms, a.last_success_at_ms, a.last_failure_at_ms].every(optional))) {
    throw new Error('通知队列或归档状态异常')
  }
  const metrics: Metric[] = [
    ['notify-total', '待投递总数', q?.total],
    ['notify-due', '可立即投递', q?.due],
    ['notify-in-flight', '投递中或待结算', q?.in_flight],
    ['notify-waiting', '等待重试', q?.waiting],
    ['notify-paused', '已暂停', q?.paused, !!q?.paused],
    ['notify-dead', '死信待处理', q?.dead_letters, !!q?.dead_letters],
    ['notify-retried', '需重试或重试中 / 最多尝试次数', q && q.retried + ' 条 / ' + q.max_attempts + ' 次'],
    ['notify-oldest', '最早入队', q && optionalTime(q.oldest_at_ms)],
    ['notify-next', '下次到期', q && optionalTime(q.next_due_at_ms)],
    ['archive-failures', '归档连续失败', a && a.consecutive_failures + ' 次', !!a?.consecutive_failures],
    ['archive-success', '上次归档成功', a && optionalTime(a.last_success_at_ms)],
    ['archive-failure', '上次归档失败', a && optionalTime(a.last_failure_at_ms)],
  ]
  return { metrics, escalation: [
    ['high', p && '高危确认 · ' + duration(p.high_ack_secs)],
    ['warning', p && '警告确认 · ' + duration(p.warning_ack_secs)],
    ['resolution', p && '确认后结案 · ' + duration(p.resolution_secs)],
    ['notify', p && '升级通知 · ' + toggle(p.notify)],
  ] }
}

const statsLabels = {
  total: '事件总数', open: '待确认', acknowledged: '已确认', resolved: '已处理',
  unassigned: '未结案且未分派', ack_overdue: '确认超时', resolution_overdue: '结案超时',
}
type Stats = Record<keyof typeof statsLabels, number> & { avg_ack_ms: number | null, avg_resolution_ms: number | null }

export function statsMetrics(data?: Stats): Metric[] {
  const metrics = (Object.keys(statsLabels) as (keyof typeof statsLabels)[]).map((key): Metric => {
    if (data && !count(data[key])) throw new Error('事件统计异常')
    return ['stats-' + key.replace('_', '-'), statsLabels[key], data?.[key], key.endsWith('_overdue') && !!data?.[key]]
  })
  return [...metrics, ['stats-ack-time', '平均确认用时', data && elapsed(data.avg_ack_ms)],
    ['stats-resolution-time', '确认后平均结案用时', data && elapsed(data.avg_resolution_ms)]]
}

type Alert = {
  first_at_ms: number, last_at_ms: number, failures: number, window_secs: number,
  alert_threshold: number, sources: {source: string, failures: number}[], other_failures: number,
}
type Auth = {
  items: Alert[]
  policy: { window_secs: number, alert_threshold: number, source_limit: number, token_ttl_secs: number, session_ttl_secs: number }
  runtime: { revision: number, trusted_proxy_count: number, notifications_enabled: boolean,
    archive: { interval_secs: number, keep_last: number, max_age_days: number } | null }
}

export function authMetrics(data?: Auth) {
  const p = data?.policy
  const r = data?.runtime
  const a = r?.archive
  if (data && (!p || !r || !Array.isArray(data.items)
      || ![p.window_secs, p.alert_threshold, p.source_limit, p.token_ttl_secs, p.session_ttl_secs].every(positive)
      || !count(r.revision) || !count(r.trusted_proxy_count) || typeof r.notifications_enabled !== 'boolean'
      || (a !== null && (!a || ![a.interval_secs, a.keep_last, a.max_age_days].every(positive))))) {
    throw new Error('认证策略异常')
  }
  const items = data?.items.map(item => {
    if (![item.failures, item.window_secs, item.alert_threshold].every(positive)
        || ![item.first_at_ms, item.last_at_ms, item.other_failures].every(count)
        || !Array.isArray(item.sources) || !item.sources.every(s =>
          typeof s.source === 'string' && s.source && positive(s.failures))) throw new Error('认证告警异常')
    const sources = [...item.sources]
    if (item.other_failures) sources.push({source: '其他或未记录来源', failures: item.other_failures})
    return {sources, failures: item.failures, detail: time(item.first_at_ms) + ' 至 ' + time(item.last_at_ms)
      + ' · 当时阈值 ' + threshold(item.window_secs, item.alert_threshold)}
  })
  const metrics: Metric[] = [
    ['policy-threshold', '全站告警阈值', p && threshold(p.window_secs, p.alert_threshold)],
    ['policy-limit', '单个 IP 限流阈值', p && threshold(p.window_secs, p.source_limit)],
    ['policy-token', '个人令牌有效期', p && duration(p.token_ttl_secs)],
    ['policy-session', '会话最长有效期', p && duration(p.session_ttl_secs)],
    ['policy-source', '来源识别', r && (r.trusted_proxy_count ? '可信代理 · ' + r.trusted_proxy_count + ' 条规则' : '仅直连 IP')],
    ['policy-notify', '异常认证通知', r && toggle(r.notifications_enabled)],
    ['policy-archive', '审计自动归档', r && (a ? '每 ' + duration(a.interval_secs) : '未启用')],
    ['policy-retention', '自动归档保留上限', r && (a ? a.keep_last + ' 份 · ' + a.max_age_days + ' 天' : '—')],
  ]
  return { metrics, items, revision: r && (r.revision ? '当前策略 · 第 ' + r.revision + ' 版' : '当前策略') }
}
