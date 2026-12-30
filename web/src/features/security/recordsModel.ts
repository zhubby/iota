import type { Incident } from '../monitor/Monitor'
import { statusLabels } from '../monitor/alerts'
import { duration } from './metrics'

export type Id = number | bigint
export type SecurityIncident = Incident & {
  kind: string
  severity: string
  occurrences: number
  first_at_ms: number
  last_at_ms: number
  reference: Id | null
  recovered_at_ms: number | null
  ack_due_at_ms: number | null
  escalated_at_ms: number | null
  resolution_due_at_ms: number | null
  resolution_escalated_at_ms: number | null
}
export type DeadLetter = {
  id: Id
  incident_id: Id
  first_at_ms: number
  triggered_at_ms: number
  dead_at_ms: number
  attempts: number
  reason: string
  retryable: boolean
  escalation_stage?: 'ack' | 'resolution' | null
}
type PolicyFields = Record<string, number | boolean | null>
export type PolicyEntry = {
  id: Id
  recorded_at_ms: number
  source: string
  revision: number
  outcome: string
  reason: string
  changed_fields: string[]
  before?: PolicyFields
  after?: PolicyFields
}

export const validCount = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0
export const validId = (n: unknown): n is Id => typeof n === 'bigint' ? n > 0n : validCount(n) && n > 0
export const kinds = new Map([
  ['auth_failure', '异常认证'], ['notification_failure', '通知投递失败'],
  ['archive_failure', '自动归档失败'], ['policy_rejected', '策略变更被拒绝'],
])
export const levels = new Map([['warning', '警告'], ['high', '高危'], ['critical', '紧急']])
export const deliveryReasons = new Map([['delivery_failed', '投递失败'], ['lease_expired', '投递租约到期']])

export function validIncident(row: SecurityIncident, filters: URLSearchParams, actor: string) {
  const escalated = row.escalated_at_ms !== null || row.resolution_escalated_at_ms !== null
  return kinds.has(row.kind) && levels.has(row.severity) && statusLabels.has(row.status)
    && (row.assignee_id === null || typeof row.assignee_id === 'string')
    && [row.revision, row.assignment_revision, row.occurrences, row.first_at_ms, row.last_at_ms, row.opened_at_ms].every(validCount)
    && row.occurrences > 0
    && [row.recovered_at_ms, row.ack_due_at_ms, row.escalated_at_ms, row.resolution_due_at_ms,
      row.resolution_escalated_at_ms].every(t => t === null || validCount(t))
    && (!filters.has('status') || filters.get('status') === row.status)
    && (!filters.has('severity') || filters.get('severity') === row.severity)
    && (!filters.has('escalated') || filters.get('escalated') === String(escalated))
    && (!filters.has('assignment') || (filters.get('assignment') === 'mine' ? row.assignee_id === actor : row.assignee_id === null))
}

export function validLetter(row: DeadLetter) {
  return validId(row.incident_id) && [row.first_at_ms, row.triggered_at_ms, row.dead_at_ms, row.attempts].every(validCount)
    && row.attempts > 0 && deliveryReasons.has(row.reason) && typeof row.retryable === 'boolean'
    && (row.escalation_stage == null || ['ack', 'resolution'].includes(row.escalation_stage))
}


// Restrict change descriptions to public summary fields and fixed labels for redacted settings.
const policyFields = new Map<string, [string, ((value: number) => string)?]>([
  ['window_secs', ['认证窗口', duration]],
  ['alert_threshold', ['全站告警阈值', v => v + ' 次']],
  ['source_limit', ['单个 IP 限流阈值', v => v + ' 次']],
  ['token_ttl_secs', ['个人令牌有效期', duration]],
  ['session_ttl_secs', ['会话有效期', duration]],
  ['trusted_proxy_count', ['可信代理', v => v + ' 条规则']],
  ['notifications_enabled', ['异常认证通知', v => v ? '已启用' : '未启用']],
  ['notification_timeout_secs', ['通知超时', duration]],
  ['notification_max_attempts', ['通知尝试上限', v => v + ' 次']],
  ['notification_authenticated', ['通知认证', v => v ? '已启用' : '未启用']],
  ['high_ack_secs', ['高危确认时限', duration]],
  ['warning_ack_secs', ['警告确认时限', duration]],
  ['resolution_secs', ['确认后结案时限', duration]],
  ['escalation_notify', ['升级通知', v => v ? '已启用' : '未启用']],
  ['archive_interval_secs', ['自动归档间隔', duration]],
  ['archive_keep_last', ['保留数量', v => v + ' 份']],
  ['archive_max_age_days', ['保留期限', v => v + ' 天']],
  ['trusted_proxies', ['可信代理规则']],
  ['notification_url', ['通知地址']],
  ['notification_token_env', ['通知凭据配置']],
  ['archive_directory', ['归档目录']],
])
export const reasons = new Map([
  ['invalid_config', '配置无效'], ['restart_required', '改动需要重启'],
  ['preparation_failed', '准备失败'],
])

export function validPolicy(row: PolicyEntry) {
  if (!['startup', 'sighup'].includes(row.source) || !validCount(row.recorded_at_ms)
    || !validCount(row.revision) || !row.revision || !Array.isArray(row.changed_fields)) return false
  if (row.outcome === 'rejected') return reasons.has(row.reason)
  return row.outcome === 'applied' && !!row.after && row.changed_fields.every(key =>
    typeof key === 'string' && (!policyFields.get(key)?.[1] ||
      [row.before?.[key], row.after?.[key]].every(v => v == null || validCount(v) || typeof v === 'boolean')))
}

export function changes(row: PolicyEntry) {
  if (!row.changed_fields.length) return [row.before ? '策略无变化' : '首次加载策略']
  return row.changed_fields.map(key => {
    const [label, format] = policyFields.get(key) ?? ['其他配置']
    if (!format) return label + '已变更'
    const value = (v: number | boolean | null | undefined) => v == null ? '—' : format(Number(v))
    return label + ' ' + value(row.before?.[key]) + ' → ' + value(row.after?.[key])
  })
}
