export type Sampling = { interval_ms: number, low_bytes: number, recover_bytes: number }
type Target = { site_id: string, device_id: string, agent_id: string }
export type Effective = { revision: number, settings: Sampling, previous: Sampling | null }
type Report = {
  boot_id: number, target: Target, effective: Effective, seq: number,
  result: { job_id: number, sample_seq: number | null, accepted: boolean } | null
}
export const actions = { read: '读回配置', sample: '立即采样', apply: '下发配置', rollback: '回滚配置' }
export type Action = { kind: 'read' | 'sample' | 'rollback' } | { kind: 'apply', settings: Sampling }
export const states = {
  pending: '等待读回', verified: '已核对', session_changed: '连接已换代',
  timeout: '超时，结果未知', mismatch: '读回不匹配', rejected: '设备拒绝',
}
export type Change = { request_id: string, boot_id: number, expected_revision: number, action: Action }
export type Job = {
  request: { job_id: number, target: Target, change: Change, expires_at_ms: number },
  status: keyof typeof states, attempts: number, created_at_ms: number,
  finished_at_ms: number | null, readback: Report | null,
}
export type View = {
  ready: boolean, target: Target | null, current: Report | null, received_at_ms: number | null, jobs: Job[]
}
const positive = (n: number) => Number.isSafeInteger(n) && n > 0
export function validSettings(s: Sampling) {
  return s && positive(s.interval_ms) && s.interval_ms >= 1000 && s.interval_ms <= 3600000 &&
    positive(s.low_bytes) && positive(s.recover_bytes) && s.low_bytes < s.recover_bytes
}
export function sameSettings(a: Sampling, b: Sampling) {
  return a.low_bytes === b.low_bytes && a.recover_bytes === b.recover_bytes && a.interval_ms === b.interval_ms
}
export function validView(data: View, site: string) {
  if (!data || typeof data.ready !== 'boolean' || !Array.isArray(data.jobs)) return false
  const {target, current} = data
  if (target === null) return !data.ready && current === null && data.jobs.length === 0
  const bound = (t: Target) => t?.site_id === site && t.device_id === target?.device_id && t.agent_id === target.agent_id
  if (!bound(target) || !target.agent_id || !target.device_id || data.jobs.length > 25) return false
  if (current === null) return !data.ready && data.jobs.length === 0
  return bound(current.target) && positive(current.seq) && positive(current.boot_id) &&
    positive(current.effective?.revision) && validSettings(current.effective.settings) &&
    (current.effective.previous === null || validSettings(current.effective.previous)) &&
    positive(data.received_at_ms!) && data.jobs.every(job => bound(job?.request?.target) &&
      positive(job.request.job_id) && Object.hasOwn(states, job.status) &&
      positive(job.request.change?.expected_revision) && positive(job.request.change?.boot_id) &&
      Object.hasOwn(actions, job.request.change.action?.kind) && positive(job.created_at_ms) &&
      (!job.readback || bound(job.readback.target)))
}
