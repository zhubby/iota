import type { Actor } from '../../api'

export type Sample = {
  boot_id: number
  seq: number
  revision: number
  sampled_at_ms: number
  values: Record<string, boolean | number>
}
type Command = {
  command_id: string
  point: string
  value: number | boolean
  state: string
  ack_status?: string
  readback_seq?: number
}
type Device = {
  site_id: string
  device_id: string
  boot_id?: number | null
  manifest_revision: number
  online: boolean
  points: string[]
  units?: Record<string, string>
  commands: Command[]
  last_seq: number | null
  last_report?: Sample | null
}
type Registration = Pick<Device, 'device_id' | 'manifest_revision'> & {
  confirmed: boolean
  points: {id: string, unit?: string, writable: boolean}[]
}

export type Snapshot = { devices: Device[] }
export type Workbench = { actor_id: string, devices: Registration[] }
export type Row = Device & {
  catalog?: Registration
  primary?: string
  trend: number[]
}

function buildRow(device: Device, catalog?: Registration, previous?: Row): Row {
  const report = device.last_report
  const primary = report ? (device.points.find(id => typeof report.values[id] === 'number')
    ?? device.points.find(id => typeof report.values[id] === 'boolean')) : undefined
  const value = primary && report?.values[primary]
  let trend: number[] = []
  if (typeof value === 'number' && report) {
    const before = previous?.last_report
    // Never join two connection generations, different points or manifest revisions.
    if (previous && before && previous.primary === primary && before.boot_id === report.boot_id &&
        before.revision === report.revision && report.seq >= before.seq) {
      trend = report.seq === before.seq ? previous.trend : [...previous.trend.slice(-59), value]
    } else trend = [value]
  }
  return { ...device, primary, trend, catalog }
}

export function mergeSnapshot(actor: Pick<Actor, 'site_id' | 'actor_id'>, snapshot: Snapshot,
  workbench: Workbench | null, previous: Row[] = []): Row[] {
  if (workbench && workbench.actor_id !== actor.actor_id) throw new Error('无法核对清单归属')
  const catalog = new Map(workbench?.devices.map(entry => [entry.device_id, entry]))
  const last = new Map(previous.map(row => [row.device_id, row]))
  const seen = new Set<string>()
  return snapshot.devices.map(device => {
    const {device_id, last_report: report, points, manifest_revision: revision} = device
    if (device.site_id !== actor.site_id || typeof device_id !== 'string' || !device_id || seen.has(device_id)
        || !Number.isSafeInteger(revision) || typeof device.online !== 'boolean' || !Array.isArray(device.commands)
        || !Array.isArray(points) || !points.every(id => typeof id === 'string')
        || (report && (!report.values || !Number.isSafeInteger(report.sampled_at_ms)
        || report.revision !== revision || report.boot_id !== device.boot_id || report.seq !== device.last_seq))) {
      throw new Error('设备快照不一致')
    }
    seen.add(device_id)
    const entry = catalog.get(device_id)
    // The two GETs may straddle a registration change. A stale catalog must never enable confirmation.
    return buildRow(device, entry?.manifest_revision === revision ? entry : undefined, last.get(device_id))
  })
}

export const scopes = {all: '全部', online: '在线', offline: '离线', pending: '待确认'}
export type Scope = keyof typeof scopes
export function matches(device: Row, scope: Scope) {
  switch (scope) {
    case 'online': return device.online
    case 'offline': return !device.online
    case 'pending': return device.catalog?.confirmed === false
    case 'all': return true
  }
}

const clock = new Intl.DateTimeFormat('sv-SE', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
})

export function sampledAt(report: Device['last_report']) {
  if (!report) return '暂无采样'
  return report.sampled_at_ms > 8640000000000000 ? report.sampled_at_ms + ' ms' : clock.format(report.sampled_at_ms)
}

export function reading(value: unknown, unit?: string) {
  if (typeof value === 'boolean') return value ? '开' : '关'
  const text = typeof value === 'number' ? String(value) : '—'
  return unit ? text + ' ' + unit : text
}

export function capability(device: Row, name: string) {
  return device.catalog?.points.find(p => p.id === device.device_id + '/' + name)
}

export function pointValue(device: Row, name: string) {
  return reading(device.last_report?.values[name], capability(device, name)?.unit ?? device.units?.[name])
}
