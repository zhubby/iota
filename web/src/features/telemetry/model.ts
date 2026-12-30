export type Bin = {
  at_ms: number, end_ms: number, avg: number, min: number, max: number, count: number,
  boot_id: number, segment: number, revision: number
}
export type History = {
  device_id: string, point: string, from_ms: number, to_ms: number, count: number,
  min: number | null, max: number | null, avg: number | null, last: number | null,
  series: Bin[], connections: {at_ms: number, online: boolean, boot_id: number}[]
}
export type Rule = {
  id: string, revision: number, device_id: string, point: string, condition: 'high' | 'low' | 'offline',
  threshold: number, recovery: number, severity: 'warning' | 'critical', enabled: boolean, muted_until_ms: number
}
export type Entry = {
  id: number, device_id: string, rule?: string, code: string, point?: string, value?: number,
  severity: string, occurred_at_ms: number, received_at_ms: number, delivery: string, attempts: number,
  condition?: Rule['condition'], threshold?: number, recovery?: number, revision?: number, event_id?: number
}
export type Monitoring = {
  rules: {rule: Rule, active: boolean, last_seen_ms: number}[], events: Entry[], truncated: boolean,
  delivery_enabled: boolean
}
export const format = (n?: number | null) => n == null ? '—' : n.toLocaleString('zh-CN', {maximumFractionDigits: 3})
export const interval = (h: Pick<History, 'from_ms' | 'to_ms' | 'connections'>) => {
  const bands = h.connections.map((c, i) => ({
    ...c, start: Math.max(c.at_ms, h.from_ms), end: h.connections[i + 1]?.at_ms ?? h.to_ms,
  })).filter(c => c.end > c.start)
  const known = bands.reduce((sum, c) => sum + c.end - c.start, 0)
  const online = bands.reduce((sum, c) => sum + (c.online ? c.end - c.start : 0), 0)
  return {bands, known, online, rate: known ? (100 * online / known).toFixed(1) + '%' : '未知'}
}
export function csv(histories: History[]) {
  const header = 'device,point,first_ms,last_ms,boot_id,revision,segment,min,avg,max,count'
  return [header, ...histories.flatMap(h => h.series.map(b => [
    h.device_id, h.point, b.at_ms, b.end_ms, b.boot_id, b.revision, b.segment, b.min, b.avg, b.max, b.count
  ].join(',')))].join('\r\n')
}
