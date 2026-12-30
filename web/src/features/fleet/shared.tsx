import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { RefreshCw } from 'lucide-react'
import { errorMessage, type PanelProps } from '../../api'
import './fleet.css'

type Device = {
  device_id: string, cohort: string, arch: string, state: 'active' | 'pending' | 'retired',
  code_until: number | null, cert_until: number | null, serial: string | null,
  last_seen: number | null, installed: string | null,
}
type Release = { version: string, arch: string, sha256: string, published: number }
type Job = { id: number, device: string, cohort: string, version: string, arch: string, stage: string, changed: number }
type Event = { device: string, action: string, detail: string, at_ms: number }
type View = {
  site_id: string, enrollment_enabled: boolean, updates_enabled: boolean,
  devices: Device[], releases: Release[], jobs: Job[], history: Event[],
}
type Result = { target?: string, count?: number, activation_code?: string, code_until: number }
export const states = new Map([
  ['pending', '待领取'], ['installing', '安装中'], ['healthy', '健康检查通过'], ['rolled_back', '已回退'],
  ['cancelled', '已撤销'], ['failed', '恢复失败'], ['rejected', '校验未通过'], ['rotate', '证书轮换'],
  ['register', '登记'], ['activate', '激活'], ['move', '变更分组'], ['retire', '退役'],
  ['reissue', '重发激活码'], ['rollout', '分批升级'],
])
export const time = (ms?: number | null) => ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '—'

export function useFleet({ api, actor, notify }: PanelProps) {
  const [data, setData] = useState<View>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [secret, setSecret] = useState<Result>()
  const read = useRef<AbortController | null>(null)
  const write = useRef<AbortController | null>(null)
  const site = actor!.site_id
  const refresh = useCallback(async () => {
    read.current?.abort()
    const request = new AbortController()
    read.current = request
    try {
      const next = await api.get<View>('/fleet', request.signal)
      request.signal.throwIfAborted()
      if (next.site_id !== site || ![next.devices, next.releases, next.jobs, next.history].every(Array.isArray))
        throw new Error('站点返回的设备注册信息异常')
      setData(next)
      setError('')
      setSecret(old => old && next.devices.some(d => d.device_id === old.target &&
        d.state === 'pending' && d.code_until === old.code_until && old.code_until > Date.now()) ? old : undefined)
    } catch (e) {
      if (!request.signal.aborted) setError(errorMessage(e))
    } finally {
      if (read.current === request) read.current = null
    }
  }, [site, api])
  useEffect(() => {
    void refresh()
    const timer = window.setInterval(() => {
      if (!document.hidden && !read.current && !write.current) void refresh()
    }, 10000)
    return () => { clearInterval(timer); read.current?.abort(); write.current?.abort() }
  }, [refresh])
  const admin = actor!.roles.includes('admin')
  async function submit(body: unknown, message: string, release = false) {
    if (busy || !admin || error || write.current) return false
    read.current?.abort()
    const request = new AbortController()
    write.current = request
    setBusy(true)
    try {
      const { data: response, operation } = await api.post<Result>(release ? '/fleet/releases' : '/fleet', body, undefined, request.signal)
      request.signal.throwIfAborted()
      if (response.activation_code) setSecret(response)
      notify(message + (response.count ? ' · ' + response.count + ' 台' : '') + operation)
      return true
    } catch (e) {
      if (!request.signal.aborted) notify(errorMessage(e) + '，请核对最新记录后再操作。', 'error')
      return false
    } finally {
      if (!request.signal.aborted) {
        await refresh()
        write.current = null
        setBusy(false)
      }
    }
  }
  return { admin, data, error, busy, submit, refresh, secret, clear: () => setSecret(undefined) }
}

export function Page({ title, state, children }: { title: string, state: ReturnType<typeof useFleet>, children: ReactNode }) {
  return <section id={title === "软件升级" ? "updates-panel" : "fleet-panel"} className="workspace fleet-console" aria-label={title}>
    <header className="page-title">
      <div className="title-group"><h1>{title}</h1>{!state.admin && <span className="badge">只读</span>}</div>
      <button className="secondary" disabled={state.busy} onClick={state.refresh}><RefreshCw/>刷新记录</button>
    </header>
    {state.error && <p role="alert" className="message error">{state.error}，请刷新后重试。</p>}
    {!state.data && !state.error && <p role="status">正在读取站点记录…</p>}
    {children}
  </section>
}
