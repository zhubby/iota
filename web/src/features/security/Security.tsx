import { useCallback, useEffect, useState, type RefObject } from 'react'
import { ApiError, type PanelProps, type SiteApi } from '../../api'
import type { Handling } from '../monitor/Monitor'
import { authMetrics, statsMetrics, statusMetrics, time, type Metric } from './metrics'
import { Schedule } from './Schedule'
import { Records } from './Records'
import './security.css'

type Props = PanelProps & { handlingRef: RefObject<Handling | null>, logout: () => void }
type Session = { id: number, actor_id: string, created_at_ms: number, expires_at_ms: number }
type Notice = { text: string, error?: boolean }
const sections = [
  ['sessions', '有效会话'], ['notifications', '我的通知'], ['schedule', '值班排班'],
  ['handovers', '交接审计'], ['security-status', '通知队列与自动归档'], ['incident-stats', '处置时效'],
  ['incidents', '安全事件'], ['dead-letters', '通知死信'], ['policy-audit', '策略变更审计'], ['auth-alerts', '异常认证告警'],
]

function useMetrics<T, V>(api: SiteApi, enabled: boolean, version: number, path: string,
  transform: (data?: T) => V, days = '') {
  const [data, setData] = useState<V>()
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    if (!enabled) return
    const controller = new AbortController()
    const end = Date.now()
    const query = days ? '?from_ms=' + (end - Number(days) * 86400000) + '&to_ms=' + end : ''
    api.get<T>(path + query, controller.signal).then(result => {
      if (controller.signal.aborted) return
      setData(transform(result))
      setFailed(false)
    }).catch(() => {
      if (controller.signal.aborted) return
      setData(undefined)
      setFailed(true)
    })
    return () => controller.abort()
  }, [api, enabled, version, path, transform, days])
  return { values: data ?? transform(), empty: !data, failed }
}

function Metrics({ id, rows, hidden }: { id: string, rows: Metric[], hidden: boolean }) {
  return <dl id={id} hidden={hidden}>{rows.map(([field, label, value, danger]) =>
    <div key={field}><dt>{label}</dt><dd className={danger ? 'error' : ''} id={field}>{value}</dd></div>)}</dl>
}

function Sessions({ api, actor, active, logout, version, refresh }: Props & {version: number, refresh: () => void}) {
  const [sessions, setSessions] = useState<Session[]>([])
  const [message, setMessage] = useState<Notice>()
  const [saving, setSaving] = useState(false)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!active || !actor) return
    const { session_id } = actor
    const controller = new AbortController()
    const { signal } = controller
    setLoading(true)
    setSessions([])
    api.get<{items: Session[]}>('/sessions', signal).then(({items}) => {
      if (signal.aborted) return
      if (!Array.isArray(items) || !items.every(s => Number.isSafeInteger(s.id) && s.id > 0 &&
          typeof s.actor_id === 'string' && (actor.permissions.account_manage || s.actor_id === actor.actor_id))
          || !items.some(s => s.id === session_id && s.actor_id === actor.actor_id)) throw new Error()
      setSessions(items)
    }).catch(() => {
      if (!signal.aborted) setMessage({text: '无法读取会话，请刷新重试。', error: true})
    }).finally(() => { if (!signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [api, active, actor, version])

  async function revoke(session: Session) {
    if (saving || !active || !actor) return
    if (session.id === actor.session_id) return logout()
    if (!window.confirm('撤销 ' + session.actor_id + ' 的会话 #' + session.id + '？其他会话不受影响。')) return
    setSaving(true)
    try {
      const {operation} = await api.post('/sessions/' + session.id + '/revoke', {})
      setMessage({text: '已撤销会话 #' + session.id + operation})
    } catch (cause) {
      setMessage({text: cause instanceof ApiError && cause.status === 404
        ? '会话已失效或无权访问。' : '未能确认撤销结果，请核对会话和操作审计。', error: true})
    } finally {
      setSaving(false)
      refresh()
    }
  }

  return <section className="card" aria-labelledby="sessions-heading">
    <div className="section-title">
      <h2 id="sessions-heading">有效会话</h2>
      <button id="refresh-security" className="secondary" onClick={() => { setMessage(undefined); refresh() }}>刷新</button>
    </div>
    <p id="credential-deadline" className="muted">{active && actor?.token_expires_at_ms &&
      (actor.permissions.account_manage ? '全站会话' : '我的会话') + '　个人令牌到期 ' + time(actor.token_expires_at_ms) + '（本地时间）'}</p>
    <p id="security-message" role="status" className={'message ' + (message?.error ? 'error' : 'success')}>
      {loading ? '正在读取会话…' : message?.text}</p>
    <ul id="session-list" className="security-list">{sessions.map(s => {
      const current = s.id === actor?.session_id
      return <li key={s.id}>
        <div><strong>{s.actor_id} · #{s.id}</strong>
          <span className="muted">登录 {time(s.created_at_ms)}　到期 {time(s.expires_at_ms)}</span></div>
        {current && <span className="badge ready">当前会话</span>}
        <button className="secondary" disabled={saving} onClick={() => revoke(s)}>{current ? '退出登录' : '撤销会话'}</button>
      </li>
    })}</ul>
  </section>
}

type MetricProps = Pick<Props, 'api' | 'active'> & {version: number}

function Overview({api, active, version}: MetricProps) {
  const status = useMetrics(api, active, version, '/security/status', statusMetrics)
  const [range, setRange] = useState('')
  const [refresh, setRefresh] = useState(0)
  const stats = useMetrics(api, active, version + refresh, '/security/incident-stats', statsMetrics, range)
  return <>
    <section id="security-status" className="card" aria-labelledby="security-status-heading" hidden={!active}>
      <div className="section-title">
        <h2 id="security-status-heading">通知队列与自动归档</h2><span className="muted">每 15 秒刷新 · 本地时间</span>
      </div>
      <p id="security-status-message" className="message error" role="status">{status.failed && '无法读取通知与归档状态，请刷新重试。'}</p>
      <Metrics id="security-metrics" rows={status.values.metrics} hidden={status.empty}/>
      <div id="escalation-policy" className="muted" hidden={status.empty}>
        <strong>当前升级策略</strong>
        {status.values.escalation.map(([field, value]) => <span key={field} id={'escalation-' + field}>{value}</span>)}
      </div>
    </section>
    <section id="incident-stats" className="card" aria-labelledby="incident-stats-heading" hidden={!active}>
      <div className="section-title">
        <div className="title-group"><h2 id="incident-stats-heading">处置时效</h2><span className="muted">全站 · 按事件建立时间统计</span></div>
        <div className="filter-buttons">
          <select id="stats-window" aria-label="选择处置时效统计范围" value={range} onChange={e => setRange(e.target.value)}>
            <option value="">全部时间</option><option value="1">最近 24 小时</option>
            <option value="7">最近 7 天</option><option value="30">最近 30 天</option>
          </select>
          <button id="refresh-stats" className="secondary" onClick={() => setRefresh(v => v + 1)}>刷新</button>
        </div>
      </div>
      <p id="stats-message" className="message error" role="status">{stats.failed && '无法读取处置时效，请刷新重试。'}</p>
      <Metrics id="stats-metrics" rows={stats.values} hidden={stats.empty}/>
      <p className="muted">超时次数包含历史记录。平均用时只统计已完成相应步骤的事件，无样本显示「—」。</p>
    </section>
  </>
}

function AuthAlerts({api, active, version}: MetricProps) {
  const {values, failed, empty} = useMetrics(api, active, version, '/auth/alerts', authMetrics)
  return <section id="auth-alerts" className="card" aria-labelledby="auth-alerts-heading" hidden={!active}>
    <div className="section-title">
      <h2 id="auth-alerts-heading">异常认证告警</h2><span className="muted" id="policy-revision">{values.revision}</span>
    </div>
    <Metrics id="auth-policy" rows={values.metrics} hidden={empty}/>
    <p id="auth-alerts-message" className={'message' + (failed ? ' error' : '')} role="status">
      {failed ? '无法读取认证策略和告警，请刷新重试。' : values.items?.length === 0 && '近期没有达到阈值的认证失败。'}</p>
    <ul id="auth-alerts-list" className="security-list">{values.items?.map((item, index) =>
      <li key={index}>
        <div><strong>{item.failures} 次认证失败</strong><span className="muted">{item.detail}</span></div>
        <div className="auth-sources">{item.sources.map(s => <span key={s.source}>{s.source} · {s.failures} 次</span>)}</div>
      </li>)}</ul>
  </section>
}

export function Security(props: Props) {
  // Closing the view also clears the forms, pending retries and history cursors.
  return <SecurityView key={String(props.active)} {...props}/>
}

function SecurityView(props: Props) {
  const { actor, active, api, handlingRef } = props
  const audit = !!(active && actor?.permissions.audit_read)
  const [version, setVersion] = useState(0)
  const [records, setRecords] = useState(0)
  const [poll, setPoll] = useState(0)
  const refresh = useCallback(() => setVersion(v => v + 1), [])
  const refreshIncidents = useCallback(() => setRecords(v => v + 1), [])
  useEffect(() => {
    if (!active) return
    function visible() { if (!document.hidden) refresh() }
    document.addEventListener('visibilitychange', visible)
    const timer = audit ? window.setInterval(() => { if (!document.hidden) setPoll(v => v + 1) }, 15000) : undefined
    return () => {
      document.removeEventListener('visibilitychange', visible)
      window.clearInterval(timer)
    }
  }, [active, audit, refresh])
  const links = sections.filter(([key]) => key === 'sessions' || (audit && (key !== 'notifications' || actor?.permissions.alert_handle)))
  return <div id="security-panel" className="workspace" hidden={!active}>
    <div className="page-title">
      <h1>会话安全</h1>
      <select id="security-jump" aria-label="跳转到安全模块" value="" hidden={links.length < 2} onChange={event => {
        const heading = document.getElementById(event.target.value)
        if (!heading) return
        heading.tabIndex = -1
        heading.focus({preventScroll: true})
        heading.scrollIntoView({block: 'start'})
      }}>
        <option value="">跳转到模块</option>
        {links.map(([key, label]) => <option key={key} value={key + '-heading'}>{label}</option>)}
      </select>
    </div>
    <Sessions {...props} version={version} refresh={refresh}/>
    <Schedule {...props} active={audit} refreshKey={version + records} refreshIncidents={refreshIncidents}/>
    <Overview active={audit} api={api} version={version + records + poll}/>
    <Records {...props} active={audit} handlingRef={handlingRef} refreshKey={version + records} onChange={refreshIncidents}/>
    <AuthAlerts active={audit} api={api} version={version + poll}/>
  </div>
}
