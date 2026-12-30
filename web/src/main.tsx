import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import {
  ArrowRight, ClipboardList, Cpu, Eye, EyeOff, KeyRound, LogOut, MonitorDot,
  Server, ShieldCheck, Users, Workflow, ChartSpline, BellRing, SlidersHorizontal, Network, PackageCheck, Blocks, Bot,
} from 'lucide-react'
import { describeRoles, SiteSession, type Actor, type PanelProps } from './api'
import fan from './assets/fan.svg'
import './style.css'
import { Devices } from './features/devices/Devices'
import { Automation } from './features/automation/Automation'
import { Accounts } from './features/admin/Accounts'
import { Operations } from './features/admin/Operations'
import { Monitor, type Handling } from './features/monitor/Monitor'
import { Security } from './features/security/Security'

import { History } from './features/telemetry/History'
import { Rules } from './features/telemetry/Rules'
import { Configuration } from './features/configuration/Configuration'
import { Fleet } from './features/fleet/Fleet'
import { Updates } from './features/fleet/Updates'
import { Studio } from './features/studio/Studio'
import { Assistant } from './features/studio/Assistant'

const views = [
  ['devices', '设备管理', Cpu],
  ['history', '历史趋势', ChartSpline],
  ['rules', '告警中心', BellRing],
  ['assistant', '诊断助手', Bot],
  ['studio', '流程画布', Blocks],
  ['flow', '自动化', Workflow],
  ['fleet', '设备接入', Network],
  ['updates', '软件升级', PackageCheck],
  ['configuration', '采样配置', SlidersHorizontal],
  ['agent', 'Linux Agent', MonitorDot],
  ['operations', '操作审计', ClipboardList],
  ['accounts', '账号管理', Users],
  ['security', '会话安全', ShieldCheck],
] as const
type View = typeof views[number][0]

function allowed(view: View, actor: Actor | null) {
  if (!actor) return false
  switch (view) {
    case 'studio':
    case 'flow': return actor.permissions.draft_read
    case 'operations': return actor.permissions.audit_read
    case 'accounts': return !!actor.permissions.account_manage
    case 'security': return !!actor.account_revision
    default: return true
  }
}

function Brand() {
  return <div className="brand inline-flex items-center gap-2">
    <svg width="26" height="28" viewBox="0 0 26 28" aria-hidden="true">
      <path d="M0 28V8h6v20zm10 0V0h6v28zm10 0V11h6v17z" fill="currentColor"/>
      <rect x="20" width="6" height="7" fill="var(--orange)"/>
    </svg>IoTA
  </div>
}

type LoginProps = {
  connected: boolean
  retryAt: number
  api: SiteSession
  notify: PanelProps['notify']
  children: ReactNode
}

function Login({ connected, api, notify, retryAt, children }: LoginProps) {
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [remaining, setRemaining] = useState(0)
  const site = useRef<HTMLInputElement>(null)
  const token = useRef<HTMLInputElement>(null)
  const help = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    if (!retryAt) return
    const timer = window.setInterval(tick, 500)
    function tick() {
      const left = Math.max(0, Math.ceil((retryAt - Date.now()) / 1000))
      setRemaining(left)
      if (!left) window.clearInterval(timer)
    }
    tick()
    return () => window.clearInterval(timer)
  }, [retryAt])

  useEffect(() => {
    function mask() { if (document.hidden) setShow(false) }
    document.addEventListener('visibilitychange', mask)
    return () => document.removeEventListener('visibilitychange', mask)
  }, [])

  useEffect(() => {
    if (connected) help.current?.close()
    else if (!busy && !remaining) token.current?.focus({preventScroll: true})
  }, [connected, busy, remaining])

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy || connected || remaining || !token.current) return
    const id = site.current?.value.trim()
    if (!id || id === '.' || id === '..') return notify('请输入有效的站点 ID', 'error')
    const secret = token.current.value
    token.current.value = ''
    setShow(false)
    setBusy(true)
    notify('')
    try { await api.login(id, secret) } finally { setBusy(false) }
  }

  return <section id="login" aria-labelledby="connection-heading" hidden={connected}>
    <div className="intro">
      <Brand/>
      <div className="instrument">
        <img src={fan} alt=""/>
        <div className="instrument-legend" aria-hidden="true">FAN <i/> 01</div>
      </div>
      <div className="intro-copy">
        <h1>物联网站点工作台</h1>
        <p>设备监测<span/>自动化编排<span/>运行追踪</p>
      </div>
    </div>
    <div className="login-side">
      <div className="login-content">
        <h2 id="connection-heading">连接站点</h2>
        <p>使用站点 ID 和个人访问令牌登录。</p>
        <form id="connection-form" method="post" onSubmit={submit}>
          <div>
            <label htmlFor="site-id">站点 ID</label>
            <div className="field"><Server size={18}/>
              <input id="site-id" ref={site} defaultValue="lab" autoComplete="off" disabled={busy}
                autoCapitalize="none" required spellCheck={false} placeholder="请输入站点 ID"/>
            </div>
          </div>
          <div>
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="token">访问令牌</label>
              <button type="button" id="token-help" aria-haspopup="dialog"
                onClick={() => help.current?.showModal()}>如何获取令牌？</button>
            </div>
            <div className="field"><KeyRound size={18}/>
              <input id="token" type={show ? 'text' : 'password'} ref={token} placeholder="请输入访问令牌"
                required disabled={busy || !!remaining} autoComplete="off" autoCapitalize="none" spellCheck={false}/>
              <button type="button" id="reveal-login-token" aria-pressed={show} onClick={() => setShow(!show)}
                aria-label={show ? '隐藏令牌' : '显示令牌'}>{show ? <EyeOff size={18}/> : <Eye size={18}/>}</button>
            </div>
          </div>
          <button id="connect" type="submit" disabled={busy || !!remaining}>
            {remaining ? remaining + ' 秒后可重试' : busy ? '正在连接…' : '连接工作台'}<ArrowRight size={18}/>
          </button>
        </form>
        <div id="login-status">{children}</div>
        <p className="privacy flex items-center gap-1.5"><ShieldCheck size={16}/>令牌仅在本页内存中使用</p>
      </div>
    </div>
    <dialog className="card" id="help-dialog" aria-labelledby="help-title" ref={help}>
      <h2 id="help-title">获取访问令牌</h2>
      <p>请向站点管理员索取站点 ID 和个人令牌。输入令牌本身，省略 Bearer 前缀。</p>
      <p>在线管理模式下，管理员可在「账号管理」中签发令牌。令牌只显示一次，重新签发会使旧令牌失效。</p>
      <form method="dialog"><button>知道了</button></form>
    </dialog>
  </section>
}

function Panels({ view, logout, navigate, ...props }: Omit<PanelProps, 'active'> & { view: View | null, logout: () => void, navigate: (view: View) => void }) {
  const handlingRef = useRef<Handling>(null)
  const [point, setPoint] = useState<string>()
  return <>
    <Devices {...props} active={view === 'devices'} onHistory={pair => { setPoint(pair); navigate('history'); props.notify('') }}/>
    {view === 'history' && <History {...props} active initial={point}/>}
    {view === 'rules' && <Rules {...props} active/>}
    {view === 'configuration' && <Configuration {...props} active/>}
    {view === 'fleet' && <Fleet {...props} active/>}
    {view === 'updates' && <Updates {...props} active/>}
    <Studio {...props} active={view === 'studio'}/>
    <Assistant {...props} active={view === 'assistant'}/>
    <Automation {...props} active={view === 'flow'}/>
    <Monitor {...props} active={view === 'agent'} securityActive={view === 'security'} handlingRef={handlingRef}/>
    <Operations {...props} active={view === 'operations'}/>
    <Accounts {...props} active={view === 'accounts'}/>
    <Security {...props} logout={logout} active={view === 'security'} handlingRef={handlingRef}/>
  </>
}

function App() {
  const [actor, setActor] = useState<Actor | null>(null)
  const [view, setView] = useState<View | null>(null)
  const [retryAt, setRetryAt] = useState(0)
  const [leaving, setLeaving] = useState(false)
  const [notice, setNotice] = useState({text: '', tone: ''})
  const notify = useCallback<PanelProps['notify']>((text, tone = 'success') => setNotice({text, tone}), [])
  const [api] = useState(() => new SiteSession(next => {
    setActor(next)
    setView(previous => {
      if (!next) return null
      if (previous) return allowed(previous, next) ? previous : 'agent'
      return next.permissions.draft_read ? 'devices' : 'agent'
    })
    notify('')
  }, (message, seconds) => {
    setRetryAt(seconds && Number.isSafeInteger(seconds) && seconds > 0 ? Date.now() + seconds * 1000 : 0)
    notify(message, 'error')
  }))

  useEffect(() => {
    function hide() { api.disconnect() }
    window.addEventListener('pagehide', hide)
    return () => window.removeEventListener('pagehide', hide)
  }, [api])

  useEffect(() => {
    if (!actor?.account_revision) return
    function refresh() { if (!document.hidden) void api.refreshIdentity() }
    const timer = window.setInterval(refresh, 3000)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [api, actor])

  useEffect(() => {
    window.scrollTo(0, 0)
    if (view) {
      const tab = document.getElementById(view + '-view')
      tab?.focus({ preventScroll: true })
      tab?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    }
  }, [view])

  const message = <p id="connection-message" className={'message ' + notice.tone} role="status">{notice.text}</p>
  return <>
    <header id="topbar" hidden={!actor}>
      <div className="topbar">
        <Brand/>
        <nav id="views" aria-label="工作台视图" hidden={!actor}>
          {views.map(([key, label, Icon]) =>
            <button key={key} id={key + '-view'} aria-pressed={key === view} hidden={!allowed(key, actor)}
              aria-controls={key === 'flow' ? 'workspace' : key + '-panel'}
              onClick={() => { setView(key); notify('') }}><Icon size={16}/>{label}</button>)}
        </nav>
        <div className="session">
          <span id="connection-state">{actor ? '站点 · ' + actor.site_id : '未连接'}</span>
          <div id="identity" hidden={!actor}>
            <span id="avatar" aria-hidden="true">{actor?.actor_id[0].toUpperCase()}</span>
            <strong id="actor-label">{actor?.actor_id}</strong>
            <span id="role-label" className="muted">{actor && describeRoles(actor.roles)}</span>
          </div>
          <button id="disconnect" aria-label="断开连接" title="断开连接" hidden={!actor} className="secondary"
            disabled={leaving} onClick={async () => {
              setLeaving(true)
              try { await api.logout() } finally { setLeaving(false) }
            }}><LogOut size={17}/></button>
        </div>
      </div>
    </header>
    <main className="shell">
      <Login connected={!!actor} retryAt={retryAt} notify={notify} api={api}>{!actor && message}</Login>
      <div id="site-status">{actor && message}</div>
      {/* Clear all view state, including open dialogs and one-time credentials, on privilege changes. */}
      <Panels key={actor ? actor.actor_id + '/' + actor.account_revision : 'signed-out'}
        view={view} navigate={setView} logout={() => void api.logout()} actor={actor} api={api} notify={notify}/>
    </main>
  </>
}

createRoot(document.getElementById('root')!).render(<App/>)
