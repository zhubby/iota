import { useCallback, useEffect, useRef, useState } from 'react'
import { Activity, RefreshCw, RotateCcw, Send } from 'lucide-react'
import { errorMessage, type PanelProps } from '../../api'
import { requestId, timestamp } from '../monitor/alerts'
import {
  actions, sameSettings, states, validSettings, validView,
  type Action, type Change, type Effective, type Job, type Sampling, type View,
} from './model'
import './configuration.css'

const path = '/linux-agent/configuration'
const fields = [
  ['interval_ms', '采样间隔', 'ms'], ['low_bytes', '低空间告警阈值', 'B'], ['recover_bytes', '恢复阈值', 'B'],
] as const

export function Configuration(props: PanelProps) {
  const { actor, active } = props
  if (!actor || !active) return null
  return <Workspace key={[actor.site_id, actor.actor_id, actor.account_revision].join('/')} {...props}/>
}

function Workspace({actor, api, notify}: PanelProps) {
  const [data, setData] = useState<View>()
  const [failure, setFailure] = useState('')
  const [posting, setPosting] = useState(false)
  const [uncertain, setUncertain] = useState<Change>()
  const read = useRef<AbortController | null>(null)
  const write = useRef<AbortController | null>(null)
  const site = actor!.site_id
  const admin = actor!.roles.includes('admin')
  const refresh = useCallback(async () => {
    read.current?.abort()
    const request = new AbortController()
    read.current = request
    try {
      const next = await api.get<View>(path, request.signal)
      if (request.signal.aborted) return
      if (!validView(next, site)) throw new Error('设备配置读回格式异常')
      setFailure('')
      setData(next)
      setUncertain(change => next.jobs.some(j => j.request.change.request_id === change?.request_id) ? undefined : change)
    } catch (e) {
      if (!request.signal.aborted) setFailure(errorMessage(e))
    } finally {
      if (read.current === request) read.current = null
    }
  }, [site, api])
  const pending = data?.jobs[0]?.status === 'pending'
  useEffect(() => {
    void refresh()
    const timer = setInterval(() => {
      if (!document.hidden && !read.current && !write.current) void refresh()
    }, pending ? 1200 : 5000)
    return () => { clearInterval(timer); read.current?.abort() }
  }, [refresh, pending])
  useEffect(() => () => write.current?.abort(), [])
  const current = data?.current
  const blocked = posting || !!failure || !data?.ready || pending || !admin
  async function submit(action: Action, retry?: Change) {
    if (blocked || !current || write.current) return
    const input = retry ?? {
      request_id: requestId(), boot_id: current.boot_id, expected_revision: current.effective.revision, action,
    }
    const request = new AbortController()
    write.current = request
    setPosting(true)
    try {
      const {data: result, operation} = await api.post<Job>(path, input, undefined, request.signal)
      if (request.signal.aborted) return
      if (result.request.change.request_id !== input.request_id) throw new Error('请求编号不匹配')
      setUncertain(undefined)
      notify('配置请求 #' + result.request.job_id + ' · ' + states[result.status] + operation)
    } catch (error) {
      if (request.signal.aborted) return
      if (!(error instanceof Error && 'status' in error && [400, 409].includes(Number(error.status)))) setUncertain(input)
      else setUncertain(undefined)
      notify(errorMessage(error), 'error')
    } finally {
      if (!request.signal.aborted) {
        await refresh()
        setPosting(false)
        write.current = null
      }
    }
  }
  return <section id="configuration-panel" className="workspace sampler" aria-label="采样配置">
    <header className="page-title">
      <div className="title-group">
        <h1>采样配置</h1>
        {data && <span className={'badge ' + (failure || !data.ready ? 'warning' : 'ready')}>
          {failure ? '读回中断' : data.ready ? '已连接' : data.target ? '等待读回' : '未启用'}
        </span>}
      </div>
      <button className="secondary" disabled={posting} onClick={refresh}><RefreshCw/>刷新记录</button>
    </header>
    {failure && <p className="message error" role="alert">{failure}，请刷新后核对。</p>}
    {!data && !failure && <p role="status">正在读取采样配置…</p>}
    {data && !data.target && <article className="card">
      <h2>本站未启用远程采样配置</h2>
      <p className="message">需要在站点和 Linux Agent 两端开启配置通道，并授权对应的 MQTT 主题。日常监测可在「Linux Agent」查看。</p>
    </article>}
    {data?.target && <>
      <article className="card">
        <div className="section-title"><h2>{data.target.device_id} · {data.target.agent_id}</h2>
          <span className="muted">{current ? '连接代次 ' + current.boot_id + ' · 配置版本 ' + current.effective.revision : '暂无设备读回'}</span>
        </div>
        {!data.ready && <p className="message warning">还没有当前连接的有效读回。上次记录仅供参考，配置操作已暂停。</p>}
        {current && <>
          <dl className="sampler-grid">
            {fields.map(([key, label, unit]) => <div key={key}><dt>{label}</dt>
              <dd>{current.effective.settings[key].toLocaleString()} <small>{unit}</small></dd></div>)}
          </dl>
          <div className="section-title"><p className="muted">最近读回 · {timestamp(data.received_at_ms)}</p>
            {admin && <div className="sampler-actions">
              <button className="secondary" disabled={blocked || !!uncertain} onClick={() => submit({kind:'read'})}><RefreshCw/>读回配置</button>
              <button className="secondary" disabled={blocked || !!uncertain} onClick={() => submit({kind:'sample'})}><Activity/>立即采样</button>
            </div>}
          </div>
          {admin ? <Editor key={current.boot_id + '/' + current.effective.revision}
            effective={current.effective} disabled={blocked || !!uncertain} submit={submit}/> :
            <p className="muted">当前账号只读。仅管理员可下发采样请求。</p>}
          {uncertain && <div role="alert" className="message warning">请求结果未知。请先核对最近记录。
            <button className="secondary" disabled={blocked} onClick={() => submit(uncertain.action, uncertain)}>用原请求号重试</button>
          </div>}
        </>}
      </article>
      <History jobs={data.jobs}/>
    </>}
  </section>
}

function Editor({effective, disabled, submit}: {effective: Effective, disabled: boolean, submit: (a: Action) => void}) {
  const [settings, setSettings] = useState<Sampling>(effective.settings)
  const [review, setReview] = useState<Action>()
  const target = review?.kind === 'apply' ? review.settings : effective.previous
  return <form onSubmit={e => { e.preventDefault(); if (!disabled && validSettings(settings)) setReview({kind:'apply',settings}) }}>
    <h3>修改采样参数</h3>
    <div className="form-grid">
      {fields.map(([key,label,unit]) => <label key={key}>{label}（{unit}）
        <input type="number" min={key === 'interval_ms' ? 1000 : 1}
          max={key === 'interval_ms' ? 3600000 : Number.MAX_SAFE_INTEGER} required
          value={Number.isNaN(settings[key]) ? '' : settings[key]} disabled={disabled}
          onChange={e => { setSettings({...settings, [key]: e.currentTarget.valueAsNumber}); setReview(undefined) }}/>
      </label>)}
    </div>
    <p className={'message ' + (!validSettings(settings) ? 'error' : '')}>
      间隔为 1,000 至 3,600,000 毫秒。可用空间低于告警阈值时触发，达到更高的恢复阈值时解除。
    </p>
    {review && target ? <div className="sampler-review">
      <p>确认{actions[review.kind]} · 新版本 {effective.revision + 1}</p>
      {fields.filter(([key]) => target[key] !== effective.settings[key]).map(([key,label,unit]) =>
        <p key={key}>{label}　{effective.settings[key].toLocaleString()} → {target[key].toLocaleString()} {unit}</p>)}
      <div className="sampler-actions">
        <button type="button" className="secondary" onClick={() => setReview(undefined)}>取消</button>
        <button type="button" disabled={disabled} onClick={() => { submit(review); setReview(undefined) }}>确认{actions[review.kind]}</button>
      </div>
    </div> : <div className="sampler-actions">
      {effective.previous && <button className="secondary" type="button" disabled={disabled} onClick={() => setReview({kind:'rollback'})}><RotateCcw/>回滚上一版</button>}
      <button type="submit" disabled={disabled || !validSettings(settings) || sameSettings(settings,effective.settings)}><Send/>核对变更</button>
    </div>}
  </form>
}

function History({jobs}: {jobs: Job[]}) {
  return <article className="card" aria-live="polite">
    <div className="section-title"><h2>配置记录</h2><span className="muted">最近 25 条 · 15 秒超时</span></div>
    {!jobs.length && <p className="message">暂无采样配置请求。</p>}
    {jobs.map(job => {
      const {job_id, change} = job.request
      const result = job.readback
      return <div className="sampler-job" key={job_id}>
        <strong>#{job_id}　{actions[change.action.kind]}</strong>
        <span className="muted">{timestamp(job.created_at_ms)}</span>
        <span>版本 {change.expected_revision}{result && ' → ' + result.effective.revision}
          {result?.result?.sample_seq && ' · 报告 #' + result.result.sample_seq}</span>
        <span className="muted">派发 {job.attempts} 次</span>
        <span className={'badge ' + (job.status === 'verified' ? 'ready' : job.status === 'pending' ? 'warning' : 'critical')}>{states[job.status]}</span>
      </div>
    })}
  </article>
}
