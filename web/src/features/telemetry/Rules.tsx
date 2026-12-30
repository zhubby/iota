import { useEffect, useState, type FormEvent } from 'react'
import { Plus, RefreshCw } from 'lucide-react'
import { errorMessage, type PanelProps } from '../../api'
import { events, timestamp } from '../monitor/alerts'
import type { Snapshot } from '../devices/model'
import { format, type Monitoring, type Rule } from './model'

const delivery: Record<string,string> = {sent:'已发送',pending:'待发送',failed:'重试耗尽',muted:'静默',paused:'目标已变更',local:'仅站内'}
const status: Record<string,string> = {triggered:'触发',recovered:'恢复',disabled:'已停用'}
const condition = {high:'高于或等于',low:'低于或等于',offline:'失联秒数'}
export function Journal({data,title}: {data: Monitoring, title:string}) {
  const [filter,setFilter] = useState('')
  const rows = data.events.filter(e => [e.device_id,e.rule,e.point,e.code].some(s => s?.includes(filter)))
  return <article className="card">
    <div className="section-title"><h2>{title}</h2><input className="journal-filter" placeholder="筛选设备、规则或点位" aria-label="筛选告警" type="search"
      value={filter} onChange={e => setFilter(e.target.value)}/></div>
    {data.truncated && <p className="message warning">仅显示最近 200 条，缩短历史查询的时间范围可查看较早记录。</p>}
    {!rows.length && <p className="muted">暂无匹配的告警</p>}
    {rows.map(e => <div className="journal-row" key={e.id}>
      <div><span className={'badge ' + (['recovered','disk_recovered'].includes(e.code) ? 'ready' : e.severity || '')}>
        {status[e.code] || events.get(e.code)?.[0] || e.code}</span></div>
      <div><strong>{e.device_id}{e.point && ' / ' + e.point}</strong>
        <p>{e.rule && e.rule + ' · v' + e.revision}{e.value != null && ' · ' + format(e.value)}
          {e.event_id && ' · 事件 #' + e.event_id}</p>
        {e.condition && <p>{condition[e.condition]} {format(e.threshold)}{e.condition !== 'offline' && ' · 恢复值 ' + format(e.recovery)}</p>}</div>
      <div>发生　{timestamp(e.occurred_at_ms)}<p>收到　{timestamp(e.received_at_ms)}</p></div>
      <div>{delivery[e.delivery] || e.delivery}{e.attempts > 0 && ' · ' + e.attempts + ' 次'}
        <p>{e.received_at_ms < e.occurred_at_ms ? '设备时钟超前' : '相差 ' + format(e.received_at_ms - e.occurred_at_ms) + ' ms'}</p></div>
    </div>)}
  </article>
}

export function Rules({api,actor,notify}: PanelProps) {
  const [data,setData] = useState<Monitoring>()
  const [devices,setDevices] = useState<Snapshot['devices']>([])
  const [edit,setEdit] = useState<Rule>()
  const [version,refresh] = useState(0)
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const admin = actor?.roles.includes('admin')
  const current = devices.find(d => d.device_id === edit?.device_id)
  useEffect(() => {
    const req = new AbortController()
    Promise.all([api.get<Monitoring>('/monitoring',req.signal), api.get<Snapshot>('/devices',req.signal)])
      .then(([summary,list]) => {
        if (req.signal.aborted) return
        setData(summary)
        setDevices(list.devices)
        setError('')
      }).catch(e => {if (!req.signal.aborted) setError(errorMessage(e))})
    const timer = setTimeout(() => { if (!req.signal.aborted) refresh(v => v+1) },15000)
    return () => {clearTimeout(timer); req.abort()}
  },[api,version])
  async function save(rule: Rule) {
    if (busy || !admin) return
    setBusy(true)
    try {
      const result = await api.post<Rule>('/monitoring', rule)
      setEdit(undefined)
      notify(result.data.id + ' 已保存 · 版本 ' + result.data.revision + result.operation)
    } catch (e) { notify(errorMessage(e),'error') }
    finally { setBusy(false); refresh(v => v+1) }
  }
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!edit) return
    const form = new FormData(e.currentTarget)
    const threshold = Number(form.get('threshold'))
    const recovery = Number(form.get('recovery'))
    if (edit.condition === 'high' && threshold <= recovery || edit.condition === 'low' && threshold >= recovery) {
      notify('高值告警的恢复值应低于触发值，低值告警则应高于触发值。','error')
      return
    }
    void save({...edit,threshold,recovery})
  }
  function add() {
    const first = devices[0]
    setEdit({id:'',revision:0,device_id:first.device_id,point:first.points[0] || '',condition:'high',
      threshold:90,recovery:80,severity:'warning',enabled:true,muted_until_ms:0})
  }
  return <section id="rules-panel" className="workspace">
    <div className="page-title"><div className="title-group"><h1>告警中心</h1>
      {data && <span className="muted">{data.delivery_enabled ? 'Webhook 已启用' : '仅站内记录'} · 每 15 秒刷新</span>}</div>
      <div className="telemetry-actions"><button className="secondary" onClick={() => refresh(v => v + 1)}><RefreshCw/>刷新</button>
        {admin && <button onClick={add} disabled={!devices.length || busy || !!edit}><Plus/>新增规则</button>}</div></div>
    {error && <p className="message error" role="alert">{error}</p>}
    {edit && <form className="card telemetry-controls" onSubmit={submit} key={edit.revision + '-' + edit.condition}>
      <h2>{edit.revision ? '修改规则 · v' + edit.revision : '新增规则'}</h2>
      <div className="form-grid">
        <label>规则 ID<input id="rule-id" value={edit.id} disabled={!!edit.revision} required pattern="[a-z][a-z0-9_\-]{0,47}"
          placeholder="如 cpu-high" onChange={e => setEdit({...edit,id:e.target.value})}/></label>
        <label>设备<select disabled={!!edit.revision} value={edit.device_id} onChange={e => setEdit({...edit,device_id:e.target.value,
          point:edit.condition === 'offline' ? '' : devices.find(d => d.device_id === e.target.value)?.points[0] || ''})}>
          {devices.map(d => <option key={d.device_id}>{d.device_id}</option>)}</select></label>
        <label>条件<select id="rule-condition" value={edit.condition} disabled={!!edit.revision} onChange={e => {
          const next = e.target.value as Rule['condition']
          setEdit({...edit,condition:next,point:next === 'offline' ? '' : current?.points[0] || '',
            threshold:next === 'offline' ? 60 : next === 'high' ? 90 : 10, recovery:next === 'high' ? 80 : 20})
        }}>{Object.entries(condition).map(([k,v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        {edit.condition !== 'offline' && <label>点位<select required disabled={!!edit.revision} value={edit.point}
          onChange={e => setEdit({...edit,point:e.target.value})}>{current?.points.map(p => <option key={p}>{p}</option>)}</select></label>}
        <label>{edit.condition === 'offline' ? '超时秒数（5–86400）':'触发值'}
          <input name="threshold" type="number" required defaultValue={edit.threshold}
            {...(edit.condition === 'offline' ? {min:5,max:86400,step:1}:{step:'any'})}/></label>
        {edit.condition !== 'offline' && <label>恢复值<input type="number" name="recovery" required step="any" defaultValue={edit.recovery}/></label>}
        <label>级别<select value={edit.severity} onChange={e => setEdit({...edit,severity:e.target.value as Rule['severity']})}>
          <option value="warning">警告</option><option value="critical">严重</option></select></label>
      </div>
      <div className="telemetry-actions"><button disabled={busy}>保存规则</button><button className="secondary" disabled={busy} type="button" onClick={() => setEdit(undefined)}>取消</button></div>
    </form>}
    <article className="card"><div className="section-title"><h2>监测规则</h2><span className="muted">{admin ? '静默期间保留触发与恢复记录' : '仅管理员可修改'}</span></div>
      {data && !data.rules.length && <p className="muted">{devices.length ? '尚未配置规则' : '设备上报清单后可添加规则'}</p>}
      {data?.rules.map(({rule:r,active}) => <div className="metric-rule" key={r.id}>
        <div><strong>{r.id}</strong>　<span className={'badge ' + (active ? r.severity : r.enabled ? 'ready':'')}>{active ? '告警中' : r.enabled ? '监测中':'已停用'}</span>
          <p>{r.device_id}{r.point && ' / ' + r.point}　{condition[r.condition]} {format(r.threshold)}{r.point && ' · 恢复 ' + format(r.recovery)}　{r.severity === 'warning' ? '警告' : '严重'}</p>
          {r.muted_until_ms > Date.now() && <p>静默至 {timestamp(r.muted_until_ms)}</p>}</div>
        {admin && <div className="telemetry-actions">
          <button className="secondary" disabled={busy || !!edit} onClick={() => setEdit(r)}>修改</button>
          <button className="secondary" disabled={busy || !!edit || !r.enabled} onClick={() => save({...r,muted_until_ms:r.muted_until_ms > Date.now() ? 0 : Date.now()+3600000})}>
            {r.muted_until_ms > Date.now() ? '解除静默':'静默 1 小时'}</button>
          <button className="secondary" disabled={busy || !!edit} onClick={() => save({...r,enabled:!r.enabled})}>{r.enabled ? '停用':'启用'}</button>
        </div>}
      </div>)}
    </article>
    {data && <Journal data={data} title="事件复盘"/>}
  </section>
}
