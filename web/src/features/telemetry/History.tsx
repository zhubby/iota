import { useEffect, useState } from 'react'
import { Download, RefreshCw } from 'lucide-react'
import { errorMessage, type PanelProps } from '../../api'
import { timestamp } from '../monitor/alerts'
import type { Snapshot } from '../devices/model'
import { Journal } from './Rules'
import { csv, format, interval, type History as Data, type Monitoring, type Entry } from './model'
import './telemetry.css'

const ranges = [[1, '1 小时'], [6, '6 小时'], [24, '24 小时'], [168, '7 天'], [720, '30 天'], [0, '自定义']] as const
const local = (ms: number) => new Date(ms - new Date(ms).getTimezoneOffset() * 60000).toISOString().slice(0, 16)
const key = (h: Data) => h.device_id + '/' + h.point

function save(histories: Data[]) {
  const url = URL.createObjectURL(new Blob([csv(histories)], {type: 'text/csv;charset=utf-8'}))
  const link = document.createElement('a')
  link.href = url
  link.download = 'iota-history-' + histories[0].from_ms + '.csv'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function Plot({data: h, events, unit}: {data: Data, events: Entry[], unit?: string}) {
  const [cursor, setCursor] = useState<number>()
  const mixed = h.series.some(b => b.revision !== h.series[0].revision)
  const low = h.min ?? 0, high = h.max ?? 0
  const x = (t: number) => 1000 * (t - h.from_ms) / (h.to_ms - h.from_ms)
  const y = (n: number) => high === low ? 100 : 182 - 164 * (n - low) / (high - low)
  const {bands, known, rate} = interval(h)
  const selected = cursor === undefined ? undefined : h.series.reduce((best, b) =>
    !best || Math.abs(x(b.at_ms) - cursor) < Math.abs(x(best.at_ms) - cursor) ? b : best, h.series[0])
  const path = h.series.map((b, i) => (h.series[i-1]?.segment === b.segment ? 'L' : 'M') + x(b.at_ms) + ' ' + y(b.avg)).join(' ')
  const related = events.filter(e => e.device_id === h.device_id && (!e.point || e.point === h.point))
  const number = (n: number | null) => format(n) + (n == null || mixed || !unit ? '' : ' ' + unit)
  return <article className="card telemetry-plot">
    <div className="section-title"><h2>{h.device_id} / {h.point}{!mixed && unit && <small className="muted">{unit}</small>}</h2>
      <span className="muted">已知时段在线率 {rate}{known < h.to_ms - h.from_ms && ' · 含未知区间'}</span></div>
    <div className="telemetry-stats">
      {([['末值', format(h.last)], ['最低', mixed ? '—' : format(h.min)], ['平均', mixed ? '—' : format(h.avg)], ['最高', mixed ? '—' : format(h.max)], ['样本', format(h.count)]] as const)
        .map(([label, value]) => <div key={label}><span>{label}</span><strong>{value}</strong></div>)}
    </div>
    {mixed && <p className="message warning">区间跨越清单版本，图中显示各段原值。请核对单位后分段查看统计。</p>}
    <div className="telemetry-chart">
      <svg viewBox="0 0 1000 218" preserveAspectRatio="none" role="img" aria-label={key(h) + ' 时间曲线，' + h.count + ' 个样本'}
        onPointerMove={e => {const rect = e.currentTarget.getBoundingClientRect(); setCursor((e.clientX - rect.left) * 1000 / rect.width)}}
        onPointerLeave={() => setCursor(undefined)}>
        {Array.from({length: 9}, (_, i) => <path key={i} d={'M' + 125*i + ' 0v200'} stroke="var(--border)" strokeDasharray="2 5"/>)}
        {[18,59,100,141,182].map(n => <path key={n} d={'M0 ' + n + 'h1000'} stroke="var(--border)" strokeDasharray="3 5"/>)}
        <rect y={206} width={1000} height={8} fill="var(--border)"/>
        {bands.map((c,i) => <g key={i}>
          {!c.online && <rect x={x(c.start)} width={x(c.end)-x(c.start)} height={200} fill="var(--danger)" opacity=".09"/>}
          <rect x={x(c.start)} y={206} width={x(c.end)-x(c.start)} height={8} fill={c.online ? 'var(--success)' : 'var(--danger)'}/>
        </g>)}
        {related.map(e => <path key={e.id} d={'M' + x(e.received_at_ms) + ' 0v200'} stroke="var(--warning)" strokeWidth={2} strokeDasharray="5 4"/>)}
        {h.series.map((b,i) => <path key={i} d={'M' + x(b.at_ms) + ' ' + y(b.min) + 'V' + y(b.max) + 'M' + x(b.at_ms) + ' ' + y(b.avg) + 'h.1'}
          stroke="var(--accent)" strokeLinecap="round" opacity=".65" strokeWidth={3}/>)}
        <path d={path} stroke="var(--accent)" fill="none" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
        {selected && <path d={'M' + x(selected.at_ms) + ' 0v200'} stroke="var(--ink)" strokeWidth={1.5}/>}
      </svg>
      {!h.count && <span>所选时间段没有样本</span>}
    </div>
    <div className="telemetry-axis"><span>{timestamp(h.from_ms).slice(0,16)}</span><span>{timestamp(h.to_ms).slice(0,16)}</span></div>
    <p className="muted">{selected ? timestamp(selected.at_ms) + ' · 均值 ' + number(selected.avg) + ' · 范围 ' + format(selected.min) + ' – ' + number(selected.max) + ' · ' + selected.count + ' 个样本'
      : '橙线为均值，竖线为极值范围，虚线标记告警。底部绿条为在线，红条为离线，灰条为未知。'}</p>
    <details><summary>连接记录 · {h.connections.length}</summary>
      {h.connections.map((c, i) => <p className="muted" key={i}>{timestamp(c.at_ms)}　{c.online ? '在线' : '离线'}　代次 {c.boot_id}{c.at_ms < h.from_ms && ' · 区间开始前'}</p>)}
    </details>
  </article>
}

export function History({api, initial}: PanelProps & {initial?: string}) {
  const [devices,setDevices] = useState<Snapshot['devices']>([])
  const [target,setTarget] = useState(initial || '')
  const [compare,setCompare] = useState('')
  const [hours,setHours] = useState(1)
  const [start,setStart] = useState(() => local(Date.now() - 3600000))
  const [end,setEnd] = useState(() => local(Date.now()))
  const [version,refresh] = useState(0)
  const [auto,setAuto] = useState(false)
  const [error,setError] = useState('')
  const [catalogError,setCatalogError] = useState('')
  const [data,setData] = useState<{plots: Data[], journal: Monitoring}>()
  const [busy,setBusy] = useState(false)
  const options = devices.flatMap(d => d.points.map(p => d.device_id + '/' + p))
  useEffect(() => {
    const req = new AbortController()
    api.get<Snapshot>('/devices', req.signal).then(({devices}) => {
      if (req.signal.aborted) return
      setCatalogError('')
      setDevices(devices)
      const first = devices.flatMap(d => d.points.map(p => d.device_id + '/' + p))[0]
      setTarget(old => old || first || '')
    }).catch(e => { if (!req.signal.aborted) setCatalogError(errorMessage(e)) })
    return () => req.abort()
  }, [api,version])
  useEffect(() => {
    if (!target) return
    const req = new AbortController()
    const {signal} = req
    const to = hours ? Date.now() : Date.parse(end)
    const from = hours ? to - hours*3600000 : Date.parse(start)
    setData(undefined)
    setBusy(false)
    if (!(from >= 0 && from < to && to - from <= 31 * 86400000)) {
      setError('结束时间必须晚于开始时间，跨度最多 31 天。')
      return
    }
    setBusy(true)
    setError('')
    const windowQuery = new URLSearchParams({from_ms: String(from), to_ms: String(to)})
    const reads = [target,compare].filter(Boolean).map(async pair => {
      const [device_id,point] = pair.split('/')
      const query = new URLSearchParams({device_id, point, buckets:'360'})
      const result = await api.get<Data>('/history?' + query + '&' + windowQuery, signal)
      if (key(result) !== pair || result.from_ms !== from || result.to_ms !== to) throw new Error('历史查询范围不一致')
      return result
    })
    Promise.all([Promise.all(reads),api.get<Monitoring>('/monitoring?' + windowQuery,signal)])
      .then(([plots,journal]) => { if (!signal.aborted) setData({plots,journal}) })
      .catch(e => { if (!signal.aborted) setError(errorMessage(e)) })
      .finally(() => { if (!signal.aborted) setBusy(false) })
    return () => req.abort()
  },[api,target,compare,hours,start,end,version])
  useEffect(() => {
    if (!auto || !hours || busy) return
    const id = window.setInterval(() => { if (!document.hidden) refresh(v => v + 1) },15000)
    return () => window.clearInterval(id)
  },[auto,hours,busy])
  return <section id="history-panel" className="workspace">
    <div className="page-title"><div className="title-group"><h1>历史趋势</h1><span className="muted">按站点收件时间</span></div>
      <div className="telemetry-actions">
        <button className="secondary" onClick={() => refresh(v => v+1)} disabled={busy}><RefreshCw/>刷新</button>
        <button onClick={() => data && save(data.plots)} disabled={!data?.plots.some(h => h.count)}><Download/>导出 CSV</button>
      </div></div>
    <div className="card telemetry-controls">
      <div className="form-grid">
        <label>设备与点位<select id="history-target" value={target} onChange={e => {setTarget(e.target.value); if (e.target.value === compare) setCompare('')}}>
          {target && !options.includes(target) && <option>{target}</option>}
          {options.map(k => <option key={k}>{k}</option>)}</select></label>
        <label>对比点位<select id="history-compare" value={compare} onChange={e => setCompare(e.target.value)}>
          <option value="">不对比</option>{options.filter(k => k !== target).map(k => <option key={k}>{k}</option>)}</select></label>
        <label className="check"><input type="checkbox" checked={auto && !!hours} disabled={!hours} onChange={e => setAuto(e.target.checked)}/>每 15 秒刷新</label>
      </div>
      <div className="telemetry-actions">{ranges.map(([n,label]) =>
        <button key={n} className={hours !== n ? 'secondary':''} aria-pressed={hours === n} onClick={() => setHours(n)}>{label}</button>)}</div>
      {!hours && <div className="form-grid">
        <label>开始时间<input type="datetime-local" value={start} onChange={e => setStart(e.target.value)}/></label>
        <label>结束时间（不含）<input type="datetime-local" value={end} onChange={e => setEnd(e.target.value)}/></label>
      </div>}
      <p role="status" className={error || catalogError ? 'message error':'muted'}>{catalogError || error || (busy ? '正在汇总样本…' : !target ? '站点暂无可查询点位' : '')}</p>
    </div>
    {data && <><div className="telemetry-plots">{data.plots.map(h => <Plot key={key(h)} data={h} events={data.journal.events}
      unit={devices.find(d => d.device_id === h.device_id && d.manifest_revision === h.series.at(-1)?.revision)?.units?.[h.point]}/>)}</div>
      <Journal data={data.journal} title="同期站点告警"/></>}
  </section>
}
