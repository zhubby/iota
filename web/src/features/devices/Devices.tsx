import { useRef, useState } from 'react'
import {
  ChevronRight, Cpu, Fan, RefreshCw, Search, Server, Thermometer, WifiOff,
} from 'lucide-react'
import type { PanelProps } from '../../api'
import rack from '../../assets/rack.svg'
import fan from '../../assets/fan.svg'
import { useDevices } from './useDevices'
import {
  capability, matches, pointValue, reading, sampledAt, scopes, type Row, type Scope,
} from './model'
import './devices.css'

const commands = new Map([
  ['awaiting_ack', '等待回执'], ['awaiting_readback', '等待读回'], ['confirmed', '已读回'],
  ['unknown', '结果未知'], ['rejected', '已拒绝'], ['expired', '已过期'],
])
const pageSize = 20
const pointNames = new Map([
  ['rpm', '转速'], ['temperature', '温度'], ['power', '电源'], ['humidity', '湿度'], ['voltage', '电压'],
])

function pointName(id: string) {
  return pointNames.get(id) ?? id
}

function Trend({ values }: { values: number[] }) {
  const low = Math.min(...values)
  const high = Math.max(...values)
  if (values.length < 2) return <span className="muted">{values.length ? '样本不足' : '—'}</span>
  const points = values.map((value, i) => [
    2 + 116 * i / (values.length - 1),
    high === low ? 16 : 28 - (value - low) / (high - low) * 24,
  ].join(',')).join(' ')
  return <svg className="spark" role="img" viewBox="0 0 120 32" preserveAspectRatio="none"
    aria-label={'本次会话 ' + values.length + ' 个样本，最低 ' + low + '，最高 ' + high}>
    <path d="M0 28H120M0 16H120M0 4H120" stroke="var(--border)" strokeDasharray="2 3" strokeWidth=".9"/>
    <polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" vectorEffect="non-scaling-stroke"/>
  </svg>
}

function Details({ row, confirm, confirming, onHistory }: {
  onHistory: (pair: string) => void,
  row: Row, confirm?: (row: Row) => void, confirming: boolean
}) {
  const { primary, trend, last_report, catalog } = row
  return <div className="device-detail">
    {primary && trend.length > 0 && <div className="instrument-row">
      {primary === 'rpm' && <img src={fan} alt=""/>}
      <div><span className="muted">{pointName(primary)}</span><strong>{pointValue(row, primary)}</strong></div>
      <div className="expanded-trend">
        <span>会话趋势 · {trend.length} 次采样</span>
        {trend.length > 1
          ? <><Trend values={trend}/><span>最低 {Math.min(...trend)}　最高 {Math.max(...trend)}　按采样顺序</span></>
          : <span>收到下一份数值报告后显示曲线</span>}
      </div>
    </div>}
    <div>
      <h3>点位 · {!last_report ? '暂无采样' : row.online ? '最近采样' : '离线前采样'}</h3>
      <dl>{row.points.map(point => {
        const cap = capability(row, point)
        return <div key={point}><dt>{point}{cap && (cap.writable ? ' · 可读写' : ' · 只读')}</dt>
          <dd><button type="button" className="device-history" onClick={() => onHistory(row.device_id + '/' + point)}
            aria-label={'查看 ' + point + ' 历史趋势'}>{pointValue(row, point)}</button></dd></div>
      })}</dl>
    </div>
    <div><h3>设备信息</h3>
      <dl>
        <div><dt>连接代次</dt><dd>{row.boot_id ?? '—'}</dd></div>
        <div><dt>报告序号</dt><dd>{row.last_seq ?? '—'}</dd></div>
        <div><dt>清单版本</dt><dd>v{row.manifest_revision}</dd></div>
        {catalog && <div><dt>清单状态</dt><dd>{catalog.confirmed ? '已确认' : '待确认'}</dd></div>}
      </dl>
      {confirm && catalog?.confirmed === false &&
        <button className="confirm-manifest" disabled={confirming} onClick={() => confirm(row)}>确认清单</button>}
    </div>
    <div><h3>命令记录</h3>
      {!row.commands.length && <p className="muted">暂无命令记录</p>}
      {row.commands.map(cmd => <dl key={cmd.command_id}>
        <div><dt>{cmd.command_id}</dt><dd>{commands.get(cmd.state) ?? cmd.state}</dd></div>
        <div><dt>{cmd.point} · 目标</dt><dd>{reading(cmd.value, row.units?.[cmd.point])}</dd></div>
        <div><dt>回执 / 读回序号</dt><dd>{cmd.ack_status ?? '—'} / {cmd.readback_seq ?? '—'}</dd></div>
      </dl>)}
    </div>
  </div>
}

function Rack({ site, rows }: { site?: string, rows?: Row[] }) {
  const online = rows?.filter(row => row.online).length
  return <aside className="rack" aria-label="站点概览">
    <div className="rack-title"><span>当前站点</span><strong>{site}</strong></div>
    <img src={rack} alt=""/>
    <div className="rack-meter">
      <div>在线设备<strong>{online ?? '—'}<small> / {rows?.length ?? '—'}</small></strong></div>
      <meter min={0} max={rows?.length || 1} value={online || 0} aria-label="在线设备占比"/>
    </div>
  </aside>
}

function Summary({ row }: { row: Row }) {
  const Icon = row.points.includes('rpm') ? Fan : row.points.includes('temperature') ? Thermometer :
    row.device_id.includes('gateway') ? Server : Cpu
  return <>
    <strong><Icon size={18}/>{row.device_id}</strong>
    <span className={'availability ' + (row.online ? 'online' : '')}>{row.online ? '在线' : '离线'}</span>
    <span className="reading">{row.primary ? pointValue(row, row.primary) : '—'}
      <small>{row.primary ? pointName(row.primary) : row.points.length + ' 个点位'}</small></span>
    <span className="trend"><Trend values={row.trend}/></span>
    <span className="sample-time">{sampledAt(row.last_report)}</span>
    <span className="revision">v{row.manifest_revision}{matches(row, 'pending') && <small className="pending">待确认</small>}</span>
    <ChevronRight size={16} className="expand"/>
  </>
}

export function Devices(props: PanelProps & {onHistory: (pair: string) => void}) {
  const { active, actor } = props
  const { snapshot, loading, error, interval, setInterval, refresh, confirm, confirming } = useDevices(props)
  const [search, setSearch] = useState('')
  const [scope, setScope] = useState<Scope>('all')
  const [sort, setSort] = useState('id')
  const [current, setPage] = useState(0)
  const [expanded, setExpanded] = useState(new Set<string>())
  const input = useRef<HTMLInputElement>(null)
  const rows = snapshot?.rows ?? []
  const offline = rows.filter(row => !row.online)
  const query = search.trim().toLowerCase()
  const results = rows.filter(row => matches(row, scope) && (!query ||
    row.device_id.toLowerCase().includes(query) ||
    row.points.some(id => id.toLowerCase().includes(query) || pointNames.get(id)?.includes(query))))
  if (sort === 'time') results.sort((a, b) =>
    (b.last_report?.sampled_at_ms ?? -1) - (a.last_report?.sampled_at_ms ?? -1))
  else if (sort === 'points') results.sort((a, b) => b.points.length - a.points.length)
  else results.sort((a, b) => a.device_id.localeCompare(b.device_id))
  const pages = Math.ceil(results.length / pageSize)
  const page = Math.max(0, Math.min(current, pages - 1))
  function filter(key: Scope, clear = false) {
    if (clear) setSearch('')
    setScope(key)
    setPage(0)
  }

  return <section id="devices-panel" className="workspace" hidden={!active} aria-labelledby="devices-heading">
    <div className="page-title">
      <div className="title-group">
        <h1 id="devices-heading">设备管理</h1>
        <span id="device-count" role="status">{snapshot && '共 ' + results.length + ' 台设备'}</span>
      </div>
      <div className="device-tools">
        <div className="field"><Search/>
          <input id="device-search" ref={input} type="search" placeholder="搜索设备 ID 或点位"
            aria-label="搜索设备 ID 或点位" value={search} autoComplete="off"
            onChange={event => { setSearch(event.target.value); setPage(0) }}/>
        </div>
        <span id="device-updated" className="muted">{snapshot && '更新于 ' + snapshot.updated}</span>
        <select value={interval} id="device-interval" aria-label="自动刷新间隔"
          onChange={event => setInterval(Number(event.target.value))}>
          <option value="0">手动刷新</option><option value="5">每 5 秒</option>
          <option value="15">每 15 秒</option><option value="60">每分钟</option>
        </select>
        <button id="refresh-button" disabled={loading || confirming} onClick={refresh}><RefreshCw/>刷新数据</button>
      </div>
    </div>
    <p role="status" id="device-message" className={'message' + (error ? ' error' : '')}>
      {error ? (snapshot ? '刷新失败，保留上次快照。' : '设备加载失败。') + error : loading && !snapshot ? '正在读取设备…' : ''}
    </p>
    <div className="fleet">
      <Rack site={actor?.site_id} rows={snapshot?.rows}/>
      <div className="device-register">
        <div className="register-tools">
          <div className="device-scopes" role="group" aria-label="按设备状态筛选">
            {(Object.keys(scopes) as Scope[]).map(key => <button key={key} data-scope={key}
              aria-pressed={scope === key} hidden={key === 'pending' && !actor?.permissions.draft_read}
              onClick={() => filter(key)}>{scopes[key]}<strong>{snapshot ?
                rows.filter(row => matches(row, key)).length : '—'}</strong></button>)}
          </div>
          <select id="device-sort" value={sort} aria-label="设备排序"
            onChange={event => { setSort(event.target.value); setPage(0) }}>
            <option value="id">设备 ID 升序</option><option value="time">最近采样优先</option>
            <option value="points">点位最多优先</option>
          </select>
        </div>
        <div id="device-table" hidden={!results.length}>
          <div className="device-columns" aria-hidden="true">
            <span>设备 ID</span><span>状态</span><span>最新值</span><span>会话趋势</span>
            <span>最近采样 · 本地时间</span><span>清单</span>
          </div>
          <div id="devices-list">{results.slice(page * pageSize, (page + 1) * pageSize).map(row => {
            const id = row.device_id
            const open = expanded.has(id)
            return <details key={id} className="device" data-device={id} open={open}>
              <summary className="device-columns" onClick={event => {
                event.preventDefault()
                const next = new Set(expanded)
                if (open) next.delete(id)
                else next.add(id)
                setExpanded(next)
              }}><Summary row={row}/></summary>
              {open && <Details row={row} onHistory={props.onHistory} confirm={actor?.permissions.publish ? confirm : undefined} confirming={confirming}/>}
            </details>
          })}</div>
        </div>
        <div id="device-empty" hidden={!snapshot || !!results.length}>
          <Cpu size={38}/><h2>{rows.length ? '没有匹配的设备' : '尚无设备接入'}</h2>
          <p className="muted">{rows.length ? '试试其他设备 ID、点位或状态。' : '站点收到有效的设备清单后，刷新即可查看。'}</p>
          <button className="secondary" id="clear-search" hidden={!rows.length}
            onClick={() => { filter('all', true); input.current?.focus() }}>清除筛选</button>
        </div>
        <div id="device-pages" className="filter-buttons" hidden={pages <= 1}>
          <button className="secondary" id="device-prev" disabled={!page} onClick={() => setPage(page - 1)}>上一页</button>
          <span id="device-page">{page + 1} / {pages}</span>
          <button className="secondary" id="device-next" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>下一页</button>
        </div>
      </div>
    </div>
    {offline.length > 0 && <div className="offline-note">
      <WifiOff size={18}/><strong>{offline.length} 台设备离线</strong>
      <span>{offline.slice(0, 3).map(row => row.device_id).join('、')}{offline.length > 3 && '…'}</span>
      <button onClick={() => filter('offline', true)}>查看离线设备<ChevronRight/></button>
    </div>}
  </section>
}
