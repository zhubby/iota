import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiError, type PanelProps } from '../../api'
import { parsedPage } from '../admin/parsedPage'
import { requestId } from '../monitor/alerts'
import { duration, time } from './metrics'
import { validCount, validId, type Id } from './recordsModel'
import { History } from './History'

type Props = PanelProps & {refreshKey: number, refreshIncidents: () => void}
type Notice = {text: string, tone?: 'error' | 'success'}
type Rotation = {revision: number, enabled: boolean, starts_at_ms: number, shift_secs: number, members: string[]}
type Change = Rotation & {actor_id: string, request_id: string, recorded_at_ms: number}
type Shift = {starts_at_ms: number, ends_at_ms: number, scheduled_id: string, assignee_id: string | null}
type Snapshot = Rotation & {current: Shift | null, next: Shift | null}
type Draft = Rotation & {candidates: string[]}
type Handover = {
  id: Id, incident_id: Id, revision: number, actor_id: string, previous_assignee_id: string | null,
  assignee_id: string | null, reason: string, schedule_revision: number | null, shift_start_ms: number | null,
  recorded_at_ms: number, request_id: string,
}
type Notification = {id: Id, incident_id: Id, kind: string, recorded_at_ms: number, read_at_ms: number | null}
const reasons = new Map([
  ['manual', '人工分派'], ['automatic', '自动分派'], ['rotation', '轮班交接'], ['unavailable', '人员不可用'],
])
const kinds = new Map([
  ['assigned', '已分派给我'], ['handed_off', '已从我转出'], ['ack_overdue', '确认超时'], ['resolution_overdue', '结案超时'],
])
const account = (s: unknown) => typeof s === 'string' && s.length > 0
const optionalAccount = (s: unknown) => s === null || account(s)
const validShift = (s: Shift | null) => s === null || (validCount(s.starts_at_ms) && validCount(s.ends_at_ms)
  && account(s.scheduled_id) && optionalAccount(s.assignee_id))
const validRotation = (r: Rotation) => validCount(r.revision) && typeof r.enabled === 'boolean'
  && validCount(r.starts_at_ms) && Number.isInteger(r.shift_secs) && r.shift_secs >= 60 && r.shift_secs <= 604800
  && Array.isArray(r.members) && r.members.every(account) && r.members.length <= 64
  && new Set(r.members).size === r.members.length && (!r.enabled || r.members.length > 0)
const validChange = (r: Change) => validRotation(r) && account(r.actor_id) && validCount(r.recorded_at_ms) && account(r.request_id)
const validHandover = (r: Handover) => validId(r.incident_id) && validId(r.revision) && account(r.actor_id)
  && optionalAccount(r.previous_assignee_id) && optionalAccount(r.assignee_id) && reasons.has(r.reason)
  && validCount(r.recorded_at_ms) && account(r.request_id)
  && (r.reason === 'manual' || (validId(r.schedule_revision) && validCount(r.shift_start_ms)))
const validNotification = (r: Notification, filters: URLSearchParams) => validId(r.incident_id) && kinds.has(r.kind)
  && validCount(r.recorded_at_ms) && (r.read_at_ms === null || (!filters.has('unread') && validCount(r.read_at_ms)))

function localDate(ms: number) {
  return new Date(ms - new Date(ms).getTimezoneOffset() * 60000).toISOString().slice(0, -1)
}

function Inbox(props: Props) {
  const active = props.active && !!props.actor?.permissions.alert_handle
  const [marking, setMarking] = useState(false)
  const [result, setResult] = useState<Notice>()
  const [version, setVersion] = useState(0)
  async function mark(row: Notification) {
    if (!active || marking) return
    setMarking(true)
    setResult({text: '正在标记已读…'})
    try {
      const {data, operation} = await props.api.post<Notification>('/security/notifications/' + row.id + '/read', {}, parsedPage)
      if (data.id !== row.id || data.incident_id !== row.incident_id || !validCount(data.read_at_ms)) throw new Error()
      setResult({text: '已读 · 事件 #' + row.incident_id + operation, tone: 'success'})
    } catch (cause) {
      const error = cause instanceof ApiError ? cause : null
      setResult({text: error?.code === 'outcome_unknown' ? error.message :
        '未能确认已读状态，请核对通知列表。' + (error?.operation ?? ''), tone: 'error'})
    } finally {
      setMarking(false)
      setVersion(v => v + 1)
    }
  }
  return <History<Notification> {...props} name="notifications" title="我的通知" active={active}
    refreshKey={props.refreshKey + version} valid={validNotification} emptyLabel="暂无符合条件的个人通知。"
    message={<p id="read-message" className={'message ' + (result?.tone ?? '')} role="status">{result?.text}</p>}>
    {row => <>
      <div><strong>事件 #{row.incident_id} · {kinds.get(row.kind)}</strong>
        <span className="muted">{time(row.recorded_at_ms)}</span>
        {row.read_at_ms !== null && <span className="muted">已读 · {time(row.read_at_ms)}</span>}</div>
      {row.read_at_ms === null && <button aria-label={'将事件 #' + row.incident_id + ' 的通知 #' + row.id + ' 标为已读'}
        disabled={marking} onClick={() => mark(row)}>标为已读</button>}
    </>}
  </History>
}

function ShiftInfo({shift}: {shift?: Shift | null}) {
  if (!shift) return shift === null ? '—' : null
  return <>{shift.assignee_id ?? '暂无可用人员'}
    {shift.scheduled_id !== shift.assignee_id && <span className="unavailable">原排班 {shift.scheduled_id} 不可用</span>}
    <span className="muted">{time(shift.starts_at_ms)} 至 {time(shift.ends_at_ms)}</span>
  </>
}

function RotationEditor({draft, saving, save, cancel, clear}: {
  draft: Draft, saving: boolean, save: (body: Rotation) => void, cancel: () => void, clear: (notice?: Notice) => void
}) {
  const [members, setMembers] = useState(draft.members)
  const [enabled, setEnabled] = useState(draft.enabled)
  const start = useRef<HTMLInputElement>(null)
  const seconds = useRef<HTMLInputElement>(null)
  const person = useRef<HTMLSelectElement>(null)
  const available = draft.candidates.filter(id => !members.includes(id))
  const full = !available.length || members.length >= 64
  function move(index: number, offset: number) {
    const updated = [...members]
    updated.splice(index, 1)
    if (offset) updated.splice(index + offset, 0, members[index])
    clear()
    setMembers(updated)
  }
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!start.current || !seconds.current || saving) return
    // Preserve which side of a DST fold the existing timestamp belongs to.
    const local = start.current.valueAsNumber
    const original = draft.starts_at_ms
    const at = local === Date.parse(localDate(original) + 'Z') ? original : Date.parse(start.current.value)
    if (!validCount(at) || Date.parse(localDate(at) + 'Z') !== local)
      return clear({text: '请选择有效的本地开始时间。', tone: 'error'})
    if (enabled && !members.length) return clear({text: '启用前请先加入值班人员。', tone: 'error'})
    save({revision: draft.revision, enabled, starts_at_ms: at, members, shift_secs: seconds.current.valueAsNumber})
  }
  return <form id="schedule-form" onSubmit={submit} onInput={() => clear()}>
    <fieldset id="schedule-fields" disabled={saving}>
      <legend id="schedule-legend">编辑排班 · 基于第 {draft.revision} 版</legend>
      <label className="check"><input id="schedule-enabled" type="checkbox" checked={enabled}
        autoFocus onChange={event => setEnabled(event.target.checked)}/>启用轮班和自动分派</label>
      <div className="form-grid">
        <label>第一班开始时间（本地）<input id="schedule-start" type="datetime-local" step="0.001" required
          ref={start} defaultValue={localDate(draft.starts_at_ms)}/></label>
        <label>每班秒数（60 至 604800）<input id="schedule-duration" type="number" min="60" max="604800"
          required ref={seconds} defaultValue={draft.shift_secs}/></label>
      </div>
      <div className="schedule-add">
        <label>候选人员<select id="schedule-person" ref={person} disabled={full}>
          {available.length ? available.map(id => <option key={id}>{id}</option>) : <option value="">没有其他候选人</option>}
        </select></label>
        <button className="secondary" type="button" id="add-member" disabled={full} onClick={() => {
          const id = person.current?.value
          if (!full && id && available.includes(id)) { clear(); setMembers([...members, id]) }
        }}>加入轮班</button>
      </div>
      <ol id="schedule-members" aria-label="轮班顺序">
        {members.map((id, index) => <li key={id}><span>{index + 1}. {id}{!draft.candidates.includes(id) && '（不可用）'}</span>
          {([['上移', -1], ['下移', 1], ['移除', 0]] as const).map(([label, offset]) =>
            <button key={label} type="button" className="secondary" aria-label={label + ' ' + id}
              disabled={index + offset < 0 || index + offset >= members.length}
              onClick={() => move(index, offset)}>{label}</button>)}
        </li>)}
      </ol>
      <p className="muted">从第一人开始按顺序循环，每班时长固定。自动分派保留人工调整。</p>
      <div className="filter-buttons">
        <button type="button" className="secondary" id="cancel-schedule" onClick={cancel}>取消</button>
        <button type="submit" id="save-schedule">保存排班</button>
      </div>
    </fieldset>
  </form>
}

export function Schedule(props: Props) {
  const {api, actor, active, refreshKey, refreshIncidents} = props
  const [snapshot, setSnapshot] = useState<Snapshot>()
  const [failed, setFailed] = useState(false)
  const [version, setVersion] = useState(0)
  const [draft, setDraft] = useState<Draft>()
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice>()
  const retry = useRef<{key: string, id: string} | null>(null)
  const manage = active && actor?.permissions.account_manage
  const refresh = () => setVersion(v => v + 1)

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    const {signal} = controller
    let timer: number
    async function read() {
      try {
        if (document.hidden) return
        const data = await api.get<Snapshot>('/security/duty-schedule', signal)
        if (signal.aborted) return
        if (!validRotation(data) || !validShift(data.current) || !validShift(data.next)) throw new Error()
        setSnapshot(data)
        setFailed(false)
      } catch {
        if (signal.aborted) return
        setSnapshot(undefined)
        setFailed(true)
      } finally {
        if (!signal.aborted) timer = window.setTimeout(read, 15000)
      }
    }
    void read()
    return () => { controller.abort(); window.clearTimeout(timer) }
  }, [api, active, version, refreshKey])

  async function edit() {
    if (!manage || !snapshot || busy || draft) return
    setBusy(true)
    setNotice({text: '正在核对候选人员…'})
    try {
      const {items} = await api.get<{items: string[]}>('/security/on-call')
      if (!Array.isArray(items) || !items.every(account)) throw new Error()
      setDraft({...snapshot, candidates: items, starts_at_ms: snapshot.revision ? snapshot.starts_at_ms : Math.floor(Date.now() / 60000) * 60000})
      setNotice(undefined)
    } catch {
      setNotice({text: '无法加载排班或候选人员，请刷新后重试。', tone: 'error'})
    } finally { setBusy(false) }
  }

  function close() {
    retry.current = null
    setNotice(undefined)
    setDraft(undefined)
    refresh()
  }

  async function save({revision, ...rotation}: Rotation) {
    if (!manage || !draft || busy) return
    const body = {...rotation, expected_revision: revision}
    const key = JSON.stringify(body)
    if (retry.current?.key !== key) retry.current = {key, id: requestId()}
    const request_id = retry.current.id
    setBusy(true)
    setNotice({text: '正在保存排班…'})
    try {
      const { data, operation } = await api.post<Change>('/security/duty-schedule', {...body, request_id})
      if (!validRotation(data) || data.request_id !== request_id || data.actor_id !== actor.actor_id ||
          data.revision !== revision + 1) throw new Error()
      close()
      setNotice({text: '已保存第 ' + data.revision + ' 版排班。' + operation, tone: 'success'})
      refreshIncidents()
    } catch (cause) {
      const error = cause instanceof ApiError ? cause : null
      let text = '排班结果未知。保持内容不变并再次保存可安全重试。'
      if (error?.status === 409) {
        text = '排班版本或值班资格已变化，请取消编辑并核对最新排班。'
        refresh()
      } else if (error?.status === 400) text = '排班内容无效，请核对时间和轮班人员。'
      setNotice({text: error?.code === 'audit_unavailable' ? error.message : text + (error?.operation ?? ''), tone: 'error'})
    } finally { setBusy(false) }
  }
  return <>
    <Inbox {...props}/>
    <section className="card" id="duty-schedule" aria-labelledby="schedule-heading" hidden={!active}>
      <div className="section-title">
        <div className="title-group">
          <h2 id="schedule-heading">值班排班</h2>
          <span id="schedule-state" className={'badge' + (snapshot?.enabled ? ' ready' : '')} hidden={!snapshot}>
            {snapshot && (snapshot.revision ? (snapshot.enabled ? '已启用' : '已停用') + ' · 第 ' + snapshot.revision + ' 版' : '未配置')}
          </span>
        </div>
        <div className="filter-buttons">
          <button id="refresh-schedule" className="secondary" onClick={refresh}>刷新</button>
          <button id="edit-schedule" hidden={!manage || !!draft || !snapshot} disabled={busy} onClick={edit}>编辑排班</button>
        </div>
      </div>
      <p id="schedule-message" role="status" className="message error">
        {failed ? '排班读取失败，请刷新重试。' : draft && snapshot && draft.revision !== snapshot.revision &&
          '排班版本已更新。当前编辑内容尚未写入，请核对最新排班。'}
      </p>
      <dl id="schedule-summary" hidden={!snapshot}>
        <div><dt>当前值班</dt><dd id="schedule-current"><ShiftInfo shift={snapshot?.current}/></dd></div>
        <div><dt>下一班</dt><dd id="schedule-next"><ShiftInfo shift={snapshot?.next}/></dd></div>
        <div><dt>轮班顺序</dt><dd id="schedule-order">{snapshot && (snapshot.members.join(' → ') || '未设置人员')}
          {!!snapshot?.revision && <span>首班 {time(snapshot.starts_at_ms)} · 每班 {duration(snapshot.shift_secs)}</span>}
        </dd></div>
      </dl>
      {draft ? <RotationEditor draft={draft} saving={busy} save={save} cancel={close} clear={setNotice}/> :
        <select id="schedule-person" hidden aria-label="候选人员"/>}
      <p id="schedule-result" role="status" className={'message ' + (notice?.tone ?? '')}>{notice?.text}</p>
      <History<Change> {...props} key={version} name="schedule-history" title="排班变更记录" valid={validChange}
        emptyLabel="暂无排班变更。">{row =>
        <div><strong>第 {row.revision} 版 · {row.enabled ? '已启用' : '已停用'} · {row.actor_id}</strong>
          <span className="muted">{time(row.recorded_at_ms)} · 首班 {time(row.starts_at_ms)} · 每班 {duration(row.shift_secs)}</span>
          <span className="muted">{row.members.join(' → ') || '未设置人员'}</span>
          <span className="muted">请求 ID {row.request_id}</span>
        </div>}
      </History>
    </section>
    <History<Handover> {...props} name="handovers" title="交接审计" access="人工分派与自动交接"
      valid={validHandover} emptyLabel="暂无交接记录。">{row =>
      <div><strong>事件 #{row.incident_id} · {row.previous_assignee_id ?? '未分派'} → {row.assignee_id ?? '未分派'}</strong>
        <span className="muted">{time(row.recorded_at_ms)} · {reasons.get(row.reason)} · {row.actor_id} · 分派修订 {row.revision}</span>
        {row.schedule_revision != null && row.shift_start_ms !== null &&
          <span className="muted">排班第 {row.schedule_revision} 版 · 班次开始 {time(row.shift_start_ms)}</span>}
        <span className="muted">交接 #{row.id} · 请求 ID {row.request_id}</span>
      </div>}
    </History>
  </>
}
