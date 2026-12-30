import { useEffect, useState, type FormEvent } from 'react'
import { describeRoles, type PanelProps } from '../../api'
import { parsedPage } from './parsedPage'
import './admin.css'

const actions = new Map([
  ['security.incident', '处置安全事件'], ['security.assign', '分派安全事件'],
  ['security.schedule', '修改值班排班'], ['security.read', '标记个人通知已读'],
  ['notification.retry', '重试通知死信'], ['alert.handle', '处理告警'],
  ['device.confirm', '确认设备清单'], ['draft.compose', '编排草稿'],
  ['draft.save', '保存草稿'], ['draft.update', '更新草稿'], ['draft.discard', '丢弃草稿'],
  ['approval.grant', '审批流程'], ['approval.revoke', '撤销审批'],
  ['flow.publish', '发布流程'], ['flow.pause', '暂停流程'], ['flow.resume', '恢复流程'],
  ['session.create', '建立会话'], ['session.revoke', '撤销会话'], ['account.recover', '本地恢复管理员'],
  ['account.create', '新建账号'], ['account.roles', '修改角色'], ['account.disable', '停用账号'],
  ['account.enable', '启用账号'], ['account.revoke', '撤销令牌'], ['account.issue', '签发令牌'],
])

const clock = new Intl.DateTimeFormat('sv-SE', {
  year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3,
})

type Id = number | bigint
interface Entry {
  id: Id
  site_id: string
  actor_id: string
  roles: string[]
  action: string
  resource: string
  recorded_at_ms: number
  status_code: number | null
  target: string | null
}
interface Page {
  items: Entry[]
  next_before_id: Id | null
}
interface Query {
  limit: string
  actor: string
  cursors: Id[]
}

const initialQuery: Query = { limit: '25', actor: '', cursors: [] }

function validId(value: Id) {
  return (typeof value === 'bigint' || Number.isSafeInteger(value)) && value > 0
}

function validPage(page: Page, site: string, actor: string) {
  return Array.isArray(page.items) && page.items.every(row =>
    row.site_id === site && validId(row.id)
    && typeof row.actor_id === 'string' && (!actor || row.actor_id === actor)
    && Number.isSafeInteger(row.recorded_at_ms) && Math.abs(row.recorded_at_ms) <= 8.64e15
    && Array.isArray(row.roles) && row.roles.every((role: unknown) => typeof role === 'string')
    && typeof row.action === 'string' && typeof row.resource === 'string'
    && (row.target === null || typeof row.target === 'string')
    && (row.status_code === null || Number.isInteger(row.status_code)))
    && (page.next_before_id === null || validId(page.next_before_id))
}

function Outcome({ status }: { status: number | null }) {
  if (status === null) return <td className="warning">结果未知</td>
  const success = status >= 200 && status < 300
  const label = success ? '成功' : status === 401 || status === 403 ? '拒绝' : '失败'
  return <td className={success ? 'ok' : 'danger'}>{label} · {status}</td>
}

function OperationRow({ entry }: { entry: Entry }) {
  const { actor_id, roles, recorded_at_ms, id, action, resource, target, status_code } = entry
  return <tr>
    <td>{clock.format(recorded_at_ms).replace(',', '.')}<span>#{String(id)}</span></td>
    <td>{actor_id}<span>{action === 'account.recover' ? '本机维护' : describeRoles(roles)}</span></td>
    <td>{actions.get(action) ?? action}{actions.has(action) && <span>{action}</span>}</td>
    <td>{target || resource}{target && <span>{resource}</span>}</td>
    <Outcome status={status_code} />
  </tr>
}

export function Operations({ actor, active, api }: PanelProps) {
  // Form edits stay local until submitted. Pagination always uses the last applied filter.
  const [query, setQuery] = useState(initialQuery)
  const [result, setResult] = useState<{ query: Query, page: Page | null } | null>(null)
  const site = actor?.site_id
  const allowed = active && actor?.permissions.audit_read
  const { cursors } = query
  const page = allowed ? result?.page : null
  const loading = allowed && result?.query !== query
  const failed = allowed && !loading && !page
  const next = page?.next_before_id

  useEffect(() => {
    if (!allowed || !site) {
      setResult(null)
      setQuery(current => current.cursors.length ? { ...current, cursors: [] } : current)
      return
    }
    const request = new AbortController()
    const { signal } = request
    const params = new URLSearchParams({ limit: query.limit })
    if (query.actor) params.set('actor_id', query.actor)
    const cursor = query.cursors.at(-1)
    if (cursor !== undefined) params.set('before_id', String(cursor))
    async function read(siteId: string) {
      try {
        const page = await api.get<Page>('/audit/operations?' + params, signal, parsedPage<Page>)
        if (signal.aborted) return
        if (!validPage(page, siteId, query.actor)) throw new Error('审计记录格式异常')
        setResult({ query, page })
      } catch {
        if (!signal.aborted) setResult({ query, page: null })
      }
    }
    void read(site)
    return () => request.abort()
  }, [api, allowed, query, site])

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    setQuery({ actor: String(data.get('actor')).trim(), limit: String(Number(data.get('limit'))), cursors: [] })
  }
  const message = failed ? '无法读取操作记录，请重试。' : loading ? '正在查询操作记录…'
    : page && !page.items.length ? '没有符合条件的操作记录。' : ''
  return <section id="operations-panel" className="workspace" aria-labelledby="operations-heading" hidden={!active}>
    <div className="page-title">
      <div className="title-group">
        <h1 id="operations-heading">操作审计</h1>
        <span className="muted" id="operations-zone">本地时间 · {clock.resolvedOptions().timeZone}</span>
      </div>
      <button id="refresh-operations" className="secondary" onClick={() => setQuery({ ...query, cursors: [] })}>刷新列表</button>
    </div>
    <div className="card admin-data">
      <form id="operations-filters" onSubmit={search} onReset={() => setQuery({ ...initialQuery })}>
        <label>操作人 ID<input id="operations-actor" name="actor" autoComplete="off" placeholder="全部操作人" /></label>
        <label>每页条数<input id="operations-limit" name="limit" type="number" min="1" max="100" defaultValue={initialQuery.limit} required /></label>
        <div className="filter-buttons">
          <button type="submit">查询</button>
          <button type="reset" className="secondary">重置</button>
        </div>
      </form>
      <p id="operations-message" role="status" className={failed ? 'message error' : 'message'}>{message}</p>
      <table id="operations-table" aria-labelledby="operations-heading" hidden={!page?.items.length} aria-busy={loading}>
        <thead><tr>{['记录时间', '操作人', '操作', '对象', '结果'].map(name => <th key={name} scope="col">{name}</th>)}</tr></thead>
        <tbody id="operations-rows">{page?.items.map(entry => <OperationRow key={String(entry.id)} entry={entry} />)}</tbody>
      </table>
      <div id="operations-pages" hidden={!page || (!cursors.length && !page.items.length)}>
        <span id="operations-info" className="muted" role="status">
          {page && !loading && <>第 {cursors.length + 1} 页 · 本页 {page.items.length} 条</>}
        </span>
        <div className="filter-buttons">
          <button id="prev-operations" className="secondary" disabled={loading || !cursors.length}
            onClick={() => setQuery({ ...query, cursors: cursors.slice(0, -1) })}>上一页</button>
          <button id="next-operations" className="secondary" disabled={loading || !next}
            onClick={() => next && setQuery({ ...query, cursors: [...cursors, next] })}>下一页</button>
        </div>
      </div>
    </div>
  </section>
}
