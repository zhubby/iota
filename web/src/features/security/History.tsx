import { useEffect, useRef, useState, type ReactNode } from 'react'
import type { PanelProps } from '../../api'
import { parsedPage } from '../admin/parsedPage'
import { statusLabels } from '../monitor/alerts'
import { levels, validCount, validId, type Id } from './recordsModel'

type Page<T> = { items: T[], next_before_id: Id | null, next_before_revision?: Id | null, unread_count?: number }
type HistoryProps<T> = Pick<PanelProps, 'active' | 'actor' | 'api'> & {
  refreshKey: number
  emptyLabel?: string
  name: string
  title: string
  access?: string
  message?: ReactNode
  valid: (entry: T, params: URLSearchParams, actor: string) => boolean
  children: (entry: T) => ReactNode
}
const filters = [
  ['status', '按处置状态筛选', '全部状态', statusLabels],
  ['severity', '按事件级别筛选', '全部级别', levels],
  ['escalated', '按超时升级筛选', '全部时限', new Map([['true', '已超时升级'], ['false', '未超时升级']])],
  ['assignment', '按值班人员筛选', '全部分派', new Map([['mine', '分派给我'], ['unassigned', '未分派']])],
] as const

export function History<T extends {id?: Id, revision?: number}>({name, title, emptyLabel, active, actor, api, access, message, refreshKey, valid, children}: HistoryProps<T>) {
  const revisions = name === 'schedule-history'
  const inbox = name === 'notifications'
  const endpoint = revisions ? 'duty-schedule/history' : name
  const [path, setPath] = useState<Id[]>([])
  const [query, setQuery] = useState(new URLSearchParams())
  const [data, setData] = useState<Page<T>>()
  const [failed, setFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const list = useRef<HTMLUListElement>(null)

  useEffect(() => {
    if (!active || !actor) return
    const actorId = actor.actor_id
    const controller = new AbortController()
    const {signal} = controller
    const params = new URLSearchParams(query)
    params.set('limit', '6')
    if (path.length) params.set(revisions ? 'before_revision' : 'before_id', String(path.at(-1)))
    let timer: number
    async function read(background = false) {
      if (background && (document.hidden || list.current?.contains(document.activeElement))) {
        timer = window.setTimeout(() => read(true), 15000)
        return
      }
      setBusy(true)
      try {
        const page = await api.get<Page<T>>('/security/' + endpoint + '?' + params, signal, parsedPage)
        if (signal.aborted) return
        if (revisions) page.next_before_id = page.next_before_revision ?? null
        if ((inbox && !validCount(page.unread_count)) || !Array.isArray(page.items) || !page.items.every(row =>
          validId(revisions ? row.revision : row.id) && valid(row, params, actorId)) ||
          (page.next_before_id !== null && !validId(page.next_before_id))) throw new Error()
        setData(page)
        setFailed(false)
      } catch {
        if (signal.aborted) return
        setData(undefined)
        setFailed(true)
      } finally {
        if (!signal.aborted) {
          setBusy(false)
          if (!path.length) timer = window.setTimeout(() => read(true), 15000)
        }
      }
    }
    void read()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [active, actor, api, endpoint, revisions, inbox, valid, query, path, refreshKey])

  const next = data?.next_before_id
  const Container = revisions ? 'details' : 'section'
  return <Container id={name} className={revisions ? undefined : 'card'} aria-labelledby={name + '-heading'} hidden={!active}>
    {revisions && <summary id={name + '-heading'}>{title}</summary>}
    <div className="section-title">
      <div className="title-group" hidden={revisions}>
        {!revisions && <h2 id={name + '-heading'}>{title}</h2>}
        {inbox && <span id="notifications-unread" className={'badge' + (data?.unread_count ? ' warning' : '')} hidden={!data}>
          {data && data.unread_count + ' 条未读'}</span>}
        {access && <span className="muted" id={name + '-access'}>{active && access}</span>}
      </div>
      <div className="filter-buttons">
        {inbox && <select id="notifications-filter" name="unread" aria-label="按通知阅读状态筛选"
          value={query.get('unread') ?? ''} onChange={e => {
            setData(undefined)
            setPath([])
            setQuery(new URLSearchParams(e.target.value ? 'unread=true' : ''))
          }}>
          <option value="">全部通知</option><option value="true">仅看未读</option>
        </select>}
        {name === 'incidents' && filters.map(([key, label, all, options]) =>
          <select key={key} name={key} id={'incidents-' + key} aria-label={label} value={query.get(key) ?? ''}
            onChange={e => {
              const updated = new URLSearchParams(query)
              if (e.target.value) updated.set(key, e.target.value)
              else updated.delete(key)
              setData(undefined)
              setPath([])
              setQuery(updated)
            }}>
            <option value="">{all}</option>
            {Array.from(options, ([value, text]) => <option value={value} key={value}>{text}</option>)}
          </select>)}
        <button id={'refresh-' + name} className="secondary" onClick={() => setPath([])}>{revisions ? '刷新记录' : '刷新'}</button>
      </div>
    </div>
    {message}
    <p id={name + '-message'} className={'message' + (failed ? ' error' : '')} role="status">
      {failed ? '记录读取失败，请刷新重试。' : busy && !data ? '正在读取记录…' : data?.items.length === 0 &&
         (emptyLabel ?? (name === 'dead-letters' ? '暂无待处理的死信。' : '暂无符合条件的记录。'))}
    </p>
    <ul ref={list} className="security-list" id={name + '-list'}>
      {data?.items.map(row => <li key={revisions ? row.revision : row.id}>{children(row)}</li>)}
    </ul>
    <div className="security-pages" id={name + '-pages'} hidden={!data || (!path.length && !next)}>
      <span className="muted" role="status" id={name + '-info'}>{data && '第 ' + (path.length + 1) + ' 页 · 本页 ' + data.items.length + ' 条'}</span>
      <div className="filter-buttons">
        <button id={'prev-' + name} className="secondary" disabled={busy || !path.length} onClick={() => setPath(path.slice(0, -1))}>上一页</button>
        <button id={'next-' + name} className="secondary" disabled={busy || !next} onClick={() => next && setPath([...path, next])}>下一页</button>
      </div>
    </div>
  </Container>
}

