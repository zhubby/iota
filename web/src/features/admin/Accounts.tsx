import { useCallback, useLayoutEffect, useRef, useState, type FormEvent } from 'react'
import { ApiError, describeRoles, roleNames, type PanelProps } from '../../api'
import './admin.css'

const roleHints: Record<string, string> = {
  viewer: '查看站点和告警概况', operator: '确认和处理告警', auditor: '查阅处理记录和操作审计',
  editor: '编排和试跑草稿', approver: '复核、审批和撤销审批', publisher: '确认清单、发布和暂停流程',
  admin: '全部权限，包括管理其他账号',
}
const actions = {
  create: ['新建账号', '新账号可立即登录。请安全交付首次签发的令牌。'],
  roles: ['修改角色', '现有令牌继续有效。新权限将立即生效，多项角色的权限合并。'],
  disable: ['停用账号', '停用会立即撤销令牌。重新启用时需交付新令牌。'],
  revoke: ['撤销令牌', '当前令牌立即失效。账号和角色保留，重新签发令牌后才可登录。'],
  issue: ['签发令牌', '新令牌签发后，旧令牌立即失效。'],
  enable: ['启用账号', '恢复此账号的现有角色，并签发新令牌。'],
} as const

interface Account {
  actor_id: string
  enabled: boolean
  has_token: boolean
  token_expires_at_ms: number | null
  roles: string[]
  revision: number
}
type Edit = { action: 'create', account?: never }
          | { action: Exclude<keyof typeof actions, 'create'>, account: Account }
type Notice = { message: string, tone?: 'error' | 'success' }

function label({ action, account }: Edit) {
  return action === 'issue' && account.has_token ? '轮换令牌' : actions[action][0]
}

function validAccount(item: Account) {
  return typeof item?.actor_id === 'string' && /^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$/.test(item.actor_id)
    && typeof item.enabled === 'boolean' && typeof item.has_token === 'boolean'
    && (item.has_token ? Number.isSafeInteger(item.token_expires_at_ms) : item.token_expires_at_ms === null)
    && Array.isArray(item.roles) && item.roles.length > 0 && item.roles.every(role => roleNames.has(role))
    && Number.isSafeInteger(item.revision) && item.revision > 0
}

function writeFailure(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 409) return '账号冲突或状态已变更，请核对最新列表后重试。' + error.operation
    if (error.code === 'audit_unavailable' || error.code === 'outcome_unknown') return error.message
    if (error.status >= 400 && error.status < 500) return '操作被拒绝，请核对账号和角色。' + error.operation
  }
  return '操作结果未知，请检查列表与审计记录。若未收到新令牌，请轮换令牌。'
}

function AccountRow({ account, self, edit }: { account: Account, self: boolean, edit: (target: Edit) => void }) {
  const expiry = account.token_expires_at_ms
  const expired = expiry !== null && expiry <= Date.now()
  const status = !account.enabled ? '已停用' : !account.has_token ? '令牌已撤销' : expired ? '令牌已过期' : '可登录'
  const tone = !account.enabled ? '' : account.has_token && !expired ? 'ready' : 'warning'
  const choices: Exclude<keyof typeof actions, 'create'>[] = ['roles']
  if (account.enabled) {
    choices.push('issue')
    if (account.has_token) choices.push('revoke')
    choices.push('disable')
  } else choices.push('enable')
  return <tr>
    <td>{account.actor_id}<small className="muted">修订 {account.revision}</small></td>
    <td>{describeRoles(account.roles)}</td>
    <td>
      <span className={'badge ' + tone}>{status}</span>
      {expiry !== null && <small className="muted">到期 {new Date(expiry).toLocaleString('zh-CN', { hour12: false })}</small>}
    </td>
    <td>{self ? <span className="muted">当前账号</span> : <div className="admin-actions">
      {choices.map(action => <button key={action} value={action} className="secondary" aria-haspopup="dialog"
        onClick={() => edit({ account, action })}>{label({ action, account })}</button>)}
    </div>}</td>
  </tr>
}

function AccountEditor({ target, cancel, submit }: {
  target: Edit
  cancel: () => void
  submit: (id: string, roles: string[]) => Promise<void>
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const { account, action } = target
  const choosing = action === 'create' || action === 'roles'
  const title = label(target)
  useLayoutEffect(() => {
    const element = dialog.current!
    element.showModal()
    element.querySelector<HTMLElement>(account ? '#cancel-account' : '#account-id')?.focus()
    return () => element.close()
  }, [account])
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (saving) return
    const data = new FormData(event.currentTarget)
    const roles = choosing ? data.getAll('role').map(String) : []
    if (choosing && !roles.length) {
      setError('请选择至少一个角色。')
      return
    }
    setError('')
    setSaving(true)
    void submit(account?.actor_id ?? String(data.get('actor_id')), roles)
  }
  return <dialog ref={dialog} id="account-dialog" aria-labelledby="account-heading" className="card"
    onCancel={event => { event.preventDefault(); if (!saving) cancel() }}>
    <form id="account-form" onSubmit={save}>
      <h2 id="account-heading">{title}</h2>
      <label>操作人 ID
        <input id="account-id" name="actor_id" autoComplete="off" required maxLength={128}
          defaultValue={account?.actor_id} readOnly={!!account || saving} pattern="[A-Za-z0-9][A-Za-z0-9._@\-]*"
          title="用英文字母或数字开头，后面还可使用 . _ @ -" />
      </label>
      <fieldset id="account-roles" disabled={saving || !choosing} hidden={!choosing}>
        <legend>角色（至少选择一项）</legend>
        {Array.from(roleNames, ([value, name]) => <label key={value} className="check">
          <input type="checkbox" name="role" value={value} defaultChecked={account ? account.roles.includes(value) : value === 'viewer'} />
          {name} · {roleHints[value]}
        </label>)}
      </fieldset>
      <p id="account-impact" className="muted">{actions[action][1]}</p>
      <p id="account-error" role="alert" className="message error">{error}</p>
      <div className="filter-buttons">
        <button id="cancel-account" type="button" className="secondary" disabled={saving} onClick={cancel}>取消</button>
        <button id="save-account" type="submit" disabled={saving}>{saving ? '提交中…' : '确认' + title}</button>
      </div>
    </form>
  </dialog>
}

export function Accounts({ actor, active, api }: PanelProps) {
  const [rows, setRows] = useState<Account[]>([])
  const [notice, setNotice] = useState<Notice>({ message: '' })
  const [tokenNotice, setTokenNotice] = useState('')
  const [selected, setSelected] = useState<Edit | null>(null)
  const [issuedFor, setIssuedFor] = useState('')
  const [reveal, setReveal] = useState(false)
  const allowed = active && actor?.permissions.account_manage
  const request = useRef<AbortController | null>(null)
  const write = useRef<AbortController | null>(null)
  const tokenDialog = useRef<HTMLDialogElement>(null)
  const token = useRef<HTMLInputElement>(null)
  const timer = useRef<number | undefined>(undefined)

  const refresh = useCallback(async (result: Notice = { message: '' }) => {
    if (!allowed) return
    request.current?.abort()
    request.current = new AbortController()
    const { signal } = request.current
    setRows([])
    setNotice(result.message ? result : { message: '正在读取账号…' })
    try {
      const { items } = await api.get<{ items: Account[] }>('/accounts', signal)
      if (signal.aborted) return
      if (!Array.isArray(items) || !items.length || !items.every(validAccount)) throw new Error('账号格式异常')
      setRows(items)
      setNotice(result)
    } catch {
      if (!signal.aborted) setNotice({ message: result.message + ' 无法读取账号，请刷新列表。', tone: 'error' })
    }
  }, [api, allowed])

  // Secret text lives only in the read-only input, never in React state or an HTML attribute.
  const clearToken = useCallback(() => {
    window.clearTimeout(timer.current)
    if (token.current) token.current.value = ''
    tokenDialog.current?.close()
    setIssuedFor('')
    setReveal(false)
  }, [])

  const expireToken = useCallback(() => {
    if (!tokenDialog.current?.open) return
    clearToken()
    setTokenNotice('新令牌已从页面清除。若尚未交付，请轮换令牌。')
  }, [clearToken])

  useLayoutEffect(() => {
    if (!allowed) {
      setSelected(null)
      setRows([])
      setNotice({ message: '' })
      setTokenNotice('')
      return
    }
    void refresh()
    const onVisibility = () => { if (document.hidden) expireToken() }
    document.addEventListener('visibilitychange', onVisibility)
    window.addEventListener('pagehide', expireToken)
    return () => {
      document.removeEventListener('visibilitychange', onVisibility)
      window.removeEventListener('pagehide', expireToken)
      request.current?.abort()
      write.current?.abort()
      write.current = null
      clearToken()
    }
  }, [allowed, clearToken, expireToken, refresh])

  function showToken(id: string, secret: string) {
    if (document.hidden) {
      setTokenNotice('页面在后台，新令牌已清除。如需登录，请轮换令牌。')
      return
    }
    setIssuedFor(id)
    token.current!.value = secret
    tokenDialog.current!.showModal()
    timer.current = window.setTimeout(expireToken, 60000)
  }

  async function submit(id: string, roles: string[]) {
    if (!allowed || !selected || write.current) return
    const { action, account } = selected
    const body = account ? { expected_revision: account.revision } : { actor_id: id }
    const path = account ? '/accounts/' + encodeURIComponent(id) + '/' + action : '/accounts'
    write.current = new AbortController()
    const { signal } = write.current
    try {
      const { data, operation } = await api.post<{ account: Account, token?: string }>(
        path, roles.length ? { ...body, roles } : body, undefined, signal,
      )
      if (signal.aborted) return
      const issued = action === 'create' || action === 'issue' || action === 'enable'
      if (!validAccount(data?.account) || data.account.actor_id !== id
        || (issued && (typeof data.token !== 'string' || !data.token))) throw new Error('签发结果异常')
      setSelected(null)
      void refresh({ message: id + ' · ' + label(selected) + '成功' + operation, tone: 'success' })
      if (issued && data.token) showToken(id, data.token)
    } catch (error) {
      if (signal.aborted) return
      setSelected(null)
      void refresh({ message: writeFailure(error), tone: 'error' })
    } finally {
      if (write.current?.signal === signal) write.current = null
    }
  }

  function open(target: Edit) {
    setTokenNotice('')
    setSelected(target)
  }

  return <section id="accounts-panel" className="workspace" hidden={!active} aria-labelledby="accounts-heading">
    <div className="page-title">
      <h1 id="accounts-heading">账号管理</h1>
      <div className="filter-buttons">
        <button id="refresh-accounts" className="secondary" onClick={() => void refresh()}>刷新列表</button>
        <button id="create-account" aria-haspopup="dialog" onClick={() => open({ action: 'create' })}>新建账号</button>
      </div>
    </div>
    <div className="card admin-data">
      <p className="muted">变更提交后立即生效。请由另一位管理员管理你的账号。</p>
      <p id="accounts-message" role="status" className={'message ' + (notice.tone ?? '')}>{notice.message}</p>
      <p id="token-notice" role="alert" className="message error" hidden={!tokenNotice}>{tokenNotice}</p>
      <table id="accounts-table" aria-labelledby="accounts-heading" hidden={!rows.length}>
        <thead><tr>{['操作人 ID', '角色', '登录状态', '操作'].map(name => <th key={name} scope="col">{name}</th>)}</tr></thead>
        <tbody id="accounts-rows">{rows.map(row =>
          <AccountRow key={row.actor_id} account={row} self={row.actor_id === actor?.actor_id} edit={open} />
        )}</tbody>
      </table>
    </div>
    {selected && <AccountEditor target={selected} cancel={() => setSelected(null)} submit={submit} />}
    <dialog id="token-dialog" ref={tokenDialog} className="card" aria-labelledby="issued-heading"
      onCancel={event => { event.preventDefault(); clearToken() }}>
      <h2 id="issued-heading">新令牌</h2>
      <p id="issued-for">{issuedFor && '操作人 ID · ' + issuedFor}</p>
      <label>个人令牌
        <input id="issued-token" ref={token} type={reveal ? 'text' : 'password'} autoComplete="off" readOnly
          onClick={event => event.currentTarget.select()} />
      </label>
      <p className="muted">仅展示一次。请安全交付，关闭窗口、切到后台或 60 秒后会清除。遗失后请轮换令牌。</p>
      <div className="filter-buttons">
        <button id="reveal-token" className="secondary" aria-pressed={reveal} onClick={() => {
          setReveal(!reveal)
          if (!reveal) token.current?.select()
        }}>{reveal ? '隐藏令牌' : '显示令牌'}</button>
        <button id="clear-token" onClick={clearToken}>关闭并清除</button>
      </div>
    </dialog>
  </section>
}
