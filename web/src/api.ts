export const roleNames = new Map([
  ['viewer', '查看者'], ['operator', '操作员'], ['auditor', '审计员'],
  ['editor', '编辑者'], ['approver', '审批人'], ['publisher', '发布人'], ['admin', '管理员'],
])

export const describeRoles = (roles: string[]) =>
  roles.map(role => roleNames.get(role) ?? role).join('、') || '单用户配置'

export type Permissions = {
  alert_handle: boolean
  audit_read: boolean
  draft_read: boolean
  draft_edit: boolean
  approve: boolean
  publish: boolean
  account_manage?: boolean
}

export interface Actor {
  actor_id: string
  site_id: string
  roles: string[]
  permissions: Permissions
  account_revision?: number
  session_id?: number | null
  session_expires_at_ms?: number | null
  token_expires_at_ms?: number
}

export interface SiteApi {
  get<T>(path: string, signal?: AbortSignal, parse?: (raw: string) => T): Promise<T>
  post<T>(path: string, body: unknown, parse?: (raw: string) => T, signal?: AbortSignal):
    Promise<{ data: T, operation: string }>
}
export type PanelProps = {
  active: boolean
  actor: Actor | null
  api: SiteApi
  notify: (message: string, tone?: 'success' | 'error') => void
}

export const errorMessage = (error: unknown) =>
  error instanceof Error ? error.message : '站点请求失败，请稍后重试'

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly code: string, readonly operation: string) {
    super(message + operation)
  }
}

const positive = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n > 0

export function validateIdentity(actor: Actor, site: string) {
  const flags: (keyof Permissions)[] = ['alert_handle', 'audit_read', 'draft_read', 'draft_edit', 'approve', 'publish']
  const managed = actor?.account_revision != null
  if (managed) flags.push('account_manage')
  if (!actor || actor.site_id !== site || typeof actor.actor_id !== 'string' || !actor.actor_id
      || !Array.isArray(actor.roles) || !actor.roles.every(role => roleNames.has(role))
      || !flags.every(key => typeof actor.permissions?.[key] === 'boolean')
      || (managed && (!positive(actor.account_revision) || !positive(actor.token_expires_at_ms)
        || (actor.session_id === null ? actor.session_expires_at_ms !== null :
          !positive(actor.session_id) || !positive(actor.session_expires_at_ms)
          || actor.session_expires_at_ms > actor.token_expires_at_ms)))
      || (actor.permissions.account_manage && (!managed || !actor.roles.includes('admin')))) {
    throw new Error('无法核对站点身份和权限')
  }
  return actor
}

type LoginResult = {token: string, session: {id: number, actor_id: string}}
type Failure = {error?: {code?: string, message?: string}}

// Access tokens stay inside this client. Every role change invalidates all older requests.
export class SiteSession implements SiteApi {
  private token = ''
  private site = ''
  private lifetime = new AbortController()
  private user: Actor | null = null
  private identityRequest?: Promise<void>

  constructor(
    private onActor: (actor: Actor | null) => void,
    private onDisconnect: (message: string, retryAfter?: number) => void,
  ) {}

  private invalidate() {
    this.lifetime.abort()
    this.lifetime = new AbortController()
    this.identityRequest = undefined
  }

  disconnect = (message = '', retryAfter?: number) => {
    this.invalidate()
    this.token = this.site = ''
    this.user = null
    this.onActor(null)
    this.onDisconnect(message, retryAfter)
  }

  async login(site: string, token: string) {
    this.invalidate()
    const {signal} = this.lifetime
    this.site = site
    this.token = token
    try {
      let actor = validateIdentity(await this.get<Actor>('/me'), site)
      signal.throwIfAborted()
      if (actor.account_revision && actor.session_id == null) {
        const { data } = await this.post<LoginResult>('/sessions', {})
        signal.throwIfAborted()
        if (!data?.token || data.session?.actor_id !== actor.actor_id) throw new Error('无法创建会话')
        this.token = data.token
        actor = validateIdentity(await this.get<Actor>('/me'), site)
        signal.throwIfAborted()
        if (actor.session_id !== data.session.id || actor.actor_id !== data.session.actor_id)
          throw new Error('无法核对新会话')
      }
      this.user = actor
      this.onActor(actor)
    } catch (error) {
      if (!signal.aborted) this.disconnect(error instanceof ApiError && error.status === 404
        ? '找不到该站点，请检查站点 ID' : errorMessage(error))
    }
  }

  async logout() {
    if (!this.user?.session_id) return this.disconnect()
    const {signal} = this.lifetime
    try {
      await this.post('/sessions/' + this.user.session_id + '/revoke', {})
      if (!signal.aborted) this.disconnect()
    } catch {
      if (!signal.aborted) this.disconnect('本页已断开，未能确认服务端注销。请重新登录检查有效会话。')
    }
  }

  refreshIdentity = () => {
    if (!this.user?.account_revision) return
    if (!this.identityRequest) {
      const pending = this.checkIdentity(this.user, this.lifetime.signal).finally(() => {
        if (pending === this.identityRequest) this.identityRequest = undefined
      })
      this.identityRequest = pending
    }
    return this.identityRequest
  }

  private async checkIdentity(previous: Actor, signal: AbortSignal) {
    try {
      const next = validateIdentity(await this.get<Actor>('/me'), previous.site_id)
      if (signal.aborted) return
      if (next.actor_id !== previous.actor_id || !next.account_revision ||
          next.session_id !== previous.session_id || next.account_revision < previous.account_revision!) {
        this.disconnect('身份已变更，请重新连接')
      } else if (next.account_revision !== previous.account_revision) {
        this.invalidate()
        this.user = next
        this.onActor(next)
      }
    } catch {
      if (!signal.aborted) this.disconnect('无法核对最新权限，请重新连接')
    }
  }

  get = async <T>(path: string, signal?: AbortSignal, parse?: (raw: string) => T) =>
    (await this.request<T>('GET', path, undefined, signal, parse)).data

  post = <T>(path: string, body: unknown, parse?: (raw: string) => T, signal?: AbortSignal) =>
    this.request<T>('POST', path, body, signal, parse)

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown,
    other?: AbortSignal, parse: (raw: string) => T = JSON.parse) {
    if (!this.token) throw new Error('请先连接工作台')
    const signals = [this.lifetime.signal, AbortSignal.timeout(10000)]
    if (other) signals.push(other)
    const signal = AbortSignal.any(signals)
    const headers = new Headers({Authorization: 'Bearer ' + this.token})
    if (body !== undefined) headers.set('Content-Type', 'application/json')
    let response: Response, raw: string
    try {
      response = await fetch('/api/v1/sites/' + encodeURIComponent(this.site) + path, {
        method, signal, headers, body: JSON.stringify(body), cache: 'no-store', redirect: 'error',
      })
      raw = await response.text()
    } catch {
      signal.throwIfAborted()
      throw new Error('无法连接站点，请检查网络后重试')
    }
    signal.throwIfAborted()
    const id = response.headers.get('x-iota-operation-id')
    const operation = id && /^\d+$/.test(id) ? ' · 操作 #' + id : ''
    if (!response.ok) {
      let failure: Failure = {}
      try { failure = JSON.parse(raw) } catch { /* proxy errors can return HTML */ }
      const code = failure?.error?.code ?? ''
      if (response.status === 429 && code === 'rate_limited') {
        const hint = this.user?.session_id ? '本页已断开，请重新登录后核对有效会话。' : ''
        this.disconnect('当前来源认证失败过多，请稍后重试。' + hint, Number(response.headers.get('retry-after')))
        signal.throwIfAborted()
      }
      if (response.status === 403 && this.user?.account_revision && path !== '/me') {
        await this.refreshIdentity()
        signal.throwIfAborted()
      }
      if (response.status === 401 || response.status === 403) {
        this.disconnect(response.status === 401 ? '令牌无效或已过期，请重新连接' : '访问权限不足或已变更，请重新连接' + operation)
        signal.throwIfAborted()
      }
      const message = code === 'outcome_unknown' ? '操作结果未知，请先核对记录，再决定是否重试'
        : code === 'audit_unavailable' ? '审计暂不可用，操作未执行'
        : failure?.error?.message || '请求失败（' + response.status + '）'
      throw new ApiError(message, response.status, code, operation)
    }
    if (!raw && method === 'POST') return {data: undefined as T, operation}
    let data: T
    try { data = parse(raw) } catch { throw new ApiError('站点返回的数据格式异常', response.status, '', operation) }
    if (data == null && method === 'GET') throw new Error('站点返回的数据格式异常')
    return {data, operation}
  }
}
