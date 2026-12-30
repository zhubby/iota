import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { ApiError, SiteSession, validateIdentity, type Actor } from '../src/api'

const user: Actor = {
  site_id: 'lab', actor_id: 'alice', roles: ['editor'],
  account_revision: 2, token_expires_at_ms: 4102444800000, session_id: 8, session_expires_at_ms: 4102444700000,
  permissions: {
    alert_handle: false, audit_read: false, draft_read: true, draft_edit: true,
    approve: false, publish: false, account_manage: false,
  },
}

function session(t: TestContext, ...responses: (Response | Promise<Response>)[]) {
  const actors: (Actor | null)[] = []
  const disconnects: { message: string, retryAfter?: number }[] = []
  const requests: { method: string, path: string, auth: string | null }[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, options: RequestInit) => {
    requests.push({
      method: options.method ?? 'GET', path: url,
      auth: new Headers(options.headers).get('Authorization'),
    })
    const next = responses.shift()
    assert.ok(next, '未预期的请求 ' + url)
    return next
  })
  const api = new SiteSession(actor => actors.push(actor),
    (message, retryAfter) => disconnects.push({ message, retryAfter }))
  return { api, actors, disconnects, requests }
}

test('身份校验拒绝跨站、未知角色、非管理员越权与异常会话', () => {
  assert.deepEqual(validateIdentity(user, 'lab'), user)
  for (const change of [
    { site_id: 'other' }, { roles: ['unknown'] }, { session_id: 0 },
    { account_revision: Number.MAX_SAFE_INTEGER + 1 }, { session_expires_at_ms: 4102444800001 },
    { permissions: { ...user.permissions, account_manage: true } },
    { permissions: { ...user.permissions, account_manage: undefined } },
  ]) {
    assert.throws(() => validateIdentity({ ...user, ...change }, 'lab'))
  }
})

test('单用户模式使用直连令牌且不创建、刷新或撤销托管会话', async t => {
  const identity = { site_id: 'lab', actor_id: 'local', roles: [], permissions: user.permissions }
  const { api, requests, actors } = session(t, Response.json(identity))
  await api.login('lab', 'direct')
  await api.refreshIdentity()
  await api.logout()
  assert.deepEqual(actors, [identity, null])
  assert.deepEqual(requests, [{ method: 'GET', path: '/api/v1/sites/lab/me', auth: 'Bearer direct' }])
})

test('个人令牌换取会话后再次核对身份，注销撤销该会话并清空凭据', async t => {
  const { api, actors, requests } = session(t,
    Response.json({ ...user, session_id: null, session_expires_at_ms: null }),
    Response.json({ token: 'temporary', session: { actor_id: 'alice', id: 8 } }),
    Response.json(user), new Response(null, { status: 204 }))
  await api.login('lab', 'personal')
  assert.deepEqual(actors, [user])
  await api.logout()
  await assert.rejects(api.get('/devices'), /请先连接/)
  assert.deepEqual(actors, [user, null])
  assert.deepEqual(requests, [
    { method: 'GET', path: '/api/v1/sites/lab/me', auth: 'Bearer personal' },
    { method: 'POST', path: '/api/v1/sites/lab/sessions', auth: 'Bearer personal' },
    { method: 'GET', path: '/api/v1/sites/lab/me', auth: 'Bearer temporary' },
    { method: 'POST', path: '/api/v1/sites/lab/sessions/8/revoke', auth: 'Bearer temporary' },
  ])
})

test('新会话的二次核验失败时不授予访问权限', async t => {
  const { api, actors, disconnects } = session(t,
    Response.json({ ...user, session_id: null, session_expires_at_ms: null }),
    Response.json({ token: 'temporary', session: { actor_id: 'alice', id: 9 } }),
    Response.json(user))
  await api.login('lab', 'personal')
  assert.deepEqual(actors, [null])
  assert.match(disconnects[0].message, /新会话/)
  await assert.rejects(api.get('/devices'), /请先连接/)
})

test('并发权限刷新只查询一次，身份修订更新后丢弃旧请求的迟到结果', async t => {
  const changed = { ...user, account_revision: 3, roles: ['viewer'],
    permissions: { ...user.permissions, draft_read: false, draft_edit: false } }
  let finish!: (result: Response) => void
  const slow = new Promise<Response>(resolve => { finish = resolve })
  const { api, actors, requests, disconnects } = session(t,
    Response.json(user), slow, Response.json(changed), Response.json({ devices: [] }))
  await api.login('lab', 'temporary')
  const previous = api.get('/drafts')
  await Promise.all([api.refreshIdentity(), api.refreshIdentity()])
  assert.deepEqual(actors, [user, changed])
  assert.equal(requests.filter(r => r.path.endsWith('/me')).length, 2)
  finish(Response.json([{ draft_id: 'stale' }]))
  await assert.rejects(previous, { name: 'AbortError' })
  assert.deepEqual(await api.get('/devices'), { devices: [] })
  assert.deepEqual(disconnects, [])
})

test('身份刷新发现账号或会话切换、修订回退时断开连接', async t => {
  for (const change of [{ actor_id: 'bob' }, { session_id: 9 }, { account_revision: 1 }]) {
    const { api, actors, disconnects } = session(t, Response.json(user), Response.json({ ...user, ...change }))
    await api.login('lab', 'temporary')
    await api.refreshIdentity()
    assert.deepEqual(actors, [user, null])
    assert.match(disconnects[0].message, /身份已变更/)
    await assert.rejects(api.get('/devices'), /请先连接/)
  }
})

test('写操作权限收回后刷新身份，保留降权会话且不重放写操作', async t => {
  const changed = { ...user, account_revision: 3, roles: ['viewer'],
    permissions: { ...user.permissions, draft_edit: false, draft_read: false } }
  const { api, actors, requests, disconnects } = session(t,
    Response.json(user), new Response(null, { status: 403 }), Response.json(changed))
  await api.login('lab', 'temporary')
  await assert.rejects(api.post('/compose', {}), { name: 'AbortError' })
  assert.deepEqual(actors, [user, changed])
  assert.deepEqual(disconnects, [])
  assert.deepEqual(requests.map(r => r.method), ['GET', 'POST', 'GET'])
})

test('认证请求被限流时传递重试时间并断开会话', async t => {
  const throttled = Response.json({ error: { code: 'rate_limited' } },
    { status: 429, headers: { 'Retry-After': '35' } })
  const { api, actors, disconnects } = session(t, Response.json(user), throttled)
  await api.login('lab', 'temporary')
  await assert.rejects(api.get('/devices'), { name: 'AbortError' })
  assert.deepEqual(actors, [user, null])
  assert.equal(disconnects[0].retryAfter, 35)
})

test('写操作结果不确定时保留完整操作编号且不自动重试', async t => {
  const failure = Response.json({ error: { code: 'outcome_unknown' } },
    { status: 503, headers: { 'x-iota-operation-id': '9007199254740993' } })
  const { api, requests } = session(t, Response.json(user), failure)
  await api.login('lab', 'temporary')
  await assert.rejects(api.post('/compose', {}), error => {
    assert.ok(error instanceof ApiError)
    assert.equal(error.code, 'outcome_unknown')
    assert.match(error.message, /结果未知.*#9007199254740993/)
    return true
  })
  assert.equal(requests.length, 2)
})
