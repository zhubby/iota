import { useState } from 'react'
import { Cpu, Plus } from 'lucide-react'
import type { PanelProps } from '../../api'
import { Page, states, time, useFleet } from './shared'

export function Fleet(props: PanelProps) {
  const actor = props.actor
  if (!actor || !props.active) return null
  return <Registry {...props} key={[actor.site_id, actor.actor_id, actor.account_revision].join('/')}/>
}

const pattern = '[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}'
const labels = { active: '已激活', pending: '待激活', retired: '已退役' }

function Registry(props: PanelProps) {
  const state = useFleet(props)
  const { admin, data, busy, error, submit, secret } = state
  const [filter, setFilter] = useState('')
  const disabled = busy || !!error
  const devices = data?.devices.filter(d => !filter || d.cohort === filter) ?? []
  return <Page title="设备注册" state={state}>
    {data && <>
      {admin && <article className="card">
        <h2>登记 Linux 设备</h2>
        <form className="fleet-actions" onSubmit={event => {
          event.preventDefault()
          const form = event.currentTarget
          const input = Object.fromEntries(new FormData(form))
          void submit({ kind: 'register', ...input }, '设备已登记').then(ok => { if (ok) {form.reset(); setFilter('')} })
        }}>
          <label>设备 ID<input name="device_id" placeholder="如 host-01" required pattern="[a-z][a-z0-9_\-]{0,47}"/></label>
          <label>分组<input name="group" placeholder="如 lab" required pattern={pattern}/></label>
          <label>Linux 架构<select name="arch">{['aarch64', 'x86_64', 'armv7l', 'riscv64'].map(arch =>
            <option key={arch}>{arch}</option>)}</select></label>
          <button disabled={disabled || !!secret}><Plus/>登记设备</button>
        </form>
        <p className="message">设备 ID 使用小写字母、数字、下划线或连字符，首位为小写字母，最多 48 位。激活码有效期 15 分钟。</p>
        {!data.enrollment_enabled && <p className="message warning">本站未配置设备 CA，暂时无法签发或轮换证书。</p>}
        {secret && <div className="fleet-secret" role="status">
          <strong>{secret.target} 的单次激活码</strong>
          <code>{secret.activation_code}</code>
          <p>有效至 {time(secret.code_until)}。请在设备端输入，离开此页后无法再次查看。</p>
          <button className="secondary" onClick={state.clear}>已保存，隐藏激活码</button>
        </div>}
      </article>}
      <article className="card">
        <div className="page-title"><h2>注册清单 · {devices.length} 台</h2>
          <select value={filter} aria-label="筛选设备分组" onChange={e => setFilter(e.target.value)}>
            <option value="">全部分组</option>
            {[...new Set(data.devices.map(d => d.cohort))].map(g => <option key={g}>{g}</option>)}
          </select>
        </div>
        {!devices.length && <p className="message">暂无已登记的 Linux 设备。</p>}
        {devices.map(d => {
          const id = d.device_id
          const active = d.state === 'active'
          const expired = (active ? d.cert_until : d.code_until) ?? Infinity
          const stale = active && d.last_seen && Date.now() - d.last_seen > 300000
          return <details key={id} className="fleet-row">
            <summary><strong><Cpu size={16}/>{id}</strong><span>{d.cohort} · {d.arch}</span>
              <span className="muted">最近联系　{time(d.last_seen)}</span>
              <span className={'badge ' + (active && expired > Date.now() && !stale ? 'ready' : 'warning')}>
                {d.state === 'retired' ? labels.retired : expired <= Date.now() ? (active ? '证书过期' : '激活码过期') :
                  stale ? '超过 5 分钟未联系' : labels[d.state]}</span></summary>
            <p>证书序列号　<code>{d.serial ?? '—'}</code>　证书到期　{time(d.cert_until)}</p>
            <p>最近通过健康检查的版本　{d.installed ?? '—'}</p>
            <p className="muted">{active ? '最近联系来自激活或签名请求。长期无联系时请核对客户端计时器、时钟和 HTTPS 证书。' :
              d.state === 'retired' ? '此身份已停用，无法重新激活。' : '请在 Linux 客户端执行 activate 并输入激活码。'}</p>
            {admin && d.state !== 'retired' && <form className="fleet-actions" onSubmit={e => {
              e.preventDefault()
              void submit({kind:'move', device_id:id, group:new FormData(e.currentTarget).get('group')}, '分组已更新')
            }}>
              <label>调整分组<input key={d.cohort} name="group" required pattern={pattern} defaultValue={d.cohort}/></label>
              <button disabled={disabled}>更新分组</button>
              <button className="secondary" type="button" disabled={disabled || !!secret} onClick={() => {
                if (confirm('重新签发 ' + id + ' 的激活码？已有凭据将失效，进行中的升级任务将撤销。'))
                  void submit({kind:'reissue',device_id:id}, '激活码已更新')
              }}>重发激活码</button>
              <button className="secondary" type="button" disabled={disabled} onClick={() => {
                if (confirm('永久退役 ' + id + '？设备将无法再接入，该 ID 不能复用。'))
                  void submit({kind:'retire',device_id:id}, '已退役')
              }}>退役</button>
            </form>}
          </details>
        })}
      </article>
      <article className="card"><h2>最近变更</h2>
        {!data.history.length && <p className="message">暂无变更记录。</p>}
        {data.history.slice(0, 20).map((h, i) => <div className="fleet-line" key={i}>
          <strong>{h.device}</strong><span>{states.get(h.action) ?? h.action}</span><code>{h.detail}</code>
          <span className="muted">{time(h.at_ms)}</span></div>)}
      </article>
    </>}
  </Page>
}
