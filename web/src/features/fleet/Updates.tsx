import { useState } from 'react'
import { Upload } from 'lucide-react'
import type { PanelProps } from '../../api'
import { Page, states, time, useFleet } from './shared'

export function Updates(props: PanelProps) {
  const actor = props.actor
  if (!actor || !props.active) return null
  return <Releases {...props} key={[actor.site_id, actor.actor_id, actor.account_revision].join('/')}/>
}

function Releases(props: PanelProps) {
  const state = useFleet(props)
  const { admin, data, busy, error, submit } = state
  const [file, setFile] = useState<File>()
  const [reading, setReading] = useState(false)
  const [group, setGroup] = useState('')
  const [choice, setChoice] = useState('')
  const groups = [...new Set(data?.devices.filter(d => d.state === 'active').map(d => d.cohort))]
  const release = data?.releases.find(r => r.version + '/' + r.arch === choice)
  const disabled = !!error || busy || reading
  async function upload() {
    if (!file || reading) return
    setReading(true)
    try {
      if (file.size > 24 * 1024 * 1024) throw new Error()
      const body = JSON.parse(await file.text())
      await submit(body, '已验证签名并入库', true)
    } catch {
      props.notify('请选择不超过 24 MiB 的签名包 JSON 文件。', 'error')
    } finally { setReading(false) }
  }
  return <Page title="软件升级" state={state}>
    {data && <>
      <article className="card">
        <h2>Linux Agent 版本库</h2>
        {admin && <form className="fleet-actions" onSubmit={e => { e.preventDefault(); void upload() }}>
          <label>签名包 JSON<input type="file" accept=".json" required onChange={e => setFile(e.target.files?.[0])}/></label>
          <button disabled={!file || disabled || !data.updates_enabled}><Upload/>验签并入库</button>
        </form>}
        {!data.updates_enabled && <p className="message warning">本站未配置版本签名公钥，上传已停用。</p>}
        {!data.releases.length && <p className="message">暂无版本包。请用离线签名工具生成更新包。</p>}
        {data.releases.map(r => <div className="fleet-line" key={r.version + '/' + r.arch}>
          <strong>{r.version}</strong><span>{r.arch}</span><code>SHA-256　{r.sha256}</code>
          <span className="muted">{time(r.published)}</span></div>)}
      </article>
      {admin && <article className="card">
        <h2>分批升级</h2>
        <form className="fleet-actions" onSubmit={e => {
          e.preventDefault()
          if (!release) return
          const limit = Number(new FormData(e.currentTarget).get('limit'))
          if (confirm('为 ' + group + ' 组最多 ' + limit + ' 台 ' + release.arch + ' 设备安排升级至 ' + release.version + '？'))
            void submit({kind:'rollout',group,limit,version:release.version,arch:release.arch},'已安排升级')
        }}>
          <label>目标分组<select value={group} required onChange={e => setGroup(e.target.value)}>
            <option value="">选择已激活分组</option>{groups.map(g => <option key={g}>{g}</option>)}</select></label>
          <label>目标版本<select value={choice} required onChange={e => setChoice(e.target.value)}>
            <option value="">选择版本与架构</option>
            {data.releases.map(r => <option key={r.version + '/' + r.arch} value={r.version + '/' + r.arch}>
              {r.version} · {r.arch}</option>)}</select></label>
          <label>本批最多（台）<input name="limit" type="number" defaultValue="1" min="1" max="100" required/></label>
          <button disabled={disabled || !release || !groups.includes(group)}>安排升级</button>
        </form>
        <p className="message">按设备 ID 顺序选取架构匹配且没有在途任务的设备。再次提交将安排下一批。设备端需显式启用安装。</p>
      </article>}
      <article className="card"><h2>升级进度</h2>
        {!data.jobs.length && <p className="message">暂无升级任务。</p>}
        {data.jobs.map(j => <div className="fleet-line" key={j.id}>
          <strong>#{j.id}　{j.device}</strong><span>{j.cohort} · {j.version}</span>
          <span className={'badge ' + (j.stage === 'healthy' ? 'ready' : ['pending','installing'].includes(j.stage) ? '' : 'warning')}>
            {states.get(j.stage) ?? j.stage}</span>
          <span className="muted">{time(j.changed)}</span>
        </div>)}
      </article>
    </>}
  </Page>
}
