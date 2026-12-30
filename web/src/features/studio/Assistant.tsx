import {useEffect,useRef,useState} from 'react'
import {Activity,Bot,Send} from 'lucide-react'
import {errorMessage,type PanelProps} from '../../api'
import {mergeSnapshot,type Snapshot,type Row} from '../devices/model'
import type {Workbench,Candidate,Run} from '../automation/model'
import {historyAnswer,localIntent,rangeFor,runAnswer,statusAnswer,type Answer,type Intent} from './diagnose'
import {source,template,review,type Source} from './graph'
import './studio.css'

type Feed=Snapshot & {last_event_id:number}
type Preview={graph:Source, candidate:Candidate, saved?:boolean}
const examples=['设备现在在线吗？','最近 1 小时读数变化如何？','为什么这次运行报警？','生成高于 35 度持续 30 秒只告警的草稿']
export function Assistant(props:PanelProps){
  if(!props.actor || !props.active)return null
  return <Session {...props} actor={props.actor}/>
}

function Session({actor,api}:PanelProps & {actor:NonNullable<PanelProps['actor']>}){
  const [question,ask]=useState(examples[0])
  const [rows,setRows]=useState<Row[]>([])
  const [runs,setRuns]=useState<Run[]>([])
  const [bench,setBench]=useState<Workbench>()
  const [model,setModel]=useState('')
  const [infer,setInfer]=useState(false)
  const [device,setDevice]=useState('')
  const [point,setPoint]=useState('')
  const [fan,setFan]=useState('')
  const [run,setRun]=useState('')
  const [answer,setAnswer]=useState<Answer>()
  const [preview,setPreview]=useState<Preview>()
  const [failure,fail]=useState('')
  const [busy,setBusy]=useState(false)
  const controller=useRef<AbortController|null>(null)
  const current=rows.find(d=>d.device_id===device)
  const canEdit=actor.permissions.draft_read && actor.permissions.draft_edit
  const fans=bench?.devices.filter(d=>d.confirmed && d.points.some(p=>p.id===d.device_id+'/power' && p.writable && p.kind==='boolean') &&
    d.points.some(p=>p.id===d.device_id+'/rpm' && p.unit==='rpm' && p.kind==='number'))??[]
  const samples=canEdit?examples:examples.slice(0,3)
  function clear(){setAnswer(undefined);fail('');setPreview(undefined)}
  useEffect(()=>{
    const c=new AbortController(),signal=c.signal
    Promise.all([api.get<Feed>('/devices',signal),api.get<Run[]>('/runs',signal),
      canEdit?api.get<Workbench>('/workbench',signal):null,
      api.get<{model:string|null}>('/assistant/intent',signal)]).then(([snap,history,work,config])=>{
        if(signal.aborted)return
        if(history.some(item=>item.site_id!==actor.site_id) || (work && work.actor_id!==actor.actor_id)) throw new Error('站点或账号归属不一致')
        const devices=mergeSnapshot(actor,snap,null)
        setRows(devices);setBench(work??undefined);setModel(config.model??'')
        setRuns(history.sort((a,b)=>b.started_at_ms-a.started_at_ms))
        if(devices.length===1){setDevice(devices[0].device_id);setPoint(devices[0].points[0]??'')}
        if(history.length)setRun(history[0].run_id)
      }).catch(e=>{if(!signal.aborted)fail(errorMessage(e))})
    return ()=>{c.abort();controller.current?.abort()}
  },[actor,api,canEdit])

  async function request(save?:Preview){
    if(controller.current)return
    const c=new AbortController(),signal=c.signal
    controller.current=c;setBusy(true)
    if(!save)clear()
    try{
      if(save && canEdit){
        const {data}=await review(api,actor.site_id,save.graph,signal,save.candidate.review.report_id)
        setPreview({...save,candidate:data,saved:true});fail('');return
      }
      const intent=infer?(await api.post<Intent>('/assistant/intent',{question},undefined,signal)).data:localIntent(question)
      if(intent.topic==='unknown')throw new Error('支持设备快照、点位历史、运行诊断和温控草稿。无法执行控制、审批或发布。')
      if(intent.topic==='run'){
        if(!run)throw new Error('尚无可核对的运行记录。')
        const [item,snap]=await Promise.all([api.get<Run>('/runs/'+encodeURIComponent(run),signal),api.get<Feed>('/devices',signal)])
        if(item.site_id!==actor.site_id || item.run_id!==run)throw new Error('运行引用不一致')
        setAnswer(runAnswer(item,mergeSnapshot(actor,snap,null)));return
      }
      if(!current || !current.points.includes(point)) throw new Error('请先明确选择本站设备和点位。')
      if(intent.topic==='status'){
        const snap=await api.get<Feed>('/devices',signal)
        const row=mergeSnapshot(actor,snap,null).find(d=>d.device_id===device)
        if(!row || !row.points.includes(point))throw new Error('所选点位已变化，请重新打开助手。')
        setAnswer(statusAnswer(row,point,snap.last_event_id))
      }else if(intent.topic==='history'){
        const to=Date.now(),from=to-rangeFor(question)
        const params=new URLSearchParams({device_id:device,point,from_ms:String(from),to_ms:String(to),buckets:'60'})
        const h=await api.get<Parameters<typeof historyAnswer>[0]>('/history?'+params,signal)
        setAnswer(historyAnswer(h,device,point,from,to))
      }else if(intent.topic==='draft'){
        if(!canEdit || !bench)throw new Error('当前身份不能生成草稿。')
        if(!bench.devices.some(d=>d.device_id===device && d.confirmed &&
          d.points.some(p=>p.id===device+'/'+point && p.kind==='number' && p.unit==='°C')))
          throw new Error('请选择已确认的 °C 数值点位。')
        if(intent.fan && !fans.some(d=>d.device_id===fan)) throw new Error('请指定已确认的风扇设备，需同时具备可写开关和转速反馈。')
        if(intent.above==null || intent.seconds==null || !Number.isFinite(intent.above) || !Number.isSafeInteger(intent.seconds*1000) || intent.seconds<0)
          throw new Error('请明确摄氏温度和保持时间，例如高于 35 度持续 30 秒。')
        const flow=intent.fan?'cooling':'temperature-alert'
        const graph=source(template(device+'/'+point,fan,intent.above,intent.seconds,!!intent.fan),flow,
          bench.flows.find(f=>f.release.flow_id===flow)?.release.revision??0)
        const {data}=await review(api,actor.site_id,graph,signal)
        setPreview({graph,candidate:data})
      }
    }catch(e){if(!signal.aborted) fail(errorMessage(e))}
    finally{controller.current=null;setBusy(false)}
  }
  return <section id="assistant-panel" className="workspace studio">
    <header className="page-title"><div className="title-group"><h1>诊断助手</h1><span className="badge ready">{infer?'本机模型 · '+model:'本地规则 · 不调用模型'}</span></div>
      <p className="muted">只读查询 · 可预览草稿 · 无设备控制或审批权限</p></header>
    <form className="card" onSubmit={e=>{e.preventDefault();void request()}}>
      <fieldset disabled={busy} onChange={clear}>
        <div className="section-title"><h2>本次查询范围</h2></div>
        <div className="form-grid">
          <label>设备<select value={device} onChange={e=>{setDevice(e.target.value);setPoint(rows.find(d=>d.device_id===e.target.value)?.points[0]??'')}}>
            <option value="">选择设备</option>{rows.map(d=><option key={d.device_id}>{d.device_id}</option>)}
          </select></label>
          <label>点位<select value={point} onChange={e=>setPoint(e.target.value)}>
            {!point && <option value="">选择点位</option>}
            {current?.points.map(name=><option value={name} key={name}>{name} {current.units?.[name]}</option>)}
          </select></label>
          <label>运行记录<select value={run} onChange={e=>setRun(e.target.value)}>
            {!runs.length && <option value="">暂无运行</option>}
            {runs.map(r=><option key={r.run_id} value={r.run_id}>{r.flow_id} · {r.run_id}</option>)}
          </select></label>
          {canEdit && <label>风扇目标<select value={fan} onChange={e=>setFan(e.target.value)}>
            <option value="">联动时需指定</option>{fans.map(d=><option key={d.device_id}>{d.device_id}</option>)}
          </select></label>}
        </div>
        <div className="st-actions st-palette">{samples.map(s=><button key={s} type="button" className="secondary" onClick={()=>{clear();ask(s)}}>{s}</button>)}</div>
        <label>描述问题<textarea required rows={3} maxLength={256} value={question} onChange={e=>ask(e.target.value)}/></label>
        {model && <label className="check"><input type="checkbox" checked={infer} onChange={e=>setInfer(e.target.checked)}/>仅将问题交给站点本机 Ollama 分类。请勿输入凭据。</label>}
        <div className="st-actions"><button type="submit" disabled={!question.trim()}><Send/>{busy?'处理中…':'分析问题'}</button></div>
      </fieldset>
      {failure && <p className="message error" role="alert">{failure}</p>}
    </form>
    {answer && <article className="card st-answer" aria-live="polite">
      <div className="section-title"><h2><Activity size={18}/>可核实的事实</h2></div>
      {answer.facts.map(line=><p key={line}>{line}</p>)}
      <p className="message warning">{answer.caution}</p>
      {answer.evidence.map(({name,detail},i)=><details key={i}>
        <summary>[{i+1}] {name}</summary><pre>{JSON.stringify(detail,null,2)}</pre>
      </details>)}
    </article>}
    {preview && <article className="card st-answer">
      <div className="section-title"><h2><Bot size={18}/>候选草稿 · {preview.graph.flow_id}</h2>
        <span className="badge">{preview.saved?'已保存':'仅试跑'}</span></div>
      <p>读取 {preview.candidate.review.reads.join('、')}　拟写入 {preview.candidate.review.writes.join('、')||'无'}</p>
      {preview.graph.nodes.map(n=>n.kind==='threshold'?<p key={n.id}>高于 {n.above} °C 持续 {n.hold_ms/1000} 秒，最大间隔 {n.max_gap_ms/1000} 秒，降到 {n.reset_below} °C 重新布防。</p>:null)}
      {preview.candidate.review.writes.length>0 && <p>开机后 5 秒内要求匹配回执、开关读回和至少 600 rpm。复位不关机。</p>}
      <p className="muted">合成输入为 36 °C，每 15 秒一次，持续 30 秒。running 表示输入结束时仍无终态。</p>
      {preview.candidate.review.cases.map(c=><details key={c.name}><summary>{c.name} · {c.status} · {c.actions} 次拟写入</summary><pre>{JSON.stringify(c.path,null,2)}</pre></details>)}
      {preview.saved?<p role="status">草稿 {preview.graph.draft_id} 已保存。在「流程画布」打开继续编辑，或前往「自动化」复核。</p>:
        <button disabled={busy} onClick={()=>request(preview)}>确认保存为草稿</button>}
    </article>}
  </section>
}
