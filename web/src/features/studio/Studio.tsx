import {useEffect,useRef,useState} from 'react'
import {ChevronLeft,ChevronRight,Play,RefreshCw,Save} from 'lucide-react'
import {ApiError,errorMessage,type PanelProps} from '../../api'
import type {Candidate,Workbench,Trial} from '../automation/model'
import {explain} from '../automation/Traces'
import {Canvas,icons,Inspector} from './Canvas'
import {arrange,changes,connect,defaults,exportGraph,kinds,parseGraph,review,source,template,validate,
  type Graph,type Kind,type Layout,type Saved,type Source} from './graph'
import './studio.css'

type Catalog = Omit<Workbench,'flows'> & {flows:{release:{flow_json:string,site_id:string,flow_id:string,revision:number}}[]}
type Replay = Pick<Trial,'status'|'path'> & {actions:unknown[],ignored:unknown[]}
const empty={nodes:[],edges:[]}
export function Studio(props:PanelProps){
  if(!props.actor?.permissions.draft_read) return null
  return <Editor {...props} actor={props.actor}/>
}

function Editor({api,actor,active}:PanelProps & {actor:NonNullable<PanelProps['actor']>}){
  const [graph,setGraph]=useState(()=>source(template(),'temperature-alert',0))
  const [layout,setLayout]=useState<Layout>(()=>arrange(graph.nodes))
  const [node,select]=useState('temp')
  const [pending,output]=useState('')
  const [bench,setBench]=useState<Catalog>()
  const [drafts,setDrafts]=useState<Saved[]>([])
  const initialized=useRef(false)
  const [version,reload]=useState(0)
  const [failure,setFailure]=useState('')
  const [candidate,setCandidate]=useState<Candidate>()
  const [scenario,choose]=useState(0)
  const [cursor,step]=useState(0)
  const [saved,setSaved]=useState(false)
  const [events,setEvents]=useState('')
  const [experiment,setExperiment]=useState<Replay>()
  const [transfer,text]=useState('')
  const [busy,setBusy]=useState(false)
  const running=useRef<AbortController|null>(null)
  const selected=graph.nodes.find(n=>n.id===node)
  const points=bench?.devices.filter(d=>d.confirmed).flatMap(d=>d.points) ?? []
  const problems=validate(graph,points)
  const activeFlow=bench?.flows.find(f=>f.release.flow_id===graph.flow_id)?.release
  const trial=scenario<0?experiment:candidate?.review.cases[scenario]
  const prior=candidate?.review.baseline.find(t=>t.name===candidate?.review.cases[scenario]?.name)
  const current=trial?.path[cursor]
  const base=(flow:string)=>bench?.flows.find(f=>f.release.flow_id===flow)?.release.revision??0
  const layoutKey=(id:string)=>JSON.stringify(['iota-layout-v1',actor.site_id,actor.actor_id,id])
  useEffect(()=>{
    if(!active) return
    const controller=new AbortController(),signal=controller.signal
    Promise.all([api.get<Catalog>('/workbench',signal),api.get<Saved[]>('/drafts',signal)]).then(([b,d])=>{
      if(signal.aborted) return
      if(b.actor_id!==actor.actor_id || b.flows.some(f=>f.release.site_id!==actor.site_id) ||
        d.some(item=>item.site_id!==actor.site_id || item.owner_id!==actor.actor_id)) throw new Error('无法核对流程归属')
      if(!initialized.current){
        initialized.current=true
        setGraph(old=>old.expected_revision?old:{...old,base_revision:b.flows.find(f=>f.release.flow_id===old.flow_id)?.release.revision??0})
      }
      setBench(b);setDrafts(d)
    }).catch(e=>{if(!signal.aborted) setFailure(errorMessage(e))})
    return ()=>controller.abort()
  },[api,active,actor,version])
  useEffect(()=>()=>running.current?.abort(),[])
  function edit(next:Source){
    setGraph(next);setCandidate(undefined);setEvents('');setExperiment(undefined);setFailure('');setSaved(false);output('');choose(0);step(0)
  }
  function replace(next:Source){
    const positions=arrange(next.nodes)
    try{
      const old=JSON.parse(sessionStorage.getItem(layoutKey(next.draft_id)) || '{}')
      for(const n of next.nodes){
        const p=old[n.id]
        if(p && Number.isFinite(p.x) && Number.isFinite(p.y) && p.x>=18 && p.x<=3200 && p.y>=16 && p.y<=9600) positions[n.id]=p
      }
    } catch { /* Without browser storage, use deterministic auto-layout. */ }
    setLayout(positions);select(next.nodes[0]?.id??'');edit(next)
  }
  function place(positions:Layout){
    setLayout(positions)
    try {sessionStorage.setItem(layoutKey(graph.draft_id),JSON.stringify(positions))} catch { /* layout stays in memory */ }
  }
  function load(key:string){
    try {
      if(!key) return
      const item=drafts.find(d=>'draft/'+d.draft_id===key)
      if(item){
        const data=JSON.parse(item.draft_json)
        if(data.draft_id!==item.draft_id || data.site_id!==actor.site_id || data.flow_id!==item.flow_id ||
            data.draft_revision!==item.draft_revision) throw new Error('草稿修订或归属不一致')
        replace({...parseGraph(JSON.stringify(data.flow)),flow_id:item.flow_id,draft_id:item.draft_id,
          base_revision:item.base_revision,expected_revision:item.draft_revision})
        return
      }
      const release=bench?.flows.find(f=>'flow/'+f.release.flow_id===key)?.release
      if(release) return replace(source(parseGraph(release.flow_json),release.flow_id,release.revision))
      const flow=key==='fan'?'cooling':'temperature-alert'
      replace(source(key==='blank'?empty:template('','',35,30,key==='fan'),flow,base(flow)))
    } catch(e){setFailure(errorMessage(e))}
  }
  function add(kind:Kind){
    const block=defaults[kind]
    let id=block.id
    for(let n=2;graph.nodes.some(b=>b.id===id);n++) id=block.id+'_'+n
    const nodes=[...graph.nodes,{...block,id}]
    edit({...graph,nodes});select(id);setLayout({...layout,[id]:arrange(nodes)[id]})
  }
  function link(from:string,id:string){
    try{edit({...graph,edges:connect(graph,from,id)})}
    catch(e){setFailure(errorMessage(e));output('')}
  }
  function sampleEvents(){
    const sample=graph.nodes.find(n=>n.kind==='sample')
    if(!sample) return
    const report=(at_ms:number,seq:number,value:number)=>({kind:'report',at_ms,boot_id:1,seq,point:sample.point,value})
    setEvents(JSON.stringify([report(0,1,36),report(15000,2,36),report(15000,2,20),report(30000,3,36),{kind:'tick',at_ms:35000}],null,2))
  }
  async function replay(){
    if(running.current) return
    const request=new AbortController()
    running.current=request;setBusy(true);setFailure('')
    setExperiment(undefined);choose(0);step(0)
    try{
      const {data}=await api.post<Replay>('/studio/replay',{graph,events:JSON.parse(events)},undefined,request.signal)
      if(!request.signal.aborted){setExperiment(data);choose(-1)}
    }catch(e){
      if(!request.signal.aborted) setFailure(e instanceof SyntaxError?'输入须为有效的 JSON 事件数组':errorMessage(e))
    }finally{running.current=null;setBusy(false)}
  }
  async function run(save:boolean){
    if(running.current || (save && !candidate)) return
    const request=new AbortController()
    running.current=request
    setBusy(true);setFailure('')
    try {
      const {data}=await review(api,actor.site_id,graph,request.signal,save?candidate?.review.report_id:undefined)
      if(request.signal.aborted) return
      setCandidate(data);setSaved(save);choose(0);step(0);setExperiment(undefined)
      if(save){setGraph({...graph,expected_revision:data.draft.draft_revision});reload(v=>v+1)}
    }catch(e){
      if(request.signal.aborted)return
      setCandidate(undefined);setSaved(false)
      setFailure(e instanceof ApiError && e.status===409?'基线、草稿修订或试跑依据已变。刷新后打开最新版本，核对差异再试。':errorMessage(e))
    }finally{running.current=null;setBusy(false)}
  }
  const diff=changes(graph,activeFlow?JSON.parse(activeFlow.flow_json):empty)
  return <section id="studio-panel" className="workspace studio" hidden={!active}>
    <header className="page-title">
      <div className="title-group"><h1>流程画布</h1><span className="badge">虚拟时间 · 不写设备</span></div>
      <div className="st-actions">
        <button className="secondary" onClick={()=>{setFailure('');reload(v=>v+1)}} disabled={busy}><RefreshCw/>刷新目录</button>
        <button id="studio-preview" onClick={()=>run(false)} disabled={busy || !!problems.length || !bench}><Play/>校验并试跑</button>
        {actor.permissions.draft_edit && <button id="studio-save" disabled={busy || !candidate || saved} onClick={()=>run(true)}><Save/>保存草稿</button>}
      </div>
    </header>
    <article className="card">
      <fieldset disabled={busy}>
        <div className="st-actions">
          <label>打开模板或版本<select value="" onChange={e=>load(e.target.value)}>
            <option value="" disabled>选择以替换当前画布</option><option value="blank">空白画布</option>
            <option value="alert">温度告警 v1</option><option value="fan">温控风扇 v1</option>
            {drafts.map(d=><option key={d.draft_id} value={'draft/'+d.draft_id}>草稿 · {d.flow_id} · r{d.draft_revision} · {d.draft_id}</option>)}
            {bench?.flows.map(({release:r})=><option key={r.flow_id} value={'flow/'+r.flow_id}>已发布 · {r.flow_id} · v{r.revision}</option>)}
          </select></label>
          <label>流程 ID<input value={graph.flow_id} maxLength={48} onChange={e=>{
            const flow=e.target.value
            edit(graph.expected_revision?source({nodes:graph.nodes,edges:graph.edges},flow,base(flow)):{...graph,flow_id:flow,base_revision:base(flow)})
          }}/></label>
          <button className="secondary" onClick={()=>edit(source({nodes:graph.nodes,edges:graph.edges},graph.flow_id,base(graph.flow_id)))}>另存为新草稿</button>
          <button className="secondary" onClick={()=>place(arrange(graph.nodes))}>自动排列</button>
        </div>
        <div className="st-actions st-palette">{(Object.keys(kinds) as Kind[]).map(kind=>{
          const Icon=icons[kind]
          return <button key={kind} className="secondary" disabled={graph.nodes.length>=48} onClick={()=>add(kind)}><Icon/>＋{kinds[kind]}</button>
        })}</div>
        <p className="muted">{pending?'已选择 '+pending+'，点选目标节点左侧端口。再次点击输出可取消。':'拖动标题移动节点，选择输出后点击目标输入。也可在属性中选择分支。'}</p>
        <div className="st-edit">
          <Canvas graph={graph} layout={layout} setLayout={place} selected={node} select={select} current={current?.node_id}
            pending={pending} output={port=>output(port===pending?'':port)} input={id=>link(pending,id)}/>
          {selected?<Inspector n={selected} graph={graph} catalog={points} link={link}
            change={patch=>edit({...graph,nodes:graph.nodes.map(n=>n.id===node?patch:n)})}
            remove={()=>{
              const nodes=graph.nodes.filter(n=>n.id!==node)
              edit({...graph,nodes,edges:graph.edges.filter(([a,b])=>!a.startsWith(node+'.') && b!==node+'.in')})
              select(nodes[0]?.id??'');setLayout(arrange(nodes))
            }}/>:<p className="muted">从上方添加节点。</p>}
        </div>
        {!!problems.length && <div role="status" className="message warning">{problems.join('　·　')}</div>}
        {failure && <p role="alert" className="message error">{failure}</p>}
        {saved && <p className="message success" role="status">已保存 {graph.draft_id} · 修订 {graph.expected_revision}。在「自动化」读取草稿并重新试跑，按权限复核、审批和发布。</p>}
        <details><summary>与活动版本的差异 · 基线 v{graph.base_revision} · {diff.length} 项</summary>
          {diff.map(change=><p key={change} className="message">{change}</p>)}</details>
        <details><summary>复用模板 · 去掉点位和站点绑定</summary>
          <p className="message">复制前请检查自定义结果、节点名和告警码。导入会替换当前画布，需重新选择点位。</p>
          <textarea rows={6} aria-label="模板 JSON" value={transfer} onChange={e=>text(e.target.value)}/>
          <div className="st-actions"><button className="secondary" onClick={()=>text(exportGraph(graph))}>生成模板 JSON</button>
            <button disabled={!transfer} onClick={()=>{try{replace(source(parseGraph(transfer,true),'new-flow',base('new-flow')))}catch(e){setFailure(errorMessage(e))}}}>导入模板</button></div>
        </details>
      </fieldset>
    </article>
    {candidate && trial && <article className="card st-player">
      <div className="section-title"><h2>逐步调试</h2><span className="muted">{scenario<0?'自定义回放 · 不作为审批依据':'温控合成样例 · 36 °C · 每 15 秒一次 · 至第 30 秒'}</span></div>
      <p>读取 {candidate.review.reads.join('、') || '无'}　拟写入 {candidate.review.writes.join('、') || '无'}</p>
      <div className="st-actions">
        <label>场景<select value={scenario} onChange={e=>{choose(Number(e.target.value));step(0)}}>
          {experiment && <option value={-1}>自定义回放 · {experiment.status} · {experiment.actions.length} 次动作</option>}
          {candidate.review.cases.map((item,i)=><option key={item.name} value={i}>{item.name} · {item.status} · {item.actions} 次动作</option>)}
        </select></label>
        <button className="secondary" disabled={!cursor} onClick={()=>step(cursor-1)}><ChevronLeft/>上一步</button>
        <button className="secondary" disabled={cursor>=trial.path.length-1} onClick={()=>step(cursor+1)}>下一步<ChevronRight/></button>
      </div>
      {current && <><input type="range" aria-label="回放位置" min={0} max={trial.path.length-1} value={cursor} onChange={e=>step(Number(e.target.value))}/>
        <p role="status">{cursor+1} / {trial.path.length}　{current.at_ms} ms　<code>{current.node_id}.{current.port}</code>　{explain(current.reason)}</p></>}
      {trial.status==='running' && <p className="message warning">样例结束时未到终态。请核对阈值、间隔和反馈。</p>}
      {prior && <p className="message">活动版本 · {prior.name} · {prior.status}</p>}
      <details className="st-answer"><summary>自定义事件回放 · 注入报告、回执和时钟</summary>
        <p className="message">按数组顺序输入至多 512 条虚拟事件。回放结果不进入审批报告。</p>
        <textarea aria-label="回放事件 JSON" rows={7} value={events} disabled={busy} onChange={e=>{
          setEvents(e.target.value);setExperiment(undefined);choose(0);step(0)
        }}/>
        <div className="st-actions">
          <button className="secondary" disabled={busy} onClick={()=>{sampleEvents();setExperiment(undefined);choose(0);step(0)}}>填入重复报告样例</button>
          <button disabled={busy || !events.trim()} onClick={replay}>回放输入</button>
        </div>
        {experiment && <><p role="status">忽略 {experiment.ignored.length} 份报告 · {experiment.actions.length} 次动作意图</p>
          <pre>{JSON.stringify({actions:experiment.actions,ignored:experiment.ignored},null,2)}</pre></>}
      </details>
      {candidate.review.diagnostics.map((d,i)=><p key={i} className="message error">{d}</p>)}
      {saved && candidate.review.eligible && <label>交给审批人复核的试跑引用<input readOnly onClick={e=>e.currentTarget.select()} value={JSON.stringify({
        draft_id:graph.draft_id,revision:graph.expected_revision,report_id:candidate.review.report_id})}/></label>}
    </article>}
  </section>
}
