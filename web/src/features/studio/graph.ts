import type {Candidate, Draft, Workbench} from '../automation/model'
import type {SiteApi} from '../../api'

export const kinds = {sample:'采样', threshold:'持续阈值', set:'设值', verify:'验证效果', alert:'告警', end:'结束'}
export type Kind = keyof typeof kinds
export type Block = { id:string } & (
  | {kind:'sample', point:string, unit:string}
  | {kind:'threshold', above:number, reset_below:number, max_gap_ms:number, hold_ms:number}
  | {kind:'set', point:string, value:number|boolean, timeout_ms:number}
  | {kind:'verify', point:string, unit:string, op:'ge'|'le'|'eq', value:number}
  | {kind:'alert', code:string}
  | {kind:'end', result:string}
)
export type Graph = {nodes:Block[], edges:[string,string][]}
export type Source = Graph & {flow_id:string, draft_id:string, base_revision:number, expected_revision:number}
export type Saved = Draft & {draft_json:string, base_revision:number, owner_id:string}
export type Catalog = Workbench['devices'][number]['points']
export type Layout = Record<string,{x:number,y:number}>
export const outputs: Record<Kind,string[]> = {
  sample:['sample'],threshold:['fire'],set:['confirmed','failed','timeout'],verify:['ok','timeout'],alert:[],end:[],
}
export const labels: Record<string,string> = {sample:'数值',fire:'触发',confirmed:'已确认',failed:'失败',timeout:'超时',ok:'达标'}
const terminals = ['alert','end']
export function destinations(kind: Kind, port: string):string[] {
  if (!outputs[kind].includes(port)) return []
  if (kind==='sample') return ['threshold']
  if (kind==='threshold') return ['alert','set']
  if (port==='confirmed') return ['verify']
  return terminals
}
export const defaults:Record<Kind,Block> = {
  sample:{kind:'sample',id:'temp',point:'',unit:'°C'},
  threshold:{kind:'threshold',id:'hot',above:35,reset_below:30,max_gap_ms:15000,hold_ms:30000},
  set:{kind:'set',id:'start',point:'',value:true,timeout_ms:5000},
  verify:{kind:'verify',id:'spin',point:'',unit:'rpm',op:'ge',value:600},
  end:{kind:'end',id:'done',result:'confirmed'},
  alert:{kind:'alert',id:'alarm',code:'cooling_unconfirmed'},
}

export function template(sensor='',fan='',above=35,seconds=30,withFan=false):Graph{
  const nodes:Block[]=[{...defaults.sample,kind:'sample',point:sensor,unit:'°C'},
    {kind:'threshold',id:'hot',above,reset_below:above-5,hold_ms:seconds*1000,max_gap_ms:15000}]
  const edges:Graph['edges']=[['temp.sample','hot.in']]
  if (withFan){
    nodes.push({...defaults.set,kind:'set',point:fan && fan+'/power',value:true,timeout_ms:5000},
      {kind:'verify',id:'spin',point:fan && fan+'/rpm',value:600,op:'ge',unit:'rpm'},defaults.end)
    edges.push(['hot.fire','start.in'],['start.confirmed','spin.in'],['start.failed','alarm.in'],
      ['start.timeout','alarm.in'],['spin.ok','done.in'],['spin.timeout','alarm.in'])
  } else edges.push(['hot.fire','alarm.in'])
  nodes.push({kind:'alert',id:'alarm',code:withFan?'cooling_unconfirmed':'cooling_threshold'})
  return {nodes,edges}
}
export function source(graph:Graph,flow_id:string,base_revision:number):Source{
  const bytes=crypto.getRandomValues(new Uint8Array(12))
  return {...graph,flow_id,base_revision,expected_revision:0,
    draft_id:'studio-'+Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('')}
}

export function arrange(nodes:Block[]):Layout{
  const result:Layout={}
  const rows=[0,0,0,0]
  for (const n of nodes){
    const col={sample:0,threshold:1,set:2,verify:3,alert:2,end:3}[n.kind]
    result[n.id]={x:26+col*214,y:32+196*rows[col]++}
  }
  return result
}

export function connect(graph:Graph,from:string,id:string):Graph['edges']{
  const [start,port]=from.split('.')
  const origin=graph.nodes.find(n=>n.id===start)
  const target=graph.nodes.find(n=>n.id===id)
  const next=graph.edges.filter(([a])=>a!==from)
  if (!id) return next
  if (!origin || !target || !destinations(origin.kind,port).includes(target.kind)) throw new Error('端口类型不匹配')
  const input=id+'.in'
  if (!terminals.includes(target.kind) && next.some(([,b])=>b===input)) throw new Error('此输入已有连线，请先断开原连接')
  return [...next,[from,input]]
}

export function validate(graph:Graph,catalog:Catalog) {
  const problems:string[]=[]
  if (!graph.nodes.some(n=>n.kind==='sample')) problems.push('请添加采样节点')
  for (const n of graph.nodes){
    if ('point' in n){
      const p=catalog.find(p=>p.id===n.point)
      if (!p) problems.push(n.id+' · 请选择已确认的点位')
      else if(n.kind==='set'? !p.writable || typeof n.value!==p.kind : n.unit!==p.unit || p.kind!=='number')
        problems.push(n.id+' · 检查可写权限、数值类型或单位')
    }
    if (Object.values(n).some(v=>typeof v==='number' && !Number.isFinite(v))) problems.push(n.id+' · 数值缺失')
    if (n.kind==='threshold' && (n.reset_below>=n.above || n.max_gap_ms<=0 || n.hold_ms<0 ||
      !Number.isSafeInteger(n.max_gap_ms) || !Number.isSafeInteger(n.hold_ms))) problems.push(n.id+' · 复位值须低于触发值，保持时间和采样间隔须为有效的毫秒数')
    if(n.kind==='set' && (n.timeout_ms<=0 || !Number.isSafeInteger(n.timeout_ms))) problems.push(n.id+' · 超时须为正整数')
    if (n.kind!=='sample' && !graph.edges.some(([,to])=>to===n.id+'.in')) problems.push(n.id+'.in · 缺少输入')
    for (const port of outputs[n.kind]) {
      const from=n.id+'.'+port
      if(!graph.edges.some(([a])=>a===from)) problems.push(from+' · 请连接「'+labels[port]+'」分支')
    }
  }
  return problems
}

const idPattern=/^[a-z][a-z0-9_-]{0,47}$/
export function parseGraph(json:string,unbound=false):Graph{
  if(json.length>65536) throw new Error('模板超过 64 KiB')
  const {schema_version,mode,nodes,edges}=JSON.parse(json)
  if(schema_version!==1 || mode!=='single' || !Array.isArray(nodes) || !Array.isArray(edges) ||
    nodes.length>48 || edges.length>96) throw new Error('模板须使用 v1 单实例图')
  const ids=new Set<string>()
  const graph:Graph={nodes:nodes.map((n:Block)=>{
    if(!n || !Object.hasOwn(kinds,n.kind) || typeof n.id!=='string' || !idPattern.test(n.id) || ids.has(n.id)) throw new Error('节点类型或标识无效')
    ids.add(n.id)
    const sample=defaults[n.kind]
    if(Object.keys(n).length!==Object.keys(sample).length || Object.entries(sample).some(([k,v])=>{
      const x=n[k as keyof Block]
      return k==='value' && n.kind==='set' ? typeof x!=='number' && typeof x!=='boolean' :
        typeof x!==typeof v || (typeof x==='string' && x.length>128)
    }) || (n.kind==='verify' && !['ge','le','eq'].includes(n.op))) throw new Error('节点属性错误 · '+n.id)
    return unbound && 'point' in n?{...n,point:''}:n
  }),edges:[]}
  for (const e of edges) {
    if(!Array.isArray(e) || e.length!==2 || !e.every(v=>typeof v==='string') || !/^[a-z][a-z0-9_-]*\.[a-z]+$/.test(e[0]) ||
      !/^[a-z][a-z0-9_-]*\.in$/.test(e[1]) || graph.edges.some(([a])=>a===e[0])) throw new Error('模板连线格式或输出端口重复')
    graph.edges=connect(graph,e[0],e[1].slice(0,-3))
  }
  return graph
}

export function exportGraph(graph:Graph) {
  const {nodes,edges}=graph
  return JSON.stringify({schema_version:1,mode:'single',nodes:nodes.map(n=>'point' in n?{...n,point:''}:n),edges},null,2)
}

export function changes(graph:Graph,previous:Graph){
  const lines:string[]=[]
  const prior=new Map(previous.nodes.map(n=>[n.id,n]))
  for (const node of graph.nodes){
    const old=prior.get(node.id)
    if(!old || old.kind!==node.kind) lines.push('添加 '+node.id+' · '+kinds[node.kind])
    else {
      for (const [key,value] of Object.entries(node)){
        const before=old[key as keyof Block]
        if(before!==value) lines.push(node.id+'.'+key+'　'+before+' → '+value)
      }
      prior.delete(node.id)
    }
  }
  for (const node of prior.values()) lines.push('移除 '+node.id+' · '+kinds[node.kind])
  const from=new Map(previous.edges), to=new Map(graph.edges)
  for (const port of new Set([...from.keys(),...to.keys()])){
    if(from.get(port)!==to.get(port)) lines.push(port+'　'+(from.get(port)??'未连接')+' → '+(to.get(port)??'未连接'))
  }
  return lines
}

export async function review(api:SiteApi,site:string,graph:Source,signal:AbortSignal,report?:string) {
  if(!idPattern.test(graph.flow_id)) throw new Error('流程 ID 须以小写字母开始，最多 48 个小写字母、数字、短横线或下划线')
  const result=await api.post<Candidate>(report?'/studio/drafts':'/studio/preview',report?{graph,report_id:report}:graph,undefined,signal)
  const {draft,review}=result.data
  if(draft.site_id!==site || draft.draft_id!==graph.draft_id || draft.flow_id!==graph.flow_id ||
    draft.draft_revision!==graph.expected_revision+1 || !review.report_id || draft.simulation.report_id!==review.report_id ||
    (report && report!==review.report_id)) throw new Error('无法核对试跑引用')
  return result
}
