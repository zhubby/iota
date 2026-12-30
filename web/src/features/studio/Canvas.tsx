import {useRef} from 'react'
import {Activity, BellRing, CheckCheck, CircleCheck, GripVertical, Power, Thermometer, Trash2} from 'lucide-react'
import {destinations, kinds, labels, outputs, type Graph, type Block, type Layout, type Catalog} from './graph'

export const icons={sample:Thermometer,threshold:Activity,set:Power,verify:CheckCheck,alert:BellRing,end:CircleCheck}
const ops={ge:'≥',le:'≤',eq:'='}
function subtitle(n:Block){
  switch(n.kind){
    case 'threshold':return '> '+n.above+' · '+n.hold_ms/1000+' 秒'
    case 'set':return (n.point || '请选择点位')+' ← '+n.value
    case 'verify':return (n.point || '请选择点位')+' '+ops[n.op]+' '+n.value+' '+n.unit
    case 'sample':return n.point || '请选择点位'
    case 'alert':return n.code
    case 'end':return n.result
  }
}

type CanvasProps={
  graph:Graph, layout:Layout, selected:string, current?:string, pending:string,
  setLayout:(layout:Layout)=>void, select:(id:string)=>void, output:(port:string)=>void, input:(id:string)=>void,
}

export function Canvas({graph,layout,selected,current,pending,setLayout,select,output,input}:CanvasProps){
  const drag=useRef<{id:string,x:number,y:number,pointer:number}|null>(null)
  const size={width:Math.max(720,...Object.values(layout).map(p=>p.x+220)),height:Math.max(340,...Object.values(layout).map(p=>p.y+190))}
  function move(id:string,x:number,y:number){
    setLayout({...layout,[id]:{x:Math.max(18,Math.min(3200,x)),y:Math.max(16,Math.min(9600,y))}})
  }
  return <div className="st-scroll" tabIndex={0} aria-label="可滚动画布">
    <div className="st-canvas" style={size}>
      <svg aria-hidden="true" width={size.width} height={size.height}>
        {graph.edges.map(([from,to])=>{
          const [id,port]=from.split('.'),end=to.split('.')[0]
          const n=graph.nodes.find(n=>n.id===id)!
          const x=layout[id].x+178,y=layout[id].y+80+outputs[n.kind].indexOf(port)*24
          const x2=layout[end].x,y2=layout[end].y+36
          const path=x2>x ? `M${x} ${y} C${x+30} ${y} ${x2-30} ${y2} ${x2} ${y2}` :
            `M${x} ${y} h20 V${y2-54} H${x2-18} V${y2} H${x2}`
          return <path key={from} d={path} className={current===id?'active':port==='timeout'||port==='failed'?'negative':''}/>
        })}
      </svg>
      {graph.nodes.map(n=>{
        const Icon=icons[n.kind], pos=layout[n.id]
        return <div key={n.id} data-node={n.id} data-kind={n.kind} aria-current={current===n.id}
          className={'st-node'+(selected===n.id?' selected':'')} style={{left:pos.x,top:pos.y}}>
          <button className="st-handle" title="拖动节点，或按方向键微调" onClick={()=>select(n.id)}
            onPointerDown={e=>{
              if(e.button!==0) return
              e.currentTarget.setPointerCapture(e.pointerId)
              drag.current={id:n.id,pointer:e.pointerId,x:e.clientX-pos.x,y:e.clientY-pos.y}
              select(n.id)
            }}
            onPointerMove={e=>{
              const start=drag.current
              if(start?.id===n.id && start.pointer===e.pointerId) move(n.id,e.clientX-start.x,e.clientY-start.y)
            }}
            onLostPointerCapture={()=>{drag.current=null}}
            onKeyDown={e=>{
              if(e.key.startsWith('Arrow')){
                e.preventDefault()
                move(n.id,pos.x+(e.key==='ArrowLeft'?-10:e.key==='ArrowRight'?10:0),pos.y+(e.key==='ArrowUp'?-10:e.key==='ArrowDown'?10:0))
              }
            }}>
            <span><Icon/>{kinds[n.kind]} <small>{n.id}</small><GripVertical/></span>
            <em title={subtitle(n)}>{subtitle(n)}</em>
          </button>
          {n.kind!=='sample' && <button className="st-input" aria-label={n.id+'.in'} title="连接到此输入"
            onClick={()=>pending?input(n.id):select(n.id)} />}
          {outputs[n.kind].map(port=><button key={port} className="st-output" aria-label={n.id+'.'+port}
            aria-pressed={pending===n.id+'.'+port} onClick={()=>{select(n.id);output(n.id+'.'+port)}}>
            {labels[port]} <code>{port}</code>
          </button>)}
        </div>
      })}
    </div>
  </div>
}

type EditProps={n:Block, graph:Graph, catalog:Catalog, change:(n:Block)=>void, remove:()=>void, link:(port:string,id:string)=>void}
export function Inspector({n,graph,catalog,change,remove,link}:EditProps){
  function number(label:string,key:string,value:number){
    return <label>{label}<input type="number" step="any" value={Number.isNaN(value)?'':value}
      onChange={e=>change({...n,[key]:e.currentTarget.valueAsNumber})}/></label>
  }
  const options=catalog.filter(p=>n.kind==='set'?p.writable:p.kind==='number' && p.unit)
  return <aside className="st-inspector">
    <div className="section-title"><h2>{kinds[n.kind]} <code>{n.id}</code></h2>
      <button className="secondary" aria-label="删除节点" title="删除节点" onClick={remove}><Trash2/></button>
    </div>
    {'point' in n && <label>绑定点位<select value={n.point} onChange={e=>{
      const p=options.find(p=>p.id===e.target.value)
      if(!p) return
      if(n.kind==='set') change({...n,point:p.id,value:typeof n.value===p.kind?n.value:p.kind==='boolean'?true:0})
      else change({...n,point:p.id,unit:p.unit!})
    }}>
      <option value="" disabled>选择已确认点位</option>
      {n.point && !options.some(p=>p.id===n.point) && <option value={n.point} disabled>{n.point} · 失效</option>}
      {options.map(p=><option key={p.id} value={p.id}>{p.id} · {p.unit || p.kind}</option>)}
    </select></label>}
    {n.kind==='threshold' && <>
      {number('高于','above',n.above)}{number('复位上限','reset_below',n.reset_below)}
      {number('保持时间（ms）','hold_ms',n.hold_ms)}{number('最大采样间隔（ms）','max_gap_ms',n.max_gap_ms)}
    </>}
    {n.kind==='set' && <>
      {typeof n.value==='number'?number('目标值','value',n.value):<label>目标值<select value={String(n.value)} onChange={e=>change({...n,value:e.target.value==='true'})}>
        <option value="true">开</option><option value="false">关</option></select></label>}
      {number('总超时（ms）','timeout_ms',n.timeout_ms)}
    </>}
    {n.kind==='verify' && <><label>比较方式<select value={n.op} onChange={e=>change({...n,op:e.target.value as typeof n.op})}>
      {Object.entries(ops).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
      {number('目标值（'+n.unit+'）','value',n.value)}</>}
    {n.kind==='alert' && <label>告警码<input value={n.code} onChange={e=>change({...n,code:e.target.value})}/></label>}
    {n.kind==='end' && <label>结果标签<input value={n.result} onChange={e=>change({...n,result:e.target.value})}/></label>}
    {outputs[n.kind].map(port=>{
      const from=n.id+'.'+port
      return <label key={from}>{labels[port]}分支<select value={graph.edges.find(([a])=>a===from)?.[1].slice(0,-3) || ''}
        onChange={e=>link(from,e.target.value)}>
        <option value="">未连接</option>
        {graph.nodes.filter(b=>destinations(n.kind,port).includes(b.kind)).map(b=><option key={b.id} value={b.id}>{kinds[b.kind]} · {b.id}</option>)}
      </select></label>
    })}
  </aside>
}
