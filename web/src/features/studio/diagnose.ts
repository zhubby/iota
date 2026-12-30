import type {Run} from '../automation/model'
import type {Row} from '../devices/model'
import {pointValue,sampledAt} from '../devices/model'

export type Intent={topic:'status'|'history'|'run'|'draft'|'unknown',above?:number|null,seconds?:number|null,fan?:boolean|null}
export type Answer={facts:string[],caution:string,evidence:{name:string,detail:unknown}[]}
export function localIntent(question:string):Intent{
  const q=question.normalize('NFKC')
  if (/批准|审批|发布|刷写|密钥|令牌|密码|重启|授权|执行命令|直接控制|立即开|立即关/.test(q))return {topic:'unknown'}
  if (/草稿|编排|创建规则|生成流程|新建自动化|高于.+(?:告警|风扇)/.test(q)){
    const t=q.match(/(?:高于|超过|>|阈值为?)\s*(-?\d+(?:\.\d+)?)/) ?? q.match(/(-?\d+(?:\.\d+)?)\s*(?:度|°C)/i)
    const hold=q.match(/(\d+(?:\.\d+)?)\s*(分钟|分|秒)/)
    return {topic:'draft',above:t?Number(t[1]):null,seconds:hold?Number(hold[1])*(hold[2]==='秒'?1:60):null,
      fan:!/只(?:发)?告警|不(?:开|启动|控制|写)|仅告警/.test(q)&&/(?:开|启动|打开|开启)\s*风扇/.test(q)}
  }
  if (/趋势|历史|变化|过去|曲线|平均|最高|最低|最近.*(?:小时|分钟|天)/.test(q))return {topic:'history'}
  if (/运行|动作|联动|回执|命令|报警|告警|转速|流程|触发/.test(q))return {topic:'run'}
  if (/状态|断开|断线|在线|离线|采样|设备|温度|磁盘|读数|连通|上报|连接/.test(q))return {topic:'status'}
  return {topic:'unknown'}
}
export function rangeFor(question:string){
  const m=question.normalize('NFKC').match(/(-?\d+(?:\.\d+)?)\s*(分钟|小时|天)/)
  const span=m?Number(m[1])*(m[2]==='天'?86400:m[2]==='小时'?3600:60):3600
  if(!Number.isSafeInteger(span*1000) || span<1 || span>31*86400) throw new Error('时间范围须大于零且不超过 31 天')
  return span*1000
}

type History={device_id:string,point:string,from_ms:number,to_ms:number,count:number,min:number|null,max:number|null,
  first:number|null,last:number|null,avg:number|null,series:{revision:number,boot_id:number}[]}

export function historyAnswer(h:History,id:string,point:string,from:number,to:number):Answer{
  if(h.device_id!==id || h.point!==point || h.from_ms!==from || h.to_ms!==to || !Number.isSafeInteger(h.count) || h.count<0 ||
    (h.count>0 && ![h.min,h.max,h.first,h.last,h.avg].every(Number.isFinite))) throw new Error('历史窗口或点位不一致')
  const mixed=new Set(h.series.map(r=>r.revision)).size>1
  return {facts:[id+'/'+point+' · '+new Date(from).toLocaleString()+' 至 '+new Date(to).toLocaleString()+'，共 '+h.count+' 个样本 [1]。',
    ...(h.count&&!mixed?['首值 '+h.first+'，末值 '+h.last+'，最低 '+h.min+'，最高 '+h.max+'，平均 '+Number(h.avg!.toPrecision(6))+' [1]。']:[])],
    caution:mixed?'窗口跨越多个清单版本，需按版本核对单位，暂不合并解释。':h.count?'按站点收件时间统计。布尔值以 0、1 表示。汇总不能证明连续采样。':'此窗口缺少采样证据。请检查设备上线时间或扩大窗口。',
    evidence:[{name:'历史查询 · '+id+'/'+point,detail:h}]}
}

export function statusAnswer(d:Row,point:string,lastEvent:number):Answer{
  const facts=[d.device_id+' 在站点快照中'+(d.online?'在线':'离线')+'，清单版本 '+d.manifest_revision+' [1]。']
  if(d.last_report && Object.hasOwn(d.last_report.values,point)){
    facts.push(point+' 最近一次上报 '+pointValue(d,point)+'，采样时间 '+sampledAt(d.last_report)+'，连接代次 '+d.last_report.boot_id+'，序号 #'+d.last_report.seq+' [1]。')
  } else facts.push('当前连接和清单下缺少所选点位的读数 [1]。')
  return {facts,caution:d.online?'在线状态不保证采样仍有效。可查询最近一小时的变化和断档。':'离线时保留上一次读数。请先核对连接代次和报告时间，无法单凭快照确定断线原因。',
    evidence:[{name:'设备快照 · 站点游标 #'+lastEvent,detail:{site_id:d.site_id,device_id:d.device_id,online:d.online,manifest_revision:d.manifest_revision,last_report:d.last_report}}]}
}

export function runAnswer(run:Run,devices:Row[]):Answer {
  const path=run.path
  const last=path.at(-1)
  const states:Record<string,string>={alerted:'告警',running:'运行中',ended:'已结束',paused:'暂停'}
  const facts=['流程 '+run.flow_id+' v'+run.revision+' · '+(states[run.state]??run.state)+'，'+(run.trigger_event_id?'触发事件 #'+run.trigger_event_id:'没有触发事件引用')+' [1]。']
  if(last)facts.push('路径最后一步 '+last.node_id+'.'+last.port+'，时间 '+last.at_ms+' ms [1]。')
  const issue=path.findLast(e=>e.port==='timeout'||e.port==='failed')
  if(issue) facts.push(issue.node_id+' 走入'+(issue.port==='timeout'?'超时':'失败')+'分支 [1]。')
  const evidence:Answer['evidence']=[{name:'运行 '+run.run_id+' · 事件游标 #'+run.last_event_id,detail:run}]
  for(const id of run.command_ids.slice(-5)){
    const owner=devices.find(d=>d.commands.some(c=>c.command_id===id))
    const command=owner?.commands.find(c=>c.command_id===id)
    if(!command || !owner){facts.push('命令 '+id+' 缺少匹配的设备快照证据 [1]。');continue}
    evidence.push({name:owner.device_id+' · 命令 '+id,detail:command})
    facts.push('命令 '+id+' · '+command.state+'，回执 '+(command.ack_status??'未记录')+'，读回序号 '+(command.readback_seq??'未记录')+' ['+evidence.length+']。')
  }
  return {facts,caution:run.command_ids.length?'回执只说明控制器报告的处理结果。请核对截止前同一连接的开关与转速读回，当前记录不足以判定机械故障。':'没有关联命令，请检查阈值、采样间隔和告警分支。',evidence}
}
