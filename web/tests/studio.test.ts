import {test} from 'node:test'
import assert from 'node:assert/strict'
import {changes, connect, exportGraph, parseGraph, template, validate} from '../src/features/studio/graph'
import {historyAnswer, localIntent, rangeFor, runAnswer} from '../src/features/studio/diagnose'

const points=[
  {id:'probe/t',writable:false,unit:'°C',kind:'number'},
  {id:'fan1/power',writable:true,unit:null,kind:'boolean'},
  {id:'fan1/rpm',writable:false,unit:'rpm',kind:'number'},
]
test('画布保留类型、输出唯一性、异常分支和只读边界',()=>{
  const graph=template('probe/t','fan1',35,30,true)
  assert.deepEqual(validate(graph,points),[])
  assert.throws(()=>connect(graph,'temp.sample','start'))
  assert.throws(()=>connect(graph,'spin.timeout','hot'))
  assert.equal(connect(graph,'spin.timeout','done').length,graph.edges.length)
  const edges=connect(graph,'spin.timeout','')
  assert.match(validate({...graph,edges},points).join(),/spin.timeout/)
  assert.match(validate(graph,points.map(p=>({...p,writable:false}))).join(),/start/)
})
test('模板导出后清除现场绑定，导入时不能注入新节点种类',()=>{
  const graph=template('probe/t','fan1',35,30,true)
  const data=exportGraph(graph)
  assert.doesNotMatch(data,/fan1|probe/)
  const copy=parseGraph(data,true)
  assert.deepEqual(copy.edges,graph.edges)
  assert.equal(validate(copy,points).length,3)
  assert.equal(changes(copy,graph).length,3)
  assert.throws(()=>parseGraph(data.replace('"sample"','"shell"')))
  assert.throws(()=>parseGraph(data.replace('hot.in','alarm.in')))
  assert.throws(()=>parseGraph(data.replace('temp.sample','temp.sample.more')))
  assert.throws(()=>parseGraph(data.replace('"above": 35', '"above": "35"')))
})
test('本地助手对温控单位、动作意图和危险请求的处理',()=>{
  assert.deepEqual(localIntent('高于 38.5 度持续 2 分钟开启风扇，生成草稿'),{topic:'draft',above:38.5,seconds:120,fan:true})
  assert.equal(localIntent('生成温度草稿，只告警，不开风扇').fan,false)
  assert.equal(localIntent('关掉所有风扇并批准新流程').topic,'unknown')
  assert.equal(localIntent('为什么报警？').topic,'run')
  assert.equal(rangeFor('过去 2 天最高读数'),172800000)
  assert.throws(()=>rangeFor('过去 32 天'))
})
test('助手只展示有证据的历史和运行信息，拒绝不同对象的响应',()=>{
  const result={device_id:'probe',point:'t',from_ms:1,to_ms:100,count:2,min:0,max:1,avg:.5,first:0,last:1,
    series:[{revision:1,boot_id:1},{revision:2,boot_id:2}]}
  assert.throws(()=>historyAnswer(result,'other','t',1,100))
  assert.throws(()=>historyAnswer(result,'probe','t',1,200))
  assert.match(historyAnswer(result,'probe','t',1,100).caution,/跨越多个清单/)
  const answer=runAnswer({site_id:'lab',flow_id:'fan',revision:1,run_id:'test',last_event_id:12,state:'alerted',trigger_event_id:5,
    started_at_ms:10,command_ids:['cmd1'],path:[{at_ms:35,node_id:'spin',port:'timeout',reason:'timeout'}]},[])
  assert.match(answer.facts.join(),/超时/)
  assert.match(answer.facts.join(),/缺少匹配/)
  assert.match(answer.caution,/不足以判定机械故障/)
  assert.equal(answer.evidence.length,1)
})
