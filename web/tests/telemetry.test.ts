import assert from 'node:assert/strict'
import test from 'node:test'
import { csv, interval, type History } from '../src/features/telemetry/model'

test('availability excludes unknown periods and clips a preceding connection', () => {
  const range = {from_ms: 10,to_ms: 30}
  assert.equal(interval({...range,connections:[]}).rate, '未知')
  const connections = [{at_ms: 15, online:true,boot_id:1},{at_ms:25,online:false,boot_id:1}]
  const h = interval({...range,connections})
  assert.equal(h.known,15)
  assert.equal(h.rate,'66.7%')
  connections[0].at_ms = 1
  assert.equal(interval({...range,connections}).rate, '75.0%')
})
test('export preserves extrema, generation and count', () => {
  const h: History = {device_id:'lab',point:'power',from_ms:1,to_ms:4,count:2,min:0,avg:.5,max:1,last:1,
    series:[{at_ms:1,end_ms:3,boot_id:6,segment:1,revision:3,min:0,avg:.5,max:1,count:2}],connections:[]}
  assert.equal(csv([h]).split('\r\n')[1],'lab,power,1,3,6,3,1,0,0.5,1,2')
})
