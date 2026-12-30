import { test } from 'node:test'
import assert from 'node:assert/strict'
import { validSettings, sameSettings, validView, type View } from '../src/features/configuration/model'

const settings = { interval_ms: 5000, low_bytes: 10, recover_bytes: 20 }
const target = { site_id:'lab', device_id:'q8b-disk', agent_id:'q8b' }
const current = { target, seq:1, boot_id:1, effective:{settings, previous:null, revision:1}, result:null }
const view: View = { target, ready:true, current, received_at_ms: 1, jobs:[] }

test('配置页核对间隔、滞回、整数范围和版本', () => {
  assert.ok(validSettings(settings))
  for (const interval_ms of [999, 3600001, 1500.5]) assert.ok(!validSettings({...settings, interval_ms}))
  for (const recover_bytes of [10, 0, 2 ** 53]) assert.ok(!validSettings({...settings, recover_bytes}))
  assert.ok(sameSettings(settings, {...settings}))
  assert.ok(!sameSettings(settings, {...settings, interval_ms:6000}))
  assert.ok(validView(view,'lab'))
  assert.ok(!validView(view,'another'))
  assert.ok(!validView({...view, current:{...current, target:{...target, agent_id:'other'}}},'lab'))
  assert.ok(!validView({...view, current:null},'lab'))
  assert.ok(!validView({...view, current:{...current, effective:{...current.effective,revision:0}}},'lab'))
})
