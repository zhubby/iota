import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  capability, matches, mergeSnapshot, pointValue, sampledAt,
  type Row, type Sample, type Snapshot, type Workbench,
} from '../src/features/devices/model'

const actor = { site_id: 'lab', actor_id: 'operator' }
const workbench: Workbench = {
  actor_id: actor.actor_id,
  devices: [{
    device_id: 'fan-01', manifest_revision: 2, confirmed: false,
    points: [{ id: 'fan-01/rpm', unit: 'rpm', writable: false }],
  }],
}

function device(seq: number, changes: Partial<Sample> = {}): Snapshot['devices'][number] {
  const report = {
    boot_id: 1, seq, revision: 2, sampled_at_ms: seq * 100,
    values: { power: true, rpm: seq * 10 }, ...changes,
  }
  return {
    site_id: actor.site_id, device_id: 'fan-01', online: true, boot_id: report.boot_id,
    manifest_revision: report.revision, commands: [], points: ['power', 'rpm', 'temp'],
    last_seq: seq, last_report: report,
  }
}

test('只合并当前修订的清单，过期清单不能启用确认操作', () => {
  const [current, changed] = mergeSnapshot(actor, {
    devices: [device(5), { ...device(5), device_id: 'fan-02', online: false }],
  }, workbench)
  assert.equal(matches(current, 'pending'), true)
  assert.equal(matches(current, 'online'), true)
  assert.equal(matches(changed, 'offline'), true)
  assert.equal(matches(changed, 'pending'), false)
  assert.equal(capability(current, 'rpm')?.writable, false)
  assert.equal(pointValue(current, 'rpm'), '50 rpm')
  assert.equal(pointValue(current, 'power'), '开')
  const [next] = mergeSnapshot(actor, { devices: [device(6, { revision: 3 })] }, workbench, [current])
  assert.equal(matches(next, 'pending'), false)
  assert.equal(capability(next, 'rpm'), undefined)
  assert.equal(pointValue(next, 'rpm'), '60')
})

test('拒绝跨站、重复设备、其他用户的清单和不匹配的采样', () => {
  const row = device(5)
  assert.throws(() => mergeSnapshot(actor, { devices: [row] }, { ...workbench, actor_id: 'other' }))
  assert.throws(() => mergeSnapshot(actor, { devices: [row, row] }, null))
  for (const mismatch of [{ site_id: 'other' }, { boot_id: 4 }, { manifest_revision: 3 }, { last_seq: 6 }]) {
    assert.throws(() => mergeSnapshot(actor, { devices: [{ ...row, ...mismatch }] }, null))
  }
})

test('同一报告不会重复绘制，趋势只保留最近 60 个采样', () => {
  let rows: Row[] = []
  for (let seq = 1; seq <= 65; seq++) {
    rows = mergeSnapshot(actor, { devices: [device(seq)] }, null, rows)
  }
  const [repeat] = mergeSnapshot(actor, { devices: [device(65)] }, null, rows)
  assert.equal(repeat.primary, 'rpm')
  assert.deepEqual(repeat.trend, Array.from({ length: 60 }, (_, i) => (i + 6) * 10))
})

test('设备、启动代次、清单、主点位切换或序号回退时从新采样开始绘制', () => {
  const before = mergeSnapshot(actor, { devices: [device(5)] }, null)
  for (const next of [
    { ...device(6), device_id: 'fan-02' }, device(6, { boot_id: 2 }), device(6, { revision: 3 }),
    device(6, { values: { temp: 60 } }), device(4, { values: { rpm: 60 } }),
  ]) {
    const [row] = mergeSnapshot(actor, { devices: [next] }, null, before)
    assert.deepEqual(row.trend, [60])
  }
  const [bool] = mergeSnapshot(actor, { devices: [device(6, { values: { power: false } })] }, null, before)
  assert.equal(bool.primary, 'power')
  assert.equal(pointValue(bool, 'power'), '关')
  assert.deepEqual(bool.trend, [])
  const [empty] = mergeSnapshot(actor, { devices: [{ ...device(6), last_seq: null, last_report: null }] }, null, before)
  assert.equal(sampledAt(empty.last_report), '暂无采样')
  assert.deepEqual(empty.trend, [])
})
