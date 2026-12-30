import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readReference, validId } from '../src/features/automation/model'

const reference = { draft_id: 'cooling-editor-draft', revision: 4, report_id: 'report-4' }

test('交接引用只传递草稿、修订与报告标识', () => {
  assert.deepEqual(readReference(JSON.stringify({ ...reference, eligible: true, actor_id: 'other' })), reference)
  assert.equal(validId(reference.draft_id), true)
})

test('试跑引用拒绝非法路径、缺失报告、错误类型和非正安全整数修订', () => {
  for (const value of ['invalid', 'null', '{}', '[]']) assert.equal(readReference(value), null)
  for (const draft_id of ['.', '..', '', ' ', undefined, 5]) {
    assert.equal(validId(draft_id), false)
    assert.equal(readReference(JSON.stringify({ ...reference, draft_id })), null)
  }
  for (const report_id of [null, '', ' ', 3, undefined]) {
    assert.equal(readReference(JSON.stringify({ ...reference, report_id })), null)
  }
  for (const revision of [0, -1, 1.5, '1', true, undefined, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(readReference(JSON.stringify({ ...reference, revision })), null)
  }
})
