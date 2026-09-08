import assert from 'node:assert/strict'
import test from 'node:test'
import listTemplates from '../server/api/templates/index.js'
import templateDetails from '../server/api/templates/[id].js'

test('every published template ID resolves to the exact same definition', async () => {
  const list = await listTemplates({} as any)
  assert.ok(list.templates.length > 0)
  assert.equal(new Set(list.templates.map(template => template.id)).size, list.templates.length)
  for (const template of list.templates) {
    const detail = await templateDetails({ context: { params: { id: template.id } } } as any)
    assert.equal(detail.success, true, template.id)
    assert.deepEqual(detail.template, template)
  }
})

test('legacy detail aliases still resolve to the canonical templates', async () => {
  for (const [alias, canonical] of [['wildcard-cert', 'wildcard'], ['email-cert', 'email-security']]) {
    const oldDetail = await templateDetails({ context: { params: { id: alias } } } as any)
    const detail = await templateDetails({ context: { params: { id: canonical } } } as any)
    assert.equal(oldDetail.success, true)
    assert.deepEqual(oldDetail.template, detail.template)
  }
  const missing = await templateDetails({ context: { params: { id: 'does-not-exist' } } } as any)
  assert.equal(missing.success, false)
})
