import assert from 'node:assert/strict'
import test from 'node:test'
import { normalizeCertificateSANs, serializeCertificateExtensions } from '../app/utils/certificate-form'
import { fetchCertificateList } from '../app/utils/certificate-api'

function extensionForm() {
  return {
    subjectAltName: [{ type: 'DNS', value: ' example.test ' }, { type: 'DNS', value: '' }],
    keyUsage: { digitalSignature: true, keyEncipherment: false, keyCertSign: false },
    extendedKeyUsage: { clientAuth: true, serverAuth: false, codeSigning: false },
    basicConstraints: { ca: false, pathLenConstraint: -1 },
    ocspMustStaple: false
  }
}

test('checkbox selections become API usage arrays without unchecked permissions', () => {
  const result = serializeCertificateExtensions(extensionForm())
  assert.deepEqual(result.keyUsage, ['digitalSignature'])
  assert.deepEqual(result.extendedKeyUsage, ['clientAuth'])
  assert.deepEqual(result.subjectAltName, [{ type: 'DNS', value: 'example.test' }])
})

test('unlimited CA constraints omit path length, while zero remains a restriction', () => {
  const form = extensionForm()
  form.basicConstraints.ca = true
  assert.deepEqual(serializeCertificateExtensions(form).basicConstraints, { ca: true })
  form.basicConstraints.pathLenConstraint = 0
  assert.deepEqual(serializeCertificateExtensions(form).basicConstraints, { ca: true, pathLength: 0 })
  form.basicConstraints.ca = false
  assert.deepEqual(serializeCertificateExtensions(form).basicConstraints, { ca: false })
})

test('remote OpenSSL IP labels are normalized without mutating fetched data', () => {
  const names = [{ type: 'IP Address', value: ' 2001:db8::1 ' }, { type: 'email', value: 'admin@example.test' }]
  const normalized = normalizeCertificateSANs(names)
  assert.deepEqual(normalized, [{ type: 'IP', value: '2001:db8::1' }, { type: 'email', value: 'admin@example.test' }])
  assert.equal(names[0]!.type, 'IP Address')
  assert.deepEqual(serializeCertificateExtensions({ ...extensionForm(), subjectAltName: names }).subjectAltName, normalized)
})

test('valid empty certificate lists remain distinguishable from failed responses', async () => {
  assert.deepEqual(await fetchCertificateList(async () => ({ success: true, certificates: [] }), '/api/certificates'), [])
  await assert.rejects(fetchCertificateList(async () => ({ success: false, message: '存储读取失败' }), '/api/certificates'), /存储读取失败/)
  await assert.rejects(fetchCertificateList(async () => ({ success: true }), '/api/certificates'), /获取证书列表失败/)
})

test('authentication errors reach the list error state instead of becoming an empty list', async () => {
  const unauthorized = Object.assign(new Error('请先登录'), { statusCode: 401 })
  await assert.rejects(fetchCertificateList(async () => { throw unauthorized }, '/api/root-certificates'), error => error === unauthorized)
})
