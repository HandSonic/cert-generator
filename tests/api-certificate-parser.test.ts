import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { mkdtempSync, readFileSync, rmSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { createServer, type Server } from 'node:http'
import { createApp, toNodeListener } from 'h3'

let server: Server
let baseURL: string
let testDirectory: string
const originalDirectory = process.cwd()
const originalOpenSSLPath = process.env.OPENSSL_PATH

before(async () => {
  testDirectory = mkdtempSync(join(originalDirectory, '.frontend-parser-test-'))
  process.chdir(testDirectory)
  process.env.OPENSSL_PATH = 'openssl'
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=parser.test', '-keyout', 'test.key', '-out', 'test.crt'], { stdio: 'ignore' })
  for (const format of ['PEM', 'DER']) {
    execFileSync('openssl', ['crl2pkcs7', '-nocrl', '-certfile', 'test.crt', '-outform', format, '-out', `${format}.p7b`])
  }
  const handler = (await import('../server/api/certificate-parser')).default
  const app = createApp()
  app.use('/parse', handler)
  server = createServer(toNodeListener(app))
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  baseURL = `http://127.0.0.1:${address.port}`
})

after(async () => {
  if (server) await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  process.chdir(originalDirectory)
  if (originalOpenSSLPath === undefined) delete process.env.OPENSSL_PATH
  else process.env.OPENSSL_PATH = originalOpenSSLPath
  if (testDirectory) rmSync(testDirectory, { recursive: true, force: true })
})

for (const format of ['PEM', 'DER']) {
  for (const type of ['pkcs7', 'auto']) {
    test(`parses ${format} PKCS#7 with ${type} selection through multipart upload`, async () => {
      const body = new FormData()
      body.append('file', new Blob([readFileSync(join(testDirectory, `${format}.p7b`))]), 'certificate.p7b')
      body.append('type', type)
      const response = await fetch(`${baseURL}/parse`, { method: 'POST', body })
      const result = await response.json() as any
      assert.equal(response.status, 200)
      assert.equal(result.success, true, result.message)
      assert.equal(result.data.type, 'pkcs7')
      assert.equal(result.data.parsed.certificates.length, 1)
      assert.equal(result.data.parsed.certificates[0].subject.CN, 'parser.test')
      assert.deepEqual(readdirSync(join(testDirectory, 'tmp')), [])
    })
  }
}
