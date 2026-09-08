import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID, X509Certificate } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

// Each node:test file has its own process. Import only after changing cwd so
// certificate/config modules never read or write the application's real data.
const previousCwd = process.cwd();
const directory = fs.mkdtempSync(path.join(previousCwd, '.certificate-test-'));
process.chdir(directory);
const certificates = await import('../server/utils/certificate');
const run = promisify(execFile);
const openssl = async (...args: string[]) => (await run('openssl', args)).stdout;
const certPath = (id: string, root = false) => path.join(directory, 'data', root ? 'root-certificates' : 'certificates', `${id}.crt`);
const keyPath = (id: string, root = false) => certPath(id, root).replace(/\.crt$/, '.key');
const options = (overrides: Record<string, any> = {}) => ({
  id: randomUUID(), commonName: 'review.example.com', organization: 'Review',
  organizationalUnit: '', country: 'CN', state: '', locality: '',
  validityPeriod: 10, keyAlgorithm: 'ec256', ...overrides
});

const globals = globalThis as any;
globals.defineEventHandler = (handler: unknown) => handler;
globals.readBody = async (event: any) => event.body;
const { default: createRoot } = await import('../server/api/root-certificates/index.post');
const { default: renewRoot } = await import('../server/api/root-certificates/renew.post');
const { default: createLeaf } = await import('../server/api/certificates/index.post');
const { default: renewLeaf } = await import('../server/api/certificates/renew');

after(() => {
  process.chdir(previousCwd);
  fs.rmSync(directory, { recursive: true, force: true });
});

test('CA-signed and self-signed leaves contain the requested X509v3 extensions', async () => {
  const root = options({ commonName: 'Review Root' });
  await certificates.createRootCertificate(root);
  const extensions = {
    subjectAltName: [{ type: 'DNS', value: 'review.example.com' }, { type: 'IP', value: '::1' }],
    basicConstraints: { ca: false }, keyUsage: ['digitalSignature'],
    extendedKeyUsage: ['serverAuth'], ocspMustStaple: true
  };
  for (const rootCertId of [undefined, root.id]) {
    const leaf = options({ rootCertId, extensions });
    await certificates.createCertificate(leaf);
    const text = await openssl('x509', '-in', certPath(leaf.id), '-text', '-noout');
    assert.match(text, /Version: 3/);
    assert.match(text, /DNS:review\.example\.com/);
    assert.match(text, /IP Address:0:0:0:0:0:0:0:1/);
    assert.match(text, /Digital Signature/);
    assert.match(text, /TLS Web Server Authentication/);
    assert.match(text, /CA:FALSE/);
    assert.match(text, /status_request/);
    if (rootCertId) assert.match(await openssl('verify', '-CAfile', certPath(root.id, true), certPath(leaf.id)), /: OK/);
  }
});

test('root SAN and EKU coexist; CONF metacharacters and UTF-8 subjects stay literal', async () => {
  const previous = process.env.CERT_REVIEW_SENTINEL;
  process.env.CERT_REVIEW_SENTINEL = 'synthetic-secret-do-not-copy';
  try {
    const root = options({
      commonName: '$ENV::CERT_REVIEW_SENTINEL', organization: '研发 # "A" \\ +',
      extensions: {
        subjectAltName: [{ type: 'URI', value: 'https://review.example/$ENV::CERT_REVIEW_SENTINEL#fragment' }],
        extendedKeyUsage: ['serverAuth'], basicConstraints: { ca: true, pathLength: 0 }
      }
    });
    await certificates.createRootCertificate(root);
    const metadata = await certificates.readCertificateMetadata(root.id, true);
    assert.equal(metadata.commonName, root.commonName);
    assert.equal(metadata.organization, root.organization);
    assert.deepEqual(metadata.extensions.subjectAltName, root.extensions.subjectAltName);
    assert.deepEqual(metadata.extensions.extendedKeyUsage, ['serverAuth']);
    assert.equal(metadata.extensions.basicConstraints?.pathLength, 0);
    assert.doesNotMatch(await openssl('x509', '-in', certPath(root.id, true), '-text', '-noout'), /synthetic-secret-do-not-copy/);
  } finally {
    if (previous === undefined) delete process.env.CERT_REVIEW_SENTINEL;
    else process.env.CERT_REVIEW_SENTINEL = previous;
  }
});

test('reject malformed usage arrays and invalid validity values', () => {
  for (const field of ['keyUsage', 'extendedKeyUsage']) {
    for (const value of [{ digitalSignature: true }, 'serverAuth', null, [123], ['']]) {
      assert.throws(() => certificates.normalizeCertificateOptions(options({ extensions: { [field]: value } })), /数组|非空字符串/);
    }
  }
  for (const validityPeriod of [true, 0, -1, '1.5', '365days']) {
    assert.throws(() => certificates.normalizeCertificateOptions(options({ validityPeriod })), /有效期/);
  }
});

test('import detects each supported root key algorithm', async () => {
  for (const keyAlgorithm of ['rsa2048', 'rsa4096', 'ec256', 'ec384', 'ec521', 'ed25519', 'sm2']) {
    const root = options({ keyAlgorithm });
    await certificates.createRootCertificate(root);
    const imported = await certificates.importRootCertificate(fs.readFileSync(certPath(root.id, true)), fs.readFileSync(keyPath(root.id, true)));
    assert.equal(imported.keyAlgorithm, keyAlgorithm);
  }
});

test('import rejects a subject containing CA:TRUE and CA keys without keyCertSign', async () => {
  const root = options();
  await certificates.createRootCertificate(root);
  for (const [constraints, usages] of [['CA:FALSE', 'digitalSignature'], ['CA:TRUE', 'digitalSignature']]) {
    const fake = path.join(directory, `${randomUUID()}.crt`);
    await openssl('req', '-new', '-x509', '-key', keyPath(root.id, true), '-out', fake,
      '-subj', '/CN=CA:TRUE', '-addext', `basicConstraints=critical,${constraints}`, '-addext', `keyUsage=critical,${usages}`);
    await assert.rejects(certificates.importRootCertificate(fs.readFileSync(fake), fs.readFileSync(keyPath(root.id, true))), /Basic Constraints|keyCertSign/);
  }
});

test('DER imports normalize to PEM and preserve a usable chain and PKCS12 export', async () => {
  const root = options();
  await certificates.createRootCertificate(root);
  const der = path.join(directory, 'root.der');
  const derKey = path.join(directory, 'root-key.der');
  await openssl('x509', '-in', certPath(root.id, true), '-outform', 'DER', '-out', der);
  await openssl('pkey', '-in', keyPath(root.id, true), '-outform', 'DER', '-out', derKey);
  const imported = await certificates.importRootCertificate(fs.readFileSync(der), fs.readFileSync(derKey));
  assert.match(fs.readFileSync(imported.certPath, 'utf8'), /^-----BEGIN CERTIFICATE-----/);
  assert.match(fs.readFileSync(imported.keyPath, 'utf8'), /^-----BEGIN PRIVATE KEY-----/);
  const leaf = options({ rootCertId: imported.id });
  await certificates.createCertificate(leaf);
  const chain = fs.readFileSync(certPath(leaf.id), 'utf8');
  assert.equal((chain.match(/-----BEGIN CERTIFICATE-----/g) || []).length, 2);
  assert.equal(chain.includes('\uFFFD'), false);
  assert.match(await openssl('verify', '-CAfile', imported.certPath, certPath(leaf.id)), /: OK/);
  const exported = await certificates.convertCertificate(leaf.id, 'pfx');
  const pfx = path.join(directory, 'leaf.p12');
  fs.writeFileSync(pfx, exported.data);
  assert.match(await openssl('pkcs12', '-in', pfx, '-passin', `pass:${exported.password}`, '-nokeys'), /BEGIN CERTIFICATE/);
});

test('creation and renewal metadata use actual dates for numeric-string validity', async () => {
  const created: any = await createLeaf({ body: options({ validityPeriod: '365' }) } as any);
  assert.equal(created.success, true);
  const renewed: any = await renewLeaf({ method: 'POST', body: { certId: created.certificate.id, validityPeriod: '30' } } as any);
  assert.equal(renewed.success, true);
  for (const certificate of [created.certificate, renewed.certificate]) {
    const actual = new X509Certificate(fs.readFileSync(certPath(certificate.id)));
    assert.equal(certificate.expiryDate, new Date(actual.validTo).toISOString());
    assert.equal(typeof certificate.validityPeriod, 'number');
  }
});

test('URI SAN commas and JSON-quoted characters remain one entry through renewal', async () => {
  for (const value of [
    'https://review.example/path,DNS:extra.example',
    'https://review.example/path,"quoted",DNS:extra.example',
    'https://review.example/path\\"quoted",DNS:extra.example'
  ]) {
    const subjectAltName = [{ type: 'URI', value }];
    const created: any = await createLeaf({ body: options({ extensions: { subjectAltName } }) } as any);
    assert.equal(created.success, true);
    assert.deepEqual(created.certificate.extensions.subjectAltName, subjectAltName);
    const original = new X509Certificate(fs.readFileSync(certPath(created.certificate.id)));
    const renewed: any = await renewLeaf({ method: 'POST', body: { certId: created.certificate.id } } as any);
    assert.equal(renewed.success, true);
    assert.deepEqual(renewed.certificate.extensions.subjectAltName, subjectAltName);
    const actual = new X509Certificate(fs.readFileSync(certPath(renewed.certificate.id)));
    assert.equal(actual.subjectAltName, original.subjectAltName);
  }
});

test('signing with an existing DER root produces a clean PEM chain after upgrade', async () => {
  const root = options();
  await certificates.createRootCertificate(root);
  const legacyDer = new X509Certificate(fs.readFileSync(certPath(root.id, true))).raw;
  fs.writeFileSync(certPath(root.id, true), legacyDer);
  const leaf = options({ rootCertId: root.id });
  await certificates.createCertificate(leaf);
  const chain = fs.readFileSync(certPath(leaf.id), 'utf8');
  assert.equal((chain.match(/-----BEGIN CERTIFICATE-----/g) || []).length, 2);
  assert.equal(chain.includes('\uFFFD'), false);
  const rootPem = path.join(directory, 'legacy-root.pem');
  fs.writeFileSync(rootPem, new X509Certificate(legacyDer).toString());
  assert.match(await openssl('verify', '-CAfile', rootPem, certPath(leaf.id)), /: OK/);
});

test('root renewal recovers constraints and algorithm from legacy certificates', async () => {
  const created: any = await createRoot({ body: options({
    validityPeriod: '30', extensions: {
      basicConstraints: { ca: true, pathLength: 0 },
      keyUsage: ['keyCertSign'], extendedKeyUsage: ['serverAuth'],
      subjectAltName: [{ type: 'DNS', value: 'review.example.com' }]
    }
  }) } as any);
  assert.equal(created.success, true);
  const json = certPath(created.certificate.id, true).replace(/\.crt$/, '.json');
  const legacy = { ...created.certificate, keyAlgorithm: 'unknown' };
  delete legacy.extensions;
  fs.writeFileSync(json, JSON.stringify(legacy));
  const renewed: any = await renewRoot({ body: { rootCertId: created.certificate.id, validityPeriod: '60' } } as any);
  assert.equal(renewed.success, true);
  assert.equal(renewed.certificate.keyAlgorithm, 'ec256');
  assert.deepEqual(renewed.certificate.extensions, created.certificate.extensions);
  const actual = new X509Certificate(fs.readFileSync(certPath(renewed.certificate.id, true)));
  assert.equal(renewed.certificate.expiryDate, new Date(actual.validTo).toISOString());
});
