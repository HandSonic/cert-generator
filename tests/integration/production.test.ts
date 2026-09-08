import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { X509Certificate, randomBytes } from 'node:crypto';

test('production API preserves certificate extensions and authenticated SSR lists', { timeout: 90_000 }, async () => {
  const entry = resolve('.output/server/index.mjs');
  assert.ok(existsSync(entry), 'Run npm run build before the integration test');
  const fixture = mkdtempSync(join(tmpdir(), 'cert-production-test-'));
  const password = randomBytes(24).toString('hex');
  const child = spawn(process.execPath, [entry], {
    cwd: fixture,
    env: {
      ...process.env, HOST: '127.0.0.1', PORT: '0', NITRO_HOST: '127.0.0.1', NITRO_PORT: '0',
      ADMIN_USERNAME: 'review-test', ADMIN_PASSWORD: password,
      SESSION_SECRET: randomBytes(32).toString('hex'),
      ENABLE_SETTINGS: 'false', OPENSSL_PATH: 'openssl', AUTH_COOKIE_SECURE: 'false'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let output = '';
  child.stdout.on('data', chunk => { output += chunk; });
  child.stderr.on('data', chunk => { output += chunk; });
  try {
    const base = await new Promise<string>((resolveBase, reject) => {
      const timer = setTimeout(() => reject(new Error(`Server startup timed out: ${output}`)), 20_000);
      const finish = (error?: Error, url?: string) => {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        child.off('error', onError);
        child.off('exit', onExit);
        error ? reject(error) : resolveBase(url!);
      };
      const onData = () => {
        const match = output.match(/Listening on (http:\/\/127\.0\.0\.1:\d+)/);
        if (match) finish(undefined, match[1]);
      };
      const onError = (error: Error) => finish(error);
      const onExit = (code: number | null) => finish(new Error(`Server exited (${code}): ${output}`));
      child.stdout.on('data', onData);
      child.once('error', onError);
      child.once('exit', onExit);
    });
    assert.equal((await fetch(`${base}/api/certificates`)).status, 401);
    const login = await fetch(`${base}/api/auth/login`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'review-test', password })
    });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie')?.split(';')[0];
    assert.ok(cookie);
    const request = async (path: string, body?: unknown) => {
      const response = await fetch(`${base}${path}`, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { cookie, 'content-type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body)
      });
      const result = await response.json();
      assert.equal(response.status, 200, JSON.stringify(result));
      assert.equal(result.success, true, JSON.stringify(result));
      return result;
    };
    const root = (await request('/api/root-certificates', {
      commonName: 'Integration Root', validityPeriod: '3650', keyAlgorithm: 'ec256',
      extensions: { basicConstraints: { ca: true, pathLength: 0 } }
    })).certificate;
    const leaf = (await request('/api/certificates', {
      commonName: 'integration.example.test', rootCertId: root.id,
      validityPeriod: '365', keyAlgorithm: 'ec256',
      extensions: {
        subjectAltName: [{ type: 'DNS', value: 'integration.example.test' }],
        basicConstraints: { ca: false },
        keyUsage: ['digitalSignature'], extendedKeyUsage: ['serverAuth']
      }
    })).certificate;
    const certificate = new X509Certificate(readFileSync(join(fixture, 'data/certificates', `${leaf.id}.crt`)));
    assert.equal(certificate.checkHost('integration.example.test'), 'integration.example.test');
    assert.equal(certificate.ca, false);
    assert.ok(certificate.keyUsage?.includes('1.3.6.1.5.5.7.3.1'));
    assert.equal(Date.parse(leaf.expiryDate), Date.parse(certificate.validTo));
    const details = await request(`/api/certificates/${leaf.id}/content`);
    assert.match(details.content, /X509v3 Key Usage: critical\s+Digital Signature/);

    for (const [path, name] of [['/manage', 'integration.example.test'], ['/root-certificates', 'Integration Root']]) {
      const page = await fetch(`${base}${path}`, { headers: { cookie, accept: 'text/html' } });
      assert.equal(page.status, 200);
      assert.ok((await page.text()).includes(name!), `Authenticated SSR must include ${name}`);
    }

    const renewed = (await request('/api/root-certificates/renew', { rootCertId: root.id, validityPeriod: 3650 })).certificate;
    const rootDetails = await request(`/api/root-certificates/${renewed.id}/content`);
    assert.match(rootDetails.content, /CA:TRUE, pathlen:0/);
  } finally {
    if (child.exitCode === null) {
      const stopped = once(child, 'exit');
      child.kill('SIGTERM');
      const killTimer = setTimeout(() => child.kill('SIGKILL'), 3_000);
      await stopped;
      clearTimeout(killTimer);
    }
    rmSync(fixture, { recursive: true, force: true });
  }
});
