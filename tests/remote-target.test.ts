import assert from 'node:assert/strict';
import { after, test, mock } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promises as dns } from 'node:dns';

const originalCwd = process.cwd();
const fixture = mkdtempSync(join(tmpdir(), 'cert-remote-test-'));
process.chdir(fixture);
const { validateRemoteHost, resolvePublicRemoteTarget, formatRemoteAddress } = await import('../server/utils/remote-cert-fetch');
after(() => {
  mock.restoreAll();
  process.chdir(originalCwd);
  rmSync(fixture, { recursive: true, force: true });
});

test('valid domain prefixes are not treated as private IPv6 addresses', () => {
  for (const host of ['fc.example.com', 'fd.example.com', 'ff.example.com', 'fe80.example.com']) {
    assert.equal(validateRemoteHost(host, true), host);
  }
});

test('private, reserved and IPv4-mapped private addresses stay blocked', () => {
  for (const host of [
    '127.0.0.1', '10.0.0.1', '169.254.169.254', '192.168.1.1',
    '::1', '0:0:0:0:0:0:0:1', 'fc00::1', 'fe80::1', 'ff02::1',
    '2001:db8::1', '::ffff:127.0.0.1', '::ffff:7f00:1',
    '0:0:0:0:0:ffff:c0a8:101', '64:ff9b::a00:1'
  ]) {
    assert.throws(() => validateRemoteHost(host), /拒绝访问/, host);
  }
});

test('IPv6 targets use brackets in OpenSSL connect endpoints', async () => {
  const address = '2606:4700:4700::1111';
  assert.equal(validateRemoteHost(`[${address}]`), address);
  assert.deepEqual(await resolvePublicRemoteTarget(address), { connectHost: address });
  assert.equal(formatRemoteAddress(address, 443), '[2606:4700:4700::1111]:443');
  assert.equal(formatRemoteAddress('1.1.1.1', 8443), '1.1.1.1:8443');
});

test('DNS answers are pinned to a checked public address and all records are checked', async () => {
  const lookup = mock.method(dns, 'lookup', async () => [
    { address: '2606:4700:4700::1111', family: 6 }
  ]);
  assert.deepEqual(await resolvePublicRemoteTarget('fc.example.com'), {
    connectHost: '2606:4700:4700::1111', servername: 'fc.example.com'
  });
  lookup.mock.mockImplementation(async () => [
    { address: '1.1.1.1', family: 4 },
    { address: '::ffff:7f00:1', family: 6 }
  ]);
  await assert.rejects(resolvePublicRemoteTarget('example.com'), /拒绝访问/);
  lookup.mock.restore();
});
