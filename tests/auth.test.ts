import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { IncomingMessage, ServerResponse } from 'node:http';
import { Socket } from 'node:net';
import { syncBuiltinESMExports } from 'node:module';
import { createEvent, type H3Event } from 'h3';

const originalCwd = process.cwd();
const environmentKeys = ['ADMIN_USERNAME', 'ADMIN_PASSWORD', 'SESSION_SECRET', 'AUTH_COOKIE_SECURE'] as const;
const originalEnvironment = Object.fromEntries(environmentKeys.map(key => [key, process.env[key]]));
let fixture: string;
let auth: typeof import('../server/utils/auth');
let config: typeof import('../server/utils/app-config');

before(async () => {
  fixture = fs.mkdtempSync(path.join(originalCwd, '.auth-test-'));
  process.chdir(fixture);
  for (const key of environmentKeys) delete process.env[key];
  auth = await import('../server/utils/auth');
  config = await import('../server/utils/app-config');
});

after(() => {
  process.chdir(originalCwd);
  for (const key of environmentKeys) {
    if (originalEnvironment[key] === undefined) delete process.env[key];
    else process.env[key] = originalEnvironment[key];
  }
  if (fixture) fs.rmSync(fixture, { recursive: true, force: true });
});

function requestEvent(cookie?: string): H3Event {
  const request = new IncomingMessage(new Socket());
  if (cookie) request.headers.cookie = cookie;
  return createEvent(request, new ServerResponse(request));
}

function loginCookie() {
  const event = requestEvent();
  auth.createLoginSession(event, 'admin');
  const header = event.node.res.getHeader('set-cookie');
  assert.ok(header);
  return String(Array.isArray(header) ? header[0] : header).split(';')[0]!;
}

test('a new installation intentionally starts without authentication', () => {
  assert.equal(auth.isAuthEnabled(), false);
  assert.deepEqual(config.getStoredConfig(), { opensslPath: 'openssl' });
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync('data/config.json').mode & 0o777, 0o600);
  }
});

test('changing a local password revokes old cookies and accepts a new login', () => {
  auth.createLocalUser('admin', 'first-password');
  const oldCookie = loginCookie();
  assert.ok(auth.getValidSession(requestEvent(oldCookie)));

  auth.createLocalUser('admin', 'second-password');
  assert.equal(auth.verifyCredentials('admin', 'first-password'), false);
  assert.equal(auth.verifyCredentials('admin', 'second-password'), true);
  assert.equal(auth.getValidSession(requestEvent(oldCookie)), null);
  assert.ok(auth.getValidSession(requestEvent(loginCookie())));
});

test('deleting and recreating the same account and password cannot revive its cookie', () => {
  auth.createLocalUser('admin', 'same-password');
  const oldCookie = loginCookie();
  auth.clearLocalUser();
  assert.equal(auth.getValidSession(requestEvent(oldCookie)), null);
  auth.createLocalUser('admin', 'same-password');
  assert.equal(auth.getValidSession(requestEvent(oldCookie)), null);
  assert.ok(auth.getValidSession(requestEvent(loginCookie())));
});

test('environment password changes revoke sessions even with a fixed session secret', () => {
  process.env.ADMIN_USERNAME = 'admin';
  process.env.ADMIN_PASSWORD = 'environment-first';
  process.env.SESSION_SECRET = 'a-fixed-installation-secret-for-the-test';
  try {
    const oldCookie = loginCookie();
    assert.ok(auth.getValidSession(requestEvent(oldCookie)));
    process.env.ADMIN_PASSWORD = 'environment-second';
    assert.equal(auth.getValidSession(requestEvent(oldCookie)), null);
    assert.equal(auth.verifyCredentials('admin', 'environment-first'), false);
    assert.ok(auth.getValidSession(requestEvent(loginCookie())));
  } finally {
    delete process.env.ADMIN_USERNAME;
    delete process.env.ADMIN_PASSWORD;
    delete process.env.SESSION_SECRET;
  }
});

test('unrelated settings changes retain valid sessions and replace the config atomically', () => {
  const cookie = loginCookie();
  const previousContents = fs.readFileSync('data/config.json', 'utf8');
  const oldFile = fs.openSync('data/config.json', 'r');
  try {
    config.updateOpenSSLConfig('/custom/openssl');
    assert.equal(fs.readFileSync(oldFile, 'utf8'), previousContents);
    assert.equal(JSON.parse(fs.readFileSync('data/config.json', 'utf8')).opensslPath, '/custom/openssl');
    assert.ok(auth.getValidSession(requestEvent(cookie)));
    if (process.platform !== 'win32') assert.equal(fs.statSync('data/config.json').mode & 0o777, 0o600);
  } finally {
    fs.closeSync(oldFile);
  }
});

test('a failed atomic replacement preserves the original file and active authentication', () => {
  const previousContents = fs.readFileSync('data/config.json', 'utf8');
  const previousConfig = config.getStoredConfig();
  const cookie = loginCookie();
  const originalRename = fs.renameSync;
  fs.renameSync = () => { throw new Error('simulated rename failure'); };
  syncBuiltinESMExports();
  try {
    assert.throws(() => auth.clearLocalUser(), /simulated rename failure/);
  } finally {
    fs.renameSync = originalRename;
    syncBuiltinESMExports();
  }
  assert.deepEqual(config.getStoredConfig(), previousConfig);
  assert.equal(fs.readFileSync('data/config.json', 'utf8'), previousContents);
  assert.ok(auth.getValidSession(requestEvent(cookie)));
  assert.deepEqual(fs.readdirSync('data'), ['config.json']);
});

test('invalid updates and mutations of returned snapshots cannot remove authentication', () => {
  const before = config.getStoredConfig();
  assert.throws(() => config.updateStoredConfig({ auth: null } as any), /管理员账号配置无效/);
  const snapshot = config.getStoredConfig();
  snapshot.auth!.username = 'changed-outside-storage';
  delete snapshot.auth;
  assert.deepEqual(config.getStoredConfig(), before);
  assert.equal(auth.isAuthEnabled(), true);
});

test('HTTPS mode adds Secure, HttpOnly and SameSite flags to session cookies', () => {
  process.env.AUTH_COOKIE_SECURE = 'true';
  try {
    const event = requestEvent();
    auth.createLoginSession(event, 'admin');
    const header = String(event.node.res.getHeader('set-cookie'));
    assert.match(header, /; Secure(?:;|$)/);
    assert.match(header, /; HttpOnly(?:;|$)/);
    assert.match(header, /; SameSite=Lax(?:;|$)/);
  } finally {
    delete process.env.AUTH_COOKIE_SECURE;
  }
});

test('startup rejects damaged or malformed existing configurations without overwriting them', async () => {
  const existingAuth = config.getStoredConfig().auth!;
  const invalidContents = [
    '{"auth":',
    'null',
    '[]',
    JSON.stringify({ auth: null }),
    JSON.stringify({ auth: {} }),
    JSON.stringify({ auth: { ...existingAuth, passwordHash: 'invalid' } }),
    JSON.stringify({ auth: { ...existingAuth, passwordSalt: 123 } }),
    JSON.stringify({ auth: { ...existingAuth, passwordUpdatedAt: 'invalid' } }),
    JSON.stringify({ auth: existingAuth, sessionSecret: '' })
  ];
  try {
    for (const [index, contents] of invalidContents.entries()) {
      const location = path.join(fixture, `invalid-${index}`);
      fs.mkdirSync(path.join(location, 'data'), { recursive: true });
      fs.writeFileSync(path.join(location, 'data/config.json'), contents);
      process.chdir(location);
      const moduleUrl = new URL(`../server/utils/app-config.ts?invalid=${index}`, import.meta.url);
      await assert.rejects(import(moduleUrl.href), /已保留原文件并停止启动/);
      assert.equal(fs.readFileSync('data/config.json', 'utf8'), contents);
    }
  } finally {
    process.chdir(fixture);
  }
});
