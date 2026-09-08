import { randomBytes, scryptSync, timingSafeEqual, createHmac } from 'crypto';
import type { H3Event } from 'h3';
import { deleteCookie, getCookie, setCookie } from 'h3';
import {
  clearStoredAuthConfig,
  getStoredConfig,
  setStoredAuthConfig,
  updateStoredConfig,
  type StoredAuthConfig
} from './app-config';

const COOKIE_NAME = 'cert_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;
const KEY_LENGTH = 64;

type AuthSource = 'environment' | 'local' | 'none';
type ActiveAuth =
  | { source: 'environment'; username: string; password: string }
  | { source: 'local'; auth: StoredAuthConfig };

interface SessionPayload {
  username: string;
  source: AuthSource;
  exp: number;
}

function getEnvUsername() {
  return process.env.ADMIN_USERNAME || '';
}

function getEnvPassword() {
  return process.env.ADMIN_PASSWORD || '';
}

function hasCompleteEnvCredentials() {
  return Boolean(getEnvUsername() && getEnvPassword());
}

function hasPartialEnvCredentials() {
  return Boolean(getEnvUsername() || getEnvPassword()) && !hasCompleteEnvCredentials();
}

function getLocalAuth() {
  return getStoredConfig().auth;
}

function getActiveAuth(): ActiveAuth | null {
  if (hasCompleteEnvCredentials()) {
    return {
      source: 'environment',
      username: getEnvUsername(),
      password: getEnvPassword()
    };
  }

  const auth = getLocalAuth();
  if (auth) {
    return {
      source: 'local',
      auth
    };
  }

  return null;
}

function safeCompare(a: string, b: string) {
  const aBuffer = Buffer.from(a);
  const bBuffer = Buffer.from(b);

  if (aBuffer.length !== bBuffer.length) {
    return false;
  }

  return timingSafeEqual(aBuffer, bBuffer);
}

function hashPassword(password: string, salt: string) {
  return scryptSync(password, salt, KEY_LENGTH).toString('hex');
}

function getSessionSecret() {
  if (process.env.SESSION_SECRET) {
    return process.env.SESSION_SECRET;
  }

  const config = getStoredConfig();
  if (config.sessionSecret) {
    return config.sessionSecret;
  }

  const sessionSecret = randomBytes(32).toString('hex');
  updateStoredConfig({ sessionSecret });
  return sessionSecret;
}

function signPayload(payload: string, activeAuth: ActiveAuth) {
  // Derive the signing key from the active credentials as well as the installation secret.
  // A fresh local salt revokes sessions even when an account is recreated with the same password.
  const credentials = activeAuth.source === 'environment'
    ? ['environment', activeAuth.username, activeAuth.password]
    : ['local', activeAuth.auth.username, activeAuth.auth.passwordHash, activeAuth.auth.passwordSalt];
  const signingKey = createHmac('sha256', getSessionSecret())
    .update(JSON.stringify(credentials)).digest();
  return createHmac('sha256', signingKey).update(payload).digest('base64url');
}

function createToken(session: SessionPayload, activeAuth: ActiveAuth) {
  const payload = Buffer.from(JSON.stringify(session)).toString('base64url');
  return `${payload}.${signPayload(payload, activeAuth)}`;
}

function parseToken(token: string | undefined, activeAuth: ActiveAuth): SessionPayload | null {
  if (!token) {
    return null;
  }

  const [payload, signature, extra] = token.split('.');
  if (!payload || !signature || extra !== undefined || !safeCompare(signature, signPayload(payload, activeAuth))) {
    return null;
  }

  try {
    const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as SessionPayload;
    if (typeof session.username !== 'string' || !session.username
      || !['environment', 'local'].includes(session.source)
      || !Number.isSafeInteger(session.exp) || session.exp <= Math.floor(Date.now() / 1000)) {
      return null;
    }

    return session;
  } catch {
    return null;
  }
}

export function getAuthStatus(event?: H3Event) {
  const activeAuth = getActiveAuth();
  const storedAuth = getLocalAuth();
  const session = event ? getValidSession(event) : null;

  return {
    enabled: Boolean(activeAuth),
    authenticated: Boolean(session),
    username: activeAuth?.source === 'environment'
      ? activeAuth.username
      : activeAuth?.source === 'local'
        ? activeAuth.auth.username
        : '',
    source: activeAuth?.source || 'none',
    envManaged: activeAuth?.source === 'environment',
    envIncomplete: hasPartialEnvCredentials(),
    hasLocalUser: Boolean(storedAuth)
  };
}

export function isAuthEnabled() {
  return Boolean(getActiveAuth());
}

export function verifyCredentials(username: string, password: string) {
  if (typeof username !== 'string' || typeof password !== 'string') {
    return false;
  }
  const activeAuth = getActiveAuth();
  if (!activeAuth) {
    return false;
  }

  if (activeAuth.source === 'environment') {
    return safeCompare(username, activeAuth.username) && safeCompare(password, activeAuth.password);
  }

  if (!safeCompare(username, activeAuth.auth.username)) {
    return false;
  }

  const passwordHash = hashPassword(password, activeAuth.auth.passwordSalt);
  return safeCompare(passwordHash, activeAuth.auth.passwordHash);
}

export function createLoginSession(event: H3Event, username: string) {
  const activeAuth = getActiveAuth();
  if (!activeAuth) {
    return;
  }

  const token = createToken({
    username,
    source: activeAuth.source,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS
  }, activeAuth);

  setCookie(event, COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL_SECONDS,
    secure: process.env.AUTH_COOKIE_SECURE === 'true'
  });
}

export function clearLoginSession(event: H3Event) {
  deleteCookie(event, COOKIE_NAME, {
    path: '/'
  });
}

export function getValidSession(event: H3Event) {
  const activeAuth = getActiveAuth();
  if (!activeAuth) {
    return null;
  }

  const session = parseToken(getCookie(event, COOKIE_NAME), activeAuth);
  if (!session) {
    return null;
  }

  const activeUsername = activeAuth.source === 'environment' ? activeAuth.username : activeAuth.auth.username;
  if (session.source !== activeAuth.source || session.username !== activeUsername) {
    return null;
  }

  return session;
}

export function createLocalUser(username: string, password: string) {
  const trimmedUsername = typeof username === 'string' ? username.trim() : '';
  if (!trimmedUsername) {
    throw new Error('用户名不能为空');
  }

  if (typeof password !== 'string' || password.length < 6) {
    throw new Error('密码长度至少需要 6 位');
  }

  const passwordSalt = randomBytes(16).toString('hex');
  const auth = {
    username: trimmedUsername,
    passwordHash: hashPassword(password, passwordSalt),
    passwordSalt,
    passwordUpdatedAt: new Date().toISOString()
  };

  setStoredAuthConfig(auth);
  return auth;
}

export function clearLocalUser() {
  clearStoredAuthConfig();
}
