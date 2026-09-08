import * as fs from 'fs';
import * as path from 'path';
import { randomBytes } from 'crypto';

export interface StoredAuthConfig {
  username: string;
  passwordHash: string;
  passwordSalt: string;
  passwordUpdatedAt: string;
}

export interface AppConfig {
  opensslPath: string;
  auth?: StoredAuthConfig;
  sessionSecret?: string;
}

const dataDir = path.join(process.cwd(), 'data');
const CONFIG_PATH = path.join(dataDir, 'config.json');

export const DEFAULT_CONFIG: AppConfig = {
  opensslPath: 'openssl'
};

function ensureDataDir() {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
}

function normalizeConfig(raw: unknown): AppConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('配置必须是 JSON 对象');
  }

  const value = raw as Record<string, unknown>;
  if ('opensslPath' in value && (typeof value.opensslPath !== 'string' || !value.opensslPath.trim())) {
    throw new Error('OpenSSL 路径配置无效');
  }
  const config: AppConfig = { opensslPath: value.opensslPath as string || DEFAULT_CONFIG.opensslPath };

  // An absent account intentionally disables authentication. A malformed account must not.
  if ('auth' in value) {
    const auth = value.auth as Partial<StoredAuthConfig> | null;
    if (!auth || typeof auth !== 'object' || Array.isArray(auth)
      || typeof auth.username !== 'string' || !auth.username.trim()
      || typeof auth.passwordHash !== 'string' || !/^[a-f0-9]{128}$/.test(auth.passwordHash)
      || typeof auth.passwordSalt !== 'string' || !/^[a-f0-9]{32}$/.test(auth.passwordSalt)
      || typeof auth.passwordUpdatedAt !== 'string' || !Number.isFinite(Date.parse(auth.passwordUpdatedAt))) {
      throw new Error('管理员账号配置无效');
    }
    config.auth = {
      username: auth.username,
      passwordHash: auth.passwordHash,
      passwordSalt: auth.passwordSalt,
      passwordUpdatedAt: auth.passwordUpdatedAt
    };
  }

  if ('sessionSecret' in value) {
    if (typeof value.sessionSecret !== 'string' || !value.sessionSecret.trim()) {
      throw new Error('会话密钥配置无效');
    }
    config.sessionSecret = value.sessionSecret;
  }

  return config;
}

function writeConfigFile(config: AppConfig) {
  ensureDataDir();
  const temporaryPath = path.join(dataDir, `.config-${randomBytes(16).toString('hex')}.tmp`);
  let descriptor: number | undefined;
  try {
    descriptor = fs.openSync(temporaryPath, 'wx', 0o600);
    fs.writeFileSync(descriptor, JSON.stringify(config, null, 2), 'utf8');
    fs.fsyncSync(descriptor);
    fs.closeSync(descriptor);
    descriptor = undefined;
    // Keep the old complete file until the replacement has been written successfully.
    fs.renameSync(temporaryPath, CONFIG_PATH);
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
    fs.rmSync(temporaryPath, { force: true });
  }
}

function readConfigFile(): AppConfig {
  ensureDataDir();
  let contents: string;
  try {
    contents = fs.readFileSync(CONFIG_PATH, 'utf8');
  } catch (error: any) {
    if (error?.code !== 'ENOENT') {
      throw new Error('无法读取 data/config.json，已停止启动；请检查文件权限或恢复备份', { cause: error });
    }
    const config = { ...DEFAULT_CONFIG };
    writeConfigFile(config);
    return config;
  }

  try {
    const config = normalizeConfig(JSON.parse(contents));
    fs.chmodSync(CONFIG_PATH, 0o600);
    return config;
  } catch (error) {
    throw new Error('data/config.json 无效或无法保护其权限，已保留原文件并停止启动；请检查配置或恢复备份', { cause: error });
  }
}

let CONFIG = readConfigFile();

function persistConfig(config: AppConfig) {
  const next = normalizeConfig(config);
  writeConfigFile(next);
  CONFIG = next;
}

export function getStoredConfig(): AppConfig {
  return { ...CONFIG, ...(CONFIG.auth ? { auth: { ...CONFIG.auth } } : {}) };
}

export function updateStoredConfig(partial: Partial<AppConfig>): AppConfig {
  persistConfig({
    ...CONFIG,
    ...partial
  });
  return getStoredConfig();
}

export function updateOpenSSLConfig(opensslPath?: string): AppConfig {
  return updateStoredConfig({
    opensslPath: opensslPath || DEFAULT_CONFIG.opensslPath
  });
}

export function setStoredAuthConfig(auth: StoredAuthConfig): AppConfig {
  return updateStoredConfig({ auth });
}

export function clearStoredAuthConfig(): AppConfig {
  const next = { ...CONFIG };
  delete next.auth;
  persistConfig(next);
  return getStoredConfig();
}

export function getResolvedOpenSSLPath(): string {
  return process.env.OPENSSL_PATH || CONFIG.opensslPath || DEFAULT_CONFIG.opensslPath;
}

export function getPublicConfig() {
  return {
    opensslPath: getResolvedOpenSSLPath()
  };
}
