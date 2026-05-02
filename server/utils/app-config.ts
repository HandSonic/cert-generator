import * as fs from 'fs';
import * as path from 'path';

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
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
}

function normalizeConfig(raw: Partial<AppConfig> | null | undefined): AppConfig {
  const config: AppConfig = {
    ...DEFAULT_CONFIG,
    ...(raw || {}),
    opensslPath: raw?.opensslPath || DEFAULT_CONFIG.opensslPath
  };

  if (!config.auth?.username || !config.auth.passwordHash || !config.auth.passwordSalt) {
    delete config.auth;
  }

  return config;
}

function readConfigFile(): AppConfig {
  ensureDataDir();

  if (!fs.existsSync(CONFIG_PATH)) {
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(DEFAULT_CONFIG, null, 2));
    return { ...DEFAULT_CONFIG };
  }

  try {
    const fileConfig = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    return normalizeConfig(fileConfig);
  } catch (error) {
    console.error('读取配置文件失败，使用默认配置:', error);
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(DEFAULT_CONFIG, null, 2));
    return { ...DEFAULT_CONFIG };
  }
}

let CONFIG = readConfigFile();

function persistConfig(config: AppConfig) {
  ensureDataDir();
  CONFIG = normalizeConfig(config);
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(CONFIG, null, 2));
}

export function getStoredConfig(): AppConfig {
  return CONFIG;
}

export function updateStoredConfig(partial: Partial<AppConfig>): AppConfig {
  persistConfig({
    ...CONFIG,
    ...partial
  });
  return CONFIG;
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
  return CONFIG;
}

export function getResolvedOpenSSLPath(): string {
  return process.env.OPENSSL_PATH || CONFIG.opensslPath || DEFAULT_CONFIG.opensslPath;
}

export function getPublicConfig() {
  return {
    opensslPath: getResolvedOpenSSLPath()
  };
}
