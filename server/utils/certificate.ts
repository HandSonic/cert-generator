import * as fs from 'fs';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { randomUUID, randomBytes } from 'crypto';
import { getPublicConfig, getResolvedOpenSSLPath, updateOpenSSLConfig } from './app-config';
import { sanitizeCertificateMetadata } from './cert-metadata';

const execFileAsync = promisify(execFile);

// 数据目录
const dataDir = path.join(process.cwd(), 'data');
// 存储证书的目录
const CERTS_DIR = path.join(dataDir, 'certificates');
// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(dataDir, 'root-certificates');
const DEFAULT_OPENSSL_PATH = 'openssl';
const OPENSSL_TIMEOUT_MS = 30000;
const OPENSSL_MAX_BUFFER = 1024 * 1024 * 4;

// 确保目录存在
if (!fs.existsSync(CERTS_DIR)) {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
}

if (!fs.existsSync(ROOT_CERTS_DIR)) {
  fs.mkdirSync(ROOT_CERTS_DIR, { recursive: true });
}

/**
 * 更新配置
 * @param newConfig 新配置
 */
export function updateConfig(newConfig: { opensslPath?: string }) {
  updateOpenSSLConfig(newConfig.opensslPath);
  return getPublicConfig();
}

/**
 * 获取当前配置
 */
export function getConfig() {
  return getPublicConfig();
}

/**
 * 获取 OpenSSL 工具路径
 * @returns OpenSSL 工具路径
 */
export function getSSLToolPath(): string {
  return getResolvedOpenSSLPath() || DEFAULT_OPENSSL_PATH;
}

type CertificateKeyAlgorithm = 'rsa2048' | 'rsa4096' | 'ec256' | 'ec384' | 'ec521' | 'ed25519' | 'sm2';

interface CertificateExtensions {
  subjectAltName?: Array<{ type: string, value: string }>;
  keyUsage?: string[];
  extendedKeyUsage?: string[];
  basicConstraints?: {
    ca: boolean;
    pathLength?: number;
    pathLenConstraint?: number;
  };
  ocspMustStaple?: boolean;
}

// 证书创建配置
interface CertificateOptions {
  id: string;
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  state: string;
  locality: string;
  validityPeriod: number;  // 天数
  rootCertId?: string;     // 如果指定了，则使用这个根证书签发
  keyAlgorithm?: CertificateKeyAlgorithm | string;   // 密钥算法: rsa2048, rsa4096, ec256, ec384, ec521, ed25519, sm2
  extensions?: CertificateExtensions;
}

const KEY_ALGORITHMS = new Set(['rsa2048', 'rsa4096', 'ec256', 'ec384', 'ec521', 'ed25519', 'sm2']);
const KEY_USAGES = new Set(['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly']);
const EXTENDED_KEY_USAGES = new Set(['serverAuth', 'clientAuth', 'codeSigning', 'emailProtection', 'timeStamping', 'OCSPSigning', 'ocspSigning']);
const SAN_TYPES = new Set(['DNS', 'IP', 'email', 'URI']);

function toCleanString(value: unknown, field: string, maxLength = 256): string {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) {
    return '';
  }

  if (text.length > maxLength) {
    throw new Error(`${field} 长度不能超过 ${maxLength} 个字符`);
  }

  if (/[\r\n\u0000-\u001f\u007f]/.test(text)) {
    throw new Error(`${field} 包含非法控制字符`);
  }

  return text;
}

function escapeOpenSSLConfigValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function escapeOpenSSLSubjectValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\//g, '\\/');
}

function appendSubjectLine(config: string, key: string, value: string) {
  return value ? `${config}${key} = ${escapeOpenSSLConfigValue(value)}\n` : config;
}

function buildSubjectString(options: CertificateOptions) {
  const parts = [
    ['CN', options.commonName],
    ['O', options.organization],
    ['OU', options.organizationalUnit],
    ['C', options.country],
    ['ST', options.state],
    ['L', options.locality]
  ].filter(([, value]) => value);

  return parts.map(([key, value]) => `/${key}=${escapeOpenSSLSubjectValue(value as string)}`).join('');
}

function normalizeKeyAlgorithm(value: unknown): CertificateKeyAlgorithm {
  const algorithm = typeof value === 'string' && value ? value : 'rsa2048';
  if (!KEY_ALGORITHMS.has(algorithm)) {
    throw new Error(`不支持的密钥算法: ${algorithm}`);
  }
  return algorithm as CertificateKeyAlgorithm;
}

function normalizeValidityPeriod(value: unknown): number {
  const days = Number(value);
  if (!Number.isInteger(days) || days < 1 || days > 36500) {
    throw new Error('有效期必须是 1 到 36500 天之间的整数');
  }
  return days;
}

function normalizeBoolean(value: unknown, field: string): boolean {
  if (typeof value === 'boolean') {
    return value;
  }

  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true') {
      return true;
    }
    if (normalized === 'false') {
      return false;
    }
  }

  throw new Error(`${field} 必须是布尔值 true 或 false`);
}

function normalizeCountry(value: unknown): string {
  const country = toCleanString(value, '国家代码', 2).toUpperCase();
  if (country && !/^[A-Z]{2}$/.test(country)) {
    throw new Error('国家代码必须是 2 位字母');
  }
  return country;
}

function normalizeSanValue(type: string, value: unknown): string {
  const text = toCleanString(value, '主题备用名称', 512);
  if (!text) {
    return '';
  }

  if (type === 'DNS' && !/^\*?\.?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/.test(text)) {
    throw new Error(`DNS 类型 SAN 格式无效: ${text}`);
  }

  if (type === 'IP' && !/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$/.test(text)) {
    throw new Error(`IP 类型 SAN 格式无效: ${text}`);
  }

  if (type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text)) {
    throw new Error(`Email 类型 SAN 格式无效: ${text}`);
  }

  if (type === 'URI') {
    try {
      const url = new URL(text);
      if (!['http:', 'https:', 'urn:'].includes(url.protocol)) {
        throw new Error();
      }
    } catch {
      throw new Error(`URI 类型 SAN 格式无效: ${text}`);
    }
  }

  return text;
}

function normalizeExtensions(raw: any, isRoot: boolean): CertificateExtensions | undefined {
  if (!raw || typeof raw !== 'object') {
    return isRoot
      ? {
          basicConstraints: { ca: true },
          keyUsage: ['keyCertSign', 'cRLSign']
        }
      : undefined;
  }

  const extensions: CertificateExtensions = {};

  if (Array.isArray(raw.subjectAltName)) {
    extensions.subjectAltName = raw.subjectAltName
      .map((san: any) => {
        const type = toCleanString(san?.type, 'SAN 类型', 16);
        if (!SAN_TYPES.has(type)) {
          throw new Error(`不支持的 SAN 类型: ${type || '(空)'}`);
        }
        const value = normalizeSanValue(type, san?.value);
        return value ? { type, value } : null;
      })
      .filter(Boolean) as Array<{ type: string, value: string }>;
  }

  if (Array.isArray(raw.keyUsage)) {
    extensions.keyUsage = raw.keyUsage.map((usage: unknown) => toCleanString(usage, '密钥用途', 64)).filter(Boolean);
    const invalid = extensions.keyUsage.find(usage => !KEY_USAGES.has(usage));
    if (invalid) {
      throw new Error(`不支持的密钥用途: ${invalid}`);
    }
  }

  if (Array.isArray(raw.extendedKeyUsage)) {
    extensions.extendedKeyUsage = raw.extendedKeyUsage
      .map((usage: unknown) => {
        const clean = toCleanString(usage, '扩展密钥用途', 64);
        return clean === 'ocspSigning' ? 'OCSPSigning' : clean;
      })
      .filter(Boolean);
    const invalid = extensions.extendedKeyUsage.find(usage => !EXTENDED_KEY_USAGES.has(usage));
    if (invalid) {
      throw new Error(`不支持的扩展密钥用途: ${invalid}`);
    }
  }

  if (raw.basicConstraints && typeof raw.basicConstraints === 'object') {
    const rawCa = raw.basicConstraints.ca;
    const ca = rawCa === undefined || rawCa === null || rawCa === ''
      ? false
      : normalizeBoolean(rawCa, '基本约束 CA');
    const rawPathLen = raw.basicConstraints.pathLength ?? raw.basicConstraints.pathLenConstraint;
    const basicConstraints: CertificateExtensions['basicConstraints'] = { ca: isRoot ? true : ca };
    if (basicConstraints.ca && rawPathLen !== undefined && rawPathLen !== null && rawPathLen !== '') {
      const pathLength = Number(rawPathLen);
      if (!Number.isInteger(pathLength) || pathLength < 0 || pathLength > 100) {
        throw new Error('路径长度限制必须是 0 到 100 之间的整数');
      }
      basicConstraints.pathLength = pathLength;
    }
    extensions.basicConstraints = basicConstraints;
  } else if (isRoot) {
    extensions.basicConstraints = { ca: true };
  }

  if (typeof raw.ocspMustStaple !== 'undefined') {
    extensions.ocspMustStaple = normalizeBoolean(raw.ocspMustStaple, 'OCSP Must-Staple');
  }

  if (isRoot) {
    extensions.basicConstraints = {
      ca: true,
      pathLength: extensions.basicConstraints?.pathLength
    };
    const rootUsages = new Set([...(extensions.keyUsage || []), 'keyCertSign', 'cRLSign']);
    extensions.keyUsage = Array.from(rootUsages);
  }

  return Object.keys(extensions).length ? extensions : undefined;
}

export function normalizeCertificateOptions(options: CertificateOptions, isRoot = false): CertificateOptions {
  const normalized: CertificateOptions = {
    ...options,
    commonName: toCleanString(options.commonName, '通用名称', 128),
    organization: toCleanString(options.organization, '组织', 128),
    organizationalUnit: toCleanString(options.organizationalUnit, '组织单位', 128),
    country: normalizeCountry(options.country),
    state: toCleanString(options.state, '省/州', 128),
    locality: toCleanString(options.locality, '地区', 128),
    validityPeriod: normalizeValidityPeriod(options.validityPeriod),
    keyAlgorithm: normalizeKeyAlgorithm(options.keyAlgorithm),
    extensions: normalizeExtensions(options.extensions, isRoot)
  };

  if (!normalized.commonName) {
    throw new Error('通用名称不能为空');
  }

  return normalized;
}

/**
 * 执行命令，避免命令行解析问题
 * @param command 命令
 * @param args 参数数组
 * @param cwd 工作目录
 * @returns 执行结果
 */
async function execWithArgs(command: string, args: string[], cwd?: string): Promise<{ stdout: string, stderr: string }> {
  try {
    if (!command) {
      throw new Error("Command cannot be empty");
    }
    console.log(`执行命令: ${command} ${args.join(' ')}`);

    // 检查命令路径是否存在
    if (command.includes('/') || command.includes('\\')) {
      if (!fs.existsSync(command)) {
        throw new Error(`找不到 OpenSSL 工具路径: ${command}。请通过 OPENSSL_PATH 环境变量或设置页面配置正确路径。`);
      }
    }

    // 执行命令
    try {
      // 准备环境变量，将命令所在目录添加到PATH中，以便找到依赖的DLL
      const env = { ...process.env };
      if (command.includes('/') || command.includes('\\')) {
        const commandDir = path.dirname(command);
        const pathSep = process.platform === 'win32' ? ';' : ':';
        env.PATH = `${commandDir}${pathSep}${env.PATH || ''}`;
      }

      const result = await execFileAsync(command, args, { cwd, env, timeout: OPENSSL_TIMEOUT_MS, maxBuffer: OPENSSL_MAX_BUFFER });
      return result;
    } catch (execError: any) {
      // 如果是因为找不到命令导致的错误
      if (execError.code === 'ENOENT') {
        if (command === 'openssl') {
          // 尝试使用 npm 安装的 OpenSSL 包装命令
          const npmOpenSSLPath = path.join(process.cwd(), 'node_modules', '.bin', 'openssl');
          if (fs.existsSync(npmOpenSSLPath)) {
            console.log(`使用 npm 安装的 OpenSSL 重试命令: ${npmOpenSSLPath}`);
            const result = await execFileAsync(npmOpenSSLPath, args, { cwd, timeout: OPENSSL_TIMEOUT_MS, maxBuffer: OPENSSL_MAX_BUFFER });
            return result;
          }
        }
      }
      throw execError;
    }
  } catch (error) {
    console.error('命令执行错误:', error);
    throw error;
  }
}

function certificateInfoUsesSM2Key(certInfo: string): boolean {
  return /^\s*Public Key Algorithm:\s*SM2\b/im.test(certInfo)
    || /^\s*ASN1 OID:\s*SM2\b/im.test(certInfo);
}

function keyAlgorithmUsesSM2(keyAlgorithm: string | undefined): boolean {
  return (keyAlgorithm || '').toLowerCase() === 'sm2';
}

function assertGmChainCompatibility(subjectKeyAlgorithm: string | undefined, issuerUsesSM2Key: boolean) {
  const subjectUsesSM2 = keyAlgorithmUsesSM2(subjectKeyAlgorithm);

  if (subjectUsesSM2 && !issuerUsesSM2Key) {
    throw new Error('国密 SM2 证书必须由 SM2 根证书签发，不能使用 RSA/ECC/Ed25519 根证书签发');
  }

  if (!subjectUsesSM2 && issuerUsesSM2Key) {
    throw new Error('SM2 国密根证书只能签发 SM2 证书，不能签发 RSA/ECC/Ed25519 证书');
  }
}

/**
 * 生成根证书
 * @param options 根证书选项
 * @returns 生成的根证书信息
 */
export async function createRootCertificate(options: CertificateOptions): Promise<{ key: string, cert: string }> {
  const normalizedOptions = normalizeCertificateOptions(options, true);
  const {
    id,
    commonName,
    organization,
    organizationalUnit,
    country,
    state,
    locality,
    validityPeriod,
    keyAlgorithm = 'rsa2048',
    extensions
  } = normalizedOptions;

  // 创建证书和私钥文件路径
  const keyPath = path.join(ROOT_CERTS_DIR, `${id}.key`).replace(/\\/g, '/');
  const certPath = path.join(ROOT_CERTS_DIR, `${id}.crt`).replace(/\\/g, '/');
  const configPath = path.join(ROOT_CERTS_DIR, `${id}.cnf`).replace(/\\/g, '/');

  const sslTool = getSSLToolPath();
  try {
    // 1. 生成私钥
    switch (keyAlgorithm) {
      case 'rsa4096':
        await execWithArgs(sslTool, ['genrsa', '-out', keyPath, '4096']);
        break;
      case 'ec256':
        await execWithArgs(sslTool, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'ec384':
        await execWithArgs(sslTool, ['ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'ec521':
        await execWithArgs(sslTool, ['ecparam', '-name', 'secp521r1', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'ed25519':
        await execWithArgs(sslTool, ['genpkey', '-algorithm', 'ED25519', '-out', keyPath]);
        break;
      case 'sm2':
        await execWithArgs(sslTool, ['ecparam', '-name', 'SM2', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'rsa2048':
      default:
        await execWithArgs(sslTool, ['genrsa', '-out', keyPath, '2048']);
        break;
    }

    // 2. 生成自签名证书 - 使用 OpenSSL 命令
    // 创建根证书配置文件
    let config = '';
    config += '[req]\n';
    config += 'distinguished_name = req_distinguished_name\n';
    config += 'req_extensions = v3_req\n';
    config += 'x509_extensions = v3_ca\n';
    config += 'prompt = no\n';
    config += '[req_distinguished_name]\n';
    config = appendSubjectLine(config, 'CN', commonName);
    config = appendSubjectLine(config, 'O', organization);
    config = appendSubjectLine(config, 'OU', organizationalUnit);
    config = appendSubjectLine(config, 'C', country);
    config = appendSubjectLine(config, 'ST', state);
    config = appendSubjectLine(config, 'L', locality);
    config += '[v3_req]\n';
    config += 'basicConstraints = CA:TRUE\n';
    config += '[v3_ca]\n';
    config += 'subjectKeyIdentifier = hash\n';
    config += 'authorityKeyIdentifier = keyid:always,issuer\n';
    config += 'basicConstraints = critical,CA:TRUE\n';
    config += 'keyUsage = critical,keyCertSign,cRLSign\n';

    // 处理X509v3扩展
    if (extensions) {
      // 如果有基本约束，根证书总是CA:TRUE
      if (extensions.basicConstraints) {
        let pathLen = '';

        if (typeof extensions.basicConstraints.pathLength !== 'undefined') {
          pathLen = `,pathlen:${extensions.basicConstraints.pathLength}`;
        }

        config = config.replace('basicConstraints = critical,CA:TRUE\n', `basicConstraints = critical,CA:TRUE${pathLen}\n`);
      }

      // 如果有主题备用名称
      if (extensions.subjectAltName && extensions.subjectAltName.length > 0) {
        config += 'subjectAltName = @alt_names\n';
        config += '[alt_names]\n';

        extensions.subjectAltName.forEach((san, index) => {
          config += `${san.type}.${index + 1} = ${escapeOpenSSLConfigValue(san.value)}\n`;
        });
      }

      // 如果有密钥用途，根证书总是包含keyCertSign,cRLSign
      if (extensions.keyUsage && extensions.keyUsage.length > 0) {
        const additionalUsages = extensions.keyUsage.filter(usage => usage !== 'keyCertSign' && usage !== 'cRLSign');

        if (additionalUsages.length > 0) {
          config = config.replace('keyUsage = critical,keyCertSign,cRLSign\n', `keyUsage = critical,keyCertSign,cRLSign,${additionalUsages.join(',')}\n`);
        }
      }

      // 如果有扩展密钥用途
      if (extensions.extendedKeyUsage && extensions.extendedKeyUsage.length > 0) {
        config += `extendedKeyUsage = ${extensions.extendedKeyUsage.join(',')}\n`;
      }
    }

    // 写入配置文件
    fs.writeFileSync(configPath, config);

    // 生成自签名证书
    const reqArgs = [
      'req',
      '-new',
      '-x509',
      '-days', validityPeriod.toString(),
      '-key', keyPath,
      '-out', certPath,
      '-config', configPath
    ];

    // 对SM2算法添加SM3摘要支持
    if (keyAlgorithm === 'sm2') {
      reqArgs.push('-sm3');
    }

    await execWithArgs(sslTool, reqArgs);
    // 读取生成的私钥和证书
    const key = fs.readFileSync(keyPath, 'utf8');
    const cert = fs.readFileSync(certPath, 'utf8');

    // 设置私钥文件权限为仅所有者可读写
    try { fs.chmodSync(keyPath, 0o600); } catch (e) { /* Windows 忽略 */ }

    // 删除临时配置文件
    if (fs.existsSync(configPath)) {
      fs.unlinkSync(configPath);
    }

    return { key, cert };
  } catch (error) {
    // 清理临时文件
    [keyPath, certPath, configPath].forEach(file => {
      if (fs.existsSync(file)) {
        try {
          fs.unlinkSync(file);
        } catch (e) {
          // 忽略删除失败
        }
      }
    });

    throw error;
  }
}

/**
 * 生成自签名证书
 * @param options 证书选项
 * @returns 生成的证书信息
 */
export async function createCertificate(options: CertificateOptions): Promise<{ key: string, cert: string }> {
  const normalizedOptions = normalizeCertificateOptions(options, false);
  const {
    id,
    commonName,
    organization,
    organizationalUnit,
    country,
    state,
    locality,
    validityPeriod,
    rootCertId,
    keyAlgorithm = 'rsa2048',
    extensions
  } = normalizedOptions;

  // 创建证书和私钥文件路径
  const keyPath = path.join(CERTS_DIR, `${id}.key`).replace(/\\/g, '/');
  const csrPath = path.join(CERTS_DIR, `${id}.csr`).replace(/\\/g, '/');
  const certPath = path.join(CERTS_DIR, `${id}.crt`).replace(/\\/g, '/');
  const extPath = path.join(CERTS_DIR, `${id}.ext`).replace(/\\/g, '/');
  const configPath = path.join(CERTS_DIR, `${id}.cnf`).replace(/\\/g, '/');

  const sslTool = getSSLToolPath();

  try {
    let rootCertPath = '';
    let rootKeyPath = '';
    let isSM2Root = false;

    if (rootCertId) {
      rootCertPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.crt`).replace(/\\/g, '/');
      rootKeyPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.key`).replace(/\\/g, '/');

      if (!fs.existsSync(rootCertPath) || !fs.existsSync(rootKeyPath)) {
        throw new Error(`找不到根证书或根证书私钥: ${rootCertId}`);
      }

      const { stdout: rootCertInfo } = await execWithArgs(sslTool, ['x509', '-in', rootCertPath, '-text', '-noout']);
      isSM2Root = certificateInfoUsesSM2Key(rootCertInfo);
      assertGmChainCompatibility(keyAlgorithm, isSM2Root);
    }

    // 1. 生成私钥
    switch (keyAlgorithm) {
      case 'rsa4096':
        await execWithArgs(sslTool, ['genrsa', '-out', keyPath, '4096']);
        break;
      case 'ec256':
        await execWithArgs(sslTool, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'ec384':
        await execWithArgs(sslTool, ['ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'ec521':
        await execWithArgs(sslTool, ['ecparam', '-name', 'secp521r1', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'ed25519':
        await execWithArgs(sslTool, ['genpkey', '-algorithm', 'ED25519', '-out', keyPath]);
        break;
      case 'sm2':
        await execWithArgs(sslTool, ['ecparam', '-name', 'SM2', '-genkey', '-noout', '-out', keyPath]);
        break;
      case 'rsa2048':
      default:
        await execWithArgs(sslTool, ['genrsa', '-out', keyPath, '2048']);
        break;
    }

    // 2. 创建证书签名请求(CSR)
    const subjectString = buildSubjectString(normalizedOptions);

    // Create a minimal config file to avoid OpenSSL looking for default config
    const minimalConfig = `[req]\ndistinguished_name = req_distinguished_name\n[req_distinguished_name]\n`;
    fs.writeFileSync(configPath, minimalConfig);

    const reqArgs = [
      'req',
      '-new',
      '-key', keyPath,
      '-out', csrPath,
      '-subj', subjectString,
      '-config', configPath,
      '-nodes'
    ];

    // SM2 密钥生成 CSR 时不需要额外参数，OpenSSL 会自动处理

    await execWithArgs(sslTool, reqArgs);

    // 3. 处理X509v3扩展
    if (extensions) {
        // 创建扩展配置文件
        let extConfig = '';

        extConfig += '[req]\n';
        extConfig += 'distinguished_name = req_distinguished_name\n';
        extConfig += 'req_extensions = v3_req\n';
        extConfig += '[req_distinguished_name]\n';
        extConfig += '[v3_req]\n';

        if (extensions.basicConstraints) {
          const ca = extensions.basicConstraints.ca ? 'TRUE' : 'FALSE';
          let pathLen = '';

          if (extensions.basicConstraints.ca && typeof extensions.basicConstraints.pathLength !== 'undefined') {
            pathLen = `,pathlen:${extensions.basicConstraints.pathLength}`;
          }

          extConfig += `basicConstraints = critical,CA:${ca}${pathLen}\n`;
        } else {
          extConfig += 'basicConstraints = CA:FALSE\n';
        }

        // 如果有主题备用名称
        if (extensions.subjectAltName && extensions.subjectAltName.length > 0) {
          extConfig += `subjectAltName = @alt_names\n`;
          extConfig += '[alt_names]\n';

          extensions.subjectAltName.forEach((san, index) => {
            extConfig += `${san.type}.${index + 1} = ${escapeOpenSSLConfigValue(san.value)}\n`;
          });
        }

        // 如果有密钥用途
        if (extensions.keyUsage && extensions.keyUsage.length > 0) {
          extConfig += `keyUsage = critical,${extensions.keyUsage.join(',')}\n`;
        }

        // 如果有扩展密钥用途
        if (extensions.extendedKeyUsage && extensions.extendedKeyUsage.length > 0) {
          extConfig += `extendedKeyUsage = ${extensions.extendedKeyUsage.join(',')}\n`;
        }

        // 如果需要OCSP Must-Staple
        if (extensions.ocspMustStaple) {
          extConfig += '1.3.6.1.5.5.7.1.24 = DER:30:03:02:01:05\n'; // OCSP Must-Staple OID
        }

        // 写入扩展配置文件
        fs.writeFileSync(extPath, extConfig);
    }

    // 4. 根据是否有根证书决定如何签发证书
    if (rootCertId) {
        // 使用根证书签发
        const x509Args = [
          'x509',
          '-req',
          '-in', csrPath,
          '-CA', rootCertPath,
          '-CAkey', rootKeyPath,
          '-CAcreateserial',
          '-out', certPath,
          '-days', validityPeriod.toString()
        ];

        // 如果有扩展配置
        if (extensions) {
          x509Args.push('-extfile', extPath);
        }

        // CA 签发时，摘要算法必须和 CA 私钥兼容。
        if (isSM2Root) {
          x509Args.push('-sm3');
        }

        await execWithArgs(sslTool, x509Args);
    } else {
        // 自签名证书
        const x509Args = [
          'x509',
          '-req',
          '-days', validityPeriod.toString(),
          '-in', csrPath,
          '-signkey', keyPath,
          '-out', certPath
        ];

        // 如果有扩展配置
        if (extensions) {
          x509Args.push('-extfile', extPath);
        }

        // 对SM2算法添加SM3摘要支持
        if (keyAlgorithm === 'sm2') {
          x509Args.push('-sm3');
        }

        await execWithArgs(sslTool, x509Args);
    }

    // 读取生成的私钥和证书
    const key = fs.readFileSync(keyPath, 'utf8');
    let cert = fs.readFileSync(certPath, 'utf8');

    // 设置私钥文件权限为仅所有者可读写
    try { fs.chmodSync(keyPath, 0o600); } catch (e) { /* Windows 忽略 */ }

    // 如果是由根证书签发的，将根证书内容追加到证书文件中，形成证书链
    if (rootCertId) {
      const rootCertPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.crt`).replace(/\\/g, '/');
      if (fs.existsSync(rootCertPath)) {
        const rootCertContent = fs.readFileSync(rootCertPath, 'utf8');
        // 确保证书之间有双换行分隔，避免PEM格式错误
        cert = cert.replace(/\n*$/, '\n\n') + rootCertContent;
        // 将完整的证书链写回文件
        fs.writeFileSync(certPath, cert);
      }
    }

    // 删除临时文件
    [csrPath, extPath, configPath].forEach(file => {
      if (fs.existsSync(file)) {
        try {
          fs.unlinkSync(file);
        } catch (e) {
          // 忽略删除失败
        }
      }
    });

    return { key, cert };
  } catch (error) {
    // 清理临时文件
    [keyPath, csrPath, certPath, extPath, configPath].forEach(file => {
      if (fs.existsSync(file)) {
        try {
          fs.unlinkSync(file);
        } catch (e) {
          // 忽略删除失败
        }
      }
    });

    throw error;
  }
}

/**
 * 验证并导入根证书
 * @param certData 证书文件数据
 * @param keyData 私钥文件数据
 * @returns 导入的根证书信息
 */
export async function importRootCertificate(certData: Buffer, keyData: Buffer) {
  let keyPath = '';
  let certPath = '';
  try {
    // 生成唯一ID
    const id = randomUUID();

    // 证书文件路径
    keyPath = path.join(ROOT_CERTS_DIR, `${id}.key`);
    certPath = path.join(ROOT_CERTS_DIR, `${id}.crt`);

    // 保存证书文件
    fs.writeFileSync(certPath, certData);
    fs.writeFileSync(keyPath, keyData, { mode: 0o600 });

    const sslTool = getSSLToolPath();

    // 验证是否为有效的根证书
    let isValidCA = false;
    let certInfo = '';
    let isSM2Cert = false;

    // 使用 OpenSSL 验证证书
    try {
      const { stdout: fullInfo } = await execWithArgs(sslTool, ['x509', '-in', certPath, '-text', '-noout']);
      certInfo = fullInfo;

      isValidCA = certInfo.includes('CA:TRUE');
      isSM2Cert = certificateInfoUsesSM2Key(certInfo);
    } catch (error) {
      throw new Error('无法解析证书，可能不是有效的OpenSSL证书');
    }

    if (!isValidCA) {
      // 删除已保存的文件
      fs.unlinkSync(certPath);
      fs.unlinkSync(keyPath);
      throw new Error('上传的证书不是有效的根证书');
    }

    try {
      const { stdout: certPublicKey } = await execWithArgs(sslTool, ['x509', '-in', certPath, '-pubkey', '-noout']);
      const { stdout: keyPublicKey } = await execWithArgs(sslTool, ['pkey', '-in', keyPath, '-pubout']);
      if (certPublicKey.trim() !== keyPublicKey.trim()) {
        throw new Error('证书与私钥不匹配');
      }
    } catch (error: any) {
      throw new Error(error.message || '无法验证证书与私钥是否匹配');
    }

    // 尝试提取证书信息
    let commonName = '';
    let organization = '';
    let notBefore = '';
    let notAfter = '';

    // 从证书信息中提取数据
    const cnMatch = certInfo.match(/CN\s*=\s*([^,\n]*)/);
    if (cnMatch) commonName = cnMatch[1]!.trim();

    const oMatch = certInfo.match(/O\s*=\s*([^,\n]*)/);
    if (oMatch) organization = oMatch[1]!.trim();

    const notBeforeMatch = certInfo.match(/Not Before:\s*([^\n]*)/);
    if (notBeforeMatch) notBefore = notBeforeMatch[1]!.trim();

    const notAfterMatch = certInfo.match(/Not After\s*:\s*([^\n]*)/);
    if (notAfterMatch) notAfter = notAfterMatch[1]!.trim();

    return {
      id,
      keyPath,
      certPath,
      commonName,
      organization,
      notBefore,
      notAfter,
      isRootCA: true,
      isImported: true,
      keyAlgorithm: isSM2Cert ? 'sm2' : 'unknown'
    };
  } catch (error: any) {
    [certPath, keyPath].forEach(file => {
      if (file && fs.existsSync(file)) {
        try {
          fs.unlinkSync(file);
        } catch {
          // ignore cleanup failure
        }
      }
    });
    console.error('导入根证书失败:', error);
    throw new Error(`导入根证书失败: ${error.message}`);
  }
}

/**
 * 获取所有根证书
 * @returns 根证书列表
 */
export async function getAllRootCertificates() {
  try {
    const certificates = [];

    // 读取根证书目录下的所有证书文件
    const files = fs.readdirSync(ROOT_CERTS_DIR).filter(file => file.endsWith('.json'));

    for (const file of files) {
      const filePath = path.join(ROOT_CERTS_DIR, file);
      const fileContent = fs.readFileSync(filePath, 'utf-8');
      certificates.push(sanitizeCertificateMetadata(JSON.parse(fileContent)));
    }

    return certificates;
  } catch (error: any) {
    console.error('获取根证书列表失败:', error);
    throw new Error(`获取根证书列表失败: ${error.message}`);
  }
}

/**
 * 创建默认根证书（如果不存在）
 * @param keyAlgorithm 默认根证书密钥算法
 */
export async function ensureDefaultRootCertificate(keyAlgorithm: string = 'rsa2048'): Promise<string> {
  // 检查是否已有默认根证书
  const rootCertsDir = path.join(process.cwd(), 'data', 'root-certificates');

  // 列出所有证书文件
  if (!fs.existsSync(rootCertsDir)) {
    fs.mkdirSync(rootCertsDir, { recursive: true });
  }

  const files = fs.readdirSync(rootCertsDir);
  const jsonFiles = files.filter(file => file.endsWith('.json'));

  // 查找默认根证书
  for (const file of jsonFiles) {
    const filePath = path.join(rootCertsDir, file);
    const certInfo = JSON.parse(fs.readFileSync(filePath, 'utf-8'));

    if (certInfo.isDefault || certInfo.commonName === 'Default Root CA') {
      // 已找到默认根证书
      return certInfo.id;
    }
  }

  // 没有找到默认根证书，创建一个
  const id = randomUUID();
  const certOptions = {
    id,
    commonName: 'Default Root CA',
    organization: 'Certificate Generator',
    organizationalUnit: 'Security',
    country: 'CN',
    state: 'Default',
    locality: 'Default',
    validityPeriod: 3650, // 10年有效期
    keyAlgorithm,
    extensions: {
      basicConstraints: {
        ca: true,
        pathLength: 1
      },
      keyUsage: ['keyCertSign', 'cRLSign', 'digitalSignature']
    }
  };

  // 创建根证书
  const { key, cert } = await createRootCertificate(certOptions);

  // 创建证书信息
  const now = new Date();
  const expiryDate = new Date();
  expiryDate.setDate(now.getDate() + certOptions.validityPeriod);

  const certInfo = {
    id,
    commonName: certOptions.commonName,
    organization: certOptions.organization,
    organizationalUnit: certOptions.organizationalUnit,
    country: certOptions.country,
    state: certOptions.state,
    locality: certOptions.locality,
    createdAt: now.toISOString(),
    expiryDate: expiryDate.toISOString(),
    validityPeriod: certOptions.validityPeriod,
    keyAlgorithm: certOptions.keyAlgorithm,
    isRootCA: true,
    isDefault: true
  };

  // 保存证书信息
  fs.writeFileSync(
    path.join(rootCertsDir, `${id}.json`),
    JSON.stringify(certInfo, null, 2)
  );

  return id;
}

/**
 * 将证书转换为不同格式
 */
export async function convertCertificate(certId: string, format: string, isRootCert: boolean = false): Promise<{ data: Buffer; password?: string }> {
  const baseDir = isRootCert ? ROOT_CERTS_DIR : CERTS_DIR;
  const certPath = path.join(baseDir, `${certId}.crt`);
  const keyPath = path.join(baseDir, `${certId}.key`);
  const tempOutput = path.join(baseDir, `${certId}.${randomUUID()}.temp.${format}`);

  const sslTool = getSSLToolPath();

  try {
    // 使用OpenSSL进行格式转换
    // 检查是否是SM2证书
    const { stdout: certInfo } = await execWithArgs(sslTool, [
      'x509',
      '-in', certPath,
      '-text',
      '-noout'
    ]);

    const isSM2Cert = certificateInfoUsesSM2Key(certInfo);

    let commandArgs: string[] = [];
    let pfxPassword: string | undefined;

      switch (format.toLowerCase()) {
        case 'pem':
          // PEM是默认格式，直接返回证书文件内容
          return { data: fs.readFileSync(certPath) };

        case 'der':
          // 转换为DER格式
          commandArgs = [
            'x509',
            '-in', certPath,
            '-outform', 'DER',
            '-out', tempOutput
          ];
          break;

        case 'pkcs12':
        case 'pfx':
          // 转换为PKCS#12/PFX格式（包含私钥和证书），使用随机密码保护
          pfxPassword = randomBytes(16).toString('hex');
          commandArgs = [
            'pkcs12',
            '-export',
            '-out', tempOutput,
            '-inkey', keyPath,
            '-in', certPath,
            '-passout', `pass:${pfxPassword}`
          ];
          break;

        case 'pkcs7':
        case 'p7b':
          // 转换为PKCS#7/P7B格式
          commandArgs = [
            'crl2pkcs7',
            '-nocrl',
            '-certfile', certPath,
            '-out', tempOutput
          ];
          break;

        case 'pkcs1':
          // 提取PKCS#1格式私钥
          if (isSM2Cert) {
            // SM2私钥暂不支持PKCS#1格式，返回原始格式
            commandArgs = [
              'ec',
              '-in', keyPath,
              '-out', tempOutput
            ];
          } else {
            commandArgs = [
              'rsa',
              '-in', keyPath,
              '-outform', 'PEM',
              '-out', tempOutput,
              '-traditional'
            ];
          }
          break;

        case 'pkcs8':
          // 转换为PKCS#8格式私钥
          commandArgs = [
            'pkcs8',
            '-topk8',
            '-in', keyPath,
            '-outform', 'PEM',
            '-out', tempOutput,
            '-nocrypt'
          ];
          break;

        default:
          throw new Error(`不支持的格式: ${format}`);
      }

      // 执行转换命令
      if (commandArgs.length > 0) {
        await execWithArgs(sslTool, commandArgs);
      }

      // 读取并返回转换后的文件
      const result = fs.readFileSync(tempOutput);

      // 删除临时文件
      if (fs.existsSync(tempOutput)) {
        fs.unlinkSync(tempOutput);
      }

    return {
      data: result,
      password: (format.toLowerCase() === 'pkcs12' || format.toLowerCase() === 'pfx') ? pfxPassword : undefined
    };
  } catch (error) {
    // 清理临时文件
    if (fs.existsSync(tempOutput)) {
      try {
        fs.unlinkSync(tempOutput);
      } catch (e) {
        // 忽略删除失败
      }
    }

    throw error;
  }
}
