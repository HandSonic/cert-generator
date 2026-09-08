import { spawn } from 'child_process';
import { randomUUID } from 'crypto';
import { promises as dns } from 'dns';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { isIP } from 'node:net';
import { getSSLToolPath } from './certificate';

const FETCH_TIMEOUT_MS = 10000;
const OPTIONAL_FETCH_TIMEOUT_MS = 5000;
const PARSE_TIMEOUT_MS = 5000;
const MAX_OUTPUT_BYTES = 1024 * 1024;
const GM_TLS_CIPHER = 'ECC-SM2-WITH-SM4-SM3';
const HOST_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/;
const DOMAIN_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/;

export interface RemoteCertificateInfo {
  subjectOutput: string;
  issuerOutput: string;
  datesOutput: string;
  certText: string;
}

export type RemoteCertificateKind = 'standard' | 'gm';

export interface RemoteCertificateCollection {
  kind: RemoteCertificateKind;
  label: string;
  protocol: string;
  host: string;
  port: number;
  pems: string[];
}

interface VerifiedRemoteTarget {
  connectHost: string;
  servername?: string;
}

interface FetchRemoteCertificateOptions {
  host: string;
  port: number;
  servername?: string;
  starttls?: string;
  input?: string;
}

interface FetchProfile {
  kind: RemoteCertificateKind;
  label: string;
  protocol: string;
  args: string[];
}

function isIPv4(value: string) {
  return isIP(value) === 4;
}

function isIPv4InRange(parts: number[], first: number, second?: number, third?: number) {
  return parts[0] === first
    && (typeof second === 'undefined' || parts[1] === second)
    && (typeof third === 'undefined' || parts[2] === third);
}

function isBlockedIPv4(value: string) {
  if (!isIPv4(value)) {
    return false;
  }

  const parts = value.split('.').map(Number);
  const [a, b] = parts;
  return isIPv4InRange(parts, 0)
    || isIPv4InRange(parts, 10)
    || isIPv4InRange(parts, 127)
    || isIPv4InRange(parts, 169, 254)
    || (a === 172 && b >= 16 && b <= 31)
    || isIPv4InRange(parts, 192, 0, 0)
    || isIPv4InRange(parts, 192, 0, 2)
    || isIPv4InRange(parts, 192, 88, 99)
    || isIPv4InRange(parts, 192, 168)
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 198 && (b === 18 || b === 19))
    || isIPv4InRange(parts, 198, 51, 100)
    || isIPv4InRange(parts, 203, 0, 113)
    || a >= 224;
}

function normalizeIPv6(value: string) {
  return value.toLowerCase().replace(/^\[|\]$/g, '');
}

function isBlockedIPv6(value: string) {
  const address = normalizeIPv6(value);
  if (isIP(address) !== 6) return false;
  // URL canonicalization also converts embedded IPv4 to hexadecimal hextets.
  // Compare numeric addresses, so expanded and IPv4-mapped spellings cannot
  // bypass the private-address checks.
  const ip = normalizeIPv6(new URL(`http://[${address}]/`).hostname);
  const [left, right] = ip.split('::');
  const head = left ? left.split(':') : [];
  const tail = right ? right.split(':') : [];
  const words = (right !== undefined
    ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail]
    : head).map(word => parseInt(word, 16));

  if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) {
    const ipv4 = [words[6]! >> 8, words[6]! & 255, words[7]! >> 8, words[7]! & 255].join('.');
    return isBlockedIPv4(ipv4);
  }

  // Only globally routable unicast addresses are valid remote targets.
  return (words[0]! & 0xe000) !== 0x2000
    || (words[0] === 0x2001 && (words[1]! < 0x200 || words[1] === 0x0db8))
    || words[0] === 0x2002
    || (words[0] === 0x3fff && (words[1]! & 0xf000) === 0);
}

function assertAllowedAddress(address: string) {
  if (!isIP(address) || address.includes('%')) {
    throw new Error('目标 IP 地址格式无效');
  }
  if (isBlockedIPv4(address) || isBlockedIPv6(address)) {
    throw new Error('目标地址属于本机、私网或保留地址，已拒绝访问');
  }
}

export function validateRemoteHost(host: unknown, requireDomain = false) {
  const value = typeof host === 'string' ? normalizeIPv6(host.trim()) : '';
  if (!value) {
    throw new Error('主机地址不能为空');
  }

  if (value.length > 253 || value === 'localhost') {
    throw new Error('主机地址格式无效');
  }

  const valid = requireDomain ? DOMAIN_REGEX.test(value) : HOST_REGEX.test(value) || isIP(value) !== 0;
  if (!valid) {
    throw new Error('主机地址格式无效');
  }

  if (isIP(value)) {
    assertAllowedAddress(value);
  }

  return value;
}

export function validateRemotePort(port: unknown, defaultPort = 443) {
  const value = port === undefined || port === null || port === '' ? defaultPort : Number(port);
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new Error('端口必须是 1 到 65535 之间的整数');
  }
  return value;
}

export async function resolvePublicRemoteTarget(host: string): Promise<VerifiedRemoteTarget> {
  host = validateRemoteHost(host);
  if (isIP(host)) {
    assertAllowedAddress(host);
    return { connectHost: host };
  }

  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (!records.length) {
    throw new Error('无法解析目标主机');
  }

  records.forEach(record => assertAllowedAddress(record.address));
  return {
    connectHost: records[0]!.address,
    servername: host
  };
}

export async function assertPublicRemoteTarget(host: string) {
  await resolvePublicRemoteTarget(host);
}

async function runOpenSSL(args: string[], input = '', timeout = PARSE_TIMEOUT_MS) {
  return await new Promise<string>((resolve, reject) => {
    const command = getSSLToolPath();
    const env = { ...process.env };
    if (command.includes('/') || command.includes('\\')) {
      const commandDir = path.dirname(command);
      const pathSep = process.platform === 'win32' ? ';' : ':';
      env.PATH = `${commandDir}${pathSep}${env.PATH || ''}`;
    }

    const child = spawn(command, args, {
      env,
      stdio: ['pipe', 'pipe', 'pipe']
    });
    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      fail(new Error('OpenSSL 执行超时'));
    }, timeout);

    let stdout = '';
    let stderr = '';
    let settled = false;

    function fail(error: Error) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    }

    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8');
      if (Buffer.byteLength(stdout, 'utf8') > MAX_OUTPUT_BYTES) {
        child.kill('SIGTERM');
        fail(new Error('OpenSSL 输出过大'));
      }
    });

    child.stderr.on('data', chunk => {
      stderr += chunk.toString('utf8');
      if (Buffer.byteLength(stderr, 'utf8') > MAX_OUTPUT_BYTES) {
        child.kill('SIGTERM');
        fail(new Error('OpenSSL 错误输出过大'));
      }
    });

    child.on('error', (error: any) => {
      if (error?.code === 'ENOENT') {
        fail(new Error(`找不到 OpenSSL 工具路径: ${command}。请通过 OPENSSL_PATH 环境变量或设置页面配置正确路径。`));
        return;
      }
      fail(error);
    });
    child.on('close', code => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code === 0) {
        resolve(stdout);
      } else {
        reject(new Error(stderr.trim() || `OpenSSL 执行失败，退出码 ${code}`));
      }
    });

    child.stdin.end(input);
  });
}

export function formatRemoteAddress(host: string, port: number) {
  return `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
}

function buildSClientArgs(options: FetchRemoteCertificateOptions, target: VerifiedRemoteTarget, profile: FetchProfile) {
  const servername = options.servername || target.servername;
  const args = ['s_client', '-connect', formatRemoteAddress(target.connectHost, options.port), '-showcerts', ...profile.args];
  if (servername) {
    args.push('-servername', servername);
  }
  if (options.starttls) {
    args.push('-starttls', options.starttls);
  }
  return args;
}

async function fetchRemoteCertificateChainWithProfile(
  options: FetchRemoteCertificateOptions,
  profile: FetchProfile,
  timeout = FETCH_TIMEOUT_MS
) {
  const target = await resolvePublicRemoteTarget(options.host);
  const output = await runOpenSSL(buildSClientArgs(options, target, profile), options.input || '', timeout);
  const certMatches = [...output.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)]
    .map(match => match[0]);
  if (!certMatches.length) {
    throw new Error('无法从输出中提取证书');
  }

  return certMatches;
}

function normalizePemChain(pems: string[]) {
  return pems.map(pem => pem.replace(/\s+/g, '')).join('|');
}

function getGmProbePorts(options: FetchRemoteCertificateOptions) {
  const ports = new Set<number>([options.port]);
  if (!options.starttls && options.port === 443) {
    ports.add(4433);
  }
  return [...ports];
}

function getGmFetchProfiles(): FetchProfile[] {
  return [
    {
      kind: 'gm',
      label: '国密证书',
      protocol: 'TLCP/NTLS',
      args: ['-cipher', GM_TLS_CIPHER, '-enable_ntls', '-ntls']
    },
    {
      kind: 'gm',
      label: '国密证书',
      protocol: 'TLCP/NTLS',
      args: ['-enable_ntls', '-ntls']
    },
    {
      kind: 'gm',
      label: '国密证书',
      protocol: 'TLCP',
      args: ['-tlcp', '-cipher', GM_TLS_CIPHER]
    },
    {
      kind: 'gm',
      label: '国密证书',
      protocol: 'TLCP',
      args: ['-tlcp']
    }
  ];
}

export async function fetchRemoteCertificatePem(options: FetchRemoteCertificateOptions) {
  const chain = await fetchRemoteCertificateChainPems(options);
  return chain[0]!;
}

export async function fetchRemoteCertificateChainPems(options: FetchRemoteCertificateOptions) {
  return await fetchRemoteCertificateChainWithProfile(options, {
    kind: 'standard',
    label: '标准证书',
    protocol: 'TLS',
    args: []
  });
}

export async function fetchRemoteCertificateCollections(options: FetchRemoteCertificateOptions & {
  includeGm?: boolean;
}) {
  const collections: RemoteCertificateCollection[] = [];
  const seenChains = new Set<string>();
  let firstError: Error | null = null;

  try {
    const pems = await fetchRemoteCertificateChainPems(options);
    collections.push({
      kind: 'standard',
      label: '标准证书',
      protocol: options.starttls ? `STARTTLS ${options.starttls}` : 'TLS',
      host: options.host,
      port: options.port,
      pems
    });
    seenChains.add(normalizePemChain(pems));
  } catch (error: any) {
    firstError = error instanceof Error ? error : new Error(error?.message || '标准证书获取失败');
  }

  if (options.includeGm !== false && !options.starttls) {
    for (const port of getGmProbePorts(options)) {
      for (const profile of getGmFetchProfiles()) {
        try {
          const pems = await fetchRemoteCertificateChainWithProfile(
            { ...options, port },
            profile,
            OPTIONAL_FETCH_TIMEOUT_MS
          );
          const chainKey = normalizePemChain(pems);
          if (seenChains.has(chainKey)) {
            continue;
          }

          collections.push({
            kind: 'gm',
            label: profile.label,
            protocol: profile.protocol,
            host: options.host,
            port,
            pems
          });
          seenChains.add(chainKey);
          break;
        } catch {
          // Optional GM/TLCP probes are best-effort. Standard OpenSSL often lacks these flags.
        }
      }
    }
  }

  if (!collections.length) {
    throw firstError || new Error('无法获取远程证书');
  }

  return collections;
}

export async function parseRemoteCertificatePem(pem: string): Promise<RemoteCertificateInfo> {
  const tmpCertPath = path.join(os.tmpdir(), `cert-generator-${randomUUID()}.pem`);
  try {
    fs.writeFileSync(tmpCertPath, pem, { encoding: 'utf8', mode: 0o600 });
    const stats = fs.statSync(tmpCertPath);
    if (stats.size < 10 || stats.size > MAX_OUTPUT_BYTES) {
      throw new Error('获取的证书无效');
    }

    const [subjectOutput, issuerOutput, datesOutput, certText] = await Promise.all([
      runOpenSSL(['x509', '-in', tmpCertPath, '-noout', '-subject', '-nameopt', 'RFC2253']),
      runOpenSSL(['x509', '-in', tmpCertPath, '-noout', '-issuer', '-nameopt', 'RFC2253']),
      runOpenSSL(['x509', '-in', tmpCertPath, '-noout', '-dates']),
      runOpenSSL(['x509', '-in', tmpCertPath, '-noout', '-text'])
    ]);

    return { subjectOutput, issuerOutput, datesOutput, certText };
  } finally {
    try {
      if (fs.existsSync(tmpCertPath)) {
        fs.unlinkSync(tmpCertPath);
      }
    } catch {
      // ignore cleanup failure
    }
  }
}

export async function fetchAndParseRemoteCertificate(options: {
  host: string;
  port: number;
  servername?: string;
  starttls?: string;
  input?: string;
}) {
  const pem = await fetchRemoteCertificatePem(options);
  return parseRemoteCertificatePem(pem);
}
