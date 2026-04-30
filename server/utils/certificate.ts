import * as fs from 'fs';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { randomUUID, randomBytes } from 'crypto';
import { resolve } from 'path';

const execFileAsync = promisify(execFile);

// 数据目录
const dataDir = path.join(process.cwd(), 'data');
// 存储证书的目录
const CERTS_DIR = path.join(dataDir, 'certificates');
// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(dataDir, 'root-certificates');
// 配置文件路径
const CONFIG_PATH = path.join(process.cwd(), 'data', 'config.json');

// 默认配置
const DEFAULT_CONFIG = {
  opensslPath: 'openssl',  // 默认使用系统PATH中的openssl
  gmsslPath: 'gmssl',     // 默认GmSSL路径
  preferGmssl: false       // 是否优先使用国密
};

// 确保目录存在
if (!fs.existsSync(CERTS_DIR)) {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
}

if (!fs.existsSync(ROOT_CERTS_DIR)) {
  fs.mkdirSync(ROOT_CERTS_DIR, { recursive: true });
}

// 确保配置文件存在
if (!fs.existsSync(CONFIG_PATH)) {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(DEFAULT_CONFIG, null, 2));
}

// 读取配置
let CONFIG = DEFAULT_CONFIG;
try {
  CONFIG = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
} catch (error) {
  console.error('读取配置文件失败，使用默认配置:', error);
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(DEFAULT_CONFIG, null, 2));
}

/**
 * 更新配置
 * @param newConfig 新配置
 */
export function updateConfig(newConfig: Partial<typeof DEFAULT_CONFIG>) {
  CONFIG = { ...CONFIG, ...newConfig };
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(CONFIG, null, 2));
  return CONFIG;
}

/**
 * 获取当前配置
 */
export function getConfig() {
  // 优先使用环境变量中的配置
  const envConfig = {
    opensslPath: process.env.OPENSSL_PATH || CONFIG.opensslPath
  };

  return { ...CONFIG, ...envConfig };
}

/**
 * 获取SSL工具类型
 * @param keyAlgorithm 密钥算法
 * @returns SSL工具类型
 */
export function getSSLToolType(keyAlgorithm?: string): 'openssl' | 'gmssl' {
  return isUseGMSSL(keyAlgorithm) ? 'gmssl' : 'openssl';
}

/**
 * 获取 OpenSSL 工具路径
 * @returns OpenSSL 工具路径
 */
export function getSSLToolPath(): string {
  const config = getConfig();

  // 如果配置了 OpenSSL 路径，直接使用
  if (config.opensslPath && config.opensslPath !== 'openssl') {
    return config.opensslPath;
  }

  // 否则使用系统 PATH 中的 openssl
  return 'openssl';
}

// 判断是否使用国密工具
// 注意：OpenSSL 3.0+ 已支持 SM2，所以不再使用 GmSSL
export function isUseGMSSL(keyAlgorithm?: string): boolean {
  // 不再使用 GmSSL，始终返回 false
  return false;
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
  keyAlgorithm?: string;   // 密钥算法: rsa2048, rsa4096, ec256, ec384, ed25519, sm2
  useGmSSL?: boolean;      // 是否使用GmSSL工具
  extensions?: {
    subjectAltName?: Array<{ type: string, value: string }>;
    keyUsage?: string[];
    extendedKeyUsage?: string[];
    basicConstraints?: {
      ca: boolean;
      pathLength?: number;
    };
    ocspMustStaple?: boolean;
  };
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
        // 如果是OpenSSL但找不到，尝试使用npm安装的OpenSSL
        if (command.toLowerCase().includes('openssl')) {
          const npmOpenSSLPath = path.join(process.cwd(), 'node_modules', '.bin', 'openssl');
          if (fs.existsSync(npmOpenSSLPath)) {
            console.log(`找不到配置的OpenSSL路径，使用npm安装的OpenSSL: ${npmOpenSSLPath}`);
            command = npmOpenSSLPath;
          } else {
            throw new Error(`找不到工具路径: ${command}。请确保工具已安装并在配置中正确设置路径。`);
          }
        } else {
          const toolName = command.includes('gmssl') ? 'GmSSL' : command;
          throw new Error(`找不到工具: ${toolName}。请确保该工具已安装，并且在"设置"页面中正确配置了路径，或者将其添加到了系统环境变量PATH中。`);
        }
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

      const result = await execFileAsync(command, args, { cwd, env });
      return result;
    } catch (execError: any) {
      // 如果是因为找不到命令导致的错误
      if (execError.code === 'ENOENT') {
        if (command === 'openssl') {
          // 尝试使用npm安装的OpenSSL
          const npmOpenSSLPath = path.join(process.cwd(), 'node_modules', '.bin', 'openssl');
          if (fs.existsSync(npmOpenSSLPath)) {
            console.log(`使用npm安装的OpenSSL重试命令: ${npmOpenSSLPath}`);
            const result = await execFileAsync(npmOpenSSLPath, args, { cwd });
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

/**
 * 检查GmSSL工具是否可用
 * @returns 检查结果和版本信息
 */
export async function checkGmSSLAvailability(): Promise<{ available: boolean; version?: string; error?: string }> {
  try {
    const config = getConfig();
    const gmSSLPath = (config as any).gmsslPath;

    // 如果没有配置GmSSL路径
    if (!gmSSLPath) {
      return {
        available: false,
        error: '未配置GmSSL工具路径，请在设置中指定GmSSL路径'
      };
    }

    // 检查GmSSL文件是否存在
    if (!fs.existsSync(gmSSLPath)) {
      return {
        available: false,
        error: `GmSSL工具路径不存在: ${gmSSLPath}，请在设置中重新配置`
      };
    }

    // 尝试执行版本命令
    try {
      const { stdout } = await execWithArgs(gmSSLPath, ['version']);

      // 检查是否真的是GmSSL而不是OpenSSL
      if (!stdout.toLowerCase().includes('gmssl')) {
        return {
          available: false,
          version: stdout.trim(),
          error: '指定的路径可能不是GmSSL工具，而是其他SSL工具'
        };
      }

      return {
        available: true,
        version: stdout.trim()
      };
    } catch (error: any) {
      return {
        available: false,
        error: `执行GmSSL命令失败: ${error.message}`
      };
    }
  } catch (error: any) {
    return {
      available: false,
      error: `检查GmSSL可用性失败: ${error.message}`
    };
  }
}

/**
 * 确保国密算法所需的GmSSL工具可用
 * @throws 如果GmSSL不可用，则抛出错误
 */
export async function ensureGmSSLAvailable(): Promise<void> {
  const { available, version, error } = await checkGmSSLAvailability();

  if (!available) {
    throw new Error(`使用国密算法需要GmSSL工具，但当前GmSSL不可用: ${error}`);
  }

  console.log(`使用GmSSL版本: ${version}`);
}

/**
 * 生成根证书
 * @param options 根证书选项
 * @returns 生成的根证书信息
 */
export async function createRootCertificate(options: CertificateOptions): Promise<{ key: string, cert: string, gmsslPassword?: string }> {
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
    useGmSSL = false,
    extensions
  } = options;

  // OpenSSL 3.0+ 已支持 SM2，不需要检查 GmSSL

  // 创建证书和私钥文件路径
  const keyPath = path.join(ROOT_CERTS_DIR, `${id}.key`).replace(/\\/g, '/');
  const certPath = path.join(ROOT_CERTS_DIR, `${id}.crt`).replace(/\\/g, '/');
  const configPath = path.join(ROOT_CERTS_DIR, `${id}.cnf`).replace(/\\/g, '/');
  const pubKeyPath = path.join(ROOT_CERTS_DIR, `${id}.pub`).replace(/\\/g, '/');

  const toolType = getSSLToolType(keyAlgorithm);
  const sslTool = getSSLToolPath();
  try {
    // 根据SSL工具类型执行不同命令
    if (toolType === 'gmssl') {
      // ====== 使用GmSSL工具 ======

      // 生成随机密码用于加密私钥
      const gmsslPassword = randomBytes(16).toString('hex');

      // 1. 生成私钥
      if (keyAlgorithm === 'sm2') {
        // 使用sm2keygen生成SM2密钥
        await execWithArgs(sslTool, [
          'sm2keygen',
          '-pass', gmsslPassword,
          '-out', keyPath,
          '-pubout', pubKeyPath
        ]);
      } else {
        // GmSSL不支持其他算法的密钥生成，返回错误
        throw new Error('GmSSL只支持SM2密钥算法，请选择SM2算法或使用OpenSSL');
      }

      // 2. 生成根证书 - 使用certgen命令
      const certGenArgs = [
        'certgen',
        '-C', country,
        '-ST', state,
        '-L', locality,
        '-O', organization,
        '-OU', organizationalUnit,
        '-CN', commonName,
        '-serial_len', '12',
        '-days', validityPeriod.toString(),
        '-key', keyPath,
        '-pass', gmsslPassword,
        '-out', certPath,
        '-key_usage', 'keyCertSign',
        '-key_usage', 'cRLSign',
        '-ca'
      ];

      await execWithArgs(sslTool, certGenArgs);
    } else {
      // ====== 使用OpenSSL工具 ======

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
        case 'ed25519':
          await execWithArgs(sslTool, ['genpkey', '-algorithm', 'ED25519', '-out', keyPath]);
          break;
        case 'sm2':
          // OpenSSL 3.0+ 支持 SM2 曲线
          await execWithArgs(sslTool, ['ecparam', '-name', 'SM2', '-genkey', '-noout', '-out', keyPath]);
          break;
        case 'rsa2048':
        default:
          await execWithArgs(sslTool, ['genrsa', '-out', keyPath, '2048']);
          break;
      }

      // 2. 生成自签名证书 - 使用OpenSSL命令
      // 创建根证书配置文件
      let config = '';
      config += '[req]\n';
      config += 'distinguished_name = req_distinguished_name\n';
      config += 'req_extensions = v3_req\n';
      config += 'x509_extensions = v3_ca\n';
      config += 'prompt = no\n';
      config += '[req_distinguished_name]\n';
      config += `CN = ${commonName}\n`;
      if (organization) config += `O = ${organization}\n`;
      if (organizationalUnit) config += `OU = ${organizationalUnit}\n`;
      if (country && country.length === 2) {
        config += `C = ${country}\n`;
      }
      if (state) config += `ST = ${state}\n`;
      if (locality) config += `L = ${locality}\n`;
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
            config += `${san.type}.${index + 1} = ${san.value}\n`;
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
        reqArgs.push('-sm3', '-sigopt', 'sm2_id:1234567812345678', '-sm2-id', '1234567812345678');
      }

      await execWithArgs(sslTool, reqArgs);
    }

    // 读取生成的私钥和证书
    const key = fs.readFileSync(keyPath, 'utf8');
    const cert = fs.readFileSync(certPath, 'utf8');

    // 设置私钥文件权限为仅所有者可读写
    try { fs.chmodSync(keyPath, 0o600); } catch (e) { /* Windows 忽略 */ }

    // 删除临时配置文件
    if (fs.existsSync(configPath)) {
      fs.unlinkSync(configPath);
    }
    if (fs.existsSync(pubKeyPath) && toolType === 'gmssl') {
      // 保留公钥文件，可能后续需要使用
    }

    return { key, cert };
  } catch (error) {
    // 清理临时文件
    [keyPath, certPath, configPath, pubKeyPath].forEach(file => {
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
    useGmSSL = false,
    extensions
  } = options;

  // OpenSSL 3.0+ 已支持 SM2，不需要检查 GmSSL

  // 创建证书和私钥文件路径
  const keyPath = path.join(CERTS_DIR, `${id}.key`).replace(/\\/g, '/');
  const csrPath = path.join(CERTS_DIR, `${id}.csr`).replace(/\\/g, '/');
  const certPath = path.join(CERTS_DIR, `${id}.crt`).replace(/\\/g, '/');
  const extPath = path.join(CERTS_DIR, `${id}.ext`).replace(/\\/g, '/');
  const configPath = path.join(CERTS_DIR, `${id}.cnf`).replace(/\\/g, '/');
  const pubKeyPath = path.join(CERTS_DIR, `${id}.pub`).replace(/\\/g, '/');

  const toolType = getSSLToolType(keyAlgorithm);
  const sslTool = getSSLToolPath();

  try {
    if (toolType === 'gmssl') {
      // ====== 使用GmSSL工具 ======

      // 生成随机密码用于加密私钥
      const gmsslPassword = randomBytes(16).toString('hex');

      // 1. 生成私钥
      if (keyAlgorithm !== 'sm2') {
        throw new Error('GmSSL只支持SM2密钥算法，请选择SM2算法或使用OpenSSL');
      }

      await execWithArgs(sslTool, [
        'sm2keygen',
        '-pass', gmsslPassword,
        '-out', keyPath,
        '-pubout', pubKeyPath
      ]);

      if (rootCertId) {
        // 2a. 使用根证书签发子证书
        const rootCertPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.crt`).replace(/\\/g, '/');
        const rootKeyPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.key`).replace(/\\/g, '/');

        if (!fs.existsSync(rootCertPath) || !fs.existsSync(rootKeyPath)) {
          throw new Error(`找不到根证书或根证书私钥: ${rootCertId}`);
        }

        // 创建证书签名请求
        await execWithArgs(sslTool, [
          'reqgen',
          '-C', country,
          '-ST', state,
          '-L', locality,
          '-O', organization,
          '-OU', organizationalUnit,
          '-CN', commonName,
          '-key', keyPath,
          '-pass', gmsslPassword,
          '-out', csrPath
        ]);

        // 准备reqsign命令参数
        const reqSignArgs = [
          'reqsign',
          '-in', csrPath,
          '-serial_len', '12',
          '-days', validityPeriod.toString(),
          '-cacert', rootCertPath,
          '-key', rootKeyPath,
          '-pass', gmsslPassword,
          '-out', certPath
        ];

        // 添加密钥用途选项
        if (extensions && extensions.keyUsage && extensions.keyUsage.length > 0) {
          extensions.keyUsage.forEach(usage => {
            reqSignArgs.push('-key_usage', usage);
          });
        }

        // 执行签名请求
        await execWithArgs(sslTool, reqSignArgs);
      } else {
        // 2b. 生成自签名证书
        await execWithArgs(sslTool, [
          'certgen',
          '-C', country,
          '-ST', state,
          '-L', locality,
          '-O', organization,
          '-OU', organizationalUnit,
          '-CN', commonName,
          '-serial_len', '12',
          '-days', validityPeriod.toString(),
          '-key', keyPath,
          '-pass', gmsslPassword,
          '-out', certPath
        ]);
      }
    } else {
      // ====== 使用OpenSSL工具 ======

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
        case 'ed25519':
          await execWithArgs(sslTool, ['genpkey', '-algorithm', 'ED25519', '-out', keyPath]);
          break;
        case 'sm2':
          // OpenSSL 3.0+ 支持 SM2 曲线
          await execWithArgs(sslTool, ['ecparam', '-name', 'SM2', '-genkey', '-noout', '-out', keyPath]);
          break;
        case 'rsa2048':
        default:
          await execWithArgs(sslTool, ['genrsa', '-out', keyPath, '2048']);
          break;
      }

      // 2. 创建证书签名请求(CSR)
      const subjectString = `/CN=${commonName}/O=${organization}/OU=${organizationalUnit}/C=${country}/ST=${state}/L=${locality}`;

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

        // 基本扩展
        extConfig += '[req]\n';
        extConfig += 'distinguished_name = req_distinguished_name\n';
        extConfig += 'req_extensions = v3_req\n';
        extConfig += '[req_distinguished_name]\n';
        extConfig += '[v3_req]\n';
        extConfig += 'basicConstraints = CA:FALSE\n';

        // 如果有基本约束
        if (extensions.basicConstraints) {
          const ca = extensions.basicConstraints.ca ? 'TRUE' : 'FALSE';
          let pathLen = '';

          if (extensions.basicConstraints.ca && typeof extensions.basicConstraints.pathLength !== 'undefined') {
            pathLen = `,pathlen:${extensions.basicConstraints.pathLength}`;
          }

          extConfig += `basicConstraints = critical,CA:${ca}${pathLen}\n`;
        }

        // 如果有主题备用名称
        if (extensions.subjectAltName && extensions.subjectAltName.length > 0) {
          const sanValues = extensions.subjectAltName.map(san => `${san.type}:${san.value}`).join(',');
          extConfig += `subjectAltName = @alt_names\n`;
          extConfig += '[alt_names]\n';

          extensions.subjectAltName.forEach((san, index) => {
            extConfig += `${san.type}.${index + 1} = ${san.value}\n`;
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
        const rootCertPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.crt`).replace(/\\/g, '/');
        const rootKeyPath = path.join(ROOT_CERTS_DIR, `${rootCertId}.key`).replace(/\\/g, '/');

        // 检查根证书是否存在
        if (!fs.existsSync(rootCertPath) || !fs.existsSync(rootKeyPath)) {
          throw new Error(`找不到根证书或根证书私钥: ${rootCertId}`);
        }

        // 获取根证书信息
        const { stdout: rootCertInfo } = await execWithArgs(sslTool, ['x509', '-in', rootCertPath, '-text', '-noout']);
        const isSM2Root = rootCertInfo.includes('SM2');

        // 使用根证书签发证书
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

        // 对SM2算法添加SM3摘要支持
        if (keyAlgorithm === 'sm2' || isSM2Root) {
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
    [keyPath, csrPath, certPath, extPath, pubKeyPath, configPath].forEach(file => {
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
  try {
    // 生成唯一ID
    const id = randomUUID();

    // 证书文件路径
    const keyPath = path.join(ROOT_CERTS_DIR, `${id}.key`);
    const certPath = path.join(ROOT_CERTS_DIR, `${id}.crt`);

    // 保存证书文件
    fs.writeFileSync(certPath, certData);
    fs.writeFileSync(keyPath, keyData, { mode: 0o600 });

    // 获取SSL工具路径和类型
    const toolType = getSSLToolType();
    const sslTool = getSSLToolPath();

    // 验证是否为有效的根证书
    let isValidCA = false;
    let certInfo = '';
    let isSM2Cert = false;

    if (toolType === 'gmssl') {
      // 使用GmSSL的certparse命令验证证书
      try {
        const { stdout } = await execWithArgs(sslTool, [
          'certparse',
          '-in', certPath
        ]);

        certInfo = stdout;
        isValidCA = certInfo.includes('CA:TRUE') || certInfo.includes('Certificate Authority');
        isSM2Cert = certInfo.includes('SM2') || certInfo.includes('SM2-with-SM3');
      } catch (error) {
        throw new Error('无法解析证书，可能不是有效的GmSSL证书');
      }
    } else {
      // 使用OpenSSL验证证书
      try {
        // 获取完整证书信息
        const { stdout: fullInfo } = await execWithArgs(sslTool, ['x509', '-in', certPath, '-text', '-noout']);
        certInfo = fullInfo;

        // 检查是否为CA证书
        isValidCA = certInfo.includes('CA:TRUE');
        isSM2Cert = certInfo.includes('SM2') || certInfo.includes('sm2');
      } catch (error) {
        throw new Error('无法解析证书，可能不是有效的OpenSSL证书');
      }
    }

    if (!isValidCA) {
      // 删除已保存的文件
      fs.unlinkSync(certPath);
      fs.unlinkSync(keyPath);
      throw new Error('上传的证书不是有效的根证书');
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
      certificates.push(JSON.parse(fileContent));
    }

    return certificates;
  } catch (error: any) {
    console.error('获取根证书列表失败:', error);
    throw new Error(`获取根证书列表失败: ${error.message}`);
  }
}

/**
 * 创建默认根证书（如果不存在）
 * @param useGmSSL 是否使用国密算法生成根证书
 */
export async function ensureDefaultRootCertificate(useGmSSL = false): Promise<string> {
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
    keyAlgorithm: useGmSSL ? 'sm2' : 'rsa2048', // 根据参数决定使用国密还是RSA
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
 * 注意：GmSSL 3.1.1可能不支持某些格式转换
 */
export async function convertCertificate(certId: string, format: string, isRootCert: boolean = false): Promise<{ data: Buffer; password?: string }> {
  const baseDir = isRootCert ? ROOT_CERTS_DIR : CERTS_DIR;
  const certPath = path.join(baseDir, `${certId}.crt`);
  const keyPath = path.join(baseDir, `${certId}.key`);
  const tempOutput = path.join(baseDir, `${certId}.temp.${format}`);

  // 获取SSL工具类型和路径
  const toolType = getSSLToolType();
  const sslTool = getSSLToolPath();

  try {
    if (toolType === 'gmssl') {
      // GmSSL 3.1.1可能不支持某些格式转换
      if (format.toLowerCase() !== 'pem') {
        throw new Error(`GmSSL 3.1.1可能不支持转换为${format}格式，请使用PEM格式`);
      }

      // PEM是默认格式，直接返回证书文件内容
      return { data: fs.readFileSync(certPath) };
    } else {
      // 使用OpenSSL进行格式转换
      // 检查是否是SM2证书
      const { stdout: certInfo } = await execWithArgs(sslTool, [
        'x509',
        '-in', certPath,
        '-text',
        '-noout'
      ]);

  const isSM2Cert = certInfo.includes('SM2');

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
    }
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