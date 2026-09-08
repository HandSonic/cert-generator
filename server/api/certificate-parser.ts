import fs from 'fs';
import path from 'path';
import { promisify } from 'util';
import { execFile } from 'child_process';
import { randomUUID } from 'crypto';
import { defineEventHandler, readMultipartFormData } from 'h3';
import { getSSLToolPath } from '../utils/certificate';

const execFileAsync = promisify(execFile);
const OPENSSL_PARSE_OPTIONS = { timeout: 5000, maxBuffer: 1024 * 1024 * 4 };
const MAX_UPLOAD_BYTES = 1024 * 1024 * 2;
const PEM_CERTIFICATE_REGEX = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

// 创建临时目录用于存储上传的文件
const TEMP_DIR = path.join(process.cwd(), 'tmp');
if (!fs.existsSync(TEMP_DIR)) {
  fs.mkdirSync(TEMP_DIR, { recursive: true });
}

// 在文件顶部添加接口定义
interface CertificateBasicConstraints {
  ca: boolean;
  pathLength: number | null;
}

interface CertificateExtensions {
  subjectAltName: { type: string; value: string }[];
  keyUsage: string[];
  extendedKeyUsage: string[];
  basicConstraints: CertificateBasicConstraints;
  ocspMustStaple: boolean;
  extensions: Array<{ name: string; value: string; critical: boolean }>;
}

/**
 * 解析X.509证书信息
 * @param filePath 证书文件路径
 * @returns 解析后的证书信息
 */
async function parseX509Certificate(filePath: string) {
  const certificates = extractCertificatePems(filePath);
  if (certificates.length > 1) {
    return await parseX509CertificateChain(certificates);
  }

  const parsedCert = await parseSingleX509Certificate(filePath);
  return {
    ...parsedCert,
    parsed: {
      ...parsedCert.parsed,
      chain: [createCertificateChainEntry(parsedCert.parsed, 0, 'leaf', certificates[0] || '')]
    }
  };
}

async function parseSingleX509Certificate(filePath: string) {
  const sslTool = getSSLToolPath();
  
  // 获取证书文本信息
  const { stdout: textOutput } = await execFileAsync(sslTool, ['x509', '-in', filePath, '-text', '-noout'], OPENSSL_PARSE_OPTIONS);

  // 获取主题信息
  const { stdout: subjectOutput } = await execFileAsync(sslTool, ['x509', '-in', filePath, '-subject', '-nameopt', 'RFC2253', '-noout'], OPENSSL_PARSE_OPTIONS);
  const subject = parseNameOutput(subjectOutput.replace('subject=', '').trim());
  
  // 获取颁发者信息
  const { stdout: issuerOutput } = await execFileAsync(sslTool, ['x509', '-in', filePath, '-issuer', '-nameopt', 'RFC2253', '-noout'], OPENSSL_PARSE_OPTIONS);
  const issuer = parseNameOutput(issuerOutput.replace('issuer=', '').trim());
  
  // 获取序列号
  const { stdout: serialOutput } = await execFileAsync(sslTool, ['x509', '-in', filePath, '-serial', '-noout'], OPENSSL_PARSE_OPTIONS);
  const serialNumber = serialOutput.replace('serial=', '').trim();
  
  // 获取有效期
  const { stdout: datesOutput } = await execFileAsync(sslTool, ['x509', '-in', filePath, '-dates', '-noout'], OPENSSL_PARSE_OPTIONS);
  const notBefore = datesOutput.match(/notBefore=(.+)$/m)?.[1]?.trim() || '';
  const notAfter = datesOutput.match(/notAfter=(.+)$/m)?.[1]?.trim() || '';
  
  // 解析扩展信息
  const extensions = parseExtensions(textOutput);
  
  // 获取签名算法
  const signatureAlgorithm = textOutput.match(/Signature Algorithm: (.+)$/m)?.[1]?.trim() || '';
  
  // 获取版本
  const version = textOutput.match(/Version: (.+?)$/m)?.[1]?.trim() || '';
  
  return {
    type: 'x509',
    text: textOutput,
    parsed: {
      subject,
      issuer,
      serialNumber,
      validFrom: notBefore,
      validTo: notAfter,
      signatureAlgorithm,
      version,
      extensions
    }
  };
}

async function parseX509CertificateChain(certificates: string[]) {
  const chain = [];
  const textParts = [];

  for (const [index, pem] of certificates.entries()) {
    const certFilePath = path.join(TEMP_DIR, `cert-chain-${randomUUID()}-${index}.pem`);
    try {
      fs.writeFileSync(certFilePath, pem, { encoding: 'utf8', mode: 0o600 });
      const parsedCert = await parseSingleX509Certificate(certFilePath);
      textParts.push(`Certificate ${index + 1}:\n${parsedCert.text}`);
      chain.push(createCertificateChainEntry(
        parsedCert.parsed,
        index,
        index === 0 ? 'leaf' : index === certificates.length - 1 ? 'top' : 'intermediate',
        pem
      ));
    } finally {
      try {
        if (fs.existsSync(certFilePath)) {
          fs.unlinkSync(certFilePath);
        }
      } catch (error) {
        console.error('删除证书链临时文件失败:', error);
      }
    }
  }

  return {
    type: 'x509',
    text: textParts.join('\n\n'),
    parsed: {
      ...chain[0],
      chain
    }
  };
}

function createCertificateChainEntry(parsed: any, position: number, role: string, pem: string) {
  return {
    position,
    role,
    pem,
    ...parsed
  };
}

/**
 * 解析CSR证书请求信息
 * @param filePath CSR文件路径
 * @returns 解析后的CSR信息
 */
async function parseCSR(filePath: string) {
  const sslTool = getSSLToolPath();
  
  // 获取CSR文本信息
  const { stdout: textOutput } = await execFileAsync(sslTool, ['req', '-in', filePath, '-text', '-noout'], OPENSSL_PARSE_OPTIONS);

  // 获取主题信息
  const { stdout: subjectOutput } = await execFileAsync(sslTool, ['req', '-in', filePath, '-subject', '-nameopt', 'RFC2253', '-noout'], OPENSSL_PARSE_OPTIONS);
  const subject = parseNameOutput(subjectOutput.replace('subject=', '').trim());
  
  // 获取签名算法
  const signatureAlgorithm = textOutput.match(/Signature Algorithm: (.+)$/m)?.[1]?.trim() || '';
  
  // 解析请求属性
  const attributes = parseCSRAttributes(textOutput);
  
  return {
    type: 'csr',
    text: textOutput,
    parsed: {
      subject,
      signatureAlgorithm,
      attributes
    }
  };
}

/**
 * 解析证书吊销列表(CRL)
 * @param filePath CRL文件路径
 * @returns 解析后的CRL信息
 */
async function parseCRL(filePath: string) {
  const sslTool = getSSLToolPath();
  
  // 获取CRL文本信息
  const { stdout: textOutput } = await execFileAsync(sslTool, ['crl', '-in', filePath, '-text', '-noout'], OPENSSL_PARSE_OPTIONS);

  // 获取颁发者信息
  const { stdout: issuerOutput } = await execFileAsync(sslTool, ['crl', '-in', filePath, '-issuer', '-nameopt', 'RFC2253', '-noout'], OPENSSL_PARSE_OPTIONS);
  const issuer = parseNameOutput(issuerOutput.replace('issuer=', '').trim());
  
  // 获取最后更新和下次更新日期
  const lastUpdate = textOutput.match(/Last Update: (.+)$/m)?.[1]?.trim() || '';
  const nextUpdate = textOutput.match(/Next Update: (.+)$/m)?.[1]?.trim() || '';
  
  // 获取签名算法
  const signatureAlgorithm = textOutput.match(/Signature Algorithm: (.+)$/m)?.[1]?.trim() || '';
  
  // 获取版本
  const version = textOutput.match(/Version (.+?) /m)?.[1]?.trim() || '';
  
  // 解析已吊销证书列表
  const revokedCertificates = parseRevokedCertificates(textOutput);
  
  return {
    type: 'crl',
    text: textOutput,
    parsed: {
      issuer,
      lastUpdate,
      nextUpdate,
      signatureAlgorithm,
      version,
      revokedCertificates
    }
  };
}

/**
 * 解析PKCS#7证书链
 * @param filePath PKCS#7文件路径
 * @returns 解析后的PKCS#7信息
 */
async function parsePKCS7(filePath: string) {
  const sslTool = getSSLToolPath();
  
  // 获取PKCS#7文本信息
  let textOutput: string;
  try {
    const result = await execFileAsync(sslTool, ['pkcs7', '-inform', 'PEM', '-in', filePath, '-print_certs', '-text', '-noout'], OPENSSL_PARSE_OPTIONS);
    textOutput = result.stdout;
  } catch {
    const result = await execFileAsync(sslTool, ['pkcs7', '-inform', 'DER', '-in', filePath, '-print_certs', '-text', '-noout'], OPENSSL_PARSE_OPTIONS);
    textOutput = result.stdout;
  }
  
  // 提取证书链中的各个证书
  const certificates = [];
  const certMatches = textOutput.matchAll(/Certificate:[\s\S]+?(?=Certificate:|$)/g);
  
  for (const match of certMatches) {
    const certText = match[0];
    const subject: Record<string, string> = {};
    const issuer: Record<string, string> = {};
    
    // 提取主题
    const subjectMatch = certText.match(/Subject:([^\n]+)/);
    if (subjectMatch) {
      Object.assign(subject, parseNameOutput(subjectMatch[1]!.trim()));
    }
    
    // 提取颁发者
    const issuerMatch = certText.match(/Issuer:([^\n]+)/);
    if (issuerMatch) {
      Object.assign(issuer, parseNameOutput(issuerMatch[1]!.trim()));
    }
    
    // 提取序列号
    const serialMatch = certText.match(/Serial Number:[\s\n]*([0-9a-fA-F:]+)/);
    const serialNumber = serialMatch ? serialMatch[1]!.replace(/:/g, '') : '';
    
    certificates.push({
      subject,
      issuer,
      serialNumber
    });
  }
  
  return {
    type: 'pkcs7',
    text: textOutput,
    parsed: {
      certificates
    }
  };
}

/**
 * 自动检测并解析证书文件格式
 * @param filePath 文件路径
 * @returns 解析结果
 */
async function autoDetectAndParse(filePath: string) {
  const sslTool = getSSLToolPath();
  
  try {
    // 尝试作为X.509证书解析
    await execFileAsync(sslTool, ['x509', '-in', filePath, '-noout'], OPENSSL_PARSE_OPTIONS);
    return await parseX509Certificate(filePath);
  } catch (error) {
    // 不是X.509证书
  }

  try {
    // 尝试作为CSR解析
    await execFileAsync(sslTool, ['req', '-in', filePath, '-noout'], OPENSSL_PARSE_OPTIONS);
    return await parseCSR(filePath);
  } catch (error) {
    // 不是CSR
  }

  try {
    // 尝试作为CRL解析
    await execFileAsync(sslTool, ['crl', '-in', filePath, '-noout'], OPENSSL_PARSE_OPTIONS);
    return await parseCRL(filePath);
  } catch (error) {
    // 不是CRL
  }

  try {
    // 尝试作为PKCS#7解析
    return await parsePKCS7(filePath);
  } catch (error) {
    // 不是PKCS#7
  }
  
  throw new Error('未能识别证书格式');
}

/**
 * 解析X.509名称字段(DN)
 * @param nameStr DN字符串
 * @returns 解析后的名称对象
 */
function parseNameOutput(nameStr: string): Record<string, string> {
  const result: Record<string, string> = {};
  const parts = splitEscapedDN(nameStr);
  
  for (const part of parts) {
    const [key, ...rest] = part.split('=');
    const value = rest.join('=');
    if (key && value) {
      const normalizedKey = normalizeDNKey(key);
      const decodedValue = unescapeDNValue(value);
      // 映射常见的DN字段名称为更友好的显示名称
      const dnFieldMap: Record<string, string> = {
        'CN': '通用名称',
        'O': '组织',
        'OU': '组织单位',
        'L': '地点',
        'ST': '省/州',
        'C': '国家',
        'emailAddress': '电子邮件',
        'STREET': '街道地址',
        'DC': '域组件'
      };
      
      const friendlyName = dnFieldMap[normalizedKey] || normalizedKey;
      result[normalizedKey] = decodedValue;
      if (friendlyName !== normalizedKey) {
        result[friendlyName] = decodedValue;
      }
    }
  }
  
  return result;
}

function normalizeDNKey(key: string) {
  const trimmed = key.trim();
  const aliases: Record<string, string> = {
    commonName: 'CN',
    organizationName: 'O',
    organizationalUnitName: 'OU',
    localityName: 'L',
    stateOrProvinceName: 'ST',
    countryName: 'C',
    email: 'emailAddress'
  };

  return aliases[trimmed] || trimmed;
}

function splitEscapedDN(nameStr: string) {
  const parts: string[] = [];
  let current = '';
  let escaped = false;

  for (const char of nameStr) {
    if (escaped) {
      current += `\\${char}`;
      escaped = false;
      continue;
    }

    if (char === '\\') {
      escaped = true;
      continue;
    }

    if (char === ',') {
      parts.push(current.trim());
      current = '';
      continue;
    }

    current += char;
  }

  if (escaped) {
    current += '\\';
  }

  if (current.trim()) {
    parts.push(current.trim());
  }

  return parts;
}

function unescapeDNValue(value: string) {
  return value.trim().replace(/\\([,=+<>#;"\\ /])/g, '$1');
}

function extractCertificatePems(filePath: string) {
  const content = fs.readFileSync(filePath, 'utf8');
  return [...content.matchAll(PEM_CERTIFICATE_REGEX)].map(match => match[0]);
}

/**
 * 从证书文本中解析扩展字段
 * @param certText 证书文本
 * @returns 扩展字段数组
 */
function parseExtensions(certText: string): CertificateExtensions {
  // 创建结构化的扩展信息对象
  const structuredExtensions: CertificateExtensions = {
    subjectAltName: [],
    keyUsage: [],
    extendedKeyUsage: [],
    basicConstraints: {
      ca: false,
      pathLength: null
    },
    ocspMustStaple: false,
    extensions: [] // 保留原来的数组格式以兼容现有代码
  };
  
  const extensionsMatch = certText.match(/X509v3 extensions:[\s\S]+?(?=Signature Algorithm:|$)/);
  
  if (extensionsMatch) {
    const extensionsText = extensionsMatch[0];
    const extMatches = extensionsText.matchAll(/X509v3 ([^:]+):(?:\s*critical\s*)?([^]*)(?=X509v3|$)/g);
    
    for (const match of extMatches) {
      if (match[1]) {
        const name = match[1]!.trim();
        const value = match[2]!.trim();
        const critical = match[0].includes('critical');
        
        // 添加到通用扩展数组
        structuredExtensions.extensions.push({
          name,
          value,
          critical
        });
        
        // 解析特定类型的扩展
        if (name === 'Subject Alternative Name') {
          // 解析主题备用名称
          const sanEntries = value.replace(/^\s+/, '').split(',').map(entry => entry.trim());
          structuredExtensions.subjectAltName = sanEntries.map(entry => {
            const parts = entry.split(':');
            const type = parts[0]!.trim();
            const val = parts.slice(1).join(':').trim();
            return { type, value: val };
          });
        } else if (name === 'Key Usage') {
          // 解析密钥用途
          if (value.includes('Digital Signature')) structuredExtensions.keyUsage.push('digitalSignature');
          if (value.includes('Non Repudiation')) structuredExtensions.keyUsage.push('nonRepudiation');
          if (value.includes('Key Encipherment')) structuredExtensions.keyUsage.push('keyEncipherment');
          if (value.includes('Data Encipherment')) structuredExtensions.keyUsage.push('dataEncipherment');
          if (value.includes('Key Agreement')) structuredExtensions.keyUsage.push('keyAgreement');
          if (value.includes('Certificate Sign')) structuredExtensions.keyUsage.push('keyCertSign');
          if (value.includes('CRL Sign')) structuredExtensions.keyUsage.push('cRLSign');
          if (value.includes('Encipher Only')) structuredExtensions.keyUsage.push('encipherOnly');
          if (value.includes('Decipher Only')) structuredExtensions.keyUsage.push('decipherOnly');
        } else if (name === 'Extended Key Usage') {
          // 解析扩展密钥用途
          if (value.includes('TLS Web Server Authentication')) structuredExtensions.extendedKeyUsage.push('serverAuth');
          if (value.includes('TLS Web Client Authentication')) structuredExtensions.extendedKeyUsage.push('clientAuth');
          if (value.includes('Code Signing')) structuredExtensions.extendedKeyUsage.push('codeSigning');
          if (value.includes('E-mail Protection')) structuredExtensions.extendedKeyUsage.push('emailProtection');
          if (value.includes('Time Stamping')) structuredExtensions.extendedKeyUsage.push('timeStamping');
          if (value.includes('OCSP Signing')) structuredExtensions.extendedKeyUsage.push('OCSPSigning');
        } else if (name === 'Basic Constraints') {
          // 解析基本约束
          if (value.includes('CA:TRUE')) {
            structuredExtensions.basicConstraints.ca = true;
            
            // 解析路径长度
            const pathLengthMatch = value.match(/pathlen:(\d+)/);
            if (pathLengthMatch) {
              structuredExtensions.basicConstraints.pathLength = parseInt(pathLengthMatch[1]!, 10);
            }
          }
        } else if (name === 'TLS Feature' && value.includes('status_request')) {
          // 检查OCSP Must-Staple
          structuredExtensions.ocspMustStaple = true;
        }
      }
    }
  }
  
  return structuredExtensions;
}

/**
 * 从CSR文本中解析属性字段
 * @param csrText CSR文本
 * @returns 属性字段数组
 */
function parseCSRAttributes(csrText: string): Array<{name: string; value: string; critical: boolean}> {
  const attributes: Array<{name: string; value: string; critical: boolean}> = [];
  const attributesMatch = csrText.match(/Requested Extensions:[\s\S]+?(?=Signature Algorithm:|$)/);
  
  if (attributesMatch) {
    const attributesText = attributesMatch[0];
    const attrMatches = attributesText.matchAll(/X509v3 ([^:]+):(?:\s*critical\s*)?([^]*)(?=X509v3|$)/g);
    
    for (const match of attrMatches) {
      if (match[1]) {
        attributes.push({
          name: match[1].trim(),
          value: match[2]!.trim(),
          critical: match[0].includes('critical')
        });
      }
    }
  }
  
  return attributes;
}

/**
 * 从CRL文本中解析已吊销的证书列表
 * @param crlText CRL文本
 * @returns 已吊销证书数组
 */
function parseRevokedCertificates(crlText: string): Array<{serialNumber: string; revocationDate: string; reason?: string}> {
  const revokedCerts: Array<{serialNumber: string; revocationDate: string; reason?: string}> = [];
  
  // 提取吊销证书部分
  const revokedSection = crlText.match(/Revoked Certificates:[\s\S]*?(?=Signature Algorithm:|$)/);
  
  if (revokedSection && !revokedSection[0].includes('No Revoked Certificates')) {
    const revokedText = revokedSection[0];
    const revokedMatches = revokedText.matchAll(/Serial Number: ([^\n]+)[\s\S]*?Revocation Date: ([^\n]+)(?:[\s\S]*?Reason: ([^\n]+))?/g);
    
    for (const match of revokedMatches) {
      const serialNumber = match[1]!.trim();
      const revocationDate = match[2]!.trim();
      const reason = match[3]?.trim();
      
      const revokedCert: {serialNumber: string; revocationDate: string; reason?: string} = {
        serialNumber,
        revocationDate
      };
      
      if (reason) {
        revokedCert.reason = reason;
      }
      
      revokedCerts.push(revokedCert);
    }
  }
  
  return revokedCerts;
}

/**
 * 处理证书解析API请求
 */
export default defineEventHandler(async (event) => {
  // 确保是POST请求
  if (event.method !== 'POST') {
    return {
      success: false,
      message: '只支持POST请求'
    };
  }
  
  try {
    // 获取multipart表单数据
    const data = await readMultipartFormData(event);
    
    if (!data || data.length === 0) {
      return {
        success: false,
        message: '未收到文件'
      };
    }
    
    // 查找文件部分
    const fileData = data.find(part => part.name === 'file');
    
    if (!fileData || !fileData.data) {
      return {
        success: false,
        message: '未找到文件数据'
      };
    }

    if (fileData.data.length > MAX_UPLOAD_BYTES) {
      return {
        success: false,
        message: '上传文件不能超过 2MB'
      };
    }
    
    // 查找类型部分
    const typeData = data.find(part => part.name === 'type');
    const type = typeData ? new TextDecoder().decode(typeData.data) : 'auto';
    
    // 将文件保存到临时目录
    const fileName = `cert-${randomUUID()}.tmp`;
    const filePath = path.join(TEMP_DIR, fileName);
    
    fs.writeFileSync(filePath, fileData.data, { mode: 0o600 });
    
    // 根据指定类型或自动检测解析证书
    let result;
    try {
      switch (type) {
        case 'x509':
          result = await parseX509Certificate(filePath);
          break;
        case 'csr':
          result = await parseCSR(filePath);
          break;
        case 'crl':
          result = await parseCRL(filePath);
          break;
        case 'pkcs7':
          result = await parsePKCS7(filePath);
          break;
        case 'auto':
        default:
          result = await autoDetectAndParse(filePath);
          break;
      }
      
      // 解析成功
      return {
        success: true,
        data: result
      };
    } finally {
      // 清理临时文件
      try {
        fs.unlinkSync(filePath);
      } catch (error) {
        console.error('删除临时文件失败:', error);
      }
    }
    
  } catch (error: any) {
    console.error('解析证书失败:', error);
    return {
      success: false,
      message: '解析证书失败: ' + (error.message || '未知错误')
    };
  }
});
