import { defineEventHandler, readBody } from 'h3';
import { execFile } from 'child_process';
import { promisify } from 'util';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { randomUUID } from 'crypto';
import { getSSLToolPath } from '../../utils/certificate';

const execFileAsync = promisify(execFile);
const OPENSSL_PARSE_OPTIONS = { timeout: 5000, maxBuffer: 1024 * 1024 * 4 };
const MAX_CERT_CONTENT_BYTES = 1024 * 1024 * 2;

interface CertificateSubjectInfo {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  state: string;
  locality: string;
}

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
}

interface CertificateInfo extends CertificateSubjectInfo {
  extensions: CertificateExtensions;
}

interface RequestBody {
  certContent: string;
}

export default defineEventHandler(async (event) => {
  try {
    const { certContent } = await readBody<RequestBody>(event);
    
    if (!certContent) {
      return {
        success: false,
        message: '证书内容不能为空'
      };
    }
    
    // 校验证书内容
    if (!certContent.includes('-----BEGIN CERTIFICATE-----') || !certContent.includes('-----END CERTIFICATE-----')) {
      return {
        success: false,
        message: '无效的证书格式，请确保包含BEGIN CERTIFICATE和END CERTIFICATE标记'
      };
    }

    if (Buffer.byteLength(certContent, 'utf8') > MAX_CERT_CONTENT_BYTES) {
      return {
        success: false,
        message: '证书内容不能超过 2MB'
      };
    }
    
    // 创建临时文件来存储证书
    const tmpDir = os.tmpdir();
    const tmpCertPath = path.join(tmpDir, `cert-generator-${randomUUID()}.pem`);
    const sslTool = getSSLToolPath();
    
    try {
      // 将证书内容写入临时文件
      fs.writeFileSync(tmpCertPath, certContent, { encoding: 'utf-8', mode: 0o600 });
      
      // 检查是否是有效的证书
      try {
        await execFileAsync(sslTool, ['x509', '-in', tmpCertPath, '-noout', '-text'], OPENSSL_PARSE_OPTIONS);
      } catch (error) {
        throw new Error('证书格式无效');
      }

      // 使用 OpenSSL 解析证书信息
      const { stdout: subjectOutput } = await execFileAsync(sslTool, ['x509', '-in', tmpCertPath, '-noout', '-subject', '-nameopt', 'RFC2253'], OPENSSL_PARSE_OPTIONS);
      const { stdout: issuerOutput } = await execFileAsync(sslTool, ['x509', '-in', tmpCertPath, '-noout', '-issuer', '-nameopt', 'RFC2253'], OPENSSL_PARSE_OPTIONS);
      const { stdout: datesOutput } = await execFileAsync(sslTool, ['x509', '-in', tmpCertPath, '-noout', '-dates'], OPENSSL_PARSE_OPTIONS);

      // 获取完整的证书文本（不使用grep）
      const { stdout: certText } = await execFileAsync(sslTool, ['x509', '-in', tmpCertPath, '-noout', '-text'], OPENSSL_PARSE_OPTIONS);
      
      // 解析证书主题信息
      const subjectInfo = parseSubjectOrIssuer(subjectOutput.replace('subject=', '').trim());
      
      // 解析扩展
      const extensions = parseExtensions(certText);
      
      // 清理临时文件
      fs.unlinkSync(tmpCertPath);
      
      return {
        success: true,
        certificate: {
          ...subjectInfo,
          extensions
        } as CertificateInfo
      };
    } catch (error: any) {
      console.error('解析证书失败:', error);
      
      // 清理可能存在的临时文件
      if (fs.existsSync(tmpCertPath)) {
        fs.unlinkSync(tmpCertPath);
      }
      
      return {
        success: false,
        message: `解析证书失败: ${error.message || '未知错误'}`
      };
    }
  } catch (error: any) {
    console.error('处理请求失败:', error);
    return {
      success: false,
      message: '处理请求失败'
    };
  }
});

// 解析主题或颁发者字符串
function parseSubjectOrIssuer(str: string): CertificateSubjectInfo {
  const result: CertificateSubjectInfo = {
    commonName: '',
    organization: '',
    organizationalUnit: '',
    country: '',
    state: '',
    locality: ''
  };
  
  // CN=example.com,O=Example Inc,OU=IT,C=US,ST=California,L=San Francisco
  const parts = str.split(',');
  
  for (const part of parts) {
    const [key, ...rest] = part.trim().split('=');
    const value = rest.join('=') || '';
    
    switch (key) {
      case 'CN':
        result.commonName = value;
        break;
      case 'O':
        result.organization = value;
        break;
      case 'OU':
        result.organizationalUnit = value;
        break;
      case 'C':
        result.country = value;
        break;
      case 'ST':
        result.state = value;
        break;
      case 'L':
        result.locality = value;
        break;
    }
  }
  
  return result;
}

// 解析扩展
function parseExtensions(text: string): CertificateExtensions {
  const extensions: CertificateExtensions = {
    subjectAltName: [],
    keyUsage: [],
    extendedKeyUsage: [],
    basicConstraints: {
      ca: false,
      pathLength: null
    },
    ocspMustStaple: false
  };
  
  // 提取X509v3扩展部分
  const extensionsMatch = text.match(/X509v3 extensions:[\s\S]*?(?=Signature Algorithm:|$)/);
  const extensionsText = extensionsMatch ? extensionsMatch[0] : '';
  
  // 解析主题备用名称
  const sanMatch = extensionsText.match(/X509v3 Subject Alternative Name:[\s\S]*?(?=X509v3|$)/);
  if (sanMatch) {
    const sanText = sanMatch[0];
    
    // 提取完整的SAN行
    const sanLine = sanText.split('\n').find(line => line.includes(':') && !line.includes('X509v3'));
    
    if (sanLine) {
      // 从完整行中提取所有SAN条目
      const sanEntries = sanLine.replace(/^\s+/, '').split(',').map(entry => entry.trim());
      
      extensions.subjectAltName = sanEntries.map(entry => {
        const parts = entry.split(':');
        const type = parts[0]!.trim();
        const value = parts.slice(1).join(':').trim();
        
        return { type, value };
      });
    }
  }
  
  // 解析密钥用途
  const keyUsageMatch = extensionsText.match(/X509v3 Key Usage:[\s\S]*?(?=X509v3|$)/);
  if (keyUsageMatch) {
    const keyUsageText = keyUsageMatch[0];
    
    if (keyUsageText.includes('Digital Signature')) extensions.keyUsage.push('digitalSignature');
    if (keyUsageText.includes('Non Repudiation')) extensions.keyUsage.push('nonRepudiation');
    if (keyUsageText.includes('Key Encipherment')) extensions.keyUsage.push('keyEncipherment');
    if (keyUsageText.includes('Data Encipherment')) extensions.keyUsage.push('dataEncipherment');
    if (keyUsageText.includes('Key Agreement')) extensions.keyUsage.push('keyAgreement');
    if (keyUsageText.includes('Certificate Sign')) extensions.keyUsage.push('keyCertSign');
    if (keyUsageText.includes('CRL Sign')) extensions.keyUsage.push('cRLSign');
    if (keyUsageText.includes('Encipher Only')) extensions.keyUsage.push('encipherOnly');
    if (keyUsageText.includes('Decipher Only')) extensions.keyUsage.push('decipherOnly');
  }
  
  // 解析扩展密钥用途
  const extKeyUsageMatch = extensionsText.match(/X509v3 Extended Key Usage:[\s\S]*?(?=X509v3|$)/);
  if (extKeyUsageMatch) {
    const extKeyUsageText = extKeyUsageMatch[0];
    
    if (extKeyUsageText.includes('TLS Web Server Authentication')) extensions.extendedKeyUsage.push('serverAuth');
    if (extKeyUsageText.includes('TLS Web Client Authentication')) extensions.extendedKeyUsage.push('clientAuth');
    if (extKeyUsageText.includes('Code Signing')) extensions.extendedKeyUsage.push('codeSigning');
    if (extKeyUsageText.includes('E-mail Protection')) extensions.extendedKeyUsage.push('emailProtection');
    if (extKeyUsageText.includes('Time Stamping')) extensions.extendedKeyUsage.push('timeStamping');
    if (extKeyUsageText.includes('OCSP Signing')) extensions.extendedKeyUsage.push('OCSPSigning');
  }
  
  // 解析基本约束
  const basicConstraintsMatch = extensionsText.match(/X509v3 Basic Constraints:[\s\S]*?(?=X509v3|$)/);
  if (basicConstraintsMatch) {
    const basicConstraintsText = basicConstraintsMatch[0];
    
    if (basicConstraintsText.includes('CA:TRUE')) {
      extensions.basicConstraints.ca = true;
      
      // 解析路径长度
      const pathLengthMatch = basicConstraintsText.match(/pathlen:(\d+)/);
      if (pathLengthMatch) {
        extensions.basicConstraints.pathLength = parseInt(pathLengthMatch[1]!, 10);
      }
    }
  }
  
  // 检查OCSP Must-Staple
  const tlsFeatureMatch = extensionsText.match(/TLS Feature:[\s\S]*?(?=X509v3|$)/);
  if (tlsFeatureMatch && tlsFeatureMatch[0].includes('status_request')) {
    extensions.ocspMustStaple = true;
  }

  return extensions;
}
