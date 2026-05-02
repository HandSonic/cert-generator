import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { defineEventHandler, getQuery } from 'h3';
import { getSSLToolPath } from '../../utils/certificate';

export default defineEventHandler(async (event) => {
  try {
    const { domain } = getQuery(event);
    
    if (!domain) {
      return {
        success: false,
        message: '请提供域名参数'
      };
    }
    
    // 检查域名格式
    const domainRegex = /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
    if (!domainRegex.test(domain)) {
      return {
        success: false,
        message: '无效的域名格式'
      };
    }
    
    // 创建临时目录
    const tempDir = path.resolve(process.cwd(), 'tmp');
    if (!fs.existsSync(tempDir)) {
      fs.mkdirSync(tempDir, { recursive: true });
    }
    
    // 临时文件路径
    const tempId = randomUUID();
    const tempCertPath = path.join(tempDir, `${tempId}.cert`);
    const sslTool = getSSLToolPath();
    
    try {
      // 使用 OpenSSL 获取网站证书
      const fullOutput = execFileSync(
        sslTool,
        ['s_client', '-servername', domain, '-connect', `${domain}:443`, '-showcerts'],
        { input: '', encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] }
      );
      const certMatch = fullOutput.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
      if (!certMatch) {
        throw new Error('无法从输出中提取证书');
      }
      fs.writeFileSync(tempCertPath, certMatch[0], 'utf8');
      
      // 检查证书是否成功获取
      if (!fs.existsSync(tempCertPath) || fs.statSync(tempCertPath).size === 0) {
        throw new Error('无法获取网站证书');
      }
      
      // 解析证书信息
      const subjectResult = execFileSync(sslTool, ['x509', '-in', tempCertPath, '-noout', '-subject', '-nameopt', 'RFC2253'], { encoding: 'utf8' }).trim();
      const issuerResult = execFileSync(sslTool, ['x509', '-in', tempCertPath, '-noout', '-issuer', '-nameopt', 'RFC2253'], { encoding: 'utf8' }).trim();
      const datesResult = execFileSync(sslTool, ['x509', '-in', tempCertPath, '-noout', '-dates'], { encoding: 'utf8' }).trim();
      
      // 获取完整的证书文本信息（不使用grep）
      const certText = execFileSync(sslTool, ['x509', '-in', tempCertPath, '-noout', '-text'], { encoding: 'utf8' }).trim();
      
      // 解析主题信息
      const subjectFields = {};
      const subjectParts = subjectResult.replace('subject=', '').split(',');
      
      for (const part of subjectParts) {
        const [key, value] = part.trim().split('=');
        if (key && value) {
          switch (key) {
            case 'CN':
              subjectFields.commonName = value;
              break;
            case 'O':
              subjectFields.organization = value;
              break;
            case 'OU':
              subjectFields.organizationalUnit = value;
              break;
            case 'C':
              subjectFields.country = value;
              break;
            case 'ST':
              subjectFields.state = value;
              break;
            case 'L':
              subjectFields.locality = value;
              break;
          }
        }
      }
      
      // 解析日期
      const validFromMatch = datesResult.match(/notBefore=(.+)/);
      const validToMatch = datesResult.match(/notAfter=(.+)/);
      
      const validFrom = validFromMatch ? validFromMatch[1].trim() : null;
      const validTo = validToMatch ? validToMatch[1].trim() : null;
      
      // 获取公钥和签名算法信息
      const sigAlgResult = certText.split('\n').filter(line => line.includes('Signature Algorithm')).join('\n');
      const pubKeyResult = certText.split('\n').filter(line => line.includes('Public Key Algorithm')).join('\n');
      
      // 检测国密算法
      let keyAlgorithm = 'unknown';
      if (pubKeyResult.includes('SM2')) {
        keyAlgorithm = 'sm2';
      } else if (pubKeyResult.includes('RSA')) {
        const keyBits = certText.match(/(?:RSA )?Public-Key: \((\d+) bit\)/);
        if (keyBits && keyBits[1]) {
          keyAlgorithm = `rsa${keyBits[1]}`;
        } else {
          keyAlgorithm = 'rsa';
        }
      } else if (pubKeyResult.includes('EC')) {
        if (certText.includes('prime256v1')) {
          keyAlgorithm = 'ec256';
        } else if (certText.includes('secp384r1')) {
          keyAlgorithm = 'ec384';
        } else {
          keyAlgorithm = 'ec';
        }
      } else if (pubKeyResult.includes('ED25519')) {
        keyAlgorithm = 'ed25519';
      }
      
      // 获取签名算法
      let signatureAlgorithm = 'unknown';
      if (sigAlgResult) {
        const sigAlgLines = sigAlgResult.split('\n');
        if (sigAlgLines.length > 0) {
          const sigAlgLine = sigAlgLines[0].trim();
          const sigMatch = sigAlgLine.match(/Signature Algorithm: (.+)$/);
          if (sigMatch && sigMatch[1]) {
            signatureAlgorithm = sigMatch[1];
          }
        }
      }
      
      // 从完整文本中提取扩展信息
      const extensions = parseExtensionsFromText(certText);
      
      // 构建证书信息对象
      const certificate = {
        ...subjectFields,
        validFrom,
        validTo,
        keyAlgorithm,
        signatureAlgorithm,
        extensions
      };
      
      // 删除临时文件
      if (fs.existsSync(tempCertPath)) {
        fs.unlinkSync(tempCertPath);
      }
      
      return {
        success: true,
        certificate
      };
      
    } catch (error) {
      // 删除临时文件
      if (fs.existsSync(tempCertPath)) {
        fs.unlinkSync(tempCertPath);
      }
      
      return {
        success: false,
        message: `无法获取证书信息: ${error.message}`
      };
    }
    
  } catch (error) {
    return {
      success: false,
      message: error.message
    };
  }
});

// 从证书文本中解析扩展信息
function parseExtensionsFromText(certText) {
  // 提取X509v3扩展部分
  const extensionsMatch = certText.match(/X509v3 extensions:[\s\S]*?(?=Signature Algorithm:|$)/);
  const extensionsText = extensionsMatch ? extensionsMatch[0] : '';
  
  // 初始化扩展对象
  const extensions = {
    subjectAltName: [],
    keyUsage: [],
    extendedKeyUsage: [],
    basicConstraints: {
      ca: false,
      pathLength: null
    },
    ocspMustStaple: false,
    // 添加通用扩展数组用于存储所有扩展
    extensions: []
  };
  
  // 查找所有X509v3扩展
  if (extensionsMatch) {
    const extMatches = [...extensionsText.matchAll(/X509v3 ([^:]+):(?:\s*critical\s*)?([^]*)(?=X509v3|$)/g)];
    
    for (const match of extMatches) {
      if (match[1]) {
        const name = match[1].trim();
        const value = match[2].trim();
        const critical = match[0].includes('critical');
        
        // 添加到通用扩展数组
        extensions.extensions.push({
          name,
          value,
          critical
        });
      }
    }
  }
  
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
        const type = parts[0].trim();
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
        extensions.basicConstraints.pathLength = parseInt(pathLengthMatch[1], 10);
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
