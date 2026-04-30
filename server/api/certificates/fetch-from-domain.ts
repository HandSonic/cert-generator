import { defineEventHandler, readBody } from 'h3';
import { execSync, execFile } from 'child_process';
import { promisify } from 'util';
import fs from 'fs';
import path from 'path';
import os from 'os';

const execFileAsync = promisify(execFile);

// 合法域名正则（防止命令注入）
const DOMAIN_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/;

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
  domain: string;
}

export default defineEventHandler(async (event) => {
  try {
    const { domain } = await readBody<RequestBody>(event);

    if (!domain) {
      return {
        success: false,
        message: '域名不能为空'
      };
    }

    // 验证域名格式，防止命令注入
    if (!DOMAIN_REGEX.test(domain)) {
      return {
        success: false,
        message: '域名格式无效'
      };
    }

    // 创建临时文件来存储证书
    const tmpDir = os.tmpdir();
    const tmpCertPath = path.join(tmpDir, `${domain}-cert.pem`);

    try {
      // 使用openssl获取网站证书（s_client 需要 shell 重定向，但 domain 已通过正则验证）
      let openSslCmd = '';
      if (process.platform === 'win32') {
        openSslCmd = `openssl s_client -connect ${domain}:443 -servername ${domain} -showcerts < NUL > "${tmpCertPath}.full"`;
      } else {
        openSslCmd = `openssl s_client -connect ${domain}:443 -servername ${domain} -showcerts </dev/null > "${tmpCertPath}.full"`;
      }

      execSync(openSslCmd, { stdio: 'ignore' });

      // 从完整输出中提取证书
      const fullOutput = fs.readFileSync(`${tmpCertPath}.full`, 'utf-8');
      const certMatch = fullOutput.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);

      if (!certMatch) {
        throw new Error('无法从输出中提取证书');
      }

      // 保存提取的证书
      fs.writeFileSync(tmpCertPath, certMatch[0], 'utf-8');

      // 检查文件是否存在和大小是否合理
      const stats = fs.statSync(tmpCertPath);
      if (stats.size < 10) {
        throw new Error('获取的证书无效');
      }

      // 使用execFile解析证书信息（安全，tmpCertPath 是系统临时目录生成的路径）
      const { stdout: subjectOutput } = await execFileAsync('openssl', ['x509', '-in', tmpCertPath, '-noout', '-subject', '-nameopt', 'RFC2253']);
      const { stdout: issuerOutput } = await execFileAsync('openssl', ['x509', '-in', tmpCertPath, '-noout', '-issuer', '-nameopt', 'RFC2253']);
      const { stdout: datesOutput } = await execFileAsync('openssl', ['x509', '-in', tmpCertPath, '-noout', '-dates']);
      const { stdout: certText } = await execFileAsync('openssl', ['x509', '-in', tmpCertPath, '-noout', '-text']);

      // 解析证书主题信息
      const subjectInfo = parseSubjectOrIssuer(subjectOutput.replace('subject=', '').trim());

      // 解析扩展
      const extensions = parseExtensions(certText);

      // 清理临时文件
      fs.unlinkSync(tmpCertPath);
      if (fs.existsSync(`${tmpCertPath}.full`)) {
        fs.unlinkSync(`${tmpCertPath}.full`);
      }

      return {
        success: true,
        certificate: {
          ...subjectInfo,
          extensions
        } as CertificateInfo
      };
    } catch (error: any) {
      console.error('获取证书失败:', error);

      // 清理可能存在的临时文件
      if (fs.existsSync(tmpCertPath)) {
        fs.unlinkSync(tmpCertPath);
      }
      if (fs.existsSync(`${tmpCertPath}.full`)) {
        fs.unlinkSync(`${tmpCertPath}.full`);
      }

      return {
        success: false,
        message: `获取证书失败: ${error.message || '未知错误'}`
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

  // 使用正则匹配键值对，处理值中可能包含的转义逗号
  // 匹配模式：key=value，其中value可能包含被转义的逗号 (\,)
  const regex = /([A-Z]+)=((?:[^\\,]|\\.)+)/g;
  let match;

  while ((match = regex.exec(str)) !== null) {
    const key = match[1];
    // 还原转义的逗号：将 \, 替换为 ,
    const value = (match[2] ?? '').replace(/\\,/g, ',').trim();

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
