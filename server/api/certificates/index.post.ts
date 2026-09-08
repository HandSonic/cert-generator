import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createCertificate, normalizeCertificateOptions, readCertificateMetadata } from '../../utils/certificate';
import { validateAndGetId } from '../utils/validate';

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates');

// 确保目录存在
if (!fs.existsSync(CERTS_DIR)) {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
}

// 接收来自客户端的请求
export default defineEventHandler(async (event) => {
  try {
    const { 
      commonName, 
      organization, 
      organizationalUnit, 
      country, 
      state, 
      locality, 
      validityPeriod, 
      rootCertId,
      keyAlgorithm,
      extensions
    } = await readBody(event);
    
    // 验证必填字段
    if (!commonName) {
      return {
        success: false,
        message: '通用名称(Common Name)不能为空'
      };
    }
    
    // 生成唯一ID
    const id = randomUUID();
    let validRootCertId: string | undefined;
    if (rootCertId) {
      const [parsedRootCertId, idError] = validateAndGetId(rootCertId);
      if (idError) return idError;
      validRootCertId = parsedRootCertId;
    }
    
    // 创建证书
    const certOptions = normalizeCertificateOptions({
      id,
      commonName,
      organization: organization || '',
      organizationalUnit: organizationalUnit || '',
      country: country || '',
      state: state || '',
      locality: locality || '',
      validityPeriod: validityPeriod ?? 365,
      rootCertId: validRootCertId,
      keyAlgorithm: keyAlgorithm || 'rsa2048',
      extensions
    }, false);
    
    await createCertificate(certOptions);
    
    // Dates, subject and extensions come from the issued certificate.
    const certInfo = {
      id,
      ...await readCertificateMetadata(id, false),
      signedByRootId: validRootCertId || null
    };

    // 保存证书信息
    fs.writeFileSync(
      path.join(CERTS_DIR, `${id}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return {
      success: true,
      message: '证书创建成功',
      certificate: certInfo
    };
  } catch (error: any) {
    console.error('证书创建失败:', error);
    return {
      success: false,
      message: `证书创建失败: ${error.message}`
    };
  }
});
