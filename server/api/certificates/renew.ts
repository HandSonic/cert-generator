import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createCertificate } from '../../utils/certificate';
import { validateAndGetId } from '../utils/validate';

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates');

export default defineEventHandler(async (event) => {
  if (event.method !== 'POST') {
    return { 
      success: false, 
      message: '仅支持POST请求方法' 
    };
  }
  
  try {
    const body = await readBody(event);
    
    // 验证必填字段
    const [certId, idError] = validateAndGetId(body.certId);
    if (idError) return idError;
    
    // 获取原证书信息
    const jsonFilePath = path.join(CERTS_DIR, `${certId}.json`);
    
    if (!fs.existsSync(jsonFilePath)) {
      return { 
        success: false, 
        message: '找不到要续期的证书' 
      };
    }
    
    // 读取原证书信息
    const originalCert = JSON.parse(fs.readFileSync(jsonFilePath, 'utf-8'));
    
    // 生成新的证书ID
    const newId = randomUUID();
    
    // 确定新证书的有效期
    const validityPeriod = body.validityPeriod || originalCert.validityPeriod || 365; // 默认一年

    // 继承原证书的算法
    const keyAlgorithm = originalCert.keyAlgorithm || 'rsa2048';
    
    // 使用原证书信息创建新证书
    const inheritedRootCertId = originalCert.signedByRootId || originalCert.rootCertId;
    const newCertificate = await createCertificate({
      id: newId,
      commonName: originalCert.commonName,
      organization: originalCert.organization,
      organizationalUnit: originalCert.organizationalUnit || '',
      country: originalCert.country,
      state: originalCert.state,
      locality: originalCert.locality,
      validityPeriod: validityPeriod,
      rootCertId: inheritedRootCertId,
      keyAlgorithm,
      extensions: originalCert.extensions || {}
    });
    
    // 计算过期日期
    const now = new Date();
    const expiryDate = new Date();
    expiryDate.setDate(now.getDate() + validityPeriod);
    
    // 存储新证书信息
    const certInfo = {
      id: newId,
      commonName: originalCert.commonName,
      organization: originalCert.organization,
      organizationalUnit: originalCert.organizationalUnit || '',
      country: originalCert.country,
      state: originalCert.state,
      locality: originalCert.locality,
      createdAt: now.toISOString(),
      expiryDate: expiryDate.toISOString(),
      validityPeriod: validityPeriod,
      isRootCA: false,
      signedByRootId: inheritedRootCertId,
      keyAlgorithm,
      extensions: originalCert.extensions || {},
      renewedFromId: certId // 记录原证书ID
    };
    
    // 保存证书信息到JSON文件
    fs.writeFileSync(
      path.join(CERTS_DIR, `${newId}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return { 
      success: true, 
      certificate: certInfo,
      message: '证书续期成功'
    };
  } catch (error: any) {
    console.error('证书续期失败:', error);
    return { 
      success: false, 
      message: '证书续期失败: ' + error.message 
    };
  }
});
