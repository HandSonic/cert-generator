import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createCertificate, normalizeCertificateOptions, readCertificateMetadata } from '../../utils/certificate';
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
    
    const originalMetadata = await readCertificateMetadata(certId);
    const inheritedRootCertId = originalCert.signedByRootId || originalCert.rootCertId;
    const options = normalizeCertificateOptions({
      ...originalMetadata,
      id: newId,
      validityPeriod: body.validityPeriod ?? originalMetadata.validityPeriod ?? 365,
      rootCertId: inheritedRootCertId
    });
    await createCertificate(options);

    const certInfo = {
      id: newId,
      ...await readCertificateMetadata(newId),
      isRootCA: false,
      signedByRootId: inheritedRootCertId || null,
      renewedFromId: certId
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
