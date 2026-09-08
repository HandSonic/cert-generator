import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createRootCertificate, normalizeCertificateOptions, readCertificateMetadata } from '../../utils/certificate';
import { sanitizeCertificateMetadata, serializeSanitizedCertificateMetadata } from '../../utils/cert-metadata';
import { validateAndGetId } from '../utils/validate';

export default defineEventHandler(async (event) => {
  try {
    // 解析请求体
    const { rootCertId, validityPeriod, keyAlgorithm } = await readBody(event);
    
    const [validRootCertId, idError] = validateAndGetId(rootCertId);
    if (idError) return idError;
    
    // 根证书JSON文件路径
    const jsonFilePath = path.join(process.cwd(), 'data', 'root-certificates', `${validRootCertId}.json`);
    
    // 检查原根证书是否存在
    if (!fs.existsSync(jsonFilePath)) {
      return { success: false, message: '原根证书不存在' };
    }
    
    // 读取原根证书信息
    const originalCertInfo = JSON.parse(fs.readFileSync(jsonFilePath, 'utf-8'));
    
    // 生成新的ID
    const newId = randomUUID();
    
    // Read the actual certificate so renewals also preserve constraints from
    // legacy/imported certificates whose JSON did not store extensions.
    const originalMetadata = await readCertificateMetadata(validRootCertId, true);
    const certOptions = normalizeCertificateOptions({
      ...originalMetadata,
      id: newId,
      validityPeriod: validityPeriod ?? 3650,
      keyAlgorithm: keyAlgorithm || originalMetadata.keyAlgorithm
    }, true);
    await createRootCertificate(certOptions);

    const certInfo = {
      id: newId,
      ...await readCertificateMetadata(newId, true),
      isRootCA: true,
      renewedFromId: validRootCertId,
      isDefault: originalCertInfo.isDefault || false
    };

    // 如果原证书是默认证书，需要更新原证书为非默认
    if (originalCertInfo.isDefault) {
      originalCertInfo.isDefault = false;
      fs.writeFileSync(jsonFilePath, serializeSanitizedCertificateMetadata(originalCertInfo));
    }
    
    // 保存新证书信息
    fs.writeFileSync(
      path.join(process.cwd(), 'data', 'root-certificates', `${newId}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return {
      success: true,
      message: '根证书续期成功',
      certificate: certInfo,
      originalCertificate: sanitizeCertificateMetadata(originalCertInfo)
    };
  } catch (error: any) {
    console.error('根证书续期失败:', error);
    return {
      success: false,
      message: `根证书续期失败: ${error.message}`
    };
  }
});
