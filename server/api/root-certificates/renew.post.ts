import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createRootCertificate } from '../../utils/certificate';
import { sanitizeCertificateMetadata, serializeSanitizedCertificateMetadata } from '../../utils/cert-metadata';
import { validateAndGetId } from '../utils/validate';

export default defineEventHandler(async (event) => {
  try {
    // 解析请求体
    const { rootCertId, validityPeriod, keyAlgorithm } = await readBody(event);
    
    const [validRootCertId, idError] = validateAndGetId(rootCertId);
    if (idError) return idError;
    
    // 确保有效期是数字
    const days = parseInt(validityPeriod) || 3650; // 默认10年
    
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
    
    // 使用原证书算法或指定的新算法
    const useKeyAlgorithm = keyAlgorithm || originalCertInfo.keyAlgorithm || 'rsa2048';
    
    // 创建新的根证书
    const certOptions = {
      id: newId,
      commonName: originalCertInfo.commonName,
      organization: originalCertInfo.organization,
      organizationalUnit: originalCertInfo.organizationalUnit || '',
      country: originalCertInfo.country,
      state: originalCertInfo.state,
      locality: originalCertInfo.locality,
      validityPeriod: days,
      keyAlgorithm: useKeyAlgorithm,
      extensions: {
        basicConstraints: {
          ca: true,
          pathLength: originalCertInfo.pathLength
        },
        keyUsage: ['keyCertSign', 'cRLSign', 'digitalSignature']
      }
    };
    
    // 创建根证书
    const { key, cert } = await createRootCertificate(certOptions);
    
    // 创建证书信息
    const now = new Date();
    const expiryDate = new Date();
    expiryDate.setDate(now.getDate() + days);
    
    // 构建新的证书信息对象
    const certInfo = {
      id: newId,
      commonName: certOptions.commonName,
      organization: certOptions.organization,
      organizationalUnit: certOptions.organizationalUnit,
      country: certOptions.country,
      state: certOptions.state,
      locality: certOptions.locality,
      createdAt: now.toISOString(),
      expiryDate: expiryDate.toISOString(),
      validityPeriod: days,
      isRootCA: true,
      renewedFromId: validRootCertId,
      keyAlgorithm: useKeyAlgorithm,
      // 只有在原证书是默认证书时才继承默认标记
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
