import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createRootCertificate } from '../../utils/certificate';

// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');

// 确保目录存在
if (!fs.existsSync(ROOT_CERTS_DIR)) {
  fs.mkdirSync(ROOT_CERTS_DIR, { recursive: true });
}

export default defineEventHandler(async (event) => {
  try {
    // 解析请求体
    const { 
      commonName, 
      organization, 
      organizationalUnit, 
      country, 
      state, 
      locality, 
      validityPeriod,
      keyAlgorithm,
      extensions,
      useGmSSL
    } = await readBody(event);
    
    // 验证必填字段
    if (!commonName) {
      return {
        success: false,
        message: '通用名称不能为空'
      };
    }
    
    // 生成唯一ID
    const id = randomUUID();
    
    // 创建根证书
    const certOptions = {
      id,
      commonName,
      organization: organization || '',
      organizationalUnit: organizationalUnit || '',
      country: country || '',
      state: state || '',
      locality: locality || '',
      validityPeriod: validityPeriod || 3650, // 默认10年
      keyAlgorithm: keyAlgorithm || 'rsa2048',
      extensions,
      useGmSSL: !!useGmSSL // 转换为布尔值
    };
    
    const { key, cert } = await createRootCertificate(certOptions);
    
    // 创建证书信息
    const now = new Date();
    const expiryDate = new Date();
    expiryDate.setDate(now.getDate() + (validityPeriod || 3650));
    
    const certInfo = {
      id,
      commonName,
      organization: organization || '',
      organizationalUnit: organizationalUnit || '',
      country: country || '',
      state: state || '',
      locality: locality || '',
      createdAt: now.toISOString(),
      expiryDate: expiryDate.toISOString(),
      validityPeriod: validityPeriod || 3650,
      isRootCA: true,
      keyAlgorithm: keyAlgorithm || 'rsa2048',
      useGmSSL: !!useGmSSL
    };
    
    // 保存证书信息
    fs.writeFileSync(
      path.join(ROOT_CERTS_DIR, `${id}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return {
      success: true,
      message: '根证书创建成功',
      certificate: certInfo
    };
  } catch (error: any) {
    console.error('根证书创建失败:', error);
    return {
      success: false,
      message: `根证书创建失败: ${error.message}`
    };
  }
}); 