import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { sanitizeCertificateMetadata } from '../../utils/cert-metadata';
import { createRootCertificate, getAllRootCertificates } from '../../utils/certificate';

// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');

// 确保目录存在
if (!fs.existsSync(ROOT_CERTS_DIR)) {
  fs.mkdirSync(ROOT_CERTS_DIR, { recursive: true });
}

export default defineEventHandler(async (event) => {
  // 处理 GET 请求 - 获取所有根证书
  if (event.method === 'GET') {
    try {
      const certificates = [];
      
      // 读取所有根证书文件
      const files = fs.readdirSync(ROOT_CERTS_DIR).filter(file => file.endsWith('.json'));
      
      for (const file of files) {
        const filePath = path.join(ROOT_CERTS_DIR, file);
        const fileContent = fs.readFileSync(filePath, 'utf-8');
        const certificate = JSON.parse(fileContent);
        certificates.push(sanitizeCertificateMetadata(certificate));
      }
      
      return { 
        success: true, 
        certificates 
      };
    } catch (error: any) {
      console.error('获取根证书列表失败:', error);
      return { 
        success: false, 
        message: '获取根证书列表失败' 
      };
    }
  }
  
  // 处理 POST 请求 - 创建新的根证书
  if (event.method === 'POST') {
    try {
      const body = await readBody(event);

      if (!body?.commonName) {
        return {
          success: false,
          message: '通用名称不能为空'
        };
      }
      
      // 生成根证书ID
      const id = randomUUID();

      const validityPeriod = parseInt(body.validityPeriod) || 3650;
      const keyAlgorithm = body.keyAlgorithm || 'rsa2048';
      
      // 生成根证书
      const certificate = await createRootCertificate({
        commonName: body.commonName,
        organization: body.organization || '',
        organizationalUnit: body.organizationalUnit || '',
        country: body.country || '',
        state: body.state || '',
        locality: body.locality || '',
        validityPeriod,
        keyAlgorithm,
        extensions: body.extensions,
        id
      });
      
      // 计算过期日期
      const now = new Date();
      const expiryDate = new Date();
      expiryDate.setDate(now.getDate() + validityPeriod);
      
      // 存储证书信息
      const certInfo = {
        id,
        commonName: body.commonName,
        organization: body.organization || '',
        organizationalUnit: body.organizationalUnit || '',
        country: body.country || '',
        state: body.state || '',
        locality: body.locality || '',
        createdAt: now.toISOString(),
        expiryDate: expiryDate.toISOString(),
        validityPeriod,
        isRootCA: true,
        keyAlgorithm
      };
      
      // 保存证书信息到JSON文件
      fs.writeFileSync(
        path.join(ROOT_CERTS_DIR, `${id}.json`),
        JSON.stringify(certInfo, null, 2)
      );
      
      return { 
        success: true, 
        certificate: certInfo 
      };
    } catch (error: any) {
      console.error('生成根证书失败:', error);
      return { 
        success: false, 
        message: '生成根证书失败: ' + error.message 
      };
    }
  }
  
  // 其他请求方法不支持
  return { 
    success: false, 
    message: '不支持的请求方法' 
  };
});
