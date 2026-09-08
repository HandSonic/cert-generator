import createCertificateHandler from './index.post';
import fs from 'fs';
import path from 'path';
import { sanitizeCertificateMetadata } from '../../utils/cert-metadata';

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
  if (event.method === 'POST') return createCertificateHandler(event);

  // 其他请求方法不支持
  return { 
    success: false, 
    message: '不支持的请求方法' 
  };
});
