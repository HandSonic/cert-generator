import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';
import { createCertificate } from '../../utils/certificate';
import { sanitizeCertificateMetadata } from '../../utils/cert-metadata';
import { validateAndGetId } from '../utils/validate';

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates');
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');

// 确保证书目录存在
if (!fs.existsSync(CERTS_DIR)) {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
}

// 确保根证书目录存在
if (!fs.existsSync(ROOT_CERTS_DIR)) {
  fs.mkdirSync(ROOT_CERTS_DIR, { recursive: true });
}

// 获取所有证书
export default defineEventHandler(async (event) => {
  // 处理 GET 请求 - 获取所有证书
  if (event.method === 'GET') {
    try {
      const certificates = [];
      
      // 读取并解析所有证书文件
      const files = fs.readdirSync(CERTS_DIR).filter(file => file.endsWith('.json'));
      
      for (const file of files) {
        const filePath = path.join(CERTS_DIR, file);
        const fileContent = fs.readFileSync(filePath, 'utf-8');
        const certificate = JSON.parse(fileContent);
        certificates.push(sanitizeCertificateMetadata(certificate));
      }
      
      return { 
        success: true, 
        certificates 
      };
    } catch (error: any) {
      console.error('获取证书列表失败:', error);
      return { 
        success: false, 
        message: '获取证书列表失败' 
      };
    }
  }
  
  // 处理 POST 请求 - 生成新证书
  if (event.method === 'POST') {
    try {
      const body = await readBody(event);

      if (!body?.commonName) {
        return {
          success: false,
          message: '通用名称(Common Name)不能为空'
        };
      }
      
      // 生成证书ID
      const id = randomUUID();

      const validityPeriod = parseInt(body.validityPeriod) || 365;
      const keyAlgorithm = body.keyAlgorithm || 'rsa2048';
      let rootCertId: string | undefined;
      if (body.rootCertId) {
        const [validRootCertId, idError] = validateAndGetId(body.rootCertId);
        if (idError) return idError;
        rootCertId = validRootCertId;
      }

      // 生成证书（使用根证书签发或自签名）
      await createCertificate({
        id,
        commonName: body.commonName,
        organization: body.organization || '',
        organizationalUnit: body.organizationalUnit || '',
        country: body.country || '',
        state: body.state || '',
        locality: body.locality || '',
        validityPeriod,
        rootCertId,
        keyAlgorithm,
        extensions: body.extensions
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
        isRootCA: false,
        signedByRootId: rootCertId || null,
        keyAlgorithm
      };
      
      // 保存证书信息到JSON文件
      fs.writeFileSync(
        path.join(CERTS_DIR, `${id}.json`),
        JSON.stringify(certInfo, null, 2)
      );
      
      return { 
        success: true, 
        certificate: certInfo 
      };
    } catch (error: any) {
      console.error('生成证书失败:', error);
      return { 
        success: false, 
        message: '生成证书失败: ' + error.message 
      };
    }
  }
  
  // 其他请求方法不支持
  return { 
    success: false, 
    message: '不支持的请求方法' 
  };
});
