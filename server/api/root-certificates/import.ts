import fs from 'fs';
import path from 'path';
import { importRootCertificate } from '../../utils/certificate';

// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');
const MAX_IMPORT_BYTES = 1024 * 1024 * 2;

export default defineEventHandler(async (event) => {
  if (event.method !== 'POST') {
    return { 
      success: false, 
      message: '仅支持POST请求方法' 
    };
  }
  
  try {
    let certData: Buffer | null = null;
    let keyData: Buffer | null = null;

    // 兼容两种导入方式：multipart 文件上传 / JSON 文本粘贴
    const contentTypeHeader = event.node.req.headers['content-type'];
    const contentType = Array.isArray(contentTypeHeader) ? contentTypeHeader.join(';') : (contentTypeHeader || '');
    if (contentType.includes('multipart/form-data')) {
      // 获取上传的文件
      const formData = await readMultipartFormData(event);
      
      if (!formData) {
        return { 
          success: false, 
          message: '未接收到文件数据' 
        };
      }
      
      // 获取证书和私钥文件
      const certFile = formData.find(part => part.name === 'cert');
      const keyFile = formData.find(part => part.name === 'key');
      
      if (!certFile || !keyFile) {
        return { 
          success: false, 
          message: '需要同时上传证书文件(cert)和私钥文件(key)' 
        };
      }

      certData = Buffer.from(certFile.data);
      keyData = Buffer.from(keyFile.data);
    } else {
      const body = await readBody<{ certContent?: string; keyContent?: string }>(event);

      if (!body?.certContent || !body?.keyContent) {
        return {
          success: false,
          message: '需要同时提供证书内容(certContent)和私钥内容(keyContent)'
        };
      }

      certData = Buffer.from(body.certContent, 'utf-8');
      keyData = Buffer.from(body.keyContent, 'utf-8');
    }

    if (!certData || !keyData) {
      return {
        success: false,
        message: '未接收到证书或私钥数据'
      };
    }

    if (certData.length > MAX_IMPORT_BYTES || keyData.length > MAX_IMPORT_BYTES) {
      return {
        success: false,
        message: '证书和私钥文件均不能超过 2MB'
      };
    }

    // 导入根证书
    const rootCert = await importRootCertificate(certData, keyData);
    
    // 计算过期日期（基于证书信息中的notAfter）
    const now = new Date();
    const notAfterDate = new Date(rootCert.notAfter);
    
    // 保存证书信息
    const certInfo = {
      id: rootCert.id,
      commonName: rootCert.commonName,
      organization: rootCert.organization,
      createdAt: now.toISOString(),
      expiryDate: notAfterDate.toISOString(),
      isRootCA: true,
      isImported: true,
      keyAlgorithm: rootCert.keyAlgorithm
    };
    
    // 保存证书信息到JSON文件
    fs.writeFileSync(
      path.join(ROOT_CERTS_DIR, `${rootCert.id}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return { 
      success: true, 
      certificate: certInfo 
    };
  } catch (error: any) {
    console.error('导入根证书失败:', error);
    return { 
      success: false, 
      message: '导入根证书失败: ' + error.message 
    };
  }
});
