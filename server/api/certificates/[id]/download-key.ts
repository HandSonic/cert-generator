import fs from 'fs';
import path from 'path';
import { validateAndGetId } from '../../utils/validate';

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates');

export default defineEventHandler(async (event) => {

  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;
  
  // 私钥文件路径
  const keyFilePath = path.join(CERTS_DIR, `${id}.key`);
  
  // 检查私钥是否存在
  if (!fs.existsSync(keyFilePath)) {
    return { 
      success: false, 
      message: '私钥文件不存在' 
    };
  }
  
  try {
    // 读取私钥文件
    const keyContent = fs.readFileSync(keyFilePath);
    
    // 设置响应头
    setResponseHeader(event, 'Content-Type', 'application/x-pem-file');
    setResponseHeader(event, 'Content-Disposition', `attachment; filename="certificate-${id}.key"`);
    
    // 返回私钥内容
    return keyContent;
  } catch (error: any) {
    console.error(`下载证书私钥 ${id} 失败:`, error);
    return { 
      success: false, 
      message: '下载私钥失败' 
    };
  }
}); 