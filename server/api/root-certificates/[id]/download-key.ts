import fs from 'fs';
import path from 'path';
import { safeAttachmentFilename } from '../../../utils/http';
import { validateAndGetId } from '../../utils/validate';

export default defineEventHandler(async (event) => {

  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;
  
  // 根证书私钥文件路径
  const keyPath = path.join(process.cwd(), 'data', 'root-certificates', `${id}.key`);
  const jsonFilePath = path.join(process.cwd(), 'data', 'root-certificates', `${id}.json`);
  
  // 检查私钥是否存在
  if (!fs.existsSync(keyPath)) {
    return { 
      success: false, 
      message: '根证书私钥不存在' 
    };
  }
  
  try {
    // 获取证书信息以获取通用名称
    let commonName = id;
    if (fs.existsSync(jsonFilePath)) {
      const certInfo = JSON.parse(fs.readFileSync(jsonFilePath, 'utf-8'));
      commonName = certInfo.commonName || id;
    }
    
    // 读取私钥文件
    const keyData = fs.readFileSync(keyPath);
    
    // 设置响应头
    setResponseHeader(event, 'Content-Type', 'application/x-pem-file');
    setResponseHeader(event, 'Content-Disposition', `attachment; filename="root-${safeAttachmentFilename(commonName, id)}-${id}.key"`);
    
    return keyData;
  } catch (error: any) {
    console.error(`下载根证书私钥 ${id} 失败:`, error);
    return { 
      success: false, 
      message: `下载根证书私钥失败: ${error.message}` 
    };
  }
});
