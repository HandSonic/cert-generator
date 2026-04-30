import fs from 'fs';
import path from 'path';
import { validateAndGetId } from '../../utils/validate';

// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');

export default defineEventHandler(async (event) => {

  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;
  
  // 证书文件路径
  const certFilePath = path.join(ROOT_CERTS_DIR, `${id}.crt`);
  
  // 检查证书是否存在
  if (!fs.existsSync(certFilePath)) {
    return { 
      success: false, 
      message: '根证书文件不存在' 
    };
  }
  
  try {
    // 读取证书文件
    const certContent = fs.readFileSync(certFilePath);
    
    // 设置响应头
    setResponseHeader(event, 'Content-Type', 'application/x-x509-ca-cert');
    setResponseHeader(event, 'Content-Disposition', `attachment; filename="root-certificate-${id}.crt"`);
    
    // 返回证书内容
    return certContent;
  } catch (error: any) {
    console.error(`下载根证书 ${id} 失败:`, error);
    return { 
      success: false, 
      message: '下载根证书失败' 
    };
  }
}); 