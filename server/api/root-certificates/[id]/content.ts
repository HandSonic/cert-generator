import fs from 'fs';
import path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { validateAndGetId } from '../../utils/validate';
import { getSSLToolPath } from '../../../utils/certificate';

const execFileAsync = promisify(execFile);

// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');

export default defineEventHandler(async (event) => {

  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;
  
  // 证书文件路径
  const certFilePath = path.join(ROOT_CERTS_DIR, `${id}.crt`);
  const jsonFilePath = path.join(ROOT_CERTS_DIR, `${id}.json`);
  
  // 检查证书是否存在
  if (!fs.existsSync(certFilePath) || !fs.existsSync(jsonFilePath)) {
    return { 
      success: false, 
      message: '根证书文件不存在' 
    };
  }
  
  try {
    // 使用OpenSSL查看证书内容
    const { stdout } = await execFileAsync(getSSLToolPath(), ['x509', '-in', certFilePath, '-text', '-noout']);
    
    return { 
      success: true, 
      content: stdout
    };
  } catch (error: any) {
    console.error(`获取根证书 ${id} 内容失败:`, error);
    return { 
      success: false, 
      message: '获取根证书内容失败' 
    };
  }
});
