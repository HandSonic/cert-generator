import fs from 'fs';
import path from 'path';
import { sanitizeCertificateMetadata } from '../../utils/cert-metadata';
import { validateAndGetId } from '../utils/validate';

// 存储根证书的目录
const ROOT_CERTS_DIR = path.join(process.cwd(), 'data', 'root-certificates');
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates');

export default defineEventHandler(async (event) => {

  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;
  
  // 证书信息文件路径
  const jsonFilePath = path.join(ROOT_CERTS_DIR, `${id}.json`);
  const certFilePath = path.join(ROOT_CERTS_DIR, `${id}.crt`);
  const keyFilePath = path.join(ROOT_CERTS_DIR, `${id}.key`);
  
  // 检查证书是否存在
  if (!fs.existsSync(jsonFilePath)) {
    return { 
      success: false, 
      message: '根证书不存在' 
    };
  }
  
  // 读取证书信息
  const certInfo = sanitizeCertificateMetadata(JSON.parse(fs.readFileSync(jsonFilePath, 'utf-8')));
  
  // 检查是否为默认根证书（不允许删除）
  if (certInfo.isDefault && event.method === 'DELETE') {
    return { 
      success: false, 
      message: '不能删除默认根证书' 
    };
  }
  
  // 处理 GET 请求 - 获取根证书详情
  if (event.method === 'GET') {
    try {
      return { 
        success: true, 
        certificate: certInfo
      };
    } catch (error: any) {
      console.error(`获取根证书 ${id} 失败:`, error);
      return { 
        success: false, 
        message: '获取根证书详情失败' 
      };
    }
  }
  
  // 处理 DELETE 请求 - 删除根证书
  if (event.method === 'DELETE') {
    try {
      const referencingCertificates = fs.existsSync(CERTS_DIR)
        ? fs.readdirSync(CERTS_DIR)
            .filter(file => file.endsWith('.json'))
            .map(file => {
              try {
                return JSON.parse(fs.readFileSync(path.join(CERTS_DIR, file), 'utf-8'));
              } catch {
                return null;
              }
            })
            .filter(cert => cert && (cert.signedByRootId === id || cert.rootCertId === id))
        : [];

      if (referencingCertificates.length > 0) {
        return {
          success: false,
          message: `该根证书仍被 ${referencingCertificates.length} 个证书引用，不能删除`
        };
      }

      // 删除证书文件
      if (fs.existsSync(jsonFilePath)) {
        fs.unlinkSync(jsonFilePath);
      }
      
      if (fs.existsSync(certFilePath)) {
        fs.unlinkSync(certFilePath);
      }
      
      if (fs.existsSync(keyFilePath)) {
        fs.unlinkSync(keyFilePath);
      }
      
      return { 
        success: true, 
        message: '根证书已删除' 
      };
    } catch (error: any) {
      console.error(`删除根证书 ${id} 失败:`, error);
      return { 
        success: false, 
        message: '删除根证书失败' 
      };
    }
  }
  
  // 其他请求方法不支持
  return { 
    success: false, 
    message: '不支持的请求方法' 
  };
});
