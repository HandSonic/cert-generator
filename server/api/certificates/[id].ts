import fs from 'fs';
import path from 'path';
import { sanitizeCertificateMetadata } from '../../utils/cert-metadata';
import { validateAndGetId } from '../utils/validate';

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates');

export default defineEventHandler(async (event) => {
  // 获取证书ID
  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;

  // 证书信息文件路径
  const jsonFilePath = path.join(CERTS_DIR, `${id}.json`);
  const certFilePath = path.join(CERTS_DIR, `${id}.crt`);
  const keyFilePath = path.join(CERTS_DIR, `${id}.key`);

  // 检查证书是否存在
  if (!fs.existsSync(jsonFilePath)) {
    return {
      success: false,
      message: '证书不存在'
    };
  }

  // 处理 GET 请求 - 获取单个证书详情
  if (event.method === 'GET') {
    try {
      const fileContent = fs.readFileSync(jsonFilePath, 'utf-8');
      const certificate = sanitizeCertificateMetadata(JSON.parse(fileContent));

      // 读取证书文件内容
      if (fs.existsSync(certFilePath)) {
        certificate.certificate = fs.readFileSync(certFilePath, 'utf-8');
      }

      return {
        success: true,
        certificate
      };
    } catch (error: any) {
      console.error(`获取证书 ${id} 失败:`, error);
      return {
        success: false,
        message: '获取证书详情失败'
      };
    }
  }

  // 处理 DELETE 请求 - 删除证书
  if (event.method === 'DELETE') {
    try {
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
        message: '证书已删除'
      };
    } catch (error: any) {
      console.error(`删除证书 ${id} 失败:`, error);
      return {
        success: false,
        message: '删除证书失败'
      };
    }
  }

  // 其他请求方法不支持
  return {
    success: false,
    message: '不支持的请求方法'
  };
});
