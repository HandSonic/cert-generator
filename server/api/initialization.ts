import fs from 'fs';
import path from 'path';
import { ensureDefaultRootCertificate } from '../utils/certificate';

export default defineEventHandler(async (event) => {
  const method = getMethod(event);

  if (method === 'GET') {
    const rootCertsDir = path.join(process.cwd(), 'data', 'root-certificates');
    const jsonFiles = fs.existsSync(rootCertsDir)
      ? fs.readdirSync(rootCertsDir).filter(file => file.endsWith('.json'))
      : [];

    if (!jsonFiles.length) {
      const message = '系统未初始化';
      throw createError({
        statusCode: 503,
        statusMessage: message,
        data: { message }
      });
    }

    return {
      success: true,
      message: '系统已初始化'
    };
  } else if (method === 'POST') {
    // 初始化系统，允许设置默认证书类型
    const body = await readBody(event);
    const keyAlgorithm = body.keyAlgorithm === 'sm2' ? 'sm2' : 'rsa2048';
    
    // 创建默认证书
    try {
      const defaultCertId = await ensureDefaultRootCertificate(keyAlgorithm);
      return {
        success: true,
        defaultRootCertId: defaultCertId,
        message: `系统已初始化，${keyAlgorithm === 'sm2' ? '使用国密SM2算法' : '使用RSA算法'}创建了默认根证书`
      };
    } catch (error: any) {
      console.error('初始化系统失败:', error);
      const message = `初始化系统失败: ${error.message}`;
      throw createError({
        statusCode: 500,
        statusMessage: message,
        data: { message }
      });
    }
  }
  
  const message = '不支持的请求方法';
  throw createError({
    statusCode: 405,
    statusMessage: message,
    data: { message }
  });
});
