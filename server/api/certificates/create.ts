// 导入证书生成函数
import { createCertificate, createRootCertificate, normalizeCertificateOptions, readCertificateMetadata } from '../../utils/certificate';
import { randomUUID } from 'crypto';
import path from 'path';
import fs from 'fs';
import { validateAndGetId } from '../utils/validate';
import { sanitizeCertificateMetadata } from '../../utils/cert-metadata';

export default defineEventHandler(async (event) => {
  try {
    const body = await readBody(event);
    
    // 验证必需字段
    const requiredFields = ['commonName', 'organization', 'organizationalUnit', 'country', 'state', 'locality', 'validityPeriod'];
    
    for (const field of requiredFields) {
      if (!body[field]) {
        const message = `缺少必填字段: ${field}`;
        throw createError({
          statusCode: 400,
          statusMessage: message,
          data: { message }
        });
      }
    }
    
    // 检查是否指定了根证书ID
    if (body.rootCertId) {
      const [rootCertId, idError] = validateAndGetId(body.rootCertId);
      if (idError) {
        const message = idError.message;
        throw createError({
          statusCode: 400,
          statusMessage: message,
          data: { message }
        });
      }
      // 获取根证书信息
      const rootCertPath = path.join(process.cwd(), 'data', 'root-certificates', `${rootCertId}.json`);
      
      if (!fs.existsSync(rootCertPath)) {
        const message = `指定的根证书不存在: ${body.rootCertId}`;
        throw createError({
          statusCode: 400,
          statusMessage: message,
          data: { message }
        });
      }
      
      // 读取根证书信息
      const rootCertInfo = JSON.parse(fs.readFileSync(rootCertPath, 'utf-8'));
      
      // 检查算法兼容性：如果选择了SM2算法，必须使用SM2根证书
      if (body.keyAlgorithm === 'sm2' && rootCertInfo.keyAlgorithm !== 'sm2') {
        const message = '使用SM2算法时必须选择国密SM2根证书';
        throw createError({
          statusCode: 400,
          statusMessage: message,
          data: { message }
        });
      }
      
      // 如果根证书是SM2算法，但当前选择的不是SM2，也要报错
      if (rootCertInfo.keyAlgorithm === 'sm2' && body.keyAlgorithm !== 'sm2') {
        const message = '国密SM2根证书只能用于签发SM2算法的证书';
        throw createError({
          statusCode: 400,
          statusMessage: message,
          data: { message }
        });
      }
    }
    
    // 生成唯一ID
    const id = randomUUID();
    
    const isRootCA = body.isRootCA === true;
    if (isRootCA && body.rootCertId) {
      throw createError({ statusCode: 400, statusMessage: '根证书创建不支持 rootCertId，请通过普通证书的 CA 扩展创建中间证书' });
    }
    const options = normalizeCertificateOptions({
      id,
      commonName: body.commonName,
      organization: body.organization,
      organizationalUnit: body.organizationalUnit,
      country: body.country,
      state: body.state,
      locality: body.locality,
      validityPeriod: body.validityPeriod,
      rootCertId: body.rootCertId,
      keyAlgorithm: body.keyAlgorithm || 'rsa2048',
      extensions: body.extensions
    }, isRootCA);

    if (isRootCA) await createRootCertificate(options);
    else await createCertificate(options);

    const certInfo = {
      id,
      ...await readCertificateMetadata(id, isRootCA),
      isRootCA,
      signedByRootId: body.rootCertId || null,
      rootCertId: body.rootCertId || null
    };

    // 保存证书信息到JSON文件中
    const baseDir = isRootCA ? path.join(process.cwd(), 'data', 'root-certificates') : path.join(process.cwd(), 'data', 'certificates');
    fs.writeFileSync(
      path.join(baseDir, `${id}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return {
      success: true,
      certificateId: id,
      certificate: sanitizeCertificateMetadata(certInfo)
    };
  } catch (error: any) {
    if (error?.statusCode) {
      throw error;
    }

    console.error('创建证书失败:', error);
    
    const message = `创建证书失败: ${error.message}`;
    throw createError({
      statusCode: 500,
      statusMessage: message,
      data: { message }
    });
  }
});
