// 导入证书生成函数
import { createCertificate, createRootCertificate } from '../../utils/certificate';
import { randomUUID } from 'crypto';
import path from 'path';
import fs from 'fs';
import { validateAndGetId } from '../utils/validate';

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
    
    // 创建证书选项
    const options: any = {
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
      extensions: body.extensions || {}
    };
    
    // 根据是否有rootCertId决定创建自签名证书还是由CA签名的证书
    let result;
    if (!body.rootCertId && body.isRootCA) {
      // 为根证书添加额外的属性
      options.extensions = {
        basicConstraints: {
          ca: true,
          pathLength: Number(options.extensions?.basicConstraints?.pathLength || 1)
        },
        keyUsage: ['keyCertSign', 'cRLSign', 'digitalSignature']
      };
      result = await createRootCertificate(options);
    } else {
      // 创建普通证书
      result = await createCertificate(options);
    }
    
    // 计算证书过期时间
    const now = new Date();
    const expiryDate = new Date();
    expiryDate.setDate(now.getDate() + body.validityPeriod);
    
    // 创建证书结果信息
    const certInfo = {
      id,
      commonName: body.commonName,
      organization: body.organization,
      organizationalUnit: body.organizationalUnit,
      country: body.country,
      state: body.state,
      locality: body.locality,
      createdAt: now.toISOString(),
      expiryDate: expiryDate.toISOString(),
      validityPeriod: body.validityPeriod,
      keyAlgorithm: body.keyAlgorithm || 'rsa2048',
      certificate: result.cert,
      privateKey: result.key,
      isRootCA: body.isRootCA === true,
      signedByRootId: body.rootCertId || null,
      rootCertId: body.rootCertId || null,
      extensions: body.extensions || {}
    };
    
    // 保存证书信息到JSON文件中
    const baseDir = body.isRootCA ? path.join(process.cwd(), 'data', 'root-certificates') : path.join(process.cwd(), 'data', 'certificates');
    fs.writeFileSync(
      path.join(baseDir, `${id}.json`),
      JSON.stringify(certInfo, null, 2)
    );
    
    return {
      success: true,
      certificateId: id,
      certificate: result.cert,
      privateKey: result.key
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
