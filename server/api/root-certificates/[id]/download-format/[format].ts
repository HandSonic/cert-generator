import fs from 'fs';
import path from 'path';
import { convertCertificate } from '../../../../utils/certificate';
import { safeAttachmentFilename } from '../../../../utils/http';
import { validateAndGetId } from '../../../utils/validate';

// 支持的下载格式
const SUPPORTED_FORMATS = ['pem', 'der', 'pkcs12', 'pfx', 'pkcs7', 'p7b', 'pkcs1', 'pkcs8'] as const;
type SupportedFormat = typeof SUPPORTED_FORMATS[number];

// 格式到MIME类型的映射
const FORMAT_MIME_TYPES: Record<SupportedFormat, string> = {
  'pem': 'application/x-pem-file',
  'der': 'application/x-x509-ca-cert',
  'pkcs12': 'application/x-pkcs12',
  'pfx': 'application/x-pkcs12',
  'pkcs7': 'application/x-pkcs7-certificates',
  'p7b': 'application/x-pkcs7-certificates',
  'pkcs1': 'application/x-pem-file',
  'pkcs8': 'application/x-pem-file'
};

// 格式到文件扩展名的映射
const FORMAT_EXTENSIONS: Record<SupportedFormat, string> = {
  'pem': '.pem',
  'der': '.der',
  'pkcs12': '.p12',
  'pfx': '.pfx',
  'pkcs7': '.p7b',
  'p7b': '.p7b',
  'pkcs1': '.key',
  'pkcs8': '.key'
};

export default defineEventHandler(async (event) => {
  const formatParam = event.context.params?.format?.toLowerCase();

  const [id, idError] = validateAndGetId(event.context.params?.id);
  if (idError) return idError;
  
  if (!formatParam || !SUPPORTED_FORMATS.includes(formatParam as SupportedFormat)) {
    return { 
      success: false, 
      message: `不支持的格式: ${formatParam}。支持的格式: ${SUPPORTED_FORMATS.join(', ')}` 
    };
  }
  
  // 确保格式是支持的格式之一
  const format = formatParam as SupportedFormat;
  
  // 根证书JSON文件路径
  const jsonFilePath = path.join(process.cwd(), 'data', 'root-certificates', `${id}.json`);
  
  // 检查证书是否存在
  if (!fs.existsSync(jsonFilePath)) {
    return { 
      success: false, 
      message: '根证书不存在' 
    };
  }
  
  try {
    // 获取证书信息以获取通用名称
    const certInfo = JSON.parse(fs.readFileSync(jsonFilePath, 'utf-8'));
    
    // 使用证书工具将证书转换为请求的格式
    const { data: convertedData, password } = await convertCertificate(id, format, true); // true表示这是根证书

    // 设置响应头，确保正确的内容类型和文件名
    setHeader(event, 'Content-Type', FORMAT_MIME_TYPES[format]);
    setHeader(event, 'Content-Disposition', `attachment; filename="root-${safeAttachmentFilename(certInfo.commonName, id)}${FORMAT_EXTENSIONS[format]}"`);

    // 如果是PKCS12/PFX格式，在响应头中返回密码
    if (password) {
      setHeader(event, 'X-PKCS12-Password', password);
    }

    // 返回二进制数据
    return convertedData;
  } catch (error: any) {
    console.error(`转换根证书 ${id} 到 ${format} 格式失败:`, error);
    
    // 返回错误信息
    event.node.res.statusCode = 500;
    return { 
      success: false, 
      message: `转换根证书失败: ${error.message}` 
    };
  }
});
