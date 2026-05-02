import { execFile } from 'child_process';
import { promisify } from 'util';
import { getSSLToolPath } from '../utils/certificate';

const execFileAsync = promisify(execFile);

export default defineEventHandler(async (event) => {
  const query = getQuery(event);
  const tool = query.tool as string;
  const toolPath = (query.path as string) || getSSLToolPath();

  if (!tool) {
    throw createError({
      statusCode: 400,
      statusMessage: '缺少必要参数: tool'
    });
  }

  // 验证工具类型
  if (tool !== 'openssl') {
    throw createError({
      statusCode: 400,
      statusMessage: '不支持的工具类型，只支持 openssl'
    });
  }

  try {
    // 测试工具是否可用
    const { stdout } = await execFileAsync(toolPath, ['version']);

    // 验证工具类型
    if (!stdout.toLowerCase().includes('openssl')) {
      throw new Error('提供的路径不是有效的 OpenSSL 工具');
    }

    return {
      success: true,
      tool,
      path: toolPath,
      version: stdout.trim()
    };
  } catch (error: any) {
    console.error(`测试 ${tool} 失败:`, error);

    throw createError({
      statusCode: 500,
      statusMessage: `测试 ${tool} 失败: ${error.message}`
    });
  }
});
