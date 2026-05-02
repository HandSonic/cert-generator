import { execFile } from 'child_process';
import { promisify } from 'util';
import { getSSLToolPath } from '../utils/certificate';
import { requireSettingsAccess } from '../utils/settings-access';

const execFileAsync = promisify(execFile);

export default defineEventHandler(async (event) => {
  requireSettingsAccess(event);

  const query = getQuery(event);
  const tool = query.tool as string;
  const toolPath = (query.path as string) || getSSLToolPath();

  if (!tool) {
    const message = '缺少必要参数: tool';
    throw createError({
      statusCode: 400,
      statusMessage: message,
      data: { message }
    });
  }

  // 验证工具类型
  if (tool !== 'openssl') {
    const message = '不支持的工具类型，只支持 openssl';
    throw createError({
      statusCode: 400,
      statusMessage: message,
      data: { message }
    });
  }

  try {
    // 测试工具是否可用
    const { stdout } = await execFileAsync(toolPath, ['version'], { timeout: 5000, maxBuffer: 1024 * 64 });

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

    const message = `测试 ${tool} 失败: ${safeErrorMessage(error)}`;
    throw createError({
      statusCode: 500,
      statusMessage: message,
      data: { message }
    });
  }
});

function safeErrorMessage(error: any) {
  if (error?.killed || error?.signal === 'SIGTERM') {
    return '执行超时';
  }
  if (error?.code === 'ENOENT') {
    return '找不到 OpenSSL 可执行文件';
  }
  return 'OpenSSL 执行失败';
}
