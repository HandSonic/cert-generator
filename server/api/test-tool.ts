import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export default defineEventHandler(async (event) => {
  const query = getQuery(event);
  const tool = query.tool as string;
  const toolPath = query.path as string;

  if (!tool || !toolPath) {
    throw createError({
      statusCode: 400,
      statusMessage: '缺少必要参数: tool 和 path'
    });
  }

  // 验证工具类型
  if (tool !== 'openssl' && tool !== 'gmssl') {
    throw createError({
      statusCode: 400,
      statusMessage: '不支持的工具类型，只支持 openssl 或 gmssl'
    });
  }

  try {
    // 测试工具是否可用
    const { stdout } = await execFileAsync(toolPath, ['version']);

    // 验证工具类型
    if (tool === 'openssl' && !stdout.toLowerCase().includes('openssl')) {
      throw new Error('提供的路径不是有效的 OpenSSL 工具');
    }

    if (tool === 'gmssl' && !stdout.toLowerCase().includes('gmssl')) {
      throw new Error('提供的路径不是有效的 GmSSL 工具');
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
