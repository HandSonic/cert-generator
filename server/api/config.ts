import { getConfig, getSSLToolPath, updateConfig } from '../utils/certificate';
import { execFile } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs';
import { getValidSession, isAuthEnabled } from '../utils/auth';

const execFileAsync = promisify(execFile);

export default defineEventHandler(async (event) => {
  // 处理 GET 请求 - 获取配置
  if (event.method === 'GET') {
    return {
      success: true,
      config: getConfig()
    };
  }

  // 处理 POST 请求 - 更新配置
  if (event.method === 'POST') {
    requireSettingsAccess(event);
    try {
      const body = await readBody(event);
      const config = updateConfig(body);

      return {
        success: true,
        config
      };
    } catch (error: any) {
      console.error('更新配置失败:', error);
      return {
        success: false,
        message: '更新配置失败: ' + error.message
      };
    }
  }

  // 处理 PUT 请求 - 测试 OpenSSL 工具路径
  if (event.method === 'PUT') {
    requireSettingsAccess(event);
    try {
      const body = await readBody(event);

      if (!body.tool || body.tool !== 'openssl') {
        return {
          success: false,
          message: '仅支持测试 OpenSSL 工具'
        };
      }

      // 如果没有提供路径，测试当前解析到的 OpenSSL 路径
      const toolPath = body.path || getSSLToolPath();

      // 如果提供的是文件路径，检查文件是否存在；裸命令名交给 PATH 查找
      const isFilePath = typeof body.path === 'string' && (pathIsAbsolute(body.path) || body.path.includes('/') || body.path.includes('\\'));
      if (isFilePath && !fs.existsSync(body.path)) {
        return {
          success: false,
          message: `找不到工具路径: ${body.path}`
        };
      }

      // 尝试执行版本命令来测试工具
      try {
        const { stdout } = await execFileAsync(toolPath, ['version'], { timeout: 5000, maxBuffer: 1024 * 64 });
        return {
          success: true,
          message: body.path ? `工具路径有效: ${body.path}` : '系统 PATH 中的 OpenSSL 可用',
          version: stdout.trim()
        };
      } catch (execError: any) {
        return {
          success: false,
          message: body.path
            ? `工具路径存在但执行失败: ${safeErrorMessage(execError)}`
            : `系统 PATH 中未找到 OpenSSL: ${safeErrorMessage(execError)}`
        };
      }
    } catch (error: any) {
      console.error('测试工具路径失败:', error);
      return {
        success: false,
        message: '测试工具路径失败: ' + error.message
      };
    }
  }

  return {
    success: false,
    message: '不支持的请求方法'
  };
});

function pathIsAbsolute(value: string) {
  return value.startsWith('/') || /^[a-zA-Z]:[\\/]/.test(value);
}

function requireSettingsAccess(event: any) {
  if (process.env.ENABLE_SETTINGS !== 'true') {
    const message = '系统设置未开放';
    throw createError({
      statusCode: 403,
      statusMessage: message,
      data: { message }
    });
  }

  if (isAuthEnabled() && !getValidSession(event)) {
    const message = '请先登录';
    throw createError({
      statusCode: 401,
      statusMessage: message,
      data: { message }
    });
  }
}

function safeErrorMessage(error: any) {
  if (error?.killed || error?.signal === 'SIGTERM') {
    return '执行超时';
  }
  if (error?.code === 'ENOENT') {
    return '找不到 OpenSSL 可执行文件';
  }
  return 'OpenSSL 执行失败';
}
