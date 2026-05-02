import { createError, type H3Event } from 'h3';
import { getValidSession, isAuthEnabled } from './auth';

export function requireSettingsAccess(event: H3Event) {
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
