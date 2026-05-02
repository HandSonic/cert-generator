import { createLoginSession, getAuthStatus, verifyCredentials } from '../../utils/auth';

export default defineEventHandler(async (event) => {
  const status = getAuthStatus(event);
  if (!status.enabled) {
    const message = '登录未启用';
    throw createError({
      statusCode: 400,
      statusMessage: message,
      data: { message }
    });
  }

  const body = await readBody<{ username?: string; password?: string }>(event);
  const username = body.username || '';
  const password = body.password || '';

  if (!verifyCredentials(username, password)) {
    const message = '用户名或密码错误';
    throw createError({
      statusCode: 401,
      statusMessage: message,
      data: { message }
    });
  }

  createLoginSession(event, username);

  return {
    success: true,
    auth: {
      ...getAuthStatus(event),
      authenticated: true
    }
  };
});
