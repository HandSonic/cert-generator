import { createLoginSession, getAuthStatus, verifyCredentials } from '../../utils/auth';

export default defineEventHandler(async (event) => {
  const status = getAuthStatus(event);
  if (!status.enabled) {
    throw createError({
      statusCode: 400,
      statusMessage: '登录未启用'
    });
  }

  const body = await readBody<{ username?: string; password?: string }>(event);
  const username = body.username || '';
  const password = body.password || '';

  if (!verifyCredentials(username, password)) {
    throw createError({
      statusCode: 401,
      statusMessage: '用户名或密码错误'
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
