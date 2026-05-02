import {
  createLocalUser,
  createLoginSession,
  getAuthStatus,
  getValidSession,
  isAuthEnabled
} from '../../utils/auth';

export default defineEventHandler(async (event) => {
  if (process.env.ENABLE_SETTINGS !== 'true') {
    const message = '系统设置未开放';
    throw createError({
      statusCode: 403,
      statusMessage: message,
      data: { message }
    });
  }

  const status = getAuthStatus(event);
  if (status.envManaged) {
    const message = '当前账号由环境变量托管，不能在设置页修改';
    throw createError({
      statusCode: 400,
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

  const body = await readBody<{ username?: string; password?: string }>(event);
  let auth;
  try {
    auth = createLocalUser(body.username || '', body.password || '');
  } catch (error: any) {
    throw createError({
      statusCode: 400,
      statusMessage: error.message || '管理员账号信息无效',
      data: {
        message: error.message || '管理员账号信息无效'
      }
    });
  }

  createLoginSession(event, auth.username);

  return {
    success: true,
    auth: {
      ...getAuthStatus(event),
      authenticated: true
    }
  };
});
