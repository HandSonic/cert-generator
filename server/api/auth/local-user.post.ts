import {
  createLocalUser,
  createLoginSession,
  getAuthStatus,
  getValidSession,
  isAuthEnabled
} from '../../utils/auth';

export default defineEventHandler(async (event) => {
  if (process.env.ENABLE_SETTINGS !== 'true') {
    throw createError({
      statusCode: 403,
      statusMessage: '系统设置未开放'
    });
  }

  const status = getAuthStatus(event);
  if (status.envManaged) {
    throw createError({
      statusCode: 400,
      statusMessage: '当前账号由环境变量托管，不能在设置页修改'
    });
  }

  if (isAuthEnabled() && !getValidSession(event)) {
    throw createError({
      statusCode: 401,
      statusMessage: '请先登录'
    });
  }

  const body = await readBody<{ username?: string; password?: string }>(event);
  const auth = createLocalUser(body.username || '', body.password || '');
  createLoginSession(event, auth.username);

  return {
    success: true,
    auth: {
      ...getAuthStatus(event),
      authenticated: true
    }
  };
});
