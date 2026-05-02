import { clearLocalUser, clearLoginSession, getAuthStatus, getValidSession } from '../../utils/auth';

export default defineEventHandler((event) => {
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
      statusMessage: '当前账号由环境变量托管，不能在设置页删除'
    });
  }

  if (status.enabled && !getValidSession(event)) {
    throw createError({
      statusCode: 401,
      statusMessage: '请先登录'
    });
  }

  clearLocalUser();
  clearLoginSession(event);

  return {
    success: true,
    auth: getAuthStatus(event)
  };
});
