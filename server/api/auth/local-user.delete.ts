import { clearLocalUser, clearLoginSession, getAuthStatus, getValidSession } from '../../utils/auth';

export default defineEventHandler((event) => {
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
    const message = '当前账号由环境变量托管，不能在设置页删除';
    throw createError({
      statusCode: 400,
      statusMessage: message,
      data: { message }
    });
  }

  if (status.enabled && !getValidSession(event)) {
    const message = '请先登录';
    throw createError({
      statusCode: 401,
      statusMessage: message,
      data: { message }
    });
  }

  clearLocalUser();
  clearLoginSession(event);

  return {
    success: true,
    auth: getAuthStatus(event)
  };
});
