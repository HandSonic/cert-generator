import { clearLoginSession, getAuthStatus } from '../../utils/auth';

export default defineEventHandler((event) => {
  clearLoginSession(event);

  return {
    success: true,
    auth: getAuthStatus(event)
  };
});
