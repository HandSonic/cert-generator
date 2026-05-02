import { getAuthStatus } from '../../utils/auth';

export default defineEventHandler((event) => {
  return {
    success: true,
    auth: getAuthStatus(event)
  };
});
