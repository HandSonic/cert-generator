import { getValidSession, isAuthEnabled } from '../utils/auth';

const PUBLIC_PREFIXES = [
  '/_nuxt/',
  '/__nuxt',
  '/favicon.ico',
  '/robots.txt',
  '/api/auth/'
];

const PUBLIC_PAGES = new Set([
  '/login',
  '/login/'
]);

function acceptsHtml(event: any) {
  const accept = getHeader(event, 'accept') || '';
  return accept.includes('text/html');
}

function isPublicPath(pathname: string) {
  return PUBLIC_PAGES.has(pathname) || PUBLIC_PREFIXES.some(prefix => pathname.startsWith(prefix));
}

export default defineEventHandler((event) => {
  if (!isAuthEnabled()) {
    return;
  }

  const url = getRequestURL(event);
  const pathname = url.pathname;
  if (isPublicPath(pathname)) {
    return;
  }

  if (pathname === '/api/initialization' && getMethod(event) === 'GET') {
    return;
  }

  if (getValidSession(event)) {
    return;
  }

  if (pathname.startsWith('/api/')) {
    const message = '请先登录';
    throw createError({
      statusCode: 401,
      statusMessage: message,
      data: { message }
    });
  }

  if (acceptsHtml(event)) {
    return sendRedirect(event, `/login?redirect=${encodeURIComponent(`${pathname}${url.search}`)}`, 302);
  }

  const message = '请先登录';
  throw createError({
    statusCode: 401,
    statusMessage: message,
    data: { message }
  });
});
