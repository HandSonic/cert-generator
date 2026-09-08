import { fetchRemoteCertificateCollections, validateRemoteHost, validateRemotePort } from '../../utils/remote-cert-fetch';
import { isIP } from 'node:net';

interface RequestBody {
  target?: string;
}

function parseRemoteTarget(target: unknown) {
  const rawTarget = typeof target === 'string' ? target.trim() : '';
  if (!rawTarget) {
    throw new Error('请输入网址或主机名');
  }

  const targetWithProtocol = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawTarget)
    ? rawTarget
    : `https://${rawTarget}`;

  let url: URL;
  try {
    url = new URL(targetWithProtocol);
  } catch {
    throw new Error('请输入有效的 HTTPS 网址或主机名');
  }

  if (url.protocol !== 'https:') {
    throw new Error('仅支持 HTTPS 网址');
  }

  if (url.username || url.password) {
    throw new Error('网址不能包含用户名或密码');
  }

  return {
    host: validateRemoteHost(url.hostname),
    port: validateRemotePort(url.port, 443)
  };
}

export default defineEventHandler(async (event) => {
  try {
    const { target } = await readBody<RequestBody>(event);
    const { host, port } = parseRemoteTarget(target);
    const collections = await fetchRemoteCertificateCollections({
      host,
      port,
      servername: host,
      includeGm: true
    });
    const chain = collections[0]?.pems || [];
    const pem = collections
      .flatMap(collection => collection.pems)
      .join('\n\n');

    return {
      success: true,
      certificate: {
        pem,
        chain,
        collections: collections.map(collection => ({
          kind: collection.kind,
          label: collection.label,
          protocol: collection.protocol,
          host: collection.host,
          port: collection.port,
          pem: collection.pems.join('\n\n'),
          chain: collection.pems
        })),
        host,
        port,
        url: `https://${isIP(host) === 6 ? `[${host}]` : host}${port === 443 ? '' : `:${port}`}`
      }
    };
  } catch (error: any) {
    console.error('获取远程证书失败:', error);
    return {
      success: false,
      message: error.message || '获取远程证书失败'
    };
  }
});
