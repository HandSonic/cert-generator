// 预设的证书模板
export const certificateTemplates = [
  {
    id: 'standard-server',
    name: '标准服务器证书',
    description: '适用于常规Web服务器的SSL/TLS证书',
    type: 'server',
    template: {
      organizationalUnit: '服务器证书',
      keyUsage: ['digitalSignature', 'keyEncipherment'],
      extendedKeyUsage: ['serverAuth', 'clientAuth'],
      keyAlgorithm: 'rsa2048',
      validityValue: 1,
      validityUnit: 'years',
      basicConstraints: {
        ca: false,
        pathLength: null
      }
    }
  },
  {
    id: 'wildcard',
    name: '通配符证书',
    description: '保护主域名及其所有子域名的证书',
    type: 'server',
    template: {
      organizationalUnit: '通配符证书',
      keyUsage: ['digitalSignature', 'keyEncipherment'],
      extendedKeyUsage: ['serverAuth', 'clientAuth'],
      keyAlgorithm: 'rsa2048',
      validityValue: 1,
      validityUnit: 'years',
      basicConstraints: {
        ca: false,
        pathLength: null
      }
    }
  },
  {
    id: 'intermediate-ca',
    name: '中间CA证书',
    description: '可以签发其他证书的中间证书颁发机构',
    type: 'ca',
    template: {
      organizationalUnit: '证书颁发机构',
      keyUsage: ['digitalSignature', 'keyCertSign', 'cRLSign'],
      extendedKeyUsage: [],
      keyAlgorithm: 'rsa4096',
      validityValue: 5,
      validityUnit: 'years',
      basicConstraints: {
        ca: true,
        pathLength: 0
      }
    }
  },
  {
    id: 'client-auth',
    name: '客户端身份验证证书',
    description: '用于客户端身份验证的个人证书',
    type: 'client',
    template: {
      organizationalUnit: '客户端证书',
      keyUsage: ['digitalSignature', 'keyEncipherment'],
      extendedKeyUsage: ['clientAuth'],
      keyAlgorithm: 'rsa2048',
      validityValue: 1,
      validityUnit: 'years',
      basicConstraints: {
        ca: false,
        pathLength: null
      }
    }
  },
  {
    id: 'code-signing',
    name: '代码签名证书',
    description: '用于数字签名软件和代码的证书',
    type: 'special',
    template: {
      organizationalUnit: '代码签名证书',
      keyUsage: ['digitalSignature'],
      extendedKeyUsage: ['codeSigning'],
      keyAlgorithm: 'rsa4096',
      validityValue: 3,
      validityUnit: 'years',
      basicConstraints: {
        ca: false,
        pathLength: null
      }
    }
  },
  {
    id: 'email-security',
    name: '电子邮件安全证书',
    description: '用于电子邮件加密和签名的证书',
    type: 'special',
    template: {
      organizationalUnit: '电子邮件证书',
      keyUsage: ['digitalSignature', 'keyEncipherment', 'dataEncipherment'],
      extendedKeyUsage: ['emailProtection'],
      keyAlgorithm: 'rsa2048',
      validityValue: 1,
      validityUnit: 'years',
      basicConstraints: {
        ca: false,
        pathLength: null
      }
    }
  },
  {
    id: 'root-ca',
    name: '根CA证书',
    description: '自签名根证书颁发机构',
    type: 'ca',
    template: {
      organizationalUnit: '根证书颁发机构',
      keyUsage: ['digitalSignature', 'keyCertSign', 'cRLSign'],
      extendedKeyUsage: [],
      keyAlgorithm: 'rsa4096',
      validityValue: 10,
      validityUnit: 'years',
      basicConstraints: {
        ca: true,
        pathLength: null
      }
    }
  },
  {
    id: 'sm2-server-cert',
    name: '国密服务器证书',
    description: '符合国密标准的服务器SSL/TLS证书',
    type: 'server',
    template: {
      keyAlgorithm: 'sm2',
      validityValue: 365,
      validityUnit: 'days',
      keyUsage: ['digitalSignature', 'keyEncipherment'],
      extendedKeyUsage: ['serverAuth'],
      basicConstraints: {
        ca: false
      }
    }
  },
  {
    id: 'sm2-wildcard-cert',
    name: '国密通配符证书',
    description: '支持多个子域名的国密SSL/TLS证书',
    type: 'server',
    template: {
      keyAlgorithm: 'sm2',
      validityValue: 365,
      validityUnit: 'days',
      keyUsage: ['digitalSignature', 'keyEncipherment'],
      extendedKeyUsage: ['serverAuth'],
      basicConstraints: {
        ca: false
      }
    }
  },
  {
    id: 'sm2-client-auth',
    name: '国密客户认证证书',
    description: '符合国密标准的客户端认证证书',
    type: 'client',
    template: {
      keyAlgorithm: 'sm2',
      validityValue: 365,
      validityUnit: 'days',
      keyUsage: ['digitalSignature'],
      extendedKeyUsage: ['clientAuth'],
      basicConstraints: {
        ca: false
      }
    }
  },
  {
    id: 'sm2-code-signing',
    name: '国密代码签名证书',
    description: '符合国密标准的代码签名证书',
    type: 'codesign',
    template: {
      keyAlgorithm: 'sm2',
      validityValue: 365,
      validityUnit: 'days',
      keyUsage: ['digitalSignature'],
      extendedKeyUsage: ['codeSigning'],
      basicConstraints: {
        ca: false
      }
    }
  },
  {
    id: 'sm2-email-cert',
    name: '国密电子邮件证书',
    description: '符合国密标准的电子邮件安全证书',
    type: 'email',
    template: {
      keyAlgorithm: 'sm2',
      validityValue: 365,
      validityUnit: 'days',
      keyUsage: ['digitalSignature', 'keyEncipherment', 'dataEncipherment'],
      extendedKeyUsage: ['emailProtection'],
      basicConstraints: {
        ca: false
      }
    }
  },
  {
    id: 'sm2-root-ca',
    name: '国密根CA证书',
    description: '符合国密标准的根证书颁发机构证书',
    type: 'ca',
    template: {
      keyAlgorithm: 'sm2',
      validityValue: 3650,
      validityUnit: 'days',
      keyUsage: ['keyCertSign', 'cRLSign', 'digitalSignature'],
      basicConstraints: {
        ca: true,
        pathLength: 2
      }
    }
  }
];

const templateAliases: Record<string, string> = {
  'wildcard-cert': 'wildcard',
  'email-cert': 'email-security'
};

export function getCertificateTemplate(id: string) {
  const canonicalId = templateAliases[id] || id;
  return certificateTemplates.find(template => template.id === canonicalId);
}
