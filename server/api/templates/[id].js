import { defineEventHandler, getRouterParam } from 'h3';

// 证书模板数据
const certificateTemplates = [
  {
    id: 'standard-server',
    name: '标准服务器证书',
    description: '用于HTTPS网站和服务器的标准SSL/TLS证书',
    type: 'server',
    template: {
      keyAlgorithm: 'rsa2048',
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
    id: 'wildcard-cert',
    name: '通配符证书',
    description: '支持多个子域名的SSL/TLS证书',
    type: 'server',
    template: {
      keyAlgorithm: 'rsa2048',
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
    id: 'intermediate-ca',
    name: '中间CA证书',
    description: '可以签发其他证书的中间证书颁发机构',
    type: 'ca',
    template: {
      keyAlgorithm: 'rsa4096',
      validityValue: 1825,
      validityUnit: 'days',
      keyUsage: ['keyCertSign', 'cRLSign', 'digitalSignature'],
      basicConstraints: {
        ca: true,
        pathLength: 0
      }
    }
  },
  {
    id: 'client-auth',
    name: '客户端认证证书',
    description: '用于客户端认证的证书',
    type: 'client',
    template: {
      keyAlgorithm: 'rsa2048',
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
    id: 'code-signing',
    name: '代码签名证书',
    description: '用于软件代码签名的证书',
    type: 'codesign',
    template: {
      keyAlgorithm: 'rsa4096',
      validityValue: 730,
      validityUnit: 'days',
      keyUsage: ['digitalSignature'],
      extendedKeyUsage: ['codeSigning'],
      basicConstraints: {
        ca: false
      }
    }
  },
  {
    id: 'email-cert',
    name: '电子邮件证书',
    description: '用于电子邮件加密和签名的证书',
    type: 'email',
    template: {
      keyAlgorithm: 'rsa2048',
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
    id: 'root-ca',
    name: '根CA证书',
    description: '根证书颁发机构证书',
    type: 'ca',
    template: {
      keyAlgorithm: 'rsa4096',
      validityValue: 3650,
      validityUnit: 'days',
      keyUsage: ['keyCertSign', 'cRLSign', 'digitalSignature'],
      basicConstraints: {
        ca: true,
        pathLength: 2
      }
    }
  },
  // 国密证书模板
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

export default defineEventHandler(async (event) => {
  try {
    const id = getRouterParam(event, 'id');
    
    if (!id) {
      return {
        success: false,
        message: '未提供模板ID'
      };
    }
    
    const template = certificateTemplates.find(tpl => tpl.id === id);
    
    if (!template) {
      return {
        success: false,
        message: '未找到指定的模板'
      };
    }
    
    return {
      success: true,
      template
    };
    
  } catch (error) {
    return {
      success: false,
      message: error.message
    };
  }
}); 