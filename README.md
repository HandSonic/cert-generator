# 证书生成管理系统 V2

基于 **Nuxt 4** 和 **Nuxt UI 4** 重构的证书生成管理工具，支持多种算法，包括RSA、ECC和国密SM2算法。

## 功能特性

- 生成自签名证书和根证书
- 使用已有的根证书签发子证书
- 支持多种密钥算法：RSA 2048/4096, ECC 256/384, ED25519, SM2(国密)
- 证书格式转换：PEM, DER, PKCS#7, PKCS#12
- 证书/CSR/CRL文件查看器
- 国密算法支持

## 技术栈

- [Nuxt 4](https://nuxt.com/) - Vue.js 全栈框架
- [Nuxt UI 4](https://ui.nuxt.com/) - 现代化 UI 组件库
- [Tailwind CSS](https://tailwindcss.com/) - CSS 框架
- [Lucide Icons](https://lucide.dev/) - 图标库
- [Node.js](https://nodejs.org/) - 后端运行环境
- [OpenSSL](https://www.openssl.org/) - 证书生成工具
- [GmSSL](https://github.com/guanzhi/GmSSL) - 国密算法支持

## 本地开发

1. 安装依赖:
```bash
npm install
```

2. 运行开发服务器:
```bash
npm run dev
```

3. 访问 `http://localhost:3000`

## 构建生产版本

```bash
npm run build
```

## 配置

首次启动后，需要在系统设置页面配置SSL工具路径:

- OpenSSL路径: 系统默认路径或自定义路径
- GmSSL路径: 如需使用国密算法，需配置GmSSL路径

## 数据持久化

所有生成的证书和配置数据存储在 `./data` 目录中。

## 许可证

MIT
