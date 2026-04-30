import { ensureDefaultRootCertificate } from '../utils/certificate';

export default defineNitroPlugin(async () => {
  console.log('正在初始化证书生成器...');
  
  try {
    // 确保存在默认根证书
    await ensureDefaultRootCertificate();
    console.log('证书生成器初始化完成');
  } catch (error: any) {
    console.error('证书生成器初始化失败:', error);
  }
}); 