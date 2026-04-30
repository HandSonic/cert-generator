// 检查设置页面是否开放
// 环境变量 ENABLE_SETTINGS 控制是否开放设置页面

export default defineEventHandler(async (event) => {
    // 检查环境变量 ENABLE_SETTINGS，默认为 false（不开放）
    const enableSettings = process.env.ENABLE_SETTINGS === 'true';

    return {
        enabled: enableSettings
    };
});
