// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  compatibilityDate: '2024-11-01',
  devtools: { enabled: false },
  
  modules: [
    '@nuxt/ui',
    '@nuxt/icon'
  ],

  css: ['~/assets/css/main.css'],

  // 完全禁用外部字体请求
  fonts: {
    defaults: {
      weights: [],
      styles: [],
      subsets: []
    },
    providers: {
      google: false,
      googleicons: false
    }
  },

  // 图标使用本地打包模式，不请求网络
  icon: {
    serverBundle: 'local',
    clientBundle: {
      scan: true
    },
    provider: 'server'
  },

  colorMode: {
    preference: 'light'
  },

  nitro: {
    storage: {
      data: {
        driver: 'fs',
        base: './data'
      }
    }
  },

  runtimeConfig: {
    certsDir: './data/certificates',
    public: {
      appName: '证书生成管理系统'
    }
  }
})
