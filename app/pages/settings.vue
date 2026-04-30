<script setup lang="ts">
definePageMeta({ title: '系统设置' })

const toast = useToast()
const router = useRouter()
const loading = ref(false)
const settingsEnabled = ref(false)
const checkingAccess = ref(true)

const config = reactive({
  opensslPath: ''
})

const testResult = ref<null | { success: boolean; message: string; version?: string }>(null)

// 检查设置是否开放
async function checkSettingsAccess() {
  try {
    const res = await $fetch<{ enabled: boolean }>('/api/settings-enabled')
    settingsEnabled.value = res.enabled
    
    // 如果未开放，直接跳转到首页
    if (!res.enabled) {
      router.replace('/')
      return
    }
  } catch {
    settingsEnabled.value = false
    router.replace('/')
    return
  } finally {
    checkingAccess.value = false
  }
  
  // 设置开放，加载配置
  await fetchConfig()
}

async function fetchConfig() {
  loading.value = true
  try {
    const data = await $fetch<any>('/api/config')
    const cfg = data.value?.config || data.value || {}
    config.opensslPath = cfg.opensslPath || ''
  } catch (e: any) {
    toast.add({ title: '获取配置失败', description: e.message, color: 'error' })
  } finally {
    loading.value = false
  }
}

async function saveConfig() {
  loading.value = true
  try {
    await $fetch('/api/config', {
      method: 'POST',
      body: config
    })
    toast.add({ title: '设置已保存', color: 'success' })
  } catch (e: any) {
    toast.add({ title: '保存配置失败', description: e.message, color: 'error' })
  } finally {
    loading.value = false
  }
}

async function testOpenSSL() {
  testResult.value = null
  const path = config.opensslPath
  try {
    const data = await $fetch<any>('/api/config', {
      method: 'PUT',
      body: { tool: 'openssl', path }
    })
    testResult.value = { success: data?.success, message: data?.message, version: data?.version }
  } catch (e: any) {
    testResult.value = { success: false, message: `测试失败: ${e.message}` }
  }
}

onMounted(() => {
  checkSettingsAccess()
})
</script>

<template>
  <div class="space-y-6">
    <!-- 加载中 -->
    <div v-if="checkingAccess" class="flex items-center justify-center py-20">
      <UIcon name="i-lucide-loader-circle" class="w-8 h-8 animate-spin text-primary" />
    </div>

    <!-- 设置页面 -->
    <UCard v-else-if="settingsEnabled">
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-settings" class="w-6 h-6 text-primary" />
          <h2 class="text-lg font-semibold">系统设置</h2>
        </div>
      </template>

      <div class="space-y-6">
        <div>
          <h3 class="font-medium text-lg mb-4">证书工具配置</h3>
          <p class="text-sm text-gray-500 mb-4">
            本系统使用 OpenSSL 生成证书。OpenSSL 3.0+ 原生支持所有算法，包括 SM2 国密算法。
          </p>
        </div>

        <UFormField label="OpenSSL 路径">
          <div class="flex gap-2">
            <UInput v-model="config.opensslPath" placeholder="留空则自动查找系统 PATH 中的 openssl" class="flex-1" />
            <UButton @click="testOpenSSL" variant="outline">测试连接</UButton>
          </div>
          <template #hint>
            <div v-if="testResult" :class="testResult.success ? 'text-green-600' : 'text-red-600'">
              {{ testResult.message }}
              <span v-if="testResult.version" class="text-gray-500 ml-2">版本: {{ testResult.version }}</span>
            </div>
            <div v-else class="text-gray-500">
              常见路径: C:\Program Files\OpenSSL-Win64\bin\openssl.exe
            </div>
          </template>
        </UFormField>

        <UCard class="bg-blue-50 dark:bg-blue-900/20 border-blue-200 dark:border-blue-800">
          <div class="flex items-start gap-3">
            <UIcon name="i-lucide-info" class="w-5 h-5 text-blue-500 mt-0.5" />
            <div class="text-sm">
              <p class="font-medium text-blue-700 dark:text-blue-300">支持的密钥算法</p>
              <ul class="mt-1 text-blue-600 dark:text-blue-400 space-y-1">
                <li>• RSA 2048 / 4096</li>
                <li>• ECDSA P-256 / P-384</li>
                <li>• Ed25519</li>
                <li>• SM2 (国密) - 需要 OpenSSL 3.0+</li>
              </ul>
            </div>
          </div>
        </UCard>

        <div class="flex justify-end">
          <UButton @click="saveConfig" :loading="loading" icon="i-lucide-save">保存设置</UButton>
        </div>
      </div>
    </UCard>
  </div>
</template>
