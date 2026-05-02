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

const auth = reactive({
  enabled: false,
  authenticated: false,
  username: '',
  source: 'none',
  envManaged: false,
  envIncomplete: false,
  hasLocalUser: false
})

const userForm = reactive({
  username: '',
  password: '',
  confirmPassword: ''
})

const testResult = ref<null | { success: boolean; message: string; version?: string }>(null)
const authSaving = ref(false)
const authDeleting = ref(false)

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
  await Promise.all([fetchConfig(), fetchAuthStatus()])
}

async function fetchConfig() {
  loading.value = true
  try {
    const data = await $fetch<{ success: boolean; config: { opensslPath: string } }>('/api/config')
    const cfg = data.config || {}
    config.opensslPath = cfg.opensslPath || ''
  } catch (e: any) {
    toast.add({ title: '获取配置失败', description: getApiErrorMessage(e), color: 'error' })
  } finally {
    loading.value = false
  }
}

async function fetchAuthStatus() {
  try {
    const data = await $fetch<{ auth: typeof auth }>('/api/auth/status')
    Object.assign(auth, data.auth)
    userForm.username = auth.username || ''
  } catch (e: any) {
    toast.add({ title: '获取账号状态失败', description: getApiErrorMessage(e), color: 'error' })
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
    toast.add({ title: '保存配置失败', description: getApiErrorMessage(e), color: 'error' })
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
    testResult.value = { success: false, message: `测试失败: ${getApiErrorMessage(e)}` }
  }
}

async function saveLocalUser() {
  if (auth.envManaged) return
  if (!userForm.username.trim()) {
    toast.add({ title: '用户名不能为空', color: 'error' })
    return
  }

  if (!userForm.password || userForm.password.length < 6) {
    toast.add({ title: '密码长度至少需要 6 位', color: 'error' })
    return
  }

  if (userForm.password !== userForm.confirmPassword) {
    toast.add({ title: '两次输入的密码不一致', color: 'error' })
    return
  }

  authSaving.value = true
  try {
    const data = await $fetch<{ auth: typeof auth }>('/api/auth/local-user', {
      method: 'POST',
      body: {
        username: userForm.username,
        password: userForm.password
      }
    })
    Object.assign(auth, data.auth)
    await fetchAuthStatus()
    userForm.username = auth.username || userForm.username
    userForm.password = ''
    userForm.confirmPassword = ''
    toast.add({ title: '管理员账号已保存', color: 'success' })
  } catch (e: any) {
    toast.add({ title: '保存账号失败', description: getApiErrorMessage(e), color: 'error' })
  } finally {
    authSaving.value = false
  }
}

async function deleteLocalUser() {
  if (auth.envManaged || !auth.hasLocalUser) return

  authDeleting.value = true
  try {
    const data = await $fetch<{ auth: typeof auth }>('/api/auth/local-user', {
      method: 'DELETE'
    })
    Object.assign(auth, data.auth)
    userForm.username = ''
    userForm.password = ''
    userForm.confirmPassword = ''
    toast.add({ title: '本地管理员账号已删除', color: 'success' })
  } catch (e: any) {
    toast.add({ title: '删除账号失败', description: getApiErrorMessage(e), color: 'error' })
  } finally {
    authDeleting.value = false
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
    <div v-else-if="settingsEnabled" class="space-y-6">
      <UCard>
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
            <UInput v-model="config.opensslPath" placeholder="留空则自动查找系统 PATH 中的 openssl" class="min-w-0 flex-1" />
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
                <li>• ECDSA P-256 / P-384 / P-521</li>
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

      <UCard>
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-user-cog" class="w-6 h-6 text-primary" />
            <h2 class="text-lg font-semibold">管理员账号</h2>
          </div>
        </template>

        <div class="space-y-6">
          <UAlert
            v-if="auth.envIncomplete"
            color="warning"
            variant="soft"
            icon="i-lucide-triangle-alert"
            title="环境变量账号配置不完整"
            description="需要同时设置 ADMIN_USERNAME 和 ADMIN_PASSWORD 才会启用环境变量账号。"
          />

          <UAlert
            v-if="auth.envManaged"
            color="info"
            variant="soft"
            icon="i-lucide-lock"
            title="账号由环境变量托管"
            description="当前登录账号来自 ADMIN_USERNAME 和 ADMIN_PASSWORD，本地账号设置不会生效。"
          />

          <div v-else>
            <h3 class="font-medium text-lg mb-2">本地账号</h3>
            <p class="text-sm text-gray-500 mb-4">
              保存用户名和密码后，系统会启用登录保护；删除本地账号后，如果没有环境变量账号，系统会恢复免登录。
            </p>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
            <UFormField label="当前状态">
              <UBadge :color="auth.enabled ? 'success' : 'neutral'" variant="soft">
                {{ auth.enabled ? '已启用登录' : '未启用登录' }}
              </UBadge>
              <template #hint>
                {{ auth.source === 'environment' ? '来源：环境变量' : auth.source === 'local' ? '来源：本地存储' : '未配置管理员账号' }}
              </template>
            </UFormField>

            <UFormField label="本地账号">
              <UBadge :color="auth.hasLocalUser ? 'primary' : 'neutral'" variant="soft">
                {{ auth.hasLocalUser ? '已保存' : '未保存' }}
              </UBadge>
              <template #hint>本地账号密码以哈希形式存储在 data/config.json</template>
            </UFormField>

            <UFormField label="当前用户">
              <UInput :model-value="auth.username || '-'" disabled class="w-full min-w-0" />
            </UFormField>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
            <UFormField label="用户名" required>
              <UInput v-model="userForm.username" :disabled="auth.envManaged" placeholder="admin" class="w-full min-w-0" />
            </UFormField>

            <UFormField label="新密码" required>
              <UInput v-model="userForm.password" :disabled="auth.envManaged" type="password" placeholder="至少 6 位" class="w-full min-w-0" />
            </UFormField>

            <UFormField label="确认密码" required>
              <UInput v-model="userForm.confirmPassword" :disabled="auth.envManaged" type="password" placeholder="再次输入密码" class="w-full min-w-0" />
            </UFormField>
          </div>

          <div class="flex flex-col sm:flex-row justify-end gap-2">
            <UButton
              v-if="!auth.envManaged && auth.hasLocalUser"
              color="error"
              variant="outline"
              icon="i-lucide-trash-2"
              :loading="authDeleting"
              @click="deleteLocalUser"
            >
              删除本地账号
            </UButton>
            <UButton
              v-if="!auth.envManaged"
              icon="i-lucide-save"
              :loading="authSaving"
              @click="saveLocalUser"
            >
              保存管理员账号
            </UButton>
          </div>
        </div>
      </UCard>
    </div>
  </div>
</template>
