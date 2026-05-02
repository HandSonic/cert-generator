<script setup lang="ts">
definePageMeta({ layout: false, title: '登录' })

const route = useRoute()
const toast = useToast()

const loading = ref(false)
const checking = ref(true)
const authEnabled = ref(false)

const form = reactive({
  username: '',
  password: ''
})

const redirectTo = computed(() => {
  const value = route.query.redirect
  return typeof value === 'string' && value.startsWith('/') ? value : '/'
})

async function checkStatus() {
  try {
    const data = await $fetch<{ auth: { enabled: boolean; authenticated: boolean; username: string } }>('/api/auth/status')
    authEnabled.value = data.auth.enabled
    form.username = data.auth.username || ''

    if (!data.auth.enabled || data.auth.authenticated) {
      await navigateTo(redirectTo.value)
    }
  } catch (e: any) {
    toast.add({ title: '获取登录状态失败', description: getApiErrorMessage(e), color: 'error' })
  } finally {
    checking.value = false
  }
}

async function login() {
  loading.value = true
  try {
    await $fetch('/api/auth/login', {
      method: 'POST',
      body: {
        username: form.username,
        password: form.password
      }
    })
    toast.add({ title: '登录成功', color: 'success' })
    await navigateTo(redirectTo.value)
  } catch (e: any) {
    toast.add({ title: '登录失败', description: getApiErrorMessage(e), color: 'error' })
  } finally {
    loading.value = false
  }
}

onMounted(checkStatus)
</script>

<template>
  <UApp>
    <div class="min-h-dvh box-border bg-gray-50 dark:bg-gray-950 flex items-center justify-center py-6 px-4 sm:py-12">
      <div class="w-full max-w-md space-y-8">
        <div class="text-center">
          <div class="flex justify-center mb-4">
            <div class="p-4 bg-primary-100 dark:bg-primary-900 rounded-full">
              <UIcon name="i-lucide-shield" class="w-12 h-12 text-primary" />
            </div>
          </div>
          <h1 class="text-3xl font-bold text-gray-900 dark:text-white">管理员登录</h1>
          <p class="mt-2 text-sm text-gray-600 dark:text-gray-400">登录后继续管理证书和系统配置</p>
        </div>

        <UCard>
          <div v-if="checking" class="flex items-center justify-center py-16">
            <UIcon name="i-lucide-loader-circle" class="w-8 h-8 animate-spin text-primary" />
          </div>

          <form v-else-if="authEnabled" class="space-y-5" @submit.prevent="login">
            <UFormField label="用户名" required>
              <UInput v-model="form.username" autocomplete="username" autofocus class="w-full min-w-0" />
            </UFormField>

            <UFormField label="密码" required>
              <UInput v-model="form.password" type="password" autocomplete="current-password" class="w-full min-w-0" />
            </UFormField>

            <UButton type="submit" :loading="loading" class="w-full" size="lg" icon="i-lucide-log-in">
              登录
            </UButton>
          </form>
        </UCard>
      </div>
    </div>
  </UApp>
</template>
