<script setup lang="ts">
const route = useRoute()
const toast = useToast()
const runtimeConfig = useRuntimeConfig()
const appName = computed(() => String(runtimeConfig.public.appName || '证书生成管理系统'))

// 检查设置是否开放
const settingsEnabled = ref(false)
const auth = reactive({
  enabled: false,
  authenticated: false,
  username: '',
  source: 'none',
  envManaged: false
})

async function checkSettingsAccess() {
  try {
    const res = await $fetch<{ enabled: boolean }>('/api/settings-enabled')
    settingsEnabled.value = res.enabled
  } catch {
    settingsEnabled.value = false
  }
}

async function checkAuthStatus() {
  try {
    const res = await $fetch<{ auth: typeof auth }>('/api/auth/status')
    Object.assign(auth, res.auth)
  } catch {
    auth.enabled = true
    auth.authenticated = false
  }
}

onMounted(() => {
  checkSettingsAccess()
  checkAuthStatus()
})

const navItems = [
  { label: '首页', to: '/', icon: 'i-lucide-home' },
  { label: '生成证书', to: '/generate', icon: 'i-lucide-file-plus' },
  { label: '管理证书', to: '/manage', icon: 'i-lucide-folder-open' },
  { label: '根证书管理', to: '/root-certificates', icon: 'i-lucide-shield-check' },
  { label: '证书查看器', to: '/certificate-viewer', icon: 'i-lucide-eye' }
]

const mobileItems = computed(() => {
  const items = [
    navItems.map(item => ({ label: item.label, icon: item.icon, to: item.to, type: 'link' }))
  ]
  
  // 只有在设置开放时才显示设置入口
  if (settingsEnabled.value) {
    items.push([{ label: '设置', icon: 'i-lucide-settings', to: '/settings', type: 'link' }])
  }

  if (auth.enabled && auth.authenticated) {
    items.push([{ label: '退出登录', icon: 'i-lucide-log-out', onSelect: logout }])
  }
  
  return items
})

function isActive(path: string) {
  if (path === '/') return route.path === '/'
  return route.path.startsWith(path)
}

async function logout() {
  try {
    await $fetch('/api/auth/logout', { method: 'POST' })
    toast.add({ title: '已退出登录', color: 'success' })
    await navigateTo('/login')
  } catch (e: any) {
    toast.add({ title: '退出失败', description: getApiErrorMessage(e), color: 'error' })
  }
}

</script>

<template>
  <div class="flex h-dvh min-h-0 flex-col overflow-hidden bg-gray-50 dark:bg-gray-950">
    <header class="shrink-0 bg-white dark:bg-gray-900 shadow-sm border-b border-gray-200 dark:border-gray-800">
      <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div class="flex justify-between items-center h-16">
          <NuxtLink to="/" class="flex items-center gap-3">
            <img src="/logo.svg" :alt="`${appName} Logo`" class="h-9 w-9 rounded-lg shadow-sm" />
            <h1 class="text-xl font-bold text-gray-900 dark:text-white">{{ appName }}</h1>
          </NuxtLink>
          
          <nav class="hidden md:flex items-center gap-1">
            <NuxtLink
              v-for="item in navItems"
              :key="item.to"
              :to="item.to"
              :class="[
                'flex items-center gap-2 px-3 py-2 rounded-md text-sm font-medium transition-colors',
                isActive(item.to) 
                  ? 'bg-primary-50 text-primary-600 dark:bg-primary-900/50 dark:text-primary-400' 
                  : 'text-gray-600 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-800'
              ]"
            >
              <UIcon :name="item.icon" class="w-4 h-4" />
              {{ item.label }}
            </NuxtLink>
            
            <!-- 只有在设置开放时才显示设置按钮 -->
            <NuxtLink
              v-if="settingsEnabled"
              to="/settings"
              class="ml-2 p-2 rounded-md text-gray-600 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-800"
            >
              <UIcon name="i-lucide-settings" class="w-5 h-5" />
            </NuxtLink>

            <UButton
              v-if="auth.enabled && auth.authenticated"
              variant="ghost"
              color="neutral"
              icon="i-lucide-log-out"
              @click="logout"
            >
              退出
            </UButton>
          </nav>

          <UDropdownMenu
            :items="mobileItems"
            class="md:hidden"
          >
            <UButton icon="i-lucide-menu" variant="ghost" color="neutral" />
          </UDropdownMenu>
        </div>
      </div>
    </header>

    <main class="min-h-0 flex-1 overflow-y-auto">
      <div class="mx-auto h-full max-w-7xl box-border px-4 py-3 sm:py-4 sm:px-6 lg:px-8">
        <slot />
      </div>
    </main>
  </div>
</template>
