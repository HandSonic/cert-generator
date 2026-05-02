<script setup lang="ts">
const route = useRoute()
const runtimeConfig = useRuntimeConfig()

const initialized = ref<boolean | null>(null)
const authEnabled = ref(false)
const authenticated = ref(false)

const allowWithoutInit = new Set(['/init', '/settings', '/login'])
const appName = computed(() => String(runtimeConfig.public.appName || '证书生成管理系统'))
const documentTitle = computed(() => {
  const routeTitle = typeof route.meta.title === 'string' ? route.meta.title : ''
  return routeTitle && routeTitle !== appName.value ? `${routeTitle} - ${appName.value}` : appName.value
})

useHead(() => ({
  title: documentTitle.value,
  meta: [
    { name: 'application-name', content: appName.value },
    { name: 'description', content: '用于创建、签发、管理和导出证书的本地证书管理工具。' },
    { name: 'theme-color', content: '#0F766E' },
    { property: 'og:site_name', content: appName.value },
    { property: 'og:title', content: documentTitle.value }
  ],
  link: [
    { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' },
    { rel: 'shortcut icon', href: '/favicon.ico' }
  ]
}))

async function checkAuth() {
  try {
    const response = await $fetch<{ auth: { enabled: boolean; authenticated: boolean } }>('/api/auth/status')
    authEnabled.value = response.auth.enabled
    authenticated.value = response.auth.authenticated

    if (response.auth.enabled && !response.auth.authenticated && route.path !== '/login') {
      await navigateTo(`/login?redirect=${encodeURIComponent(route.fullPath)}`)
      return false
    }

    if (response.auth.enabled && response.auth.authenticated && route.path === '/login') {
      await navigateTo(typeof route.query.redirect === 'string' ? route.query.redirect : '/')
      return false
    }
  } catch {
    authEnabled.value = true
    authenticated.value = false
    if (route.path !== '/login') {
      await navigateTo(`/login?redirect=${encodeURIComponent(route.fullPath)}`)
      return false
    }
  }

  return true
}

async function checkInitialization() {
  const canContinue = await checkAuth()
  if (!canContinue) {
    return
  }

  try {
    const response = await fetch('/api/initialization')
    initialized.value = response.ok
    if (!response.ok && !allowWithoutInit.has(route.path)) {
      await navigateTo('/init')
    }
  } catch {
    initialized.value = false
    if (!allowWithoutInit.has(route.path)) {
      await navigateTo('/init')
    }
  }
}

onMounted(checkInitialization)

watch(() => route.fullPath, () => {
  checkInitialization()
})
</script>

<template>
  <UApp>
    <NuxtLayout>
      <NuxtPage :key="route.fullPath" />
    </NuxtLayout>
  </UApp>
</template>
