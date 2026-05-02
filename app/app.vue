<script setup lang="ts">
const route = useRoute()

const initialized = ref<boolean | null>(null)
const authEnabled = ref(false)
const authenticated = ref(false)

const allowWithoutInit = new Set(['/init', '/settings', '/login'])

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
