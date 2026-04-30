<script setup lang="ts">
const route = useRoute()

const initialized = ref<boolean | null>(null)

const allowWithoutInit = new Set(['/init', '/settings'])

async function checkInitialization() {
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
</script>

<template>
  <UApp>
    <NuxtLayout>
      <NuxtPage :key="route.fullPath" />
    </NuxtLayout>
  </UApp>
</template>
