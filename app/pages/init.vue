<script setup lang="ts">
definePageMeta({ layout: false, title: '系统初始化' })

const toast = useToast()
const initialized = ref(false)
const loading = ref(false)
const certType = ref('rsa')

async function checkInit() {
  try {
    const res = await fetch('/api/initialization')
    if (res.ok) initialized.value = true
  } catch {}
}

async function initialize() {
  loading.value = true
  try {
    const res = await $fetch<{ success: boolean; message?: string }>('/api/initialization', {
      method: 'POST',
      body: { keyAlgorithm: certType.value === 'sm2' ? 'sm2' : 'rsa2048' }
    })
    if (res.success) {
      toast.add({ title: '初始化成功', color: 'success' })
      initialized.value = true
    } else {
      toast.add({ title: '初始化失败', description: res.message || '初始化失败', color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '初始化失败', description: getApiErrorMessage(e, '初始化失败'), color: 'error' })
  } finally {
    loading.value = false
  }
}

onMounted(checkInit)
</script>

<template>
  <UApp>
    <div class="min-h-dvh box-border bg-gray-50 dark:bg-gray-950 flex items-center justify-center py-6 px-4 sm:py-12">
      <div class="max-w-md w-full space-y-8">
        <div class="text-center">
          <div class="flex justify-center mb-4">
            <div class="p-4 bg-primary-100 dark:bg-primary-900 rounded-full">
              <UIcon name="i-lucide-shield" class="w-12 h-12 text-primary" />
            </div>
          </div>
          <h2 class="text-3xl font-bold text-gray-900 dark:text-white">系统初始化</h2>
          <p class="mt-2 text-sm text-gray-600 dark:text-gray-400">欢迎使用证书生成系统，请完成初始化设置</p>
        </div>

        <UCard>
          <div v-if="!initialized">
            <form @submit.prevent="initialize" class="space-y-6">
              <UFormField label="默认根证书类型">
                <div class="space-y-3 mt-2">
                  <label class="flex items-center gap-3 cursor-pointer">
                    <input type="radio" v-model="certType" value="rsa" class="h-4 w-4 text-primary" />
                    <span class="text-sm"><span class="font-medium">RSA</span> <span class="text-gray-500">(标准国际算法)</span></span>
                  </label>
                  <label class="flex items-center gap-3 cursor-pointer">
                    <input type="radio" v-model="certType" value="sm2" class="h-4 w-4 text-primary" />
                    <span class="text-sm"><span class="font-medium">SM2</span> <span class="text-gray-500">(国密算法)</span></span>
                  </label>
                </div>
                <template #hint>选择默认根证书使用的算法类型</template>
              </UFormField>

              <UButton type="submit" :loading="loading" class="w-full" size="lg">
                {{ loading ? '初始化中...' : '初始化系统' }}
              </UButton>
            </form>
          </div>

          <div v-else class="text-center py-6">
            <div class="flex justify-center mb-4">
              <div class="p-3 bg-green-100 dark:bg-green-900 rounded-full">
                <UIcon name="i-lucide-check" class="w-8 h-8 text-green-600 dark:text-green-400" />
              </div>
            </div>
            <h3 class="text-lg font-medium text-gray-900 dark:text-white">系统已初始化</h3>
            <p class="mt-2 text-sm text-gray-500">已创建默认根证书，可以开始使用系统</p>
            <UButton @click="navigateTo('/')" class="mt-6 w-full" size="lg">进入系统</UButton>
          </div>
        </UCard>
      </div>
    </div>
  </UApp>
</template>
