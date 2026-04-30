<script setup lang="ts">
definePageMeta({ title: '首页' })

const features = [
  { title: '生成证书', desc: '创建新的数字证书', icon: 'i-lucide-file-plus', to: '/generate', color: 'primary' },
  { title: '管理证书', desc: '查看和管理已生成的证书', icon: 'i-lucide-folder-open', to: '/manage', color: 'success' },
  { title: '根证书管理', desc: '创建、导入和管理根证书', icon: 'i-lucide-shield-check', to: '/root-certificates', color: 'info' },
  { title: '证书查看器', desc: '查看任意证书/CSR/CRL文件详情', icon: 'i-lucide-eye', to: '/certificate-viewer', color: 'warning' }
]

const colorMap: Record<string, string> = {
  primary: 'bg-primary-100 dark:bg-primary-900 text-primary-600 dark:text-primary-400',
  success: 'bg-green-100 dark:bg-green-900 text-green-600 dark:text-green-400',
  info: 'bg-blue-100 dark:bg-blue-900 text-blue-600 dark:text-blue-400',
  warning: 'bg-amber-100 dark:bg-amber-900 text-amber-600 dark:text-amber-400'
}
</script>

<template>
  <div class="space-y-6">
    <UCard>
      <template #header>
        <div class="flex items-center gap-3">
          <UIcon name="i-lucide-shield-check" class="w-8 h-8 text-primary" />
          <div>
            <h2 class="text-xl font-semibold">欢迎使用证书生成管理系统</h2>
            <p class="text-sm text-gray-500 dark:text-gray-400">本系统可以帮助您生成和管理数字证书</p>
          </div>
        </div>
      </template>

      <div class="space-y-4">
        <p class="text-gray-600 dark:text-gray-300">提供以下功能：</p>
        <ul class="list-disc list-inside space-y-1 text-gray-600 dark:text-gray-300">
          <li>生成自签名证书或由根证书签发的证书</li>
          <li>生成和管理根证书（CA证书）</li>
          <li>证书信息管理</li>
          <li>证书导出和下载</li>
          <li>查看任意格式的证书/CSR/CRL文件结构</li>
        </ul>
      </div>
    </UCard>

    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <NuxtLink
        v-for="f in features"
        :key="f.to"
        :to="f.to"
        class="block"
      >
        <UCard class="h-full hover:shadow-lg transition-shadow cursor-pointer">
          <div class="flex items-center gap-3 mb-3">
            <div :class="['p-2 rounded-lg', colorMap[f.color]]">
              <UIcon :name="f.icon" class="w-6 h-6" />
            </div>
            <h3 class="font-semibold text-gray-900 dark:text-white">{{ f.title }}</h3>
          </div>
          <p class="text-sm text-gray-500 dark:text-gray-400">{{ f.desc }}</p>
        </UCard>
      </NuxtLink>
    </div>
  </div>
</template>
