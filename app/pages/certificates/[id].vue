<script setup lang="ts">
definePageMeta({ title: '证书详情' })

const route = useRoute()
const toast = useToast()

const certificate = ref<any>(null)
const loading = ref(true)
const id = computed(() => route.params.id as string)

function formatDate(d: string) { return new Date(d).toLocaleDateString() }
function formatAlgo(algo: string) {
  const map: Record<string, string> = { rsa2048: 'RSA 2048', rsa4096: 'RSA 4096', ec256: 'ECDSA P-256', ec384: 'ECDSA P-384', ed25519: 'Ed25519', sm2: 'SM2 (国密)' }
  return map[algo] || algo || 'RSA 2048'
}
function isExpired() { return certificate.value && new Date() > new Date(certificate.value.expiryDate) }

const certificateChain = computed(() => {
  if (!certificate.value?.certificate) return []
  
  const content = certificate.value.certificate.trim()
  // Split by the END CERTIFICATE tag
  const parts = content.split('-----END CERTIFICATE-----')
  
  const chain = parts
    .map((part: string) => part.trim())
    .filter((part: string) => part.includes('-----BEGIN CERTIFICATE-----'))
    .map((part: string) => part + '\n-----END CERTIFICATE-----')
    
  // If parsing failed to identify blocks but content exists, return it as a single block
  if (chain.length === 0 && content) {
    return [content]
  }
  
  return chain
})

const displayChain = ref<any[]>([])

watch(certificateChain, (chain) => {
  if (!chain.length) {
    displayChain.value = []
    return
  }

  const mapped = chain.map((content: string, index: number) => {
    let type = 'intermediate'
    let label = '中间证书'
    
    if (index === 0) {
      type = 'server'
      label = '服务器证书'
    } else if (index === chain.length - 1 && chain.length > 1) {
      type = 'root'
      label = '根证书 (Root CA)'
    }

    return {
      type,
      label,
      content,
      expanded: index === 0 // Default expand server cert (which is index 0 in the raw chain)
    }
  })

  // Reverse to show Root -> Server visual flow
  displayChain.value = mapped.reverse()
}, { immediate: true })

function toggleExpand(index: number) {
  if (displayChain.value[index]) {
    displayChain.value[index].expanded = !displayChain.value[index].expanded
  }
}

function copyToClipboard(text: string) {
  navigator.clipboard.writeText(text)
  toast.add({ title: '已复制到剪贴板', color: 'success' })
}

async function fetchCertificate() {
  loading.value = true
  try {
    const res = await $fetch<{ success: boolean; certificate: any }>(`/api/certificates/${id.value}`)
    if (res.success) certificate.value = res.certificate
  } catch {
    toast.add({ title: '获取证书详情失败', color: 'error' })
  } finally { loading.value = false }
}

async function downloadCertificate() {
  try {
    const res = await $fetch(`/api/certificates/${id.value}/download`, { method: 'GET', responseType: 'blob' })
    const blob = new Blob([res as unknown as BlobPart], { type: 'application/x-x509-ca-cert' })
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.setAttribute('download', `certificate-${id.value}.crt`)
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    window.URL.revokeObjectURL(url)
  } catch { toast.add({ title: '下载证书失败', color: 'error' }) }
}

async function downloadPrivateKey() {
  try {
    const res = await $fetch(`/api/certificates/${id.value}/download-key`, { method: 'GET', responseType: 'blob' })
    const blob = new Blob([res as unknown as BlobPart], { type: 'application/x-pem-file' })
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.setAttribute('download', `certificate-${id.value}.key`)
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    window.URL.revokeObjectURL(url)
  } catch { toast.add({ title: '下载私钥失败', color: 'error' }) }
}

async function deleteCertificate() {
  if (certificate.value?.isDefault) { toast.add({ title: '无法删除默认证书', color: 'error' }); return }
  deleteModalOpen.value = true
}

const deleteModalOpen = ref(false)

async function confirmDelete() {
  try {
    await $fetch(`/api/certificates/${id.value}`, { method: 'DELETE' })
    toast.add({ title: '证书已删除', color: 'success' })
    deleteModalOpen.value = false
    navigateTo('/manage')
  } catch { toast.add({ title: '删除证书失败', color: 'error' }) }
}

onMounted(fetchCertificate)
</script>

<template>
  <div class="space-y-6">
    <div v-if="loading" class="text-center py-12">
      <UIcon name="i-lucide-loader-circle" class="w-8 h-8 animate-spin text-primary" />
      <p class="mt-2 text-gray-500">加载中...</p>
    </div>

    <template v-else-if="certificate">
      <UCard>
        <template #header>
          <div class="flex justify-between items-start">
            <div class="flex items-center gap-3">
              <UIcon name="i-lucide-file-badge" class="w-8 h-8 text-primary" />
              <div>
                <h2 class="text-xl font-semibold">{{ certificate.commonName }}</h2>
                <p class="text-sm text-gray-500">证书ID: {{ id }}</p>
              </div>
            </div>
            <div class="flex gap-2">
              <UDropdownMenu :items="[[
                { label: '下载证书 (.crt)', icon: 'i-lucide-file-text', onSelect: downloadCertificate },
                { label: '下载私钥 (.key)', icon: 'i-lucide-key', onSelect: downloadPrivateKey }
              ]]">
                <UButton variant="outline" icon="i-lucide-download" trailing-icon="i-lucide-chevron-down">下载</UButton>
              </UDropdownMenu>
              <UButton color="error" variant="outline" icon="i-lucide-trash-2" @click="deleteCertificate">删除</UButton>
            </div>
          </div>
        </template>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <h3 class="font-medium mb-3 flex items-center gap-2"><UIcon name="i-lucide-info" class="w-4 h-4" />基本信息</h3>
            <dl class="space-y-2 text-sm">
              <div class="flex justify-between"><dt class="text-gray-500">状态</dt><dd><UBadge :color="isExpired() ? 'error' : 'success'" variant="subtle">{{ isExpired() ? '已过期' : '有效' }}</UBadge></dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">密钥算法</dt><dd>{{ formatAlgo(certificate.keyAlgorithm) }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">创建日期</dt><dd>{{ formatDate(certificate.createdAt) }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">过期日期</dt><dd>{{ formatDate(certificate.expiryDate) }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">签发方式</dt><dd><UBadge :color="certificate.signedByRootId ? 'info' : 'neutral'" variant="subtle">{{ certificate.signedByRootId ? '根证书签发' : '自签名' }}</UBadge></dd></div>
            </dl>
          </div>

          <div>
            <h3 class="font-medium mb-3 flex items-center gap-2"><UIcon name="i-lucide-user" class="w-4 h-4" />主体信息</h3>
            <dl class="space-y-2 text-sm">
              <div class="flex justify-between"><dt class="text-gray-500">通用名称 (CN)</dt><dd>{{ certificate.commonName || '-' }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">组织 (O)</dt><dd>{{ certificate.organization || '-' }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">组织单位 (OU)</dt><dd>{{ certificate.organizationalUnit || '-' }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">国家 (C)</dt><dd>{{ certificate.country || '-' }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">省/州 (ST)</dt><dd>{{ certificate.state || '-' }}</dd></div>
              <div class="flex justify-between"><dt class="text-gray-500">地区 (L)</dt><dd>{{ certificate.locality || '-' }}</dd></div>
            </dl>
          </div>
        </div>
      </UCard>

      <div v-if="certificate.certificate">
        <h3 class="font-medium flex items-center gap-2 mb-6"><UIcon name="i-lucide-network" class="w-4 h-4" />证书信任链</h3>
        
        <div class="flex flex-col items-center space-y-2">
          <template v-for="(item, index) in displayChain" :key="index">
            <!-- 连接线箭头 (除了第一个节点) -->
            <div v-if="index > 0" class="flex flex-col items-center justify-center text-gray-400 dark:text-gray-600 py-1">
              <div class="h-4 w-0.5 bg-gray-300 dark:bg-gray-600"></div>
              <UIcon name="i-lucide-arrow-down" class="w-5 h-5 -mt-1 text-gray-300 dark:text-gray-600" />
            </div>

            <!-- 证书节点卡片 -->
            <UCard 
              class="w-full max-w-3xl border-t-4 shadow-sm hover:shadow-md transition-shadow" 
              :class="item.type === 'root' ? 'border-t-gray-500' : (item.type === 'server' ? 'border-t-primary-500' : 'border-t-blue-400')"
              :ui="{ body: 'p-0 sm:p-0' }"
            >
              <template #header>
                <div class="flex items-center justify-between cursor-pointer" @click="toggleExpand(index)">
                  <div class="flex items-center gap-3">
                    <UBadge :color="item.type === 'server' ? 'primary' : (item.type === 'root' ? 'neutral' : 'info')" variant="soft" size="md">
                      {{ item.label }}
                    </UBadge>
                    <span class="text-xs text-gray-500">
                      {{ item.type === 'root' ? '信任锚点 (Trust Anchor)' : (item.type === 'server' ? '终端实体 (End Entity)' : '中间颁发机构') }}
                    </span>
                  </div>
                  <div class="flex gap-2">
                    <UButton size="xs" variant="ghost" icon="i-lucide-copy" @click.stop="copyToClipboard(item.content)">复制</UButton>
                    <UButton size="xs" variant="ghost" :icon="item.expanded ? 'i-lucide-chevron-up' : 'i-lucide-chevron-down'">
                      {{ item.expanded ? '收起' : '展开' }}
                    </UButton>
                  </div>
                </div>
              </template>
              
              <!-- 展开显示完整内容 -->
              <div v-show="item.expanded" class="p-4 bg-gray-50 dark:bg-gray-800/50 border-t border-gray-100 dark:border-gray-700">
                <div class="text-xs text-gray-500 mb-2 flex items-center gap-1">
                  <UIcon name="i-lucide-file-key" class="w-3 h-3" /> PEM 证书内容
                </div>
                <pre class="text-xs font-mono whitespace-pre-wrap break-all">{{ item.content }}</pre>
              </div>
            </UCard>
          </template>
        </div>
      </div>
    </template>

    <div class="flex justify-start">
      <UButton to="/manage" variant="ghost" icon="i-lucide-arrow-left">返回证书管理</UButton>
    </div>

    <!-- 删除确认弹窗 -->
    <UModal
      v-model:open="deleteModalOpen"
      title="确认删除"
      description="确定要删除此证书吗？此操作不可撤销。"
      :ui="{ footer: 'justify-end' }"
    >
      <template #footer="{ close }">
        <UButton label="取消" color="neutral" variant="outline" @click="close" />
        <UButton label="确认删除" color="error" @click="confirmDelete" />
      </template>
    </UModal>
  </div>
</template>
