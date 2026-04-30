<script setup lang="ts">
definePageMeta({ title: '根证书详情' })

const route = useRoute()
const toast = useToast()

const certificate = ref<any>(null)
const loading = ref(true)
const id = computed(() => route.params.id as string)

function formatDate(d: string) { return new Date(d).toLocaleDateString() }
function formatAlgo(algo: string) {
  const map: Record<string, string> = { rsa2048: 'RSA 2048', rsa4096: 'RSA 4096', ec256: 'ECDSA P-256', ec384: 'ECDSA P-384', ed25519: 'Ed25519', sm2: 'SM2 (国密)' }
  return map[algo] || algo || 'RSA 4096'
}
function isExpired() { return certificate.value && new Date() > new Date(certificate.value.expiryDate) }

async function fetchCertificate() {
  loading.value = true
  try {
    const res = await $fetch<{ success: boolean; certificate: any }>(`/api/root-certificates/${id.value}`)
    if (res.success) certificate.value = res.certificate
  } catch {
    toast.add({ title: '获取根证书详情失败', color: 'error' })
  } finally { loading.value = false }
}

async function downloadCertificate() {
  try {
    const res = await $fetch(`/api/root-certificates/${id.value}/download`, { method: 'GET', responseType: 'blob' })
    const blob = new Blob([res as unknown as BlobPart], { type: 'application/x-x509-ca-cert' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.href = url; a.download = `root-cert-${id.value}.crt`; a.click(); URL.revokeObjectURL(url)
  } catch { toast.add({ title: '下载根证书失败', color: 'error' }) }
}

async function downloadPrivateKey() {
  try {
    const res = await $fetch(`/api/root-certificates/${id.value}/download-key`, { method: 'GET', responseType: 'blob' })
    const blob = new Blob([res as unknown as BlobPart], { type: 'application/x-pem-file' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.href = url; a.download = `root-key-${id.value}.key`; a.click(); URL.revokeObjectURL(url)
  } catch { toast.add({ title: '下载私钥失败', color: 'error' }) }
}

async function deleteCertificate() {
  if (certificate.value?.isDefault) { toast.add({ title: '无法删除默认根证书', color: 'error' }); return }
  deleteModalOpen.value = true
}

const deleteModalOpen = ref(false)

async function confirmDelete() {
  try {
    await $fetch(`/api/root-certificates/${id.value}`, { method: 'DELETE' })
    toast.add({ title: '根证书已删除', color: 'success' })
    deleteModalOpen.value = false
    navigateTo('/root-certificates')
  } catch { toast.add({ title: '删除根证书失败', color: 'error' }) }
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
              <UIcon name="i-lucide-shield-check" class="w-8 h-8 text-primary" />
              <div>
                <div class="flex items-center gap-2">
                  <h2 class="text-xl font-semibold">{{ certificate.commonName }}</h2>
                  <UBadge v-if="certificate.isDefault" color="primary" variant="subtle">默认</UBadge>
                </div>
                <p class="text-sm text-gray-500">根证书ID: {{ id }}</p>
              </div>
            </div>
            <div class="flex gap-2">
              <UDropdownMenu :items="[[
                { label: '证书 (PEM)', icon: 'i-lucide-file-text', onSelect: downloadCertificate },
                { label: '私钥 (PEM)', icon: 'i-lucide-key', onSelect: downloadPrivateKey }
              ]]">
                <UButton variant="outline" icon="i-lucide-download" trailing-icon="i-lucide-chevron-down">下载</UButton>
              </UDropdownMenu>
              <UButton v-if="!certificate.isDefault" color="error" variant="outline" icon="i-lucide-trash-2" @click="deleteCertificate">删除</UButton>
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
            </dl>
          </div>

          <div>
            <h3 class="font-medium mb-3 flex items-center gap-2"><UIcon name="i-lucide-building" class="w-4 h-4" />主体信息</h3>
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

      <UCard v-if="certificate.certificate">
        <template #header><h3 class="font-medium flex items-center gap-2"><UIcon name="i-lucide-file-text" class="w-4 h-4" />证书内容</h3></template>
        <div class="bg-gray-50 dark:bg-gray-800/50 p-4 rounded-lg overflow-auto">
          <pre class="text-xs font-mono whitespace-pre-wrap">{{ certificate.certificate }}</pre>
        </div>
      </UCard>
    </template>

    <div class="flex justify-start">
      <UButton to="/root-certificates" variant="ghost" icon="i-lucide-arrow-left">返回根证书管理</UButton>
    </div>

    <!-- 删除确认弹窗 -->
    <UModal
      v-model:open="deleteModalOpen"
      title="确认删除"
      description="确定要删除此根证书吗？此操作不可撤销。"
      :ui="{ footer: 'justify-end' }"
    >
      <template #footer="{ close }">
        <UButton label="取消" color="neutral" variant="outline" @click="close" />
        <UButton label="确认删除" color="error" @click="confirmDelete" />
      </template>
    </UModal>
  </div>
</template>
