<script setup lang="ts">
import { fetchCertificateList } from '~/utils/certificate-api'

definePageMeta({ title: '证书管理' })

const toast = useToast()

interface Certificate {
  id: string
  commonName: string
  organization: string
  keyAlgorithm: string
  expiryDate: string
  signedByRootId?: string
  rootCertInfo?: { name: string }
}

const certificates = ref<Certificate[]>([])
const rootCertificates = ref<any[]>([])
const searchQuery = ref('')
const selectedCerts = ref<string[]>([])
const page = ref(1)
const pageSize = ref(10)
const { getCertificateDownloadItems } = useCertificateDownloads()

const requestFetch = useRequestFetch()
const { data: manageData, pending, error: loadError, refresh } = await useAsyncData('manage-data', async () => {
  const [certificates, rootCertificates] = await Promise.all([
    fetchCertificateList<Certificate>(requestFetch, '/api/certificates'),
    fetchCertificateList<any>(requestFetch, '/api/root-certificates')
  ])

  return { certificates, rootCertificates }
}, {
  default: () => ({
    certificates: [] as Certificate[],
    rootCertificates: [] as any[]
  })
})

watchEffect(() => {
  const d = manageData.value
  if (!d) return

  certificates.value = d.certificates
  rootCertificates.value = d.rootCertificates
})

const loading = computed(() => pending.value)

const filters = reactive({
  status: 'all',
  issuer: 'all',
  rootCertId: 'all'
})

const statusOptions = [
  { label: '全部', value: 'all' },
  { label: '有效', value: 'valid' },
  { label: '已过期', value: 'expired' }
]

const issuerOptions = [
  { label: '全部', value: 'all' },
  { label: '自签名', value: 'self' },
  { label: '根证书签发', value: 'root' }
]

const rootCertOptions = computed(() => [
  { label: '全部根证书', value: 'all' },
  ...rootCertificates.value.map(r => ({ label: r.commonName, value: r.id }))
])

const pageSizeOptions = [10, 20, 50, 100]

const columns = [
  { 
    id: 'select', 
    header: ' ', 
    meta: {
      class: {
        th: 'w-12 min-w-[3rem] max-w-[3rem]',
        td: 'w-12 text-center'
      }
    } 
  },
  { 
    accessorKey: 'commonName', 
    header: '通用名称', 
    meta: {
      class: {
        th: 'min-w-[180px] max-w-[260px]',
        td: 'max-w-[260px] font-medium'
      }
    } 
  },
  { 
    accessorKey: 'organization', 
    header: '组织', 
    meta: {
      class: {
        th: 'hidden xl:table-cell min-w-[160px] max-w-[220px]',
        td: 'hidden xl:table-cell max-w-[220px]'
      }
    } 
  },
  { 
    accessorKey: 'keyAlgorithm', 
    header: '密钥算法', 
    meta: {
      class: {
        th: 'w-[112px] min-w-[112px] max-w-[112px]',
        td: ''
      }
    } 
  },
  { 
    accessorKey: 'expiryDate', 
    header: '过期日期', 
    meta: {
      class: {
        th: 'w-[108px] min-w-[108px] max-w-[108px]',
        td: ''
      }
    } 
  },
  { 
    id: 'status', 
    header: '状态', 
    meta: {
      class: {
        th: 'w-[84px] min-w-[84px] max-w-[84px]',
        td: ''
      }
    } 
  },
  { 
    id: 'issuer', 
    header: '签发方式', 
    meta: {
      class: {
        th: 'hidden lg:table-cell w-[112px] min-w-[112px] max-w-[112px]',
        td: 'hidden lg:table-cell'
      }
    } 
  },
  { 
    id: 'actions', 
    header: '操作', 
    meta: {
      class: {
        th: 'w-[128px] min-w-[128px] max-w-[128px]',
        td: ''
      }
    } 
  }
]

function isExpired(cert: Certificate) {
  return new Date() > new Date(cert.expiryDate)
}

function formatDate(d: string) {
  return new Date(d).toLocaleDateString()
}

function formatAlgo(algo: string) {
  const map: Record<string, string> = {
    rsa2048: 'RSA 2048', rsa4096: 'RSA 4096', ec256: 'ECDSA P-256',
    ec384: 'ECDSA P-384', ec521: 'ECDSA P-521', ed25519: 'Ed25519', sm2: 'SM2 (国密)'
  }
  return map[algo] || algo || 'RSA 2048'
}

const filteredCertificates = computed(() => {
  return certificates.value.filter(cert => {
    if (searchQuery.value) {
      const q = searchQuery.value.toLowerCase()
      if (!cert.commonName?.toLowerCase().includes(q) && !cert.organization?.toLowerCase().includes(q)) return false
    }
    if (filters.status === 'valid' && isExpired(cert)) return false
    if (filters.status === 'expired' && !isExpired(cert)) return false
    if (filters.issuer === 'self' && cert.signedByRootId) return false
    if (filters.issuer === 'root' && !cert.signedByRootId) return false
    if (filters.rootCertId !== 'all' && cert.signedByRootId !== filters.rootCertId) return false
    return true
  })
})

const paginatedCertificates = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filteredCertificates.value.slice(start, start + pageSize.value)
})

const shouldConstrainList = computed(() => paginatedCertificates.value.length > 10)
const useConstrainedListLayout = computed(() => shouldConstrainList.value)

const isAllSelected = computed(() => 
  paginatedCertificates.value.length > 0 && paginatedCertificates.value.every(c => selectedCerts.value.includes(c.id))
)

function toggleSelectAll() {
  if (isAllSelected.value) {
    selectedCerts.value = selectedCerts.value.filter(id => !paginatedCertificates.value.find(c => c.id === id))
  } else {
    const ids = paginatedCertificates.value.map(c => c.id)
    selectedCerts.value = [...new Set([...selectedCerts.value, ...ids])]
  }
}

function toggleSelect(id: string) {
  const idx = selectedCerts.value.indexOf(id)
  if (idx >= 0) selectedCerts.value.splice(idx, 1)
  else selectedCerts.value.push(id)
}

function isSelected(id: string) {
  return selectedCerts.value.includes(id)
}

async function fetchCertificates() {
  await refresh()
}

async function fetchRootCertificates() {
  await refresh()
}

async function renewCertificate(cert: Certificate) {
  try {
    const res = await $fetch<{ success: boolean; message?: string }>(`/api/certificates/renew`, {
      method: 'POST',
      body: { certId: cert.id }
    })
    if (res.success) {
      toast.add({ title: '证书续期成功！', color: 'success' })
      await fetchCertificates()
    } else {
      toast.add({ title: '证书续期失败', description: res.message, color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '续期证书失败', description: getApiErrorMessage(e), color: 'error' })
  }
}

async function deleteCertificate(id: string) {
  deleteTargetId.value = id
  deleteModalOpen.value = true
}

async function batchDownload() {
  if (!selectedCerts.value.length) return
  try {
    const response = await fetch('/api/certificates/batch-download', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: selectedCerts.value })
    })
    if (!response.ok) {
      throw new Error(await readApiErrorResponse(response, '批量下载证书失败'))
    }
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'certificates.zip'
    a.click()
    URL.revokeObjectURL(url)
    toast.add({ title: `已成功导出 ${selectedCerts.value.length} 个证书`, color: 'success' })
  } catch (e: any) {
    toast.add({ title: '批量下载证书失败', description: getApiErrorMessage(e), color: 'error' })
  }
}

async function batchDelete() {
  if (!selectedCerts.value.length) return
  const count = selectedCerts.value.length
  try {
    for (const id of selectedCerts.value) {
      await $fetch(`/api/certificates/${id}`, { method: 'DELETE' })
    }
    selectedCerts.value = []
    await fetchCertificates()
    toast.add({ title: `已成功删除 ${count} 个证书`, color: 'success' })
  } catch (e: any) {
    toast.add({ title: '批量删除证书失败', description: getApiErrorMessage(e), color: 'error' })
  }
}

async function batchRenew() {
  if (!selectedCerts.value.length) return
  try {
    let successCount = 0
    for (const id of selectedCerts.value) {
      const res = await $fetch<{ success: boolean }>(`/api/certificates/renew`, {
        method: 'POST',
        body: { certId: id }
      })
      if (res.success) successCount++
    }
    selectedCerts.value = []
    await fetchCertificates()
    toast.add({ title: `已成功续期 ${successCount} 个证书`, color: 'success' })
  } catch (e: any) {
    toast.add({ title: '批量续期证书失败', description: getApiErrorMessage(e), color: 'error' })
  }
}

// 续期弹窗相关
const renewModalOpen = ref(false)
const renewForm = reactive({
  certId: '',
  commonName: '',
  validityPeriod: 365
})

function openRenewModal(cert: Certificate) {
  renewForm.certId = cert.id
  renewForm.commonName = cert.commonName
  renewForm.validityPeriod = 365
  renewModalOpen.value = true
}

async function confirmRenew() {
  try {
    const res = await $fetch<{ success: boolean; message?: string }>(`/api/certificates/renew`, {
      method: 'POST',
      body: { 
        certId: renewForm.certId,
        validityPeriod: renewForm.validityPeriod
      }
    })
    if (res.success) {
      toast.add({ title: '证书续期成功！', color: 'success' })
      renewModalOpen.value = false
      await fetchCertificates()
    } else {
      toast.add({ title: '证书续期失败', description: res.message, color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '续期证书失败', description: getApiErrorMessage(e), color: 'error' })
  }
}

// 删除确认弹窗相关
const deleteModalOpen = ref(false)
const deleteTargetId = ref('')

async function confirmDelete() {
  try {
    await $fetch(`/api/certificates/${deleteTargetId.value}`, { method: 'DELETE' })
    selectedCerts.value = selectedCerts.value.filter(cid => cid !== deleteTargetId.value)
    await fetchCertificates()
    toast.add({ title: '证书已删除', color: 'success' })
  } catch (e: any) {
    toast.add({ title: '删除证书失败', description: getApiErrorMessage(e), color: 'error' })
  } finally {
    deleteModalOpen.value = false
  }
}
</script>

<template>
  <div :class="useConstrainedListLayout ? 'flex h-full min-h-0 flex-col' : 'min-h-0'">
    <UCard
      :class="useConstrainedListLayout ? 'flex h-full min-h-0 flex-col' : ''"
      :ui="{
        root: useConstrainedListLayout ? 'flex h-full min-h-0 flex-col' : '',
        header: 'shrink-0 py-3 sm:px-5',
        body: useConstrainedListLayout ? 'flex min-h-0 flex-1 flex-col p-3 sm:p-4' : 'p-3 sm:p-4'
      }"
    >
      <template #header>
        <div class="flex justify-between items-center">
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-folder-open" class="w-6 h-6 text-primary" />
            <h2 class="text-lg font-semibold">证书管理</h2>
          </div>
          <UButton to="/generate" icon="i-lucide-plus">生成新证书</UButton>
        </div>
      </template>

      <div class="mb-3 shrink-0 rounded-lg bg-gray-50 p-3 dark:bg-gray-800/50">
        <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
          <UFormField label="搜索">
            <UInput v-model="searchQuery" placeholder="按通用名称或组织搜索" icon="i-lucide-search" class="w-full min-w-0" />
          </UFormField>
          <UFormField label="状态">
            <USelect v-model="filters.status" :items="statusOptions" class="w-full min-w-0" />
          </UFormField>
          <UFormField label="签发方式">
            <USelect v-model="filters.issuer" :items="issuerOptions" class="w-full min-w-0" />
          </UFormField>
          <UFormField label="根证书">
            <USelect v-model="filters.rootCertId" :items="rootCertOptions" class="w-full min-w-0" />
          </UFormField>
        </div>
        <div v-if="selectedCerts.length" class="mt-4 flex items-center gap-4 pt-4 border-t border-gray-200 dark:border-gray-700">
          <span class="text-sm text-gray-600 dark:text-gray-400">已选择 {{ selectedCerts.length }} 个证书</span>
          <div class="flex gap-2">
            <UButton size="sm" @click="batchDownload" icon="i-lucide-download">批量下载</UButton>
            <UButton size="sm" color="success" @click="batchRenew" icon="i-lucide-refresh-cw">批量续期</UButton>
            <UButton size="sm" color="error" @click="batchDelete" icon="i-lucide-trash-2">批量删除</UButton>
          </div>
        </div>
      </div>

      <div v-if="loading" class="flex min-h-[280px] flex-col items-center justify-center text-center">
        <UIcon name="i-lucide-loader-circle" class="w-8 h-8 animate-spin text-primary" />
        <p class="mt-2 text-gray-500">加载中...</p>
      </div>

      <div v-else-if="loadError" class="flex min-h-[280px] flex-col items-center justify-center text-center" role="alert">
        <p class="text-red-500">{{ getApiErrorMessage(loadError, '获取证书列表失败') }}</p>
        <UButton class="mt-4" icon="i-lucide-refresh-cw" @click="refresh()">重试</UButton>
      </div>

      <div v-else-if="filteredCertificates.length === 0" class="flex min-h-[280px] flex-col items-center justify-center text-center">
        <UIcon name="i-lucide-file-x" class="w-12 h-12 text-gray-400 mx-auto" />
        <p class="mt-2 text-gray-500">{{ certificates.length === 0 ? '还没有生成任何证书' : '没有符合条件的证书' }}</p>
        <UButton to="/generate" class="mt-4" icon="i-lucide-plus">生成新证书</UButton>
      </div>

      <div :class="useConstrainedListLayout ? 'flex min-h-0 flex-1 flex-col' : ''" v-else>
        <div
          :class="[
            'space-y-3 lg:hidden',
            shouldConstrainList ? 'min-h-0 flex-1 overflow-y-auto pr-1' : 'shrink-0 overflow-y-visible'
          ]"
          style="scrollbar-gutter: stable;"
        >
          <div
            v-for="cert in paginatedCertificates"
            :key="cert.id"
            class="rounded-lg border border-gray-200 bg-white p-3 shadow-sm dark:border-gray-800 dark:bg-gray-900"
          >
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0">
                <div class="flex items-center gap-2">
                  <UCheckbox :model-value="isSelected(cert.id)" @update:model-value="toggleSelect(cert.id)" />
                  <NuxtLink :to="`/certificates/${cert.id}`" class="truncate font-medium text-primary hover:underline">{{ cert.commonName }}</NuxtLink>
                </div>
                <p v-if="cert.organization" class="mt-1 truncate text-xs text-gray-500">{{ cert.organization }}</p>
              </div>
              <UBadge :color="isExpired(cert) ? 'error' : 'success'" variant="subtle" class="shrink-0">{{ isExpired(cert) ? '已过期' : '有效' }}</UBadge>
            </div>
            <div class="mt-3 grid grid-cols-2 gap-2 text-xs text-gray-500">
              <div>算法：{{ formatAlgo(cert.keyAlgorithm) }}</div>
              <div>过期：{{ formatDate(cert.expiryDate) }}</div>
              <div class="col-span-2">
                <UBadge :color="cert.signedByRootId ? 'info' : 'neutral'" variant="subtle">{{ cert.signedByRootId ? '根证书签发' : '自签名' }}</UBadge>
                <span v-if="cert.rootCertInfo" class="ml-2">由 {{ cert.rootCertInfo.name }} 签发</span>
              </div>
            </div>
            <div class="mt-3 flex justify-end gap-1">
              <UButton size="xs" variant="ghost" :to="`/certificates/${cert.id}`" icon="i-lucide-eye" />
              <UDropdownMenu :items="getCertificateDownloadItems('certificate', cert)">
                <UButton size="xs" variant="ghost" icon="i-lucide-download" />
              </UDropdownMenu>
              <UButton size="xs" variant="ghost" color="success" @click="openRenewModal(cert)" icon="i-lucide-refresh-cw" />
              <UButton size="xs" variant="ghost" color="error" @click="deleteCertificate(cert.id)" icon="i-lucide-trash-2" />
            </div>
          </div>
        </div>

        <div
          :class="[
            'hidden lg:block rounded-md',
            shouldConstrainList ? 'min-h-0 flex-1 overflow-auto overscroll-contain' : 'shrink-0 overflow-x-auto overflow-y-visible'
          ]"
          style="scrollbar-gutter: stable;"
        >
          <UTable
            :data="paginatedCertificates"
            :columns="columns"
            :ui="{
              root: 'relative overflow-visible',
              base: 'min-w-[640px] lg:min-w-[760px] xl:min-w-full table-fixed',
              thead: shouldConstrainList ? 'sticky top-0 z-10' : '',
              th: 'whitespace-nowrap bg-white px-2.5 py-2 text-xs dark:bg-gray-900',
              td: 'whitespace-nowrap truncate px-2.5 py-2 text-xs'
            }"
          >
            <template #select-cell="{ row }">
              <div class="w-12 text-center">
                <UCheckbox :model-value="isSelected(row.original.id)" @update:model-value="toggleSelect(row.original.id)" />
              </div>
            </template>
            <template #commonName-cell="{ row }">
              <NuxtLink :to="`/certificates/${row.original.id}`" class="text-primary hover:underline font-medium">{{ row.original.commonName }}</NuxtLink>
            </template>
            <template #expiryDate-cell="{ row }">{{ formatDate(row.original.expiryDate) }}</template>
            <template #keyAlgorithm-cell="{ row }">{{ formatAlgo(row.original.keyAlgorithm) }}</template>
            <template #status-cell="{ row }">
              <UBadge :color="isExpired(row.original) ? 'error' : 'success'" variant="subtle">{{ isExpired(row.original) ? '已过期' : '有效' }}</UBadge>
            </template>
            <template #issuer-cell="{ row }">
              <div>
                <UBadge :color="row.original.signedByRootId ? 'info' : 'neutral'" variant="subtle">{{ row.original.signedByRootId ? '根证书签发' : '自签名' }}</UBadge>
                <div v-if="row.original.rootCertInfo" class="text-xs text-gray-500 mt-1">由 {{ row.original.rootCertInfo.name }} 签发</div>
              </div>
            </template>
            <template #actions-cell="{ row }">
              <div class="flex gap-1">
                <UButton size="xs" variant="ghost" :to="`/certificates/${row.original.id}`" icon="i-lucide-eye" />
                <UDropdownMenu :items="getCertificateDownloadItems('certificate', row.original)">
                  <UButton size="xs" variant="ghost" icon="i-lucide-download" />
                </UDropdownMenu>
                <UButton size="xs" variant="ghost" color="success" @click="openRenewModal(row.original)" icon="i-lucide-refresh-cw" />
                <UButton size="xs" variant="ghost" color="error" @click="deleteCertificate(row.original.id)" icon="i-lucide-trash-2" />
              </div>
            </template>
          </UTable>
        </div>

        <div class="mt-3 shrink-0 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div class="flex items-center gap-2">
            <span class="text-sm text-gray-500">每页显示</span>
            <USelect v-model="pageSize" :items="pageSizeOptions.map(s => ({ label: String(s), value: s }))" class="w-20" />
            <span class="text-sm text-gray-500">条，共 {{ filteredCertificates.length }} 条记录</span>
          </div>
          <UPagination v-model:page="page" :total="filteredCertificates.length" :items-per-page="pageSize" />
        </div>
      </div>
    </UCard>

    <!-- 续期弹窗 -->
    <UModal
      v-model:open="renewModalOpen"
      title="证书续期"
      :description="`正在为 ${renewForm.commonName} 办理续期。这将生成一个新的证书，原证书将保留但不再更新。`"
      :ui="{ footer: 'justify-end' }"
    >
      <template #body>
        <UFormField label="新证书有效期 (天)">
          <UInput v-model="renewForm.validityPeriod" type="number" min="1" max="3650" class="w-full min-w-0" />
          <p class="text-xs text-gray-500 mt-1">默认 365 天 (1 年)</p>
        </UFormField>
      </template>

      <template #footer="{ close }">
        <UButton label="取消" color="neutral" variant="outline" @click="close" />
        <UButton label="确认续期" color="primary" @click="confirmRenew" />
      </template>
    </UModal>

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
