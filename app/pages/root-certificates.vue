<script setup lang="ts">
import { fetchCertificateList } from '~/utils/certificate-api'

definePageMeta({ title: '根证书管理' })

const toast = useToast()

interface RootCertificate {
  id: string
  commonName: string
  organization: string
  keyAlgorithm: string
  expiryDate: string
  isDefault?: boolean
  isSystem?: boolean
}

const rootCertificates = ref<RootCertificate[]>([])
const actionLoading = ref(false)
const showCreateForm = ref(false)
const showImportForm = ref(false)
const showPasteForm = ref(false)
const page = ref(1)
const pageSize = ref(10)
const pageSizeOptions = [10, 20, 50, 100]
const { getCertificateDownloadItems } = useCertificateDownloads()

const requestFetch = useRequestFetch()
const { data: rootCertData, pending: listPending, error: loadError, refresh: refreshRootCertificates } = await useAsyncData(
  'root-certificates-list',
  () => fetchCertificateList<RootCertificate>(requestFetch, '/api/root-certificates'),
  {
    default: () => [] as RootCertificate[]
  }
)

watchEffect(() => {
  const d = rootCertData.value
  if (!d) return
  rootCertificates.value = d
})

const listLoading = computed(() => listPending.value)

const formData = reactive({
  commonName: '', organization: '', organizationalUnit: '', country: '', state: '', locality: '',
  validityValue: 10, validityUnit: 'years', keyAlgorithm: 'rsa4096'
})

const pasteData = reactive({ cert: '', key: '' })
const certFile = ref<File | null>(null)
const keyFile = ref<File | null>(null)

const keyAlgorithmOptions = [
  { label: 'RSA 2048', value: 'rsa2048' }, { label: 'RSA 4096', value: 'rsa4096' },
  { label: 'ECC P-256', value: 'ec256' }, { label: 'ECC P-384', value: 'ec384' }, { label: 'ECC P-521', value: 'ec521' },
  { label: 'Ed25519', value: 'ed25519' }, { label: 'SM2 (国密)', value: 'sm2' }
]

const validityUnitOptions = [
  { label: '日', value: 'days' }, { label: '月', value: 'months' }, { label: '年', value: 'years' }
]

const columns = [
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
    header: '加密方式', 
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
    id: 'actions', 
    header: '操作', 
    meta: {
      class: {
        th: 'w-[96px] min-w-[96px] max-w-[96px]',
        td: ''
      }
    } 
  }
]

const paginatedCertificates = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return rootCertificates.value.slice(start, start + pageSize.value)
})

const shouldConstrainList = computed(() => paginatedCertificates.value.length > 10)
const useConstrainedListLayout = computed(() =>
  shouldConstrainList.value && !showCreateForm.value && !showImportForm.value && !showPasteForm.value
)

function isExpired(cert: RootCertificate) { return new Date() > new Date(cert.expiryDate) }
function formatDate(d: string) { return new Date(d).toLocaleDateString() }
function formatAlgo(algo: string) {
  const map: Record<string, string> = { rsa2048: 'RSA 2048', rsa4096: 'RSA 4096', ec256: 'ECDSA P-256', ec384: 'ECDSA P-384', ec521: 'ECDSA P-521', ed25519: 'Ed25519', sm2: 'SM2 (国密)' }
  return map[algo] || algo || 'RSA 4096'
}

function calculateValidityDays() {
  const v = formData.validityValue
  if (formData.validityUnit === 'days') return v
  if (formData.validityUnit === 'months') return v * 30
  return v * 365
}

function calculateExpiryDate() {
  const d = new Date()
  d.setDate(d.getDate() + calculateValidityDays())
  return d.toLocaleDateString()
}

function resetForm() {
  Object.assign(formData, { commonName: '', organization: '', organizationalUnit: '', country: '', state: '', locality: '', validityValue: 10, validityUnit: 'years', keyAlgorithm: 'rsa4096' })
}

async function fetchRootCertificates() {
  await refreshRootCertificates()
}

async function createRootCertificate() {
  if (!formData.commonName) { toast.add({ title: '请输入通用名称', color: 'error' }); return }
  actionLoading.value = true
  try {
    const res = await $fetch<{ success: boolean; message?: string }>('/api/root-certificates', {
      method: 'POST',
      body: { ...formData, validityPeriod: calculateValidityDays() }
    })
    if (res.success) {
      toast.add({ title: '根证书创建成功', color: 'success' })
      showCreateForm.value = false
      resetForm()
      await fetchRootCertificates()
    } else {
      toast.add({ title: '创建根证书失败', description: res.message, color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '创建根证书出错', description: getApiErrorMessage(e), color: 'error' })
  } finally { actionLoading.value = false }
}

function handleCertFileChange(e: Event) { certFile.value = (e.target as HTMLInputElement).files?.[0] || null }
function handleKeyFileChange(e: Event) { keyFile.value = (e.target as HTMLInputElement).files?.[0] || null }

async function importRootCertificate() {
  if (!certFile.value || !keyFile.value) { toast.add({ title: '请选择证书文件和私钥文件', color: 'error' }); return }
  actionLoading.value = true
  try {
    const fd = new FormData()
    fd.append('cert', certFile.value)
    fd.append('key', keyFile.value)
    const res = await $fetch<{ success: boolean; message?: string }>('/api/root-certificates/import', { method: 'POST', body: fd })
    if (res.success) {
      toast.add({ title: '根证书导入成功！', color: 'success' })
      showImportForm.value = false
      certFile.value = null; keyFile.value = null
      await fetchRootCertificates()
    } else {
      toast.add({ title: '导入根证书失败', description: res.message, color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '导入根证书时出错', description: getApiErrorMessage(e), color: 'error' })
  } finally { actionLoading.value = false }
}

async function importRootCertificateFromText() {
  if (!pasteData.cert.trim() || !pasteData.key.trim()) { toast.add({ title: '请输入证书和私钥内容', color: 'error' }); return }
  actionLoading.value = true
  try {
    const res = await $fetch<{ success: boolean; message?: string }>('/api/root-certificates/import', {
      method: 'POST',
      body: { certContent: pasteData.cert, keyContent: pasteData.key }
    })
    if (res.success) {
      toast.add({ title: '根证书导入成功！', color: 'success' })
      showPasteForm.value = false
      pasteData.cert = ''; pasteData.key = ''
      await fetchRootCertificates()
    } else {
      toast.add({ title: '导入根证书失败', description: res.message, color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '导入根证书时出错', description: getApiErrorMessage(e), color: 'error' })
  } finally { actionLoading.value = false }
}

async function deleteRootCertificate(id: string) {
  try {
    const res = await $fetch<{ success: boolean; message?: string }>(`/api/root-certificates/${id}`, { method: 'DELETE' })
    if (!res.success) {
      toast.add({ title: '删除根证书失败', description: res.message, color: 'error' })
      return
    }
    await fetchRootCertificates()
    toast.add({ title: '根证书已删除', color: 'success' })
  } catch (e: any) { toast.add({ title: '删除根证书失败', description: getApiErrorMessage(e), color: 'error' }) }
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
            <UIcon name="i-lucide-shield-check" class="w-6 h-6 text-primary" />
            <h2 class="text-lg font-semibold">根证书管理</h2>
          </div>
          <div class="flex gap-2">
            <UButton @click="showCreateForm = true" leading-icon="i-lucide-plus">创建根证书</UButton>
            <UDropdownMenu :items="[[
              { label: '从文件导入', icon: 'i-lucide-file-up', onSelect: () => showImportForm = true },
              { label: '从文本粘贴', icon: 'i-lucide-clipboard-paste', onSelect: () => showPasteForm = true }
            ]]">
              <UButton variant="outline" trailing-icon="i-lucide-chevron-down">导入根证书</UButton>
            </UDropdownMenu>
          </div>
        </div>
      </template>

      <UCard v-if="showCreateForm" class="bg-gray-50 dark:bg-gray-800/50 mb-6">
        <template #header><h3 class="font-medium">创建新根证书</h3></template>
        <form @submit.prevent="createRootCertificate" class="space-y-4">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <UFormField label="密钥算法"><USelect v-model="formData.keyAlgorithm" :items="keyAlgorithmOptions" class="w-full min-w-0" /></UFormField>
            <UFormField label="通用名称 (CN)" required><UInput v-model="formData.commonName" placeholder="My Root CA" class="w-full min-w-0" /></UFormField>
            <UFormField label="组织 (O)"><UInput v-model="formData.organization" placeholder="Your Company, Inc." class="w-full min-w-0" /></UFormField>
            <UFormField label="组织单位 (OU)"><UInput v-model="formData.organizationalUnit" placeholder="Certificate Authority" class="w-full min-w-0" /></UFormField>
            <UFormField label="国家 (C)"><UInput v-model="formData.country" placeholder="CN" maxlength="2" class="w-full min-w-0" /></UFormField>
            <UFormField label="省/州 (ST)"><UInput v-model="formData.state" placeholder="Beijing" class="w-full min-w-0" /></UFormField>
            <UFormField label="地区 (L)"><UInput v-model="formData.locality" placeholder="Beijing" class="w-full min-w-0" /></UFormField>
            <UFormField label="有效期">
              <div class="flex gap-2">
                <UInput v-model.number="formData.validityValue" type="number" min="1" class="w-24" />
                <USelect v-model="formData.validityUnit" :items="validityUnitOptions" class="w-24" />
              </div>
              <template #hint>证书到期日期: {{ calculateExpiryDate() }}</template>
            </UFormField>
          </div>
          <div class="flex justify-end gap-2">
            <UButton variant="outline" @click="showCreateForm = false">取消</UButton>
            <UButton type="submit" :loading="actionLoading">创建根证书</UButton>
          </div>
        </form>
      </UCard>

      <UCard v-if="showImportForm" class="bg-gray-50 dark:bg-gray-800/50 mb-6">
        <template #header><h3 class="font-medium">从文件导入根证书</h3></template>
        <form @submit.prevent="importRootCertificate" class="space-y-4">
          <UFormField label="证书文件 (.crt/.pem)" required>
            <input type="file" accept=".crt,.pem" @change="handleCertFileChange" class="block w-full text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-semibold file:bg-primary-50 file:text-primary-700 hover:file:bg-primary-100" />
          </UFormField>
          <UFormField label="私钥文件 (.key/.pem)" required>
            <input type="file" accept=".key,.pem" @change="handleKeyFileChange" class="block w-full text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-semibold file:bg-primary-50 file:text-primary-700 hover:file:bg-primary-100" />
          </UFormField>
          <div class="flex justify-end gap-2">
            <UButton variant="outline" @click="showImportForm = false">取消</UButton>
            <UButton type="submit" :loading="actionLoading">导入证书</UButton>
          </div>
        </form>
      </UCard>

      <UCard v-if="showPasteForm" class="bg-gray-50 dark:bg-gray-800/50 mb-6">
        <template #header><h3 class="font-medium">从文本粘贴导入根证书</h3></template>
        <form @submit.prevent="importRootCertificateFromText" class="space-y-4">
          <UFormField label="证书内容 (PEM格式)" required>
            <UTextarea v-model="pasteData.cert" :rows="6" placeholder="-----BEGIN CERTIFICATE-----..." class="w-full min-w-0" />
          </UFormField>
          <UFormField label="私钥内容 (PEM格式)" required>
            <UTextarea v-model="pasteData.key" :rows="6" placeholder="-----BEGIN PRIVATE KEY-----..." class="w-full min-w-0" />
          </UFormField>
          <div class="flex justify-end gap-2">
            <UButton variant="outline" @click="showPasteForm = false">取消</UButton>
            <UButton type="submit" :loading="actionLoading">导入证书</UButton>
          </div>
        </form>
      </UCard>

      <div v-if="listLoading && !showCreateForm && !showImportForm && !showPasteForm" class="flex min-h-[280px] flex-col items-center justify-center text-center">
        <UIcon name="i-lucide-loader-circle" class="w-8 h-8 animate-spin text-primary" />
        <p class="mt-2 text-gray-500">加载中...</p>
      </div>

      <div v-else-if="loadError && !showCreateForm && !showImportForm && !showPasteForm" class="flex min-h-[280px] flex-col items-center justify-center text-center" role="alert">
        <p class="text-red-500">{{ getApiErrorMessage(loadError, '获取根证书列表失败') }}</p>
        <UButton class="mt-4" icon="i-lucide-refresh-cw" @click="refreshRootCertificates()">重试</UButton>
      </div>

      <div v-else-if="rootCertificates.length === 0 && !showCreateForm && !showImportForm && !showPasteForm" class="flex min-h-[280px] flex-col items-center justify-center text-center">
        <UIcon name="i-lucide-shield-x" class="w-12 h-12 text-gray-400 mx-auto" />
        <p class="mt-2 text-gray-500">还没有根证书</p>
        <UButton class="mt-4" @click="showCreateForm = true" leading-icon="i-lucide-plus">创建根证书</UButton>
      </div>

      <div
        v-else-if="!showCreateForm && !showImportForm && !showPasteForm"
        :class="useConstrainedListLayout ? 'flex min-h-0 flex-1 flex-col' : ''"
      >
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
                  <span class="truncate font-medium">{{ cert.commonName }}</span>
                  <UBadge v-if="cert.isSystem" size="xs" variant="subtle" color="neutral">系统</UBadge>
                </div>
                <p v-if="cert.organization" class="mt-1 truncate text-xs text-gray-500">{{ cert.organization }}</p>
              </div>
              <UBadge :color="isExpired(cert) ? 'error' : 'success'" variant="subtle" class="shrink-0">{{ isExpired(cert) ? '已过期' : '有效' }}</UBadge>
            </div>
            <div class="mt-3 grid grid-cols-2 gap-2 text-xs text-gray-500">
              <div>算法：{{ formatAlgo(cert.keyAlgorithm) }}</div>
              <div>过期：{{ formatDate(cert.expiryDate) }}</div>
            </div>
            <div class="mt-3 flex justify-end gap-1">
              <UDropdownMenu :items="getCertificateDownloadItems('root-certificate', cert)">
                <UButton size="xs" variant="ghost" icon="i-lucide-download" />
              </UDropdownMenu>
              <UButton v-if="!cert.isSystem && !cert.isDefault" size="xs" variant="ghost" color="error" @click="deleteRootCertificate(cert.id)" icon="i-lucide-trash-2" />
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
              base: 'min-w-[580px] lg:min-w-[640px] xl:min-w-full table-fixed',
              thead: shouldConstrainList ? 'sticky top-0 z-10' : '',
              th: 'whitespace-nowrap bg-white px-2.5 py-2 text-xs dark:bg-gray-900',
              td: 'whitespace-nowrap truncate px-2.5 py-2 text-xs'
            }"
          >
            <template #commonName-cell="{ row }">
              <div class="flex items-center gap-2">
                <span class="font-medium">{{ row.original.commonName }}</span>
                <UBadge v-if="row.original.isSystem" size="xs" variant="subtle" color="neutral">系统</UBadge>
              </div>
            </template>
            <template #expiryDate-cell="{ row }">{{ formatDate(row.original.expiryDate) }}</template>
            <template #keyAlgorithm-cell="{ row }">{{ formatAlgo(row.original.keyAlgorithm) }}</template>
            <template #status-cell="{ row }">
              <UBadge :color="isExpired(row.original) ? 'error' : 'success'" variant="subtle">{{ isExpired(row.original) ? '已过期' : '有效' }}</UBadge>
            </template>
            <template #actions-cell="{ row }">
              <div class="flex gap-1">
                <UDropdownMenu :items="getCertificateDownloadItems('root-certificate', row.original)">
                  <UButton size="xs" variant="ghost" icon="i-lucide-download" />
                </UDropdownMenu>
                <UButton v-if="!row.original.isSystem && !row.original.isDefault" size="xs" variant="ghost" color="error" @click="deleteRootCertificate(row.original.id)" icon="i-lucide-trash-2" />
              </div>
            </template>
          </UTable>
        </div>

        <div class="mt-3 shrink-0 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div class="flex items-center gap-2">
            <span class="text-sm text-gray-500">每页显示</span>
            <USelect v-model="pageSize" :items="pageSizeOptions.map(s => ({ label: String(s), value: s }))" class="w-20" />
            <span class="text-sm text-gray-500">条，共 {{ rootCertificates.length }} 条记录</span>
          </div>
          <UPagination v-model:page="page" :total="rootCertificates.length" :items-per-page="pageSize" />
        </div>
      </div>
    </UCard>
  </div>
</template>
