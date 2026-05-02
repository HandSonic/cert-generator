<script setup lang="ts">
definePageMeta({ title: '证书查看器' })

const toast = useToast()

type InputMode = 'remote' | 'paste' | 'upload'

interface CertificateInfo {
  type: string
  raw: string
  parsed: any
  collections?: CertificateCollectionInfo[]
}

interface CertificateCollectionInfo {
  kind: string
  label: string
  protocol: string
  host: string
  port: number
  type: string
  raw: string
  parsed: any
}

interface RemoteCertificateCollection {
  kind: string
  label: string
  protocol: string
  host: string
  port: number
  pem: string
  chain: string[]
}

const inputMode = ref<InputMode>('remote')
const remoteTarget = ref('')
const certificateContent = ref('')
const fileType = ref('auto')
const certificateInfo = ref<CertificateInfo | null>(null)
const isLoading = ref(false)
const error = ref('')
const uploadedFile = ref<File | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)
const sourceDescription = ref('')

const inputModeOptions: Array<{ label: string; value: InputMode; icon: string }> = [
  { label: '网址获取', value: 'remote', icon: 'i-lucide-globe-2' },
  { label: '粘贴内容', value: 'paste', icon: 'i-lucide-clipboard' },
  { label: '上传文件', value: 'upload', icon: 'i-lucide-upload' }
]

const fileTypeOptions = [
  { label: '自动检测', value: 'auto' },
  { label: '证书 (PEM/DER)', value: 'cert' },
  { label: '证书签名请求 (CSR)', value: 'csr' },
  { label: '证书吊销列表 (CRL)', value: 'crl' },
  { label: 'PKCS#7 证书链', value: 'pkcs7' }
]

const selectedFileName = computed(() => uploadedFile.value?.name || '')
const selectedFileSize = computed(() => {
  if (!uploadedFile.value) return ''
  const size = uploadedFile.value.size
  if (size < 1024) return `${size} B`
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`
  return `${(size / 1024 / 1024).toFixed(1)} MB`
})

const canSubmit = computed(() => {
  if (inputMode.value === 'remote') return Boolean(remoteTarget.value.trim())
  if (inputMode.value === 'upload') return Boolean(uploadedFile.value)
  return Boolean(certificateContent.value.trim())
})

const submitLabel = computed(() => inputMode.value === 'remote' ? '获取并解析' : '解析证书')
const certificateCollections = computed(() => {
  if (certificateInfo.value?.collections?.length) {
    return certificateInfo.value.collections
  }

  return certificateInfo.value
    ? [{
        kind: 'standard',
        label: '标准证书',
        protocol: 'TLS',
        host: '',
        port: 0,
        type: certificateInfo.value.type,
        raw: certificateInfo.value.raw,
        parsed: certificateInfo.value.parsed
      }]
    : []
})

function selectInputMode(mode: InputMode) {
  inputMode.value = mode
  error.value = ''
}

function clearUploadedFile() {
  uploadedFile.value = null
  if (fileInput.value) {
    fileInput.value.value = ''
  }
}

function clearInput() {
  error.value = ''
  certificateInfo.value = null
  sourceDescription.value = ''
  if (inputMode.value === 'remote') {
    remoteTarget.value = ''
    certificateContent.value = ''
    clearUploadedFile()
  } else if (inputMode.value === 'paste') {
    certificateContent.value = ''
    clearUploadedFile()
  } else {
    certificateContent.value = ''
    clearUploadedFile()
  }
}

function shouldPreviewAsText(file: File) {
  return /\.(pem|crt|cer|csr|crl|p7b|p7c)$/i.test(file.name) || file.type.startsWith('text/')
}

function handleFileChange(e: Event) {
  const file = (e.target as HTMLInputElement).files?.[0]
  if (!file) return
  inputMode.value = 'upload'
  error.value = ''
  uploadedFile.value = file

  if (!shouldPreviewAsText(file)) {
    certificateContent.value = ''
    return
  }

  const reader = new FileReader()
  reader.onload = (ev) => {
    if (uploadedFile.value === file) {
      certificateContent.value = String(ev.target?.result || '')
    }
  }
  reader.readAsText(file)
}

async function parseCertificateContent(options: { content?: string; file?: File | null; type?: string }) {
  const content = options.content || ''
  const file = options.file || null
  if (!content.trim() && !file) {
    throw new Error('请输入、上传或获取证书内容')
  }

  const mappedTypeSource = options.type || fileType.value
  const mappedType = mappedTypeSource === 'cert' ? 'x509' : mappedTypeSource
  const fd = new FormData()

  if (file) {
    fd.append('file', file)
  } else {
    fd.append('file', new Blob([content], { type: 'application/x-pem-file' }), 'certificate.pem')
  }
  fd.append('type', mappedType)

  const res = await $fetch<{ success: boolean; message?: string; data?: any }>('/api/certificate-parser', {
    method: 'POST',
    body: fd
  })

  if (res.success && res.data) {
    const d = res.data
    return {
      type: d.type === 'x509' ? 'certificate' : d.type,
      raw: d.text || '',
      parsed: d.parsed || {}
    }
  }

  throw new Error(res.message || '解析失败')
}

async function submitCertificateForParsing(options: { content?: string; file?: File | null; type?: string }) {
  certificateInfo.value = await parseCertificateContent(options)
}

async function parseCertificate() {
  isLoading.value = true
  error.value = ''
  certificateInfo.value = null
  try {
    if (inputMode.value === 'remote') {
      const res = await $fetch<{
        success: boolean;
        message?: string;
        certificate?: {
          pem: string;
          host: string;
          port: number;
          url: string;
          collections?: RemoteCertificateCollection[];
        };
      }>('/api/certificate-viewer/fetch-remote', {
        method: 'POST',
        body: { target: remoteTarget.value }
      })

      if (!res.success || !res.certificate?.pem) {
        throw new Error(res.message || '获取远程证书失败')
      }

      certificateContent.value = res.certificate.pem
      fileType.value = 'cert'
      clearUploadedFile()
      sourceDescription.value = `远程站点：${res.certificate.url}`
      const remoteCollections = Array.isArray(res.certificate.collections) && res.certificate.collections.length
        ? res.certificate.collections
        : [{
            kind: 'standard',
            label: '标准证书',
            protocol: 'TLS',
            host: res.certificate.host,
            port: res.certificate.port,
            pem: res.certificate.pem,
            chain: res.certificate.chain || []
          }]
      const parsedCollections: CertificateCollectionInfo[] = []

      for (const collection of remoteCollections) {
        const parsedCollection = await parseCertificateContent({ content: collection.pem, type: 'x509' })
        parsedCollections.push({
          kind: collection.kind,
          label: collection.label,
          protocol: collection.protocol,
          host: collection.host,
          port: collection.port,
          ...parsedCollection
        })
      }

      certificateInfo.value = {
        ...parsedCollections[0]!,
        raw: parsedCollections.map(collection => collection.raw).join('\n\n'),
        collections: parsedCollections
      }
      toast.add({ title: '已获取并解析远程证书', color: 'success' })
    } else if (inputMode.value === 'upload') {
      sourceDescription.value = uploadedFile.value ? `上传文件：${uploadedFile.value.name}` : ''
      await submitCertificateForParsing({ file: uploadedFile.value })
    } else {
      clearUploadedFile()
      sourceDescription.value = '粘贴内容'
      await submitCertificateForParsing({ content: certificateContent.value })
    }
  } catch (e: any) {
    error.value = getApiErrorMessage(e, '解析证书时出错')
  } finally {
    isLoading.value = false
  }
}

function formatDate(d: string) {
  return d ? new Date(d).toLocaleString() : '-'
}

function getNameValue(name: Record<string, string> | undefined, keys: string[]) {
  if (!name) return '-'
  return keys.map(key => name[key]).find(Boolean) || '-'
}

function getExtensionRows(parsed: any) {
  const extensions = parsed?.extensions
  if (Array.isArray(extensions)) return extensions
  if (Array.isArray(extensions?.extensions)) return extensions.extensions
  return []
}

function getCertificateChain(parsed: any) {
  return Array.isArray(parsed?.chain) ? parsed.chain : []
}

function getChainRoleLabel(index: number, total: number) {
  if (index === 0) return '服务器证书'
  if (index === total - 1) return '最高级证书'
  return '中间证书'
}

function getChainRoleHint(index: number, total: number) {
  if (index === 0) return 'Leaf'
  if (index === total - 1) return 'Top'
  return 'Intermediate'
}

function getDisplayName(name: Record<string, string> | undefined) {
  return getNameValue(name, ['CN', '通用名称', 'O', '组织']) || '-'
}

function getOrganizationName(name: Record<string, string> | undefined) {
  return getNameValue(name, ['O', '组织'])
}

function hasOrganizationName(name: Record<string, string> | undefined) {
  return getOrganizationName(name) !== '-'
}

function getLocationText(name: Record<string, string> | undefined) {
  if (!name) return '-'
  return [
    getNameValue(name, ['L', '地点']),
    getNameValue(name, ['ST', '省/州']),
    getNameValue(name, ['C', '国家'])
  ].filter(v => v !== '-').join(', ') || '-'
}

function getCertificateKindBadge(collection: CertificateCollectionInfo) {
  return collection.kind === 'gm' ? '国密证书' : '标准证书'
}

function getCollectionEndpoint(collection: CertificateCollectionInfo) {
  if (!collection.host) return collection.protocol
  return `${collection.protocol} / ${collection.host}${collection.port ? `:${collection.port}` : ''}`
}

async function copyRaw() {
  if (!certificateInfo.value?.raw) return
  try {
    await navigator.clipboard.writeText(certificateInfo.value.raw)
    toast.add({ title: '已复制到剪贴板', color: 'success' })
  } catch {
    toast.add({ title: '复制失败', color: 'error' })
  }
}
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <div class="flex items-center gap-2 text-primary">
          <UIcon name="i-lucide-eye" class="h-6 w-6" />
          <h2 class="text-xl font-semibold text-gray-950 dark:text-white">证书查看器</h2>
        </div>
        <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">解析远程 HTTPS 站点、PEM/DER、CSR、CRL 和 PKCS#7。</p>
      </div>
      <UBadge color="neutral" variant="subtle" class="w-fit">OpenSSL Parser</UBadge>
    </div>

    <div class="grid grid-cols-1 gap-6 xl:grid-cols-[420px_minmax(0,1fr)]">
      <form class="rounded-lg border border-gray-200 bg-white shadow-sm dark:border-gray-800 dark:bg-gray-900" @submit.prevent="parseCertificate">
        <div class="border-b border-gray-200 p-5 dark:border-gray-800">
          <h3 class="text-base font-semibold text-gray-950 dark:text-white">输入来源</h3>
        </div>

        <div class="space-y-5 p-5">
          <div class="grid grid-cols-3 gap-1 rounded-lg bg-gray-100 p-1 dark:bg-gray-800">
            <button
              v-for="option in inputModeOptions"
              :key="option.value"
              type="button"
              :class="[
                'flex min-h-10 items-center justify-center gap-2 rounded-md px-2 text-sm font-medium transition-colors',
                inputMode === option.value
                  ? 'bg-white text-primary shadow-sm dark:bg-gray-950'
                  : 'text-gray-600 hover:text-gray-950 dark:text-gray-300 dark:hover:text-white'
              ]"
              @click="selectInputMode(option.value)"
            >
              <UIcon :name="option.icon" class="h-4 w-4 shrink-0" />
              <span class="truncate">{{ option.label }}</span>
            </button>
          </div>

          <div v-if="inputMode === 'remote'" class="space-y-4">
            <UFormField label="HTTPS 网址">
              <UInput
                v-model="remoteTarget"
                icon="i-lucide-link"
                placeholder="example.com 或 https://example.com:443"
                class="w-full min-w-0"
              />
              <template #hint>仅获取 HTTPS 服务器证书。</template>
            </UFormField>
          </div>

          <div v-else-if="inputMode === 'paste'" class="space-y-4">
            <UFormField label="证书内容">
              <UTextarea
                v-model="certificateContent"
                :rows="14"
                placeholder="-----BEGIN CERTIFICATE-----"
                class="w-full min-w-0 font-mono text-xs"
              />
            </UFormField>
          </div>

          <div v-else class="space-y-4">
            <UFormField label="证书文件">
              <input
                ref="fileInput"
                type="file"
                accept=".crt,.pem,.cer,.der,.csr,.crl,.p7b,.p7c"
                class="sr-only"
                @change="handleFileChange"
              />
              <label
                class="flex min-h-36 cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-gray-300 bg-gray-50 px-4 py-6 text-center transition-colors hover:border-primary-400 hover:bg-primary-50/50 dark:border-gray-700 dark:bg-gray-950/40 dark:hover:border-primary-500 dark:hover:bg-primary-950/20"
                @click="fileInput?.click()"
              >
                <UIcon name="i-lucide-upload-cloud" class="mb-3 h-8 w-8 text-primary" />
                <span class="text-sm font-medium text-gray-900 dark:text-white">
                  {{ selectedFileName || '选择证书文件' }}
                </span>
                <span class="mt-1 text-xs text-gray-500 dark:text-gray-400">
                  {{ selectedFileSize || '支持 PEM、DER、CSR、CRL、P7B' }}
                </span>
              </label>
            </UFormField>

            <div v-if="selectedFileName" class="flex items-center justify-between rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-800 dark:bg-gray-950">
              <div class="flex min-w-0 items-center gap-2">
                <UIcon name="i-lucide-file-check-2" class="h-4 w-4 shrink-0 text-primary" />
                <span class="truncate">{{ selectedFileName }}</span>
              </div>
              <UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-x" @click="clearUploadedFile" />
            </div>
          </div>

          <UFormField label="文件类型">
            <USelect v-model="fileType" :items="fileTypeOptions" :disabled="inputMode === 'remote'" class="w-full min-w-0" />
            <template #hint>{{ inputMode === 'remote' ? '远程 HTTPS 固定为 X.509 证书。' : '不确定时保持自动检测。' }}</template>
          </UFormField>

          <UAlert v-if="error" color="error" icon="i-lucide-alert-circle" :title="error" variant="subtle" />

          <div class="flex gap-2 pt-1">
            <UButton type="button" color="neutral" variant="outline" icon="i-lucide-rotate-ccw" class="shrink-0" @click="clearInput">
              清空
            </UButton>
            <UButton type="submit" :loading="isLoading" :disabled="!canSubmit" icon="i-lucide-scan" class="min-w-0 flex-1 justify-center">
              {{ submitLabel }}
            </UButton>
          </div>
        </div>
      </form>

      <section class="min-h-[560px] rounded-lg border border-gray-200 bg-white shadow-sm dark:border-gray-800 dark:bg-gray-900">
        <div v-if="!certificateInfo && !isLoading" class="flex min-h-[560px] flex-col items-center justify-center px-6 text-center text-gray-400">
          <div class="mb-4 rounded-full bg-gray-100 p-4 dark:bg-gray-800">
            <UIcon name="i-lucide-file-search" class="h-12 w-12" />
          </div>
          <p class="text-sm">选择一种输入来源后开始解析。</p>
        </div>

        <div v-else-if="isLoading" class="flex min-h-[560px] flex-col items-center justify-center px-6 text-center">
          <UIcon name="i-lucide-loader-circle" class="h-12 w-12 animate-spin text-primary" />
          <p class="mt-4 text-sm text-gray-500">正在获取和解析证书...</p>
        </div>

        <div v-else-if="certificateInfo" class="space-y-6 p-5">
          <div class="flex flex-col gap-3 border-b border-gray-200 pb-5 dark:border-gray-800 sm:flex-row sm:items-start sm:justify-between">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <UIcon name="i-lucide-file-badge" class="h-5 w-5 text-primary" />
                <h3 class="text-lg font-semibold text-gray-950 dark:text-white">
                  {{ certificateInfo.type === 'certificate' ? 'X.509 证书' : certificateInfo.type.toUpperCase() }}
                </h3>
              </div>
              <p v-if="sourceDescription" class="mt-1 truncate text-sm text-gray-500 dark:text-gray-400">{{ sourceDescription }}</p>
            </div>
            <UBadge color="primary" variant="subtle" class="w-fit">{{ certificateInfo.type }}</UBadge>
          </div>

          <template v-if="certificateInfo.type === 'certificate'">
            <div class="space-y-5">
              <div
                v-for="collection in certificateCollections"
                :key="`${collection.kind}-${collection.protocol}-${collection.port}`"
                class="rounded-lg border border-gray-200 dark:border-gray-800"
              >
                <div class="flex flex-col gap-2 border-b border-gray-200 px-4 py-3 dark:border-gray-800 sm:flex-row sm:items-center sm:justify-between">
                  <div class="min-w-0">
                    <div class="flex flex-wrap items-center gap-2">
                      <h4 class="text-sm font-semibold text-gray-950 dark:text-white">{{ collection.label }}</h4>
                      <UBadge :color="collection.kind === 'gm' ? 'warning' : 'primary'" variant="subtle" size="xs">
                        {{ getCertificateKindBadge(collection) }}
                      </UBadge>
                    </div>
                    <div class="mt-1 break-all text-xs text-gray-500 dark:text-gray-400">{{ getCollectionEndpoint(collection) }}</div>
                  </div>
                  <UBadge color="neutral" variant="subtle" size="xs">{{ getCertificateChain(collection.parsed).length }} 张证书</UBadge>
                </div>

                <div class="space-y-5 p-4">
                  <div class="grid grid-cols-1 gap-4 md:grid-cols-3">
                    <div class="rounded-lg bg-gray-50 p-4 dark:bg-gray-950/60">
                      <div class="text-xs text-gray-500">生效日期</div>
                      <div class="mt-1 text-sm font-medium text-gray-950 dark:text-white">{{ formatDate(collection.parsed.validFrom) }}</div>
                    </div>
                    <div class="rounded-lg bg-gray-50 p-4 dark:bg-gray-950/60">
                      <div class="text-xs text-gray-500">过期日期</div>
                      <div class="mt-1 text-sm font-medium" :class="{ 'text-red-500': new Date() > new Date(collection.parsed.validTo) }">
                        {{ formatDate(collection.parsed.validTo) }}
                      </div>
                    </div>
                    <div class="rounded-lg bg-gray-50 p-4 dark:bg-gray-950/60">
                      <div class="text-xs text-gray-500">签名算法</div>
                      <div class="mt-1 break-all font-mono text-xs text-gray-950 dark:text-white">{{ collection.parsed.signatureAlgorithm || '-' }}</div>
                    </div>
                  </div>

                  <div class="grid grid-cols-1 gap-5 lg:grid-cols-2">
                    <div class="rounded-lg border border-gray-200 p-4 dark:border-gray-800">
                      <h5 class="mb-3 text-sm font-semibold text-gray-950 dark:text-white">主体信息</h5>
                      <dl class="space-y-2 text-sm">
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 border-b border-gray-100 py-1 dark:border-gray-800">
                          <dt class="text-gray-500">CN</dt>
                          <dd class="min-w-0 break-words font-medium">{{ getNameValue(collection.parsed.subject, ['CN', '通用名称']) }}</dd>
                        </div>
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 border-b border-gray-100 py-1 dark:border-gray-800">
                          <dt class="text-gray-500">O</dt>
                          <dd class="min-w-0 break-words">{{ getOrganizationName(collection.parsed.subject) }}</dd>
                        </div>
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 border-b border-gray-100 py-1 dark:border-gray-800">
                          <dt class="text-gray-500">OU</dt>
                          <dd class="min-w-0 break-words">{{ getNameValue(collection.parsed.subject, ['OU', '组织单位']) }}</dd>
                        </div>
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 py-1">
                          <dt class="text-gray-500">位置</dt>
                          <dd class="min-w-0 break-words">{{ getLocationText(collection.parsed.subject) }}</dd>
                        </div>
                      </dl>
                    </div>

                    <div class="rounded-lg border border-gray-200 p-4 dark:border-gray-800">
                      <h5 class="mb-3 text-sm font-semibold text-gray-950 dark:text-white">颁发者信息</h5>
                      <dl class="space-y-2 text-sm">
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 border-b border-gray-100 py-1 dark:border-gray-800">
                          <dt class="text-gray-500">CN</dt>
                          <dd class="min-w-0 break-words font-medium">{{ getNameValue(collection.parsed.issuer, ['CN', '通用名称']) }}</dd>
                        </div>
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 border-b border-gray-100 py-1 dark:border-gray-800">
                          <dt class="text-gray-500">O</dt>
                          <dd class="min-w-0 break-words">{{ getOrganizationName(collection.parsed.issuer) }}</dd>
                        </div>
                        <div class="grid grid-cols-[48px_minmax(0,1fr)] gap-4 py-1">
                          <dt class="text-gray-500">OU</dt>
                          <dd class="min-w-0 break-words">{{ getNameValue(collection.parsed.issuer, ['OU', '组织单位']) }}</dd>
                        </div>
                      </dl>
                    </div>
                  </div>

                  <div class="rounded-lg border border-gray-200 p-4 dark:border-gray-800">
                    <h5 class="mb-3 text-sm font-semibold text-gray-950 dark:text-white">序列号</h5>
                    <div class="break-all font-mono text-xs text-gray-700 dark:text-gray-300">{{ collection.parsed.serialNumber || '-' }}</div>
                  </div>

                  <div v-if="getCertificateChain(collection.parsed).length" class="rounded-lg border border-gray-200 dark:border-gray-800">
                    <div class="flex items-center justify-between border-b border-gray-200 px-4 py-3 dark:border-gray-800">
                      <h5 class="text-sm font-semibold text-gray-950 dark:text-white">证书链</h5>
                      <UBadge color="neutral" variant="subtle" size="xs">{{ getCertificateChain(collection.parsed).length }} 张证书</UBadge>
                    </div>
                    <div class="divide-y divide-gray-200 dark:divide-gray-800">
                      <div
                        v-for="(cert, index) in getCertificateChain(collection.parsed)"
                        :key="`${collection.kind}-${cert.serialNumber || index}-${index}`"
                        class="grid gap-4 p-4 md:grid-cols-[150px_minmax(0,1fr)]"
                      >
                        <div class="flex items-start gap-3">
                          <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary-50 text-sm font-semibold text-primary dark:bg-primary-950/40">
                            {{ index + 1 }}
                          </div>
                          <div class="min-w-0">
                            <div class="text-sm font-medium text-gray-950 dark:text-white">{{ getChainRoleLabel(index, getCertificateChain(collection.parsed).length) }}</div>
                            <div class="mt-1 text-xs text-gray-500">{{ getChainRoleHint(index, getCertificateChain(collection.parsed).length) }}</div>
                          </div>
                        </div>

                        <div class="min-w-0 space-y-3">
                          <div>
                            <div class="text-sm font-semibold text-gray-950 dark:text-white">{{ getDisplayName(cert.subject) }}</div>
                            <div v-if="hasOrganizationName(cert.subject)" class="mt-1 break-words text-xs text-gray-600 dark:text-gray-300">
                              {{ getOrganizationName(cert.subject) }}
                            </div>
                            <div class="mt-1 text-xs text-gray-500 dark:text-gray-400">
                              由 {{ getDisplayName(cert.issuer) }} 签发
                            </div>
                          </div>
                          <div class="grid gap-3 text-xs sm:grid-cols-2 xl:grid-cols-4">
                            <div class="rounded-md bg-gray-50 p-3 dark:bg-gray-950/60">
                              <div class="text-gray-500">生效</div>
                              <div class="mt-1 break-words text-gray-900 dark:text-white">{{ formatDate(cert.validFrom) }}</div>
                            </div>
                            <div class="rounded-md bg-gray-50 p-3 dark:bg-gray-950/60">
                              <div class="text-gray-500">过期</div>
                              <div class="mt-1 break-words text-gray-900 dark:text-white">{{ formatDate(cert.validTo) }}</div>
                            </div>
                            <div class="rounded-md bg-gray-50 p-3 dark:bg-gray-950/60">
                              <div class="text-gray-500">序列号</div>
                              <div class="mt-1 break-all font-mono text-gray-900 dark:text-white">{{ cert.serialNumber || '-' }}</div>
                            </div>
                            <div class="rounded-md bg-gray-50 p-3 dark:bg-gray-950/60">
                              <div class="text-gray-500">位置</div>
                              <div class="mt-1 break-words text-gray-900 dark:text-white">{{ getLocationText(cert.subject) }}</div>
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div v-if="getExtensionRows(certificateInfo.parsed).length" class="rounded-lg border border-gray-200 dark:border-gray-800">
              <div class="border-b border-gray-200 px-4 py-3 dark:border-gray-800">
                <h4 class="text-sm font-semibold text-gray-950 dark:text-white">扩展</h4>
              </div>
              <div class="divide-y divide-gray-200 dark:divide-gray-800">
                <div v-for="(ext, i) in getExtensionRows(certificateInfo.parsed)" :key="i" class="p-4">
                  <div class="mb-1 flex items-start justify-between gap-3">
                    <span class="text-sm font-medium text-gray-950 dark:text-white">{{ ext.name }}</span>
                    <UBadge v-if="ext.critical" color="error" variant="subtle" size="xs">Critical</UBadge>
                  </div>
                  <div class="break-all font-mono text-xs text-gray-600 dark:text-gray-400">{{ ext.value }}</div>
                </div>
              </div>
            </div>
          </template>

          <template v-else>
            <div class="rounded-lg border border-gray-200 dark:border-gray-800">
              <div class="border-b border-gray-200 px-4 py-3 dark:border-gray-800">
                <h4 class="text-sm font-semibold text-gray-950 dark:text-white">解析详情</h4>
              </div>
              <pre class="max-h-96 overflow-auto bg-gray-50 p-4 font-mono text-xs dark:bg-gray-950/60">{{ JSON.stringify(certificateInfo.parsed, null, 2) }}</pre>
            </div>
          </template>

          <div class="rounded-lg border border-gray-200 dark:border-gray-800">
            <div class="flex items-center justify-between border-b border-gray-200 px-4 py-3 dark:border-gray-800">
              <h4 class="text-sm font-semibold text-gray-950 dark:text-white">原始内容</h4>
              <UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-copy" @click="copyRaw">复制</UButton>
            </div>
            <pre class="max-h-72 overflow-auto rounded-b-lg bg-gray-950 p-4 font-mono text-xs text-gray-100">{{ certificateInfo.raw }}</pre>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>
