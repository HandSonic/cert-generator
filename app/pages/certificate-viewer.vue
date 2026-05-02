<script setup lang="ts">
definePageMeta({ title: '证书查看器' })

const toast = useToast()

interface CertificateInfo {
  type: string
  raw: string
  parsed: any
}

const certificateContent = ref('')
const fileType = ref('auto')
const certificateInfo = ref<CertificateInfo | null>(null)
const isLoading = ref(false)
const error = ref('')

const uploadedFile = ref<File | null>(null)

const fileTypeOptions = [
  { label: '自动检测', value: 'auto' },
  { label: '证书 (PEM/DER)', value: 'cert' },
  { label: '证书签名请求 (CSR)', value: 'csr' },
  { label: '证书吊销列表 (CRL)', value: 'crl' }
]

function handleFileChange(e: Event) {
  const file = (e.target as HTMLInputElement).files?.[0]
  if (!file) return
  uploadedFile.value = file
  const reader = new FileReader()
  reader.onload = (ev) => {
    certificateContent.value = ev.target?.result as string
  }
  reader.readAsText(file)
}

async function parseCertificate() {
  if (!certificateContent.value.trim() && !uploadedFile.value) {
    error.value = '请输入或上传证书内容'
    return
  }
  isLoading.value = true
  error.value = ''
  certificateInfo.value = null
  try {
    const mappedType = fileType.value === 'cert' ? 'x509' : fileType.value
    const fd = new FormData()

    if (uploadedFile.value) {
      fd.append('file', uploadedFile.value)
    } else {
      fd.append('file', new Blob([certificateContent.value], { type: 'application/x-pem-file' }), 'certificate.pem')
    }
    fd.append('type', mappedType)

    const res = await $fetch<{ success: boolean; message?: string; data?: any }>('/api/certificate-parser', {
      method: 'POST',
      body: fd
    })

    if (res.success && res.data) {
      const d = res.data
      certificateInfo.value = {
        type: d.type === 'x509' ? 'certificate' : d.type,
        raw: d.text || '',
        parsed: d.parsed || {}
      }
    } else {
      error.value = res.message || '解析失败'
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
    <UCard>
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-eye" class="w-6 h-6 text-primary" />
          <h2 class="text-lg font-semibold">证书查看器</h2>
        </div>
      </template>

      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <!-- Input Section -->
        <div class="lg:col-span-1 space-y-4">
          <form @submit.prevent="parseCertificate" class="space-y-4">
            <UCard class="bg-gray-50 dark:bg-gray-800/50">
              <template #header><h3 class="font-medium text-sm">输入证书</h3></template>
              <div class="space-y-4">
                <UFormField label="上传文件">
                  <input type="file" accept=".crt,.pem,.cer,.der,.csr,.crl" @change="handleFileChange" class="block w-full text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-semibold file:bg-primary-50 file:text-primary-700 hover:file:bg-primary-100" />
                </UFormField>

                <div class="relative">
                  <div class="absolute inset-0 flex items-center" aria-hidden="true">
                    <div class="w-full border-t border-gray-200 dark:border-gray-700"></div>
                  </div>
                  <div class="relative flex justify-center">
                    <span class="px-2 bg-gray-50 dark:bg-gray-800 text-xs text-gray-500">或</span>
                  </div>
                </div>

                <UFormField label="粘贴内容">
                  <UTextarea v-model="certificateContent" :rows="8" placeholder="-----BEGIN CERTIFICATE-----..." class="font-mono text-xs" />
                </UFormField>

                <UFormField label="文件类型">
                  <USelect v-model="fileType" :items="fileTypeOptions" />
                </UFormField>

                <UButton type="submit" :loading="isLoading" icon="i-lucide-scan" block>解析证书</UButton>
              </div>
            </UCard>
          </form>
          
          <UAlert v-if="error" color="error" icon="i-lucide-alert-circle" :title="error" variant="subtle" />
        </div>

        <!-- Result Section -->
        <div class="lg:col-span-2">
          <div v-if="!certificateInfo && !isLoading" class="h-full flex flex-col items-center justify-center text-gray-400 border-2 border-dashed border-gray-200 dark:border-gray-800 rounded-lg p-12">
            <UIcon name="i-lucide-file-search" class="w-16 h-16 mb-4" />
            <p>请在左侧上传或粘贴证书内容进行解析</p>
          </div>

          <div v-else-if="isLoading" class="h-full flex flex-col items-center justify-center py-12">
            <UIcon name="i-lucide-loader-circle" class="w-12 h-12 animate-spin text-primary" />
            <p class="mt-4 text-gray-500">正在解析...</p>
          </div>

          <div v-else-if="certificateInfo" class="space-y-6">
            <!-- Certificate Details -->
            <template v-if="certificateInfo.type === 'certificate'">
              <UCard>
                <template #header>
                  <div class="flex items-center justify-between">
                    <h3 class="font-semibold flex items-center gap-2">
                      <UIcon name="i-lucide-file-badge" class="w-5 h-5 text-primary" />
                      证书详情
                    </h3>
                    <UBadge color="primary" variant="subtle">X.509 Certificate</UBadge>
                  </div>
                </template>

                <div class="space-y-6">
                  <!-- Subject & Issuer -->
                  <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div>
                      <h4 class="text-sm font-medium text-gray-500 mb-3 uppercase tracking-wider">主体信息 (Subject)</h4>
                      <dl class="space-y-2 text-sm">
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">CN</dt><dd class="font-medium">{{ certificateInfo.parsed.subject?.CN || '-' }}</dd></div>
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">O</dt><dd>{{ certificateInfo.parsed.subject?.O || '-' }}</dd></div>
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">OU</dt><dd>{{ certificateInfo.parsed.subject?.OU || '-' }}</dd></div>
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">Location</dt><dd>{{ [certificateInfo.parsed.subject?.L, certificateInfo.parsed.subject?.ST, certificateInfo.parsed.subject?.C].filter(Boolean).join(', ') || '-' }}</dd></div>
                      </dl>
                    </div>
                    <div>
                      <h4 class="text-sm font-medium text-gray-500 mb-3 uppercase tracking-wider">颁发者信息 (Issuer)</h4>
                      <dl class="space-y-2 text-sm">
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">CN</dt><dd class="font-medium">{{ certificateInfo.parsed.issuer?.CN || '-' }}</dd></div>
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">O</dt><dd>{{ certificateInfo.parsed.issuer?.O || '-' }}</dd></div>
                        <div class="flex justify-between py-1 border-b border-gray-100 dark:border-gray-800"><dt class="text-gray-500">OU</dt><dd>{{ certificateInfo.parsed.issuer?.OU || '-' }}</dd></div>
                      </dl>
                    </div>
                  </div>

                  <!-- Validity -->
                  <div>
                    <h4 class="text-sm font-medium text-gray-500 mb-3 uppercase tracking-wider">有效期 & 序列号</h4>
                    <div class="bg-gray-50 dark:bg-gray-800/50 rounded-lg p-4 grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
                      <div>
                        <div class="text-gray-500 text-xs mb-1">生效日期</div>
                        <div class="font-medium">{{ formatDate(certificateInfo.parsed.validFrom) }}</div>
                      </div>
                      <div>
                        <div class="text-gray-500 text-xs mb-1">过期日期</div>
                        <div class="font-medium" :class="{'text-red-500': new Date() > new Date(certificateInfo.parsed.validTo)}">{{ formatDate(certificateInfo.parsed.validTo) }}</div>
                      </div>
                      <div>
                        <div class="text-gray-500 text-xs mb-1">序列号</div>
                        <div class="font-mono text-xs break-all">{{ certificateInfo.parsed.serialNumber || '-' }}</div>
                      </div>
                    </div>
                  </div>

                  <!-- Extensions -->
                  <div v-if="certificateInfo.parsed.extensions?.length">
                    <h4 class="text-sm font-medium text-gray-500 mb-3 uppercase tracking-wider">扩展 (Extensions)</h4>
                    <div class="border border-gray-200 dark:border-gray-700 rounded-lg divide-y divide-gray-200 dark:divide-gray-700">
                      <div v-for="(ext, i) in certificateInfo.parsed.extensions" :key="i" class="p-3">
                        <div class="flex items-start justify-between mb-1">
                          <span class="font-medium text-sm">{{ ext.name }}</span>
                          <UBadge v-if="ext.critical" color="error" variant="subtle" size="xs">Critical</UBadge>
                        </div>
                        <div class="text-xs text-gray-600 dark:text-gray-400 font-mono break-all">{{ ext.value }}</div>
                      </div>
                    </div>
                  </div>
                </div>
              </UCard>
            </template>

            <!-- CSR Details -->
            <template v-else-if="certificateInfo.type === 'csr'">
              <UCard>
                <template #header><h3 class="font-semibold">CSR 详情</h3></template>
                <pre class="text-xs font-mono bg-gray-50 dark:bg-gray-800 p-4 rounded-lg overflow-auto max-h-96">{{ JSON.stringify(certificateInfo.parsed, null, 2) }}</pre>
              </UCard>
            </template>

            <!-- CRL Details -->
            <template v-else-if="certificateInfo.type === 'crl'">
              <UCard>
                <template #header><h3 class="font-semibold">CRL 详情</h3></template>
                <pre class="text-xs font-mono bg-gray-50 dark:bg-gray-800 p-4 rounded-lg overflow-auto max-h-96">{{ JSON.stringify(certificateInfo.parsed, null, 2) }}</pre>
              </UCard>
            </template>

            <!-- Raw Content -->
            <UCard>
              <template #header>
                <div class="flex items-center justify-between">
                  <h3 class="font-semibold text-sm">原始内容 (PEM)</h3>
                  <UButton size="xs" variant="ghost" icon="i-lucide-copy" @click="copyRaw">复制</UButton>
                </div>
              </template>
              <pre class="text-xs font-mono bg-gray-900 text-gray-100 p-4 rounded-lg overflow-auto max-h-64">{{ certificateInfo.raw }}</pre>
            </UCard>
          </div>
        </div>
      </div>
    </UCard>
  </div>
</template>
