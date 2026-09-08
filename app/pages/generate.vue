<script setup lang="ts">
import { normalizeCertificateSANs, serializeCertificateExtensions } from '~/utils/certificate-form'

definePageMeta({ title: '生成证书' })

const toast = useToast()

const rootCertificates = ref<any[]>([])
const selectedTemplate = ref('')
const domainToFetch = ref('')
const fetchingCertInfo = ref(false)
const fetchError = ref('')
const fetchedCertificateOptions = ref<any[]>([])
const selectedFetchedCertificateType = ref('')

const formData = reactive({
  rootCertId: '',
  keyAlgorithm: 'rsa2048',
  commonName: '',
  organization: '',
  organizationalUnit: '',
  country: '',
  state: '',
  locality: ''
})

const validitySettings = reactive({ value: 365, unit: 'days' })

const extensions = reactive({
  subjectAltName: [{ type: 'DNS', value: '' }] as { type: string; value: string }[],
  keyUsage: { digitalSignature: true, keyEncipherment: true, dataEncipherment: false, keyAgreement: false, keyCertSign: false, cRLSign: false, encipherOnly: false, decipherOnly: false },
  extendedKeyUsage: { serverAuth: true, clientAuth: false, codeSigning: false, emailProtection: false, timeStamping: false, ocspSigning: false },
  basicConstraints: { ca: false, pathLenConstraint: -1 },
  ocspMustStaple: false
})

const keyAlgorithmOptions = [
  { label: 'RSA 2048', value: 'rsa2048' }, { label: 'RSA 4096', value: 'rsa4096' },
  { label: 'ECC P-256', value: 'ec256' }, { label: 'ECC P-384', value: 'ec384' }, { label: 'ECC P-521', value: 'ec521' },
  { label: 'Ed25519', value: 'ed25519' }, { label: 'SM2 (国密)', value: 'sm2' }
]

const validityUnitOptions = [
  { label: '日', value: 'days' }, { label: '月', value: 'months' }, { label: '年', value: 'years' }
]

const sanTypeOptions = [
  { label: 'DNS', value: 'DNS' }, { label: 'IP', value: 'IP' }, { label: 'Email', value: 'email' }, { label: 'URI', value: 'URI' }
]

const templateOptions = [
  { label: '选择模板...', value: 'none' },
  { label: 'Web服务器证书', value: 'webserver' },
  { label: '客户端证书', value: 'client' },
  { label: '代码签名证书', value: 'codesigning' },
  { label: 'S/MIME邮件证书', value: 'email' }
]

const keyUsageOptions = [
  { key: 'digitalSignature', label: '数字签名' }, { key: 'keyEncipherment', label: '密钥加密' },
  { key: 'dataEncipherment', label: '数据加密' }, { key: 'keyAgreement', label: '密钥协商' },
  { key: 'keyCertSign', label: '证书签名' }, { key: 'cRLSign', label: 'CRL签名' }
]

const extKeyUsageOptions = [
  { key: 'serverAuth', label: '服务器认证' }, { key: 'clientAuth', label: '客户端认证' },
  { key: 'codeSigning', label: '代码签名' }, { key: 'emailProtection', label: '邮件保护' },
  { key: 'timeStamping', label: '时间戳' }, { key: 'ocspSigning', label: 'OCSP签名' }
]

function isSM2Algorithm(algo?: string) {
  return (algo || '').toLowerCase() === 'sm2'
}

const selectedRootCertificate = computed(() => rootCertificates.value.find(root => root.id === formData.rootCertId))

const compatibleRootCertificates = computed(() => {
  if (selectedRootCertificate.value && formData.rootCertId !== 'self-signed') {
    const selectedRootUsesSM2 = isSM2Algorithm(selectedRootCertificate.value.keyAlgorithm)
    return rootCertificates.value.filter(root => isSM2Algorithm(root.keyAlgorithm) === selectedRootUsesSM2)
  }

  const subjectUsesSM2 = isSM2Algorithm(formData.keyAlgorithm)
  return rootCertificates.value.filter(root => isSM2Algorithm(root.keyAlgorithm) === subjectUsesSM2)
})

const rootCertOptions = computed(() => [
  { label: '自签名证书', value: 'self-signed' },
  ...rootCertificates.value.map(r => ({ label: `${r.commonName}${r.isDefault ? ' (默认)' : ''}`, value: r.id }))
])

const availableKeyAlgorithmOptions = computed(() => {
  if (!selectedRootCertificate.value || formData.rootCertId === 'self-signed') {
    return keyAlgorithmOptions
  }

  const selectedRootUsesSM2 = isSM2Algorithm(selectedRootCertificate.value.keyAlgorithm)
  return keyAlgorithmOptions.filter(option => isSM2Algorithm(option.value) === selectedRootUsesSM2)
})

const gmCompatibilityHint = computed(() => (
  selectedRootCertificate.value && isSM2Algorithm(selectedRootCertificate.value.keyAlgorithm)
    ? '国密要求：SM2 根证书只能签发 SM2 证书'
    : isSM2Algorithm(formData.keyAlgorithm)
    ? '国密要求：SM2 证书只能由 SM2 根证书签发'
    : '选择用于签发证书的根证书，或创建自签名证书'
))

watch(
  () => formData.rootCertId,
  () => {
    if (!selectedRootCertificate.value || formData.rootCertId === 'self-signed') return

    if (isSM2Algorithm(selectedRootCertificate.value.keyAlgorithm)) {
      formData.keyAlgorithm = 'sm2'
    } else if (isSM2Algorithm(formData.keyAlgorithm)) {
      formData.keyAlgorithm = 'rsa2048'
    }
  }
)

watch(
  () => formData.keyAlgorithm,
  () => {
    if (availableKeyAlgorithmOptions.value.some(option => option.value === formData.keyAlgorithm)) return
    formData.keyAlgorithm = availableKeyAlgorithmOptions.value[0]?.value || 'rsa2048'
  }
)

function calculateValidityDays() {
  const v = validitySettings.value
  if (validitySettings.unit === 'days') return v
  if (validitySettings.unit === 'months') return v * 30
  return v * 365
}

function applyTemplate(tpl: string) {
  if (tpl === 'none') return
  if (tpl === 'webserver') {
    extensions.keyUsage = { digitalSignature: true, keyEncipherment: true, dataEncipherment: false, keyAgreement: false, keyCertSign: false, cRLSign: false, encipherOnly: false, decipherOnly: false }
    extensions.extendedKeyUsage = { serverAuth: true, clientAuth: false, codeSigning: false, emailProtection: false, timeStamping: false, ocspSigning: false }
    extensions.basicConstraints.ca = false
  } else if (tpl === 'client') {
    extensions.keyUsage = { digitalSignature: true, keyEncipherment: false, dataEncipherment: false, keyAgreement: false, keyCertSign: false, cRLSign: false, encipherOnly: false, decipherOnly: false }
    extensions.extendedKeyUsage = { serverAuth: false, clientAuth: true, codeSigning: false, emailProtection: false, timeStamping: false, ocspSigning: false }
    extensions.basicConstraints.ca = false
  } else if (tpl === 'codesigning') {
    extensions.keyUsage = { digitalSignature: true, keyEncipherment: false, dataEncipherment: false, keyAgreement: false, keyCertSign: false, cRLSign: false, encipherOnly: false, decipherOnly: false }
    extensions.extendedKeyUsage = { serverAuth: false, clientAuth: false, codeSigning: true, emailProtection: false, timeStamping: false, ocspSigning: false }
    extensions.basicConstraints.ca = false
  } else if (tpl === 'email') {
    extensions.keyUsage = { digitalSignature: true, keyEncipherment: true, dataEncipherment: false, keyAgreement: false, keyCertSign: false, cRLSign: false, encipherOnly: false, decipherOnly: false }
    extensions.extendedKeyUsage = { serverAuth: false, clientAuth: false, codeSigning: false, emailProtection: true, timeStamping: false, ocspSigning: false }
    extensions.basicConstraints.ca = false
  }
}

function addSAN() { extensions.subjectAltName.push({ type: 'DNS', value: '' }) }
function removeSAN(i: number) { extensions.subjectAltName.splice(i, 1) }

async function fetchRootCertificates() {
  try {
    const res = await $fetch<{ success: boolean; certificates: any[] }>('/api/root-certificates')
    if (res.success) {
      rootCertificates.value = res.certificates
      const defaultRoot = compatibleRootCertificates.value.find(r => r.isDefault)
      if (defaultRoot) formData.rootCertId = defaultRoot.id
      else formData.rootCertId = 'self-signed'
    }
  } catch {}
}

async function fetchCertificateInfo() {
  if (!domainToFetch.value) { toast.add({ title: '请输入域名', color: 'error' }); return }
  fetchingCertInfo.value = true
  fetchError.value = ''
  fetchedCertificateOptions.value = []
  selectedFetchedCertificateType.value = ''
  try {
    const res = await $fetch<{ success: boolean; message?: string; certificate?: any; certificates?: any[] }>('/api/certificates/fetch-from-domain', {
      method: 'POST', body: { domain: domainToFetch.value }
    })
    const candidates = Array.isArray(res.certificates) && res.certificates.length
      ? res.certificates
      : res.certificate
      ? [res.certificate]
      : []

    if (res.success && candidates.length) {
      fetchedCertificateOptions.value = candidates
      const preferredType = isSM2Algorithm(formData.keyAlgorithm) ? 'gm' : 'standard'
      const cert = candidates.find(candidate => candidate.certificateType === preferredType) || candidates[0]
      selectedFetchedCertificateType.value = cert.certificateType || ''
      applyFetchedCertificateInfo(cert)

      const types = candidates.map(candidate => candidate.certificateTypeLabel || candidate.certificateType).filter(Boolean).join('、')
      toast.add({
        title: '成功获取证书信息',
        description: types ? `已获取：${types}` : undefined,
        color: 'success'
      })
    } else {
      fetchError.value = res.message || '获取失败'
    }
  } catch (e: any) {
    fetchError.value = getApiErrorMessage(e, '获取证书信息时出错')
  } finally {
    fetchingCertInfo.value = false
  }
}

async function generateCertificate() {
  if (!formData.commonName.trim()) {
    toast.add({ title: '通用名称 (CN) 为必填项', color: 'error' })
    return
  }
  if (!validitySettings.value || validitySettings.value < 1) {
    toast.add({ title: '有效期必须大于 0', color: 'error' })
    return
  }
  if (formData.rootCertId !== 'self-signed' && selectedRootCertificate.value && isSM2Algorithm(selectedRootCertificate.value.keyAlgorithm) !== isSM2Algorithm(formData.keyAlgorithm)) {
    toast.add({ title: '签发链不符合国密要求', description: gmCompatibilityHint.value, color: 'error' })
    return
  }
  try {
    const payload = {
      ...formData,
      rootCertId: formData.rootCertId === 'self-signed' ? '' : formData.rootCertId,
      validityPeriod: calculateValidityDays(),
      extensions: serializeCertificateExtensions(extensions)
    }
    
    const res = await $fetch<{ success: boolean; message?: string }>('/api/certificates', {
      method: 'POST',
      body: payload
    })
    if (res.success) {
      toast.add({ title: '证书生成成功！', color: 'success' })
      navigateTo('/manage')
    } else {
      toast.add({ title: '生成证书失败', description: res.message, color: 'error' })
    }
  } catch (e: any) {
    toast.add({ title: '生成证书时出错', description: getApiErrorMessage(e), color: 'error' })
  }
}

function applyFetchedCertificateInfo(cert: any) {
  if (!cert) return
  formData.commonName = cert.commonName || ''
  formData.organization = cert.organization || ''
  formData.organizationalUnit = cert.organizationalUnit || ''
  formData.country = cert.country || ''
  formData.state = cert.state || ''
  formData.locality = cert.locality || ''

  const san = cert.extensions?.subjectAltName
  if (Array.isArray(san)) extensions.subjectAltName = normalizeCertificateSANs(san)
}

function selectFetchedCertificate(type: string) {
  selectedFetchedCertificateType.value = type
  const cert = fetchedCertificateOptions.value.find(candidate => candidate.certificateType === type)
  applyFetchedCertificateInfo(cert)
}

onMounted(fetchRootCertificates)
</script>

<template>
  <div class="space-y-6">
    <UCard>
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-file-plus" class="w-6 h-6 text-primary" />
          <h2 class="text-lg font-semibold">生成证书</h2>
        </div>
      </template>

      <form @submit.prevent="generateCertificate" class="space-y-6">
        <UCard class="bg-gray-50 dark:bg-gray-800/50">
          <template #header><h3 class="font-medium">证书模板</h3></template>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <UFormField label="选择模板">
              <USelect v-model="selectedTemplate" :items="templateOptions" @update:model-value="applyTemplate" class="w-full min-w-0" />
            </UFormField>
            <UFormField label="从网站提取信息">
              <div class="flex gap-2">
                <UInput v-model="domainToFetch" placeholder="输入域名 (如 example.com)" class="min-w-0 flex-1" />
                <UButton @click="fetchCertificateInfo" :loading="fetchingCertInfo" icon="i-lucide-download">提取</UButton>
              </div>
              <div v-if="fetchedCertificateOptions.length > 1" class="mt-3 flex flex-wrap gap-2">
                <UButton
                  v-for="cert in fetchedCertificateOptions"
                  :key="cert.certificateType"
                  type="button"
                  size="xs"
                  :color="selectedFetchedCertificateType === cert.certificateType ? 'primary' : 'neutral'"
                  :variant="selectedFetchedCertificateType === cert.certificateType ? 'soft' : 'outline'"
                  @click="selectFetchedCertificate(cert.certificateType)"
                >
                  {{ cert.certificateTypeLabel || cert.certificateType }}
                  <span class="text-xs opacity-70"> {{ cert.protocol }}:{{ cert.port }}</span>
                </UButton>
              </div>
              <template #hint>
                <span v-if="fetchError" class="text-red-500">{{ fetchError }}</span>
                <span v-else-if="fetchedCertificateOptions.length">
                  已获取 {{ fetchedCertificateOptions.map(cert => cert.certificateTypeLabel || cert.certificateType).join('、') }}
                </span>
              </template>
            </UFormField>
          </div>
        </UCard>

        <UFormField label="签发方式">
          <USelect v-model="formData.rootCertId" :items="rootCertOptions" class="w-full min-w-0" />
          <template #hint>{{ gmCompatibilityHint }}</template>
        </UFormField>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <UFormField label="密钥算法"><USelect v-model="formData.keyAlgorithm" :items="availableKeyAlgorithmOptions" class="w-full min-w-0" /></UFormField>
          <UFormField label="通用名称 (CN)"><UInput v-model="formData.commonName" placeholder="example.com" class="w-full min-w-0" /></UFormField>
          <UFormField label="组织 (O)"><UInput v-model="formData.organization" placeholder="Your Company, Inc." class="w-full min-w-0" /></UFormField>
          <UFormField label="组织单位 (OU)"><UInput v-model="formData.organizationalUnit" placeholder="IT Department" class="w-full min-w-0" /></UFormField>
          <UFormField label="国家 (C)"><UInput v-model="formData.country" placeholder="CN" maxlength="2" class="w-full min-w-0" /></UFormField>
          <UFormField label="省/州 (ST)"><UInput v-model="formData.state" placeholder="Beijing" class="w-full min-w-0" /></UFormField>
          <UFormField label="地区 (L)"><UInput v-model="formData.locality" placeholder="Beijing" class="w-full min-w-0" /></UFormField>
        </div>

        <UFormField label="有效期">
          <div class="flex gap-2">
            <UInput v-model.number="validitySettings.value" type="number" min="1" class="w-32" />
            <USelect v-model="validitySettings.unit" :items="validityUnitOptions" class="w-32" />
          </div>
        </UFormField>

        <UCard class="bg-gray-50 dark:bg-gray-800/50">
          <template #header>
            <div class="flex justify-between items-center">
              <h3 class="font-medium">X509v3 扩展设置</h3>
              <UBadge variant="subtle">高级</UBadge>
            </div>
          </template>

          <div class="space-y-6">
            <div>
              <label class="block text-sm font-medium mb-2">主题备用名称 (SAN)</label>
              <div class="space-y-2">
                <div v-for="(san, i) in extensions.subjectAltName" :key="i" class="flex gap-2">
                  <USelect v-model="san.type" :items="sanTypeOptions" class="w-32" />
                  <UInput v-model="san.value" placeholder="example.com" class="min-w-0 flex-1" />
                  <UButton icon="i-lucide-minus-circle" color="error" variant="ghost" @click="removeSAN(i)" />
                </div>
                <UButton icon="i-lucide-plus" variant="soft" size="sm" @click="addSAN">添加</UButton>
              </div>
            </div>

            <div>
              <label class="block text-sm font-medium mb-2">密钥用途 (Key Usage)</label>
              <div class="grid grid-cols-2 gap-2">
                <div v-for="opt in keyUsageOptions" :key="opt.key" class="flex items-center gap-2">
                  <UCheckbox :id="'ku-' + opt.key" v-model="(extensions.keyUsage as any)[opt.key]" />
                  <label :for="'ku-' + opt.key" class="text-sm">{{ opt.label }}</label>
                </div>
              </div>
            </div>

            <div>
              <label class="block text-sm font-medium mb-2">扩展密钥用途 (Extended Key Usage)</label>
              <div class="grid grid-cols-2 gap-2">
                <div v-for="opt in extKeyUsageOptions" :key="opt.key" class="flex items-center gap-2">
                  <UCheckbox :id="'eku-' + opt.key" v-model="(extensions.extendedKeyUsage as any)[opt.key]" />
                  <label :for="'eku-' + opt.key" class="text-sm">{{ opt.label }}</label>
                </div>
              </div>
            </div>

            <div>
              <label class="block text-sm font-medium mb-2">基本约束 (Basic Constraints)</label>
              <div class="flex items-center gap-2">
                <UCheckbox id="bc-ca" v-model="extensions.basicConstraints.ca" />
                <label for="bc-ca" class="text-sm">CA <span class="text-xs text-gray-500">(是否为认证机构)</span></label>
              </div>
              <div v-if="extensions.basicConstraints.ca" class="mt-2 flex items-center gap-2">
                <label class="text-sm">路径长度限制:</label>
                <UInput v-model.number="extensions.basicConstraints.pathLenConstraint" type="number" min="-1" class="w-24" />
                <span class="text-xs text-gray-500">(-1表示无限制)</span>
              </div>
            </div>

            <div class="flex items-center gap-2">
              <UCheckbox id="ocsp-must-staple" v-model="extensions.ocspMustStaple" />
              <label for="ocsp-must-staple" class="text-sm">OCSP Must-Staple <span class="text-xs text-gray-500">(要求服务器必须包含OCSP响应)</span></label>
            </div>
          </div>
        </UCard>

        <div class="flex justify-end gap-3">
          <UButton to="/" variant="outline">取消</UButton>
          <UButton type="submit" icon="i-lucide-check">生成证书</UButton>
        </div>
      </form>
    </UCard>
  </div>
</template>
