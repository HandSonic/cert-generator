type CertificateDownloadKind = 'certificate' | 'root-certificate'
type CertificateFormat = 'pem' | 'der' | 'pkcs12' | 'pfx' | 'p7b' | 'pkcs1' | 'pkcs8'
type DirectDownload = 'certificate' | 'private-key'

interface CertificateDownloadTarget {
  id: string
  commonName?: string
  keyAlgorithm?: string
}

interface DownloadFormatOption {
  label: string
  extension: string
  icon: string
  format?: CertificateFormat
  direct?: DirectDownload
  privateKey?: boolean
}

const certificateFormats: DownloadFormatOption[] = [
  { label: '证书 CRT (.crt)', direct: 'certificate', extension: '.crt', icon: 'i-lucide-file-text' },
  { label: '证书 PEM (.pem)', format: 'pem', extension: '.pem', icon: 'i-lucide-file-text' },
  { label: '证书 DER (.der)', format: 'der', extension: '.der', icon: 'i-lucide-file-binary' },
  { label: 'PKCS#12 (.p12)', format: 'pkcs12', extension: '.p12', icon: 'i-lucide-file-archive' },
  { label: 'PFX (.pfx)', format: 'pfx', extension: '.pfx', icon: 'i-lucide-file-key' },
  { label: 'PKCS#7 / P7B (.p7b)', format: 'p7b', extension: '.p7b', icon: 'i-lucide-files' }
]

const privateKeyFormats: DownloadFormatOption[] = [
  { label: '私钥 PEM (.key)', direct: 'private-key', extension: '.key', icon: 'i-lucide-key', privateKey: true },
  { label: '私钥 PKCS#1 (.key)', format: 'pkcs1', extension: '.key', icon: 'i-lucide-key-round', privateKey: true },
  { label: '私钥 PKCS#8 (.key)', format: 'pkcs8', extension: '.key', icon: 'i-lucide-key-square', privateKey: true }
]

function sanitizeFileName(name: string) {
  return name.replace(/[\\/:*?"<>|]/g, '_').trim() || 'certificate'
}

function saveBlob(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = fileName
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

async function readErrorMessage(response: Response) {
  const text = await response.text()
  if (!text) return response.statusText || '下载失败'

  try {
    const payload = JSON.parse(text)
    return payload.message || payload.statusMessage || text
  } catch {
    return text
  }
}

export function useCertificateDownloads() {
  const toast = useToast()

  function getBaseName(kind: CertificateDownloadKind, target: CertificateDownloadTarget) {
    const name = sanitizeFileName(target.commonName || target.id)
    return kind === 'root-certificate' ? `root-${name}` : name
  }

  function getFormatEndpoint(kind: CertificateDownloadKind, id: string, format: CertificateFormat) {
    const resource = kind === 'root-certificate' ? 'root-certificates' : 'certificates'
    return `/api/${resource}/${id}/download-format/${format}`
  }

  function getDirectEndpoint(kind: CertificateDownloadKind, id: string, direct: DirectDownload) {
    const resource = kind === 'root-certificate' ? 'root-certificates' : 'certificates'
    const action = direct === 'private-key' ? 'download-key' : 'download'
    return `/api/${resource}/${id}/${action}`
  }

  async function downloadOption(kind: CertificateDownloadKind, target: CertificateDownloadTarget, option: DownloadFormatOption) {
    try {
      const endpoint = option.format
        ? getFormatEndpoint(kind, target.id, option.format)
        : getDirectEndpoint(kind, target.id, option.direct || 'certificate')
      const response = await fetch(endpoint)
      const contentType = response.headers.get('Content-Type') || ''

      if (!response.ok) {
        throw new Error(await readErrorMessage(response))
      }

      if (contentType.includes('application/json')) {
        throw new Error(await readErrorMessage(response))
      }

      const blob = await response.blob()
      const suffix = option.privateKey && option.format ? `-${option.format}` : ''
      saveBlob(blob, `${getBaseName(kind, target)}${suffix}${option.extension}`)

      const password = response.headers.get('X-PKCS12-Password')
      if (password) {
        toast.add({
          title: '证书已下载',
          description: `PKCS#12/PFX 密码: ${password}`,
          color: 'success'
        })
      }
    } catch (error: any) {
      toast.add({
        title: '下载证书失败',
        description: error?.message,
        color: 'error'
      })
    }
  }

  function getPrivateKeyFormats(keyAlgorithm?: string) {
    if (!keyAlgorithm || keyAlgorithm.startsWith('rsa')) return privateKeyFormats
    return privateKeyFormats.filter(format => format.format !== 'pkcs1')
  }

  function getCertificateDownloadItems(kind: CertificateDownloadKind, target: CertificateDownloadTarget) {
    return [
      certificateFormats.map(format => ({
        label: format.label,
        icon: format.icon,
        onSelect: () => downloadOption(kind, target, format)
      })),
      getPrivateKeyFormats(target.keyAlgorithm).map(format => ({
        label: format.label,
        icon: format.icon,
        onSelect: () => downloadOption(kind, target, format)
      }))
    ]
  }

  return {
    getCertificateDownloadItems
  }
}
