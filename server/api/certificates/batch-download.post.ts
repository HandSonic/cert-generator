import fs from 'fs'
import path from 'path'
import JSZip from 'jszip'
import { serializeSanitizedCertificateMetadata } from '../../utils/cert-metadata'
import { UUID_REGEX } from '../utils/validate'

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates')
const CERTS_DIR_RESOLVED = path.resolve(CERTS_DIR)

function safeCertificatePath(id: string, extension: 'crt' | 'key' | 'json') {
  const filePath = path.resolve(CERTS_DIR, `${id}.${extension}`)
  const relative = path.relative(CERTS_DIR_RESOLVED, filePath)
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    const message = '无效的证书ID'
    throw createError({ statusCode: 400, statusMessage: message, data: { message } })
  }
  return filePath
}

export default defineEventHandler(async (event) => {
  try {
    const body = await readBody<{ ids?: string[] }>(event)
    const ids = Array.isArray(body?.ids) ? body.ids.filter(Boolean) : []

    if (!ids.length) {
      const message = '缺少证书ID列表'
      throw createError({ statusCode: 400, statusMessage: message, data: { message } })
    }

    if (!ids.every(id => typeof id === 'string' && UUID_REGEX.test(id))) {
      const message = '证书ID列表包含无效ID'
      throw createError({ statusCode: 400, statusMessage: message, data: { message } })
    }

    const zip = new JSZip()

    for (const id of ids) {
      const certPath = safeCertificatePath(id, 'crt')
      const keyPath = safeCertificatePath(id, 'key')
      const jsonPath = safeCertificatePath(id, 'json')

      if (fs.existsSync(certPath)) {
        zip.file(`certificate-${id}.crt`, fs.readFileSync(certPath))
      }
      if (fs.existsSync(keyPath)) {
        zip.file(`certificate-${id}.key`, fs.readFileSync(keyPath))
      }
      if (fs.existsSync(jsonPath)) {
        zip.file(`certificate-${id}.json`, serializeSanitizedCertificateMetadata(JSON.parse(fs.readFileSync(jsonPath, 'utf-8'))))
      }
    }

    const content = await zip.generateAsync({ type: 'nodebuffer' })

    setResponseHeader(event, 'Content-Type', 'application/zip')
    setResponseHeader(event, 'Content-Disposition', 'attachment; filename="certificates.zip"')

    return content
  } catch (error: any) {
    if (error?.statusCode) {
      throw error
    }

    console.error('批量下载证书失败:', error)
    const message = `批量下载证书失败: ${error?.message || '未知错误'}`
    throw createError({
      statusCode: 500,
      statusMessage: message,
      data: { message }
    })
  }
})
