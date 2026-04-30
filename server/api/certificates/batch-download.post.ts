import fs from 'fs'
import path from 'path'
import JSZip from 'jszip'

// 存储证书的目录
const CERTS_DIR = path.join(process.cwd(), 'data', 'certificates')

export default defineEventHandler(async (event) => {
  try {
    const body = await readBody<{ ids?: string[] }>(event)
    const ids = Array.isArray(body?.ids) ? body.ids.filter(Boolean) : []

    if (!ids.length) {
      throw createError({ statusCode: 400, statusMessage: '缺少证书ID列表' })
    }

    const zip = new JSZip()

    for (const id of ids) {
      const certPath = path.join(CERTS_DIR, `${id}.crt`)
      const keyPath = path.join(CERTS_DIR, `${id}.key`)
      const jsonPath = path.join(CERTS_DIR, `${id}.json`)

      if (fs.existsSync(certPath)) {
        zip.file(`certificate-${id}.crt`, fs.readFileSync(certPath))
      }
      if (fs.existsSync(keyPath)) {
        zip.file(`certificate-${id}.key`, fs.readFileSync(keyPath))
      }
      if (fs.existsSync(jsonPath)) {
        zip.file(`certificate-${id}.json`, fs.readFileSync(jsonPath))
      }
    }

    const content = await zip.generateAsync({ type: 'nodebuffer' })

    setResponseHeader(event, 'Content-Type', 'application/zip')
    setResponseHeader(event, 'Content-Disposition', 'attachment; filename="certificates.zip"')

    return content
  } catch (error: any) {
    console.error('批量下载证书失败:', error)

    if (error?.statusCode) {
      throw error
    }

    throw createError({
      statusCode: 500,
      statusMessage: `批量下载证书失败: ${error?.message || '未知错误'}`
    })
  }
})
