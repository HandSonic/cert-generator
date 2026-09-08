interface CertificateListResponse<T> {
  success: boolean
  certificates?: T[]
  message?: string
}

export async function fetchCertificateList<T>(fetcher: (url: string) => Promise<unknown>, url: string): Promise<T[]> {
  const response = await fetcher(url) as CertificateListResponse<T> | undefined
  if (!response?.success || !Array.isArray(response.certificates)) {
    throw new Error(response?.message || '获取证书列表失败')
  }
  return response.certificates
}
