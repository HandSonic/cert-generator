const DEFAULT_API_ERROR_MESSAGE = '请求失败，请稍后重试'

function asMessage(value: unknown) {
  return typeof value === 'string' && value.trim() ? value.trim() : ''
}

function isTechnicalFetchMessage(message: string) {
  return [
    /^\[(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\]\s+"?(?:https?:\/\/[^/]+)?\/api\//i,
    /^\d{3}\s+(Bad Request|Unauthorized|Forbidden|Not Found|Internal Server Error|Server Error)$/i,
    /^(Bad Request|Unauthorized|Forbidden|Not Found|Internal Server Error|Server Error)$/i
  ].some(pattern => pattern.test(message))
}

export function getApiErrorMessage(error: any, fallback = DEFAULT_API_ERROR_MESSAGE) {
  const candidates = [
    error?.data?.data?.message,
    error?.data?.message,
    error?.data?.statusMessage,
    error?.statusMessage,
    error?.message
  ]

  for (const candidate of candidates) {
    const message = asMessage(candidate)
    if (message && !isTechnicalFetchMessage(message)) {
      return message
    }
  }

  return fallback
}

export async function readApiErrorResponse(response: Response, fallback = DEFAULT_API_ERROR_MESSAGE) {
  const text = await response.text()
  if (!text) {
    return getApiErrorMessage({ statusMessage: response.statusText }, fallback)
  }

  try {
    return getApiErrorMessage({ data: JSON.parse(text) }, fallback)
  } catch {
    const message = text.trim()
    return message && !isTechnicalFetchMessage(message) ? message : fallback
  }
}
