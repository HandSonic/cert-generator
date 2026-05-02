export function safeAttachmentFilename(value: unknown, fallback = 'certificate') {
  const name = typeof value === 'string' ? value.trim() : '';
  const safe = name
    .replace(/[\r\n"]/g, '')
    .replace(/[\\/:*?<>|]/g, '_')
    .replace(/[^\w.\-() \u4e00-\u9fa5]/g, '_')
    .slice(0, 120)
    .trim();

  return safe || fallback;
}
