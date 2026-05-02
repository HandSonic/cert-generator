const METADATA_OUTPUT_BLOCKLIST = new Set([
  'privateKey',
  'certificate'
]);

export function sanitizeCertificateMetadata<T extends Record<string, any>>(metadata: T): Omit<T, 'privateKey' | 'certificate'> {
  const sanitized: Record<string, any> = {};

  for (const [key, value] of Object.entries(metadata || {})) {
    if (!METADATA_OUTPUT_BLOCKLIST.has(key)) {
      sanitized[key] = value;
    }
  }

  return sanitized as Omit<T, 'privateKey' | 'certificate'>;
}

export function serializeSanitizedCertificateMetadata(metadata: Record<string, any>) {
  return JSON.stringify(sanitizeCertificateMetadata(metadata), null, 2);
}
