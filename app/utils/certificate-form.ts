interface SubjectAlternativeName {
  type: string
  value: string
}

interface CertificateExtensionForm {
  subjectAltName: SubjectAlternativeName[]
  keyUsage: Record<string, boolean>
  extendedKeyUsage: Record<string, boolean>
  basicConstraints: { ca: boolean; pathLenConstraint: number }
  ocspMustStaple: boolean
}

export function normalizeCertificateSANs(names: SubjectAlternativeName[]) {
  return names.map(name => ({
    type: name.type === 'IP Address' ? 'IP' : name.type,
    value: name.value.trim()
  })).filter(name => name.value)
}

export function serializeCertificateExtensions(form: CertificateExtensionForm) {
  const selectedUsages = (usages: Record<string, boolean>) => Object.keys(usages).filter(usage => usages[usage])
  const { ca, pathLenConstraint } = form.basicConstraints

  return {
    subjectAltName: normalizeCertificateSANs(form.subjectAltName),
    keyUsage: selectedUsages(form.keyUsage),
    extendedKeyUsage: selectedUsages(form.extendedKeyUsage),
    basicConstraints: {
      ca,
      ...(ca && pathLenConstraint !== -1 ? { pathLength: pathLenConstraint } : {})
    },
    ocspMustStaple: form.ocspMustStaple
  }
}
