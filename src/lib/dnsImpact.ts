import { shallowRef } from 'vue'
import type { DnsImpact } from './types'

// Persist only a content fingerprint. Never store a resolver URL or a host name.
const storageKey = 'billow.dnsOverride.acknowledged'
const acknowledged = shallowRef('')

export function acknowledgeDns(impact: DnsImpact) {
  if (!impact.fingerprint || impact.invalid) return
  acknowledged.value = impact.fingerprint
  try {
    localStorage.setItem(storageKey, impact.fingerprint)
  } catch {
    // In private browsing the session acknowledgement still works.
  }
}

export function hasAcknowledgedDns(impact: DnsImpact) {
  if (impact.invalid) return false
  if (acknowledged.value) return acknowledged.value === impact.fingerprint
  try {
    return localStorage.getItem(storageKey) === impact.fingerprint
  } catch {
    return false
  }
}
