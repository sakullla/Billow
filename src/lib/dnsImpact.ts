import { shallowRef } from 'vue'
import { DNS_IMPACT_CATEGORIES, normalizeDnsCategoryHashes, type DnsCategoryHashes, type DnsImpact } from './types'

// Persist only fingerprints for fixed categories, never a URL or a host name.
const storageKey = 'billow.dnsOverride.acknowledged'
const categoriesKey = `${storageKey}.categories`
const acknowledged = shallowRef<{ fingerprint: string; categories: DnsCategoryHashes }>()

function previousDecision() {
  if (acknowledged.value) return acknowledged.value
  try {
    const fingerprint = localStorage.getItem(storageKey)
    if (!fingerprint) return
    const stored = JSON.parse(localStorage.getItem(categoriesKey) ?? 'null')
    return {
      fingerprint,
      categories: normalizeDnsCategoryHashes(stored?.fingerprint === fingerprint ? stored.categories : undefined),
    }
  } catch {
    return undefined
  }
}

export function acknowledgeDns(impact: DnsImpact) {
  if (!/^[0-9a-f]{64}$/.test(impact.fingerprint) || impact.invalid) return
  acknowledged.value = { fingerprint: impact.fingerprint, categories: normalizeDnsCategoryHashes(impact.category_hashes) }
  try {
    localStorage.setItem(storageKey, impact.fingerprint)
    localStorage.setItem(categoriesKey, JSON.stringify(acknowledged.value))
  } catch {
    // In private browsing the session acknowledgement still works.
  }
}

export function hasAcknowledgedDns(impact: DnsImpact) {
  return !impact.invalid && previousDecision()?.fingerprint === impact.fingerprint
}

export function changedDnsCategories(impact: DnsImpact) {
  const previous = previousDecision()?.categories
  const current = impact.category_hashes
  if (!previous || !current || !Object.keys(previous).length || !Object.keys(current).length) return []
  return DNS_IMPACT_CATEGORIES.filter(key => previous[key] !== current[key])
}
