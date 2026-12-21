import { computed, shallowRef } from 'vue'
import { tr } from '../i18n'
import { useStore } from '../store'
import type { KernelSettings, Snapshot } from '../types'

/**
 * How a saved settings patch takes effect:
 * - `immediate`: applies in place without restarting or reloading the kernel.
 * - `hot-reload`: reloads the running kernel / active connection to apply changes.
 * - `next-connect`: persisted now and applied when the kernel/takeover next starts.
 */
export type SettingsSaveEffect = 'immediate' | 'hot-reload' | 'next-connect'

export interface SettingsSaveOptions {
  /** Explicit success toast message; overrides automatic effect messaging. */
  message?: string
  /** Override automatic effect classification (`immediate` | `hot-reload` | `next-connect`). */
  effect?: SettingsSaveEffect
  /** Skip the success toast (`true`) or force it even for `immediate` saves (`false`). */
  quiet?: boolean
}

export interface SettingsSaveFeedback {
  effect: SettingsSaveEffect
  message: string
  at: number
}

/**
 * Settings keys outside `KernelSettings::kernel_part()` in Rust: saving them
 * never triggers a kernel config reload.
 */
const NON_KERNEL_RELOAD_KEYS = new Set<keyof KernelSettings>([
  'auto_connect',
  'close_connections_on_switch',
  'subscription_user_agent',
  'test_url',
  'test_timeout_ms',
  'system_proxy',
])

export type SettingsEffectContext = Pick<
  Snapshot,
  'connected' | 'kernel_running' | 'system_proxy' | 'tun' | 'settings'
>

/** Classify whether saving `patch` takes effect immediately, via hot-reload, or on next connect (R7). */
export function classifySettingsEffect(
  patch: Partial<KernelSettings>,
  state: SettingsEffectContext,
): SettingsSaveEffect {
  const keys = Object.keys(patch) as (keyof KernelSettings)[]
  if (!keys.length) return 'immediate'

  const tailscaleChanged = patch.system_proxy &&
    (patch.system_proxy.tailscale_bypass || '') !== (state.settings.system_proxy.tailscale_bypass || '')
  const touchesKernel = tailscaleChanged || keys.some((key) => !NON_KERNEL_RELOAD_KEYS.has(key))
  if (!touchesKernel) {
    if (keys.includes('system_proxy') && !state.system_proxy) {
      return 'next-connect'
    }
    return 'immediate'
  }

  // Editing DNS subfields while DNS override remains off only prepares future overrides.
  const onlyDnsSubfields = keys.every((key) => key === 'dns')
  const dnsOverrideActive = patch.dns_override ?? state.settings.dns_override
  if (onlyDnsSubfields && !dnsOverrideActive) {
    return 'next-connect'
  }

  // Editing Tailscale routing fields while managed routing stays off only saves preferences for later.
  const onlyTailscaleRouting = keys.every((key) => key === 'tailscale_routing')
  const tsRoutingWasOn = Boolean(state.settings.tailscale_routing?.enabled)
  const tsRoutingNowOn = Boolean(patch.tailscale_routing?.enabled ?? tsRoutingWasOn)
  if (onlyTailscaleRouting && !tsRoutingWasOn && !tsRoutingNowOn) {
    return 'next-connect'
  }

  return state.kernel_running || state.connected ? 'hot-reload' : 'next-connect'
}

/** Localized lightweight feedback text for a classified settings save effect (R7). */
export function settingsEffectMessage(effect: SettingsSaveEffect): string {
  switch (effect) {
    case 'hot-reload':
      return tr('已保存并热重载生效')
    case 'next-connect':
      return tr('已保存，下次连接生效')
    default:
      return tr('已保存并立即生效')
  }
}

/**
 * Shared save path for the settings panes. Display pending edits while the
 * store applies each patch over the latest confirmed settings, and surface
 * consistent feedback distinguishing immediate, hot-reload, and next-connect effects (R7).
 */
export function useSettingsSave() {
  const store = useStore()
  const pending = shallowRef<Partial<KernelSettings>[]>([])
  const lastFeedback = shallowRef<SettingsSaveFeedback | null>(null)
  const current = computed<KernelSettings>(() =>
    Object.assign({ ...store.snapshot.value.settings }, ...pending.value),
  )

  function classifyEffect(patch: Partial<KernelSettings>): SettingsSaveEffect {
    return classifySettingsEffect(patch, store.snapshot.value)
  }

  /**
   * Save a settings patch. Accepts either an explicit success string (`announce`)
   * or structured `SettingsSaveOptions` controlling effect classification and toast verbosity.
   */
  function save(
    patch: Partial<KernelSettings>,
    announceOrOptions?: string | SettingsSaveOptions,
  ) {
    const edit = { ...patch }
    const options: SettingsSaveOptions =
      typeof announceOrOptions === 'string'
        ? { message: announceOrOptions }
        : (announceOrOptions ?? {})
    const effect = options.effect ?? classifyEffect(edit)
    const effectText = options.message ?? settingsEffectMessage(effect)
    const shouldToast =
      options.quiet === true
        ? false
        : Boolean(options.message) ||
          options.quiet === false ||
          options.effect !== undefined ||
          effect !== 'immediate'
    const toastMessage = shouldToast ? effectText : undefined

    pending.value = [...pending.value, edit]
    return store
      .saveSettings(edit, { quiet: !shouldToast, message: toastMessage })
      .then((result) => {
        if (result) {
          lastFeedback.value = { effect, message: effectText, at: Date.now() }
        }
        return result
      })
      .finally(() => {
        pending.value = pending.value.filter((item) => item !== edit)
      })
  }

  return { current, save, lastFeedback, classifyEffect }
}

/** Which option a list summary shows: the first entry and how many more. */
export function listSummary(items: readonly string[] | null | undefined, empty: string): string {
  if (!items?.length) return empty
  const first = items[0]!.replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '')
  return items.length > 1 ? `${first} +${items.length - 1}` : first
}
