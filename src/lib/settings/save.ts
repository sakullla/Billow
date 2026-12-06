import { computed, shallowRef } from 'vue'
import { useStore } from '../store'
import type { KernelSettings } from '../types'

/**
 * Shared save path for the settings panes. Display pending edits while the
 * store applies each patch over the latest confirmed settings.
 *
 * Saves are quiet: a switch, choice or field that applies in place already shows
 * its new state, and an editor dialog closing says the same. Failures still toast.
 */
export function useSettingsSave() {
  const store = useStore()
  const pending = shallowRef<Partial<KernelSettings>[]>([])
  const current = computed<KernelSettings>(() =>
    Object.assign({ ...store.snapshot.value.settings }, ...pending.value),
  )

  /** `announce` toasts on success, for explicit actions such as a reset. */
  function save(patch: Partial<KernelSettings>, announce?: string) {
    const edit = { ...patch }
    pending.value = [...pending.value, edit]
    return store.saveSettings(edit, { quiet: true, message: announce }).finally(() => {
      pending.value = pending.value.filter((item) => item !== edit)
    })
  }

  return { current, save }
}

/** Which option a list summary shows: the first entry and how many more. */
export function listSummary(items: readonly string[] | null | undefined, empty: string): string {
  if (!items?.length) return empty
  const first = items[0]!.replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '')
  return items.length > 1 ? `${first} +${items.length - 1}` : first
}
