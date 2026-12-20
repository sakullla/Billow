import { computed, inject, type ComputedRef, type InjectionKey, type Ref } from 'vue'

export interface WebSessionContext {
  isServerMode: ComputedRef<boolean>
  canLogout: ComputedRef<boolean>
  loggingOut: Ref<boolean>
  logout: () => Promise<void>
}

export const WEB_SESSION: InjectionKey<WebSessionContext> = Symbol('billow-web-session')

export function useServerMode() {
  return inject(WEB_SESSION, null)?.isServerMode ?? computed(() => false)
}
