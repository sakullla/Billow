import type { ComputedRef, InjectionKey, Ref } from 'vue'

export interface WebSessionContext {
  isServerMode: ComputedRef<boolean>
  canLogout: ComputedRef<boolean>
  loggingOut: Ref<boolean>
  logout: () => Promise<void>
}

export const WEB_SESSION: InjectionKey<WebSessionContext> = Symbol('billow-web-session')
