import { nextTick, onBeforeUnmount, onMounted } from 'vue'

/**
 * Elements a dialog may move focus to. Kept as one selector so Modal, Menu and
 * the command palette agree on what counts as a keyboard target (R30).
 */
export const FOCUSABLE_SELECTOR = [
  'a[href]',
  'area[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  'iframe',
  '[contenteditable="true"]',
  '[tabindex]:not([tabindex="-1"])',
].join(',')

const EDITABLE_SELECTOR = 'input, textarea, select, [contenteditable="true"], [role="textbox"]'

function isHidden(element: HTMLElement): boolean {
  if (element.hidden || element.getAttribute('aria-hidden') === 'true') return true
  if (element.closest('[hidden], [aria-hidden="true"], [inert]')) return true
  const style = typeof window !== 'undefined' ? window.getComputedStyle?.(element) : null
  return Boolean(style && (style.display === 'none' || style.visibility === 'hidden'))
}

/** Focusable descendants in DOM order, excluding disabled, hidden and tabindex=-1 nodes. */
export function getFocusable(container: HTMLElement | null | undefined): HTMLElement[] {
  if (!container) return []
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (element) =>
      element.tabIndex !== -1 &&
      !element.hasAttribute('disabled') &&
      !isHidden(element),
  )
}

/** Walk up to the direct child of <body> so the whole page behind a dialog can be inert. */
export function topLevelElement(element: HTMLElement): HTMLElement {
  let node = element
  while (node.parentElement && node.parentElement !== document.body) node = node.parentElement
  return node
}

/** Move focus to the first sensible control: explicit target, autofocus, then first focusable. */
export function focusInitial(
  container: HTMLElement,
  preferred?: () => HTMLElement | null | undefined,
): HTMLElement | null {
  const target =
    preferred?.() ??
    container.querySelector<HTMLElement>('[autofocus], [data-autofocus]') ??
    getFocusable(container)[0] ??
    container
  if (!target) return null
  if (target === container && !container.hasAttribute('tabindex')) container.setAttribute('tabindex', '-1')
  target.focus({ preventScroll: true })
  return target
}

/** Keep Tab and Shift+Tab inside the container. */
export function trapTab(event: KeyboardEvent, container: HTMLElement): void {
  if (event.key !== 'Tab') return
  const focusable = getFocusable(container)
  if (!focusable.length) {
    event.preventDefault()
    return
  }
  const first = focusable[0]
  const last = focusable[focusable.length - 1]
  if (!first || !last) return
  const active = document.activeElement as HTMLElement | null
  const outside = !active || !container.contains(active)
  if (event.shiftKey) {
    if (outside || active === first) {
      event.preventDefault()
      last.focus()
    }
    return
  }
  if (outside || active === last) {
    event.preventDefault()
    first.focus()
  }
}

export interface FocusTrapOptions {
  /** Called when Escape reaches the topmost trap. */
  onClose?: () => void
  /** Optional first element to focus once the trap is active. */
  initialFocus?: () => HTMLElement | null | undefined
  /** Return focus to the element that was focused before activation. Defaults to true. */
  restoreFocus?: boolean
  /** Mark every other direct child of <body> inert. Defaults to true. */
  inert?: boolean
  /** Lock the `.main` scroller. Defaults to true. */
  lockScroll?: boolean
}

export interface FocusTrapHandle {
  activate: () => void
  deactivate: () => void
  readonly active: boolean
}

interface TrapEntry {
  id: number
  getTrigger: () => HTMLElement | null
  setTrigger: (next: HTMLElement | null) => void
}

const traps: TrapEntry[] = []
let nextTrapId = 0
let scrollLocks = 0
let scrollTarget: HTMLElement | null = null
let scrollPrevious = ''

interface LayerEntry {
  id: number
  close: () => void
}

/**
 * One ordered stack for every dismissible layer — focus-trapped dialogs, the
 * command palette and keyboard menus. The back bridge and global shortcut guards
 * read this instead of guessing from the DOM (R30).
 */
const layers: LayerEntry[] = []
let nextLayerId = 0
const layerListeners = new Set<(depth: number) => void>()

function notifyLayers(): void {
  for (const listener of [...layerListeners]) listener(layers.length)
}

/** Register a dismissible layer; the returned function removes it. */
export function registerLayer(close: () => void): () => void {
  const entry = { id: ++nextLayerId, close }
  layers.push(entry)
  notifyLayers()
  return () => {
    const index = layers.lastIndexOf(entry)
    if (index < 0) return
    layers.splice(index, 1)
    notifyLayers()
  }
}

/** Subscribe to layer open/close changes; returns an unsubscribe function. */
export function onLayerChange(listener: (depth: number) => void): () => void {
  layerListeners.add(listener)
  return () => {
    layerListeners.delete(listener)
  }
}

/** Number of dismissible layers currently open. */
export function layerDepth(): number {
  return layers.length
}

/** Ask the topmost layer to close. Returns false when nothing was open. */
export function closeTopLayer(): boolean {
  const top = layers[layers.length - 1]
  if (!top) return false
  top.close()
  return true
}

/** Number of focus-trapped dialogs currently open. */
export function overlayDepth(): number {
  return traps.length
}

/** True while a dialog, command palette, confirmation layer or menu owns the keyboard. */
export function hasOpenOverlay(): boolean {
  return layers.length > 0
}

function lockBackgroundScroll(): void {
  scrollLocks += 1
  if (scrollLocks > 1) return
  scrollTarget = document.querySelector<HTMLElement>('.main')
  if (!scrollTarget) return
  scrollPrevious = scrollTarget.style.overflow
  scrollTarget.style.overflow = 'hidden'
}

function unlockBackgroundScroll(): void {
  if (scrollLocks === 0) return
  scrollLocks -= 1
  if (scrollLocks > 0 || !scrollTarget) return
  scrollTarget.style.overflow = scrollPrevious
  scrollTarget = null
  scrollPrevious = ''
}

const inertCounts = new Map<HTMLElement, number>()
const TOAST_LAYER_SELECTOR = '[data-toast-layer]'

function containsToastLayer(element: HTMLElement): boolean {
  return element.matches(TOAST_LAYER_SELECTOR) || Boolean(element.querySelector(TOAST_LAYER_SELECTOR))
}

function inertSiblings(parent: HTMLElement, skip: HTMLElement, inerted: HTMLElement[]): void {
  for (const child of Array.from(parent.children)) {
    if (!(child instanceof HTMLElement) || child === skip) continue
    if (child.matches(TOAST_LAYER_SELECTOR)) continue
    if (containsToastLayer(child)) {
      inertSiblings(child, skip, inerted)
      continue
    }
    if (child.hasAttribute('inert') && !inertCounts.has(child)) continue
    const count = inertCounts.get(child) ?? 0
    if (count === 0) child.setAttribute('inert', '')
    inertCounts.set(child, count + 1)
    inerted.push(child)
  }
}

function inertBackground(root: HTMLElement): HTMLElement[] {
  const inerted: HTMLElement[] = []
  inertSiblings(document.body, root, inerted)
  return inerted
}

function releaseInert(inerted: readonly HTMLElement[]): void {
  for (const child of inerted) {
    const count = inertCounts.get(child) ?? 0
    if (count <= 1) {
      inertCounts.delete(child)
      child.removeAttribute('inert')
    } else {
      inertCounts.set(child, count - 1)
    }
  }
}

function isTopmost(id: number): boolean {
  return traps[traps.length - 1]?.id === id
}

/**
 * Dialog focus management: focus moves in, Tab loops inside, Escape only closes
 * the topmost trap, background content is inert and `.main` cannot scroll.
 */
export function useFocusTrap(
  getContainer: () => HTMLElement | null | undefined,
  options: FocusTrapOptions = {},
): FocusTrapHandle {
  let id = 0
  let active = false
  let trigger: HTMLElement | null = null
  let activeContainer: HTMLElement | null = null
  let inerted: HTMLElement[] = []
  let scrollLocked = false
  let releaseLayer: (() => void) | null = null

  function onKeydown(event: KeyboardEvent): void {
    if (!active || !isTopmost(id)) return
    if (event.target instanceof Element && event.target.closest('[data-focus-portal]')) return
    const container = getContainer()
    if (!container) return
    if (event.key === 'Escape') {
      if (event.isComposing || event.defaultPrevented) return
      event.preventDefault()
      event.stopPropagation()
      options.onClose?.()
      return
    }
    if (event.key === 'Tab') {
      const toastLayer =
        event.target instanceof Element ? event.target.closest<HTMLElement>(TOAST_LAYER_SELECTOR) : null
      if (toastLayer) {
        const toastFocusable = getFocusable(toastLayer)
        const currentIndex = toastFocusable.indexOf(event.target as HTMLElement)
        if (currentIndex >= 0) {
          const nextIndex = currentIndex + (event.shiftKey ? -1 : 1)
          if (nextIndex >= 0 && nextIndex < toastFocusable.length) {
            event.preventDefault()
            toastFocusable[nextIndex]?.focus()
            return
          }
        }
      }
    }
    trapTab(event, container)
  }

  function onFocusIn(event: FocusEvent): void {
    if (!active || !isTopmost(id)) return
    const container = getContainer()
    const target = event.target
    if (target instanceof Element && target.closest('[data-focus-portal], [data-toast-layer]')) return
    if (container && target instanceof Node && !container.contains(target)) {
      focusInitial(container, options.initialFocus)
    }
  }

  function activate(): void {
    if (active) return
    const container = getContainer()
    activeContainer = container ?? null
    const focused = document.activeElement
    trigger = focused instanceof HTMLElement && focused !== document.body ? focused : null
    id = ++nextTrapId
    traps.push({
      id,
      getTrigger: () => trigger,
      setTrigger: (next) => {
        trigger = next
      },
    })
    active = true
    releaseLayer = registerLayer(() => options.onClose?.())
    if (container) {
      if (options.inert !== false) inerted = inertBackground(topLevelElement(container))
      if (options.lockScroll !== false) {
        lockBackgroundScroll()
        scrollLocked = true
      }
      void nextTick(() => focusInitial(container, options.initialFocus))
    }
    document.addEventListener('keydown', onKeydown)
    document.addEventListener('focusin', onFocusIn)
  }

  function deactivate(): void {
    if (!active) return
    active = false
    document.removeEventListener('keydown', onKeydown)
    document.removeEventListener('focusin', onFocusIn)
    const wasTopmost = isTopmost(id)
    const index = traps.findIndex((entry) => entry.id === id)
    const above = index >= 0 && index + 1 < traps.length ? traps[index + 1] : null
    if (index >= 0) traps.splice(index, 1)
    releaseLayer?.()
    releaseLayer = null
    releaseInert(inerted)
    inerted = []
    if (scrollLocked) {
      unlockBackgroundScroll()
      scrollLocked = false
    }
    const container = getContainer() ?? activeContainer
    if (options.restoreFocus !== false) {
      if (wasTopmost) {
        if (trigger?.isConnected) trigger.focus({ preventScroll: true })
      } else if (above && trigger) {
        const aboveTrigger = above.getTrigger()
        const insideClosing = Boolean(container && aboveTrigger && container.contains(aboveTrigger))
        if (!aboveTrigger || !aboveTrigger.isConnected || insideClosing) {
          above.setTrigger(trigger)
        }
      }
    }
    trigger = null
    activeContainer = null
  }

  onMounted(activate)
  onBeforeUnmount(deactivate)

  return {
    activate,
    deactivate,
    get active() {
      return active
    },
  }
}

/** True while a text field owns the keyboard, used by global shortcut guards. */
export function isEditableElement(target: EventTarget | null): boolean {
  const element = target instanceof HTMLElement ? target : null
  if (!element) return false
  if (element.isContentEditable) return true
  return Boolean(element.closest(EDITABLE_SELECTOR))
}
