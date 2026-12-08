import { afterEach, describe, expect, it } from 'vitest'
import { defineComponent, h, nextTick, ref } from 'vue'
import { mount } from '@vue/test-utils'
import { getFocusable, isEditableElement, topLevelElement, useFocusTrap } from './focus'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('focus utilities', () => {
  it('lists focusable descendants in DOM order and skips disabled or hidden controls', () => {
    const container = document.createElement('div')
    container.innerHTML = `
      <button id="one">one</button>
      <button id="disabled" disabled>disabled</button>
      <input id="hidden" type="hidden" />
      <div id="programmatic" tabindex="0">programmatic</div>
      <div id="skipped" tabindex="-1">skipped</div>
      <div id="hidden-attr" hidden><button id="inside-hidden">inside</button></div>
      <a id="link" href="#x">link</a>
    `
    expect(getFocusable(container).map((element) => element.id)).toEqual(['one', 'programmatic', 'link'])
  })

  it('recognises text fields but not ordinary buttons', () => {
    const input = document.createElement('input')
    const textarea = document.createElement('textarea')
    const editable = document.createElement('div')
    editable.setAttribute('contenteditable', 'true')
    const button = document.createElement('button')
    expect(isEditableElement(input)).toBe(true)
    expect(isEditableElement(textarea)).toBe(true)
    expect(isEditableElement(editable)).toBe(true)
    expect(isEditableElement(button)).toBe(false)
    expect(isEditableElement(null)).toBe(false)
  })

  it('walks to the direct child of body', () => {
    const root = document.createElement('div')
    const overlay = document.createElement('div')
    const dialog = document.createElement('section')
    overlay.appendChild(dialog)
    root.appendChild(overlay)
    document.body.appendChild(root)
    expect(topLevelElement(dialog)).toBe(root)
    root.remove()
  })

  it('marks background shell inert while keeping [data-toast-layer] interactive and focusable during dialogs', async () => {
    const app = document.createElement('div')
    app.id = 'app'
    const shell = document.createElement('div')
    shell.className = 'shell'
    const bgBtn = document.createElement('button')
    bgBtn.id = 'bg-btn'
    shell.appendChild(bgBtn)
    const toastLayer = document.createElement('div')
    toastLayer.className = 'toasts'
    toastLayer.setAttribute('data-toast-layer', '')
    const toastAction = document.createElement('button')
    toastAction.id = 'toast-action'
    const toastBtn = document.createElement('button')
    toastBtn.id = 'toast-close'
    toastLayer.appendChild(toastAction)
    toastLayer.appendChild(toastBtn)
    app.appendChild(shell)
    app.appendChild(toastLayer)
    document.body.appendChild(app)

    const DialogHost = defineComponent({
      setup() {
        const panel = ref<HTMLElement | null>(null)
        useFocusTrap(() => panel.value)
        return () =>
          h('div', { class: 'overlay' }, [
            h('section', { ref: panel, role: 'dialog' }, [
              h('button', { id: 'dialog-first' }, 'first'),
              h('button', { id: 'dialog-last' }, 'last'),
            ]),
          ])
      },
    })

    const first = mount(DialogHost, { attachTo: document.body })
    await nextTick()

    expect(app.hasAttribute('inert')).toBe(false)
    expect(shell.hasAttribute('inert')).toBe(true)
    expect(toastLayer.hasAttribute('inert')).toBe(false)

    // Focus inside the toast layer is allowed and Tab cycles across toast controls before trapping back to dialog.
    toastAction.focus()
    expect(document.activeElement).toBe(toastAction)

    toastAction.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }))
    expect(document.activeElement).toBe(toastBtn)

    toastBtn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }))
    expect(document.activeElement).toBe(toastAction)

    // Tabbing past the last toast control traps back to the dialog's first focusable control.
    toastBtn.focus()
    toastBtn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }))
    expect(document.activeElement?.id).toBe('dialog-first')

    // Shift+Tabbing before the first toast control traps back to the dialog's last focusable control.
    toastAction.focus()
    toastAction.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }))
    expect(document.activeElement?.id).toBe('dialog-last')

    // Nested dialog preserves shell inertness until both close.
    const second = mount(DialogHost, { attachTo: document.body })
    await nextTick()
    expect(shell.hasAttribute('inert')).toBe(true)
    expect(toastLayer.hasAttribute('inert')).toBe(false)

    second.unmount()
    expect(shell.hasAttribute('inert')).toBe(true)
    expect(toastLayer.hasAttribute('inert')).toBe(false)

    first.unmount()
    expect(shell.hasAttribute('inert')).toBe(false)
  })

  it('restores focus to the originating trigger even when stacked traps unmount parent-first', async () => {
    const app = document.createElement('div')
    const trigger = document.createElement('button')
    trigger.id = 'open-parent'
    app.appendChild(trigger)
    document.body.appendChild(app)
    trigger.focus()
    expect(document.activeElement).toBe(trigger)

    const createDialog = (btnId: string) =>
      defineComponent({
        setup() {
          const panel = ref<HTMLElement | null>(null)
          useFocusTrap(() => panel.value)
          return () =>
            h('div', { class: 'overlay' }, [
              h('section', { ref: panel, role: 'dialog' }, [
                h('button', { id: btnId }, btnId),
              ]),
            ])
        },
      })

    const parent = mount(createDialog('parent-btn'), { attachTo: document.body })
    await nextTick()
    expect(document.activeElement?.id).toBe('parent-btn')

    const child = mount(createDialog('child-btn'), { attachTo: document.body })
    await nextTick()
    expect(document.activeElement?.id).toBe('child-btn')

    // Simulate closing both dialogs in the same tick where parent unmounts before child.
    parent.unmount()
    child.unmount()
    expect(document.activeElement).toBe(trigger)
    expect(app.hasAttribute('inert')).toBe(false)
  })

  it('preserves an independent external trigger on the upper trap when a lower trap closes', async () => {
    const app = document.createElement('div')
    const shell = document.createElement('div')
    const firstTrigger = document.createElement('button')
    firstTrigger.id = 'trigger-a'
    shell.appendChild(firstTrigger)
    const toastLayer = document.createElement('div')
    toastLayer.setAttribute('data-toast-layer', '')
    const secondTrigger = document.createElement('button')
    secondTrigger.id = 'trigger-b'
    toastLayer.appendChild(secondTrigger)
    app.appendChild(shell)
    app.appendChild(toastLayer)
    document.body.appendChild(app)

    const createDialog = (btnId: string) =>
      defineComponent({
        setup() {
          const panel = ref<HTMLElement | null>(null)
          useFocusTrap(() => panel.value)
          return () =>
            h('div', { class: 'overlay' }, [
              h('section', { ref: panel, role: 'dialog' }, [
                h('button', { id: btnId }, btnId),
              ]),
            ])
        },
      })

    firstTrigger.focus()
    const first = mount(createDialog('first-btn'), { attachTo: document.body })
    await nextTick()

    // Upper trap opens from an interactive toast action outside the lower dialog.
    secondTrigger.focus()
    expect(document.activeElement).toBe(secondTrigger)
    const second = mount(createDialog('second-btn'), { attachTo: document.body })
    await nextTick()

    first.unmount()
    second.unmount()
    expect(document.activeElement).toBe(secondTrigger)
  })
})
