import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import SelectField from './SelectField.vue'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('SelectField', () => {
  it('finds options by hidden keywords without rendering them', async () => {
    const options = [
      { value: 'DOMAIN-SUFFIX', label: 'DOMAIN-SUFFIX', keywords: 'domainsuffix 域名后缀' },
      ...Array.from({ length: 9 }, (_, i) => ({ value: `o${i}`, label: `Option ${i}` })),
    ]
    const wrapper = mount(SelectField, { props: { modelValue: 'o0', options, label: '类型' }, attachTo: document.body })
    await wrapper.get('button').trigger('click')
    await flushPromises()
    expect(document.body.textContent).not.toContain('域名后缀')

    const search = document.querySelector<HTMLInputElement>('[data-testid="select-search"]')!
    for (const term of ['域名后缀', 'DomainSuffix']) {
      search.value = term
      search.dispatchEvent(new Event('input'))
      await flushPromises()
      const found = [...document.querySelectorAll<HTMLElement>('[role="option"]')]
      expect(found.map((el) => el.dataset.optionValue)).toEqual(['DOMAIN-SUFFIX'])
    }
    wrapper.unmount()
  })
})
