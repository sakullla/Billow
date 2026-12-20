import { mount } from '@vue/test-utils'
import { h } from 'vue'
import { describe, expect, it } from 'vitest'
import Icon from './Icon.vue'
import { iconGlyph } from './iconGlyphs'

describe('Icon', () => {
  it('keeps the face and rim gradients local to each navigation icon', () => {
    const wrapper = mount({
      render: () => h('div', ['home', 'home', 'shield'].map((name) => h(Icon, { name, navigation: true }))),
    })
    const ids = wrapper.findAll('defs [id]').map((node) => node.attributes('id'))
    expect(new Set(ids).size).toBe(6)
    for (const icon of wrapper.findAll('svg')) {
      const [rim, face] = icon.findAll('defs [id]')
      expect(icon.attributes('stroke')).toContain(`url(#${rim.attributes('id')})`)
      expect(icon.get('path').attributes('fill')).toContain(`url(#${face.attributes('id')})`)
      expect(icon.attributes('aria-hidden')).toBe('true')
    }
  })

  it('keeps open strokes clear and updates labels and favorite fills', async () => {
    const icon = mount(Icon, { props: { name: 'activity', navigation: true, label: '连接' } })
    expect(icon.attributes('role')).toBe('img')
    expect(icon.attributes('aria-label')).toBe('连接')
    expect(icon.attributes('aria-hidden')).toBeUndefined()
    expect(icon.get('path').attributes('fill')).toBe('none')
    await icon.setProps({ name: 'star', navigation: false, label: undefined })
    expect(icon.find('defs').exists()).toBe(false)
    expect(icon.attributes('aria-hidden')).toBe('true')
    expect(icon.get('path').attributes('fill')).toBe('currentColor')
    expect(icon.get('path').attributes('fill-opacity')).not.toBe('1')
    await icon.setProps({ filled: true })
    expect(icon.get('path').attributes('fill-opacity')).toBe('1')
  })

  it('uses distinct artwork for each page and settings category, with a safe fallback', () => {
    const names = [
      'home', 'globe', 'layers', 'activity', 'route', 'database', 'terminal', 'settings',
      'apps', 'sliders', 'sun', 'shield', 'network', 'zap', 'cpu', 'info', 'power', 'log-out',
    ]
    const shapes = names.map(iconGlyph).map(({ outline, detail }) => outline + (detail ?? ''))
    expect(new Set(shapes).size).toBe(names.length)
    expect(iconGlyph('selector')).toBe(iconGlyph('route'))
    expect(iconGlyph('unknown')).toBe(iconGlyph('info'))
    expect(iconGlyph('constructor')).toBe(iconGlyph('info'))
  })
})
