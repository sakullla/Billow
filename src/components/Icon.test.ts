import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import Icon from './Icon.vue'
import { iconGlyph } from './iconGlyphs'

describe('Icon', () => {
  it.each(['home', 'globe', 'shield', 'settings', 'power', 'search'])(
    'draws %s with a single inherited stroke and no background fill',
    (name) => {
      const icon = mount(Icon, { props: { name, navigation: name !== 'power' && name !== 'search' } })
      expect(icon.attributes('stroke')).toBe('currentColor')
      expect(icon.attributes('fill')).toBe('none')
      expect(icon.find('defs, path[stroke], path[fill]:not([fill="none"])').exists()).toBe(false)
      expect(icon.attributes('aria-hidden')).toBe('true')
    },
  )

  it('keeps open strokes clear and updates labels and favorite fills', async () => {
    const icon = mount(Icon, { props: { name: 'activity', navigation: true, label: '连接' } })
    expect(icon.attributes('role')).toBe('img')
    expect(icon.attributes('aria-label')).toBe('连接')
    expect(icon.attributes('aria-hidden')).toBeUndefined()
    expect(icon.get('path').attributes('fill')).toBe('none')
    await icon.setProps({ name: 'star', navigation: false, label: undefined })
    expect(icon.find('defs').exists()).toBe(false)
    expect(icon.attributes('aria-hidden')).toBe('true')
    expect(icon.get('path').attributes('fill')).toBe('none')
    await icon.setProps({ filled: true })
    expect(icon.get('path').attributes('fill')).toBe('currentColor')
    await icon.setProps({ name: 'check' })
    expect(icon.get('path').attributes('fill')).toBe('none')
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
