// 24 × 24 grid. Only closed faces get a translucent wash. Open strokes (especially
// ticks, arrows and waves) would otherwise pick up an implicit closing edge.
interface Glyph {
  outline: string
  detail?: string
  face: boolean
}

const face = (outline: string, detail?: string): Glyph => ({ outline, detail, face: true })
const lines = (outline: string, detail?: string): Glyph => ({ outline, detail, face: false })

const circle = 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z'
const shield = 'M12 2.5 20 5.6v5.3c0 5.2-3.7 8.6-8 10.6-4.3-2-8-5.4-8-10.6V5.6Z'
function box(x: number, y: number, width: number, height: number, radius: number) {
  const w = width - 2 * radius
  const h = height - 2 * radius
  const arc = `a${radius} ${radius} 0 0 1`
  return `M${x + radius} ${y}h${w}${arc} ${radius} ${radius}v${h}${arc} -${radius} ${radius}h-${w}${arc} -${radius} -${radius}v-${h}${arc} ${radius} -${radius}Z`
}

function dot(x: number) {
  return `M${x - 0.85} 12a.85.85 0 1 0 1.7 0 .85.85 0 1 0-1.7 0Z`
}

const panel = box(3, 3.5, 18, 17, 3)
const tiles = box(3.5, 3.5, 6.5, 6.5, 1.5) + box(14, 3.5, 6.5, 6.5, 1.5) + box(3.5, 14, 6.5, 6.5, 1.5)
const tray = 'M3.5 16v2a2 2 0 0 0 2 2h13a2 2 0 0 0 2-2v-2'

const glyphs: Record<string, Glyph> = {
  home: face(
    'M3.5 10.8a3 3 0 0 1 1.1-2.3l5.5-4.6a3 3 0 0 1 3.8 0l5.5 4.6a3 3 0 0 1 1.1 2.3v7.1a3 3 0 0 1-3 3h-11a3 3 0 0 1-3-3Z',
    'M9.5 20.9v-5.2a2.5 2.5 0 0 1 5 0v5.2',
  ),
  globe: face(circle, 'M3 12h18M12 3c-5.5 4.7-5.5 13.3 0 18 5.5-4.7 5.5-13.3 0-18Z'),
  layers: face('m12 3 9 5-9 5-9-5Z', 'm3 12.3 9 5 9-5M3 16.6l9 5 9-5'),
  activity: lines('M2 12h4.4l3.2-8.5 4.8 17 3.2-8.5H22'),
  route: face(
    'M6 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM18 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z',
    'M8 17h9a2.5 2.5 0 0 0 0-5H7a2.5 2.5 0 0 1 0-5h9',
  ),
  database: face(
    'M4 6c0-4.3 16-4.3 16 0v12c0 4.3-16 4.3-16 0Z',
    'M4 6c0 4.3 16 4.3 16 0M4 12c0 4.3 16 4.3 16 0',
  ),
  terminal: face(box(2.5, 4, 19, 16, 3), 'm7 9 3 3-3 3m6 0h4'),
  settings: face(
    'M10.8 2h2.4l.9 2.1 2 .8 2.1-.8 1.7 1.7-.8 2.1.8 2 2.1.9v2.4l-2.1.9-.8 2 .8 2.1-1.7 1.7-2.1-.8-2 .8-.9 2.1h-2.4l-.9-2.1-2-.8-2.1.8-1.7-1.7.8-2.1-.8-2-2.1-.9v-2.4l2.1-.9.8-2-.8-2.1 1.7-1.7 2.1.8 2-.8Z',
    'M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z',
  ),
  apps: face(tiles, 'M17.3 14v6.5M14 17.3h6.5'),
  power: lines('M6.4 6.5a8.25 8.25 0 1 0 11.2 0', 'M12 2.8v8.5'),
  sliders: face(
    'M8 10a2.5 2.5 0 1 0 0-5 2.5 2.5 0 1 0 0 5Zm8 9a2.5 2.5 0 1 0 0-5 2.5 2.5 0 1 0 0 5Z',
    'M3 7.5h2.5m5 0H21M3 16.5h10.5m5 0H21',
  ),
  sun: face('M12 16.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 1 0 0 9Z', 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5'),
  shield: face(shield, 'M8 8.5 12 7l4 1.5'),
  network: face('M9 3h6v5H9ZM3 16h6v5H3Zm12 0h6v5h-6Z', 'M12 8v4M6 16v-3q0-1 1-1h10q1 0 1 1v3'),
  zap: face('M13.8 2 4 13.5h7L10.2 22 20 10.5h-7Z'),
  cpu: face(box(5, 5, 14, 14, 3), 'M9.5 9.5h5v5h-5ZM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3'),
  info: face(circle, 'M11 11.5h1v5M12 7.5h.01'),

  // Toolbar and form controls
  search: face('M10.5 18a7.5 7.5 0 1 0 0-15 7.5 7.5 0 1 0 0 15Z', 'm16 16 5 5'),
  'panel-left-close': face(panel, 'M9 3.5v17M16.7 9l-3 3 3 3'),
  'panel-left-open': face(panel, 'M9 3.5v17M13.5 9l3 3-3 3'),
  refresh: lines('M20.5 9a9 9 0 0 0-15-3.2L3 8.5M3.5 15a9 9 0 0 0 15 3.2l2.5-2.7', 'M3 3.5v5h5M21 20.5v-5h-5'),
  plus: lines('M12 4.5v15M4.5 12h15'),
  up: lines('M12 20V4m-6.5 6.5L12 4l6.5 6.5'),
  down: lines('M12 4v16m6.5-6.5L12 20l-6.5-6.5'),
  'arrow-right': lines('M4 12h16m-6.5-6.5L20 12l-6.5 6.5'),
  x: lines('M5.5 5.5l13 13m0-13-13 13'),
  check: lines('m4 12 5 5L20 6'),
  'chevron-down': lines('m5.5 9 6.5 6.5L18.5 9'),
  'chevron-right': lines('m9 5.5 6.5 6.5L9 18.5'),
  'chevron-left': lines('m15 5.5-6.5 6.5 6.5 6.5'),
  'expand-all': lines('m6.5 15 5.5 5.5 5.5-5.5M6.5 9 12 3.5 17.5 9'),
  'collapse-all': lines('m6.5 20 5.5-5.5 5.5 5.5M6.5 4 12 9.5 17.5 4'),
  more: lines(dot(5) + dot(12) + dot(19)),
  trash: face('M5 6h14l-.9 13a2 2 0 0 1-2 2H7.9a2 2 0 0 1-2-2Z', 'M3 6h18M9 6V3h6v3m-5.5 4v7m5-7v7'),
  edit: face('M15.8 4a3 3 0 0 1 4.2 4.2L8.5 19.7 3 21l1.3-5.5Z', 'm13.5 6.3 4.2 4.2M13 20h8'),
  file: face('M14 2.5H6.5a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8Z', 'M14 2.5V7a1 1 0 0 0 1 1h4.5M8.5 12h7m-7 4h4.5'),
  clipboard: face('M8.5 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2.5v2h-7Z', 'M8.5 5V3h7v2M8 12h8m-8 4h5'),
  copy: face(box(8.5, 8.5, 12.5, 12.5, 2.5), 'M5 15a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2'),
  star: face('m12 2.6 2.9 5.88 6.5.95-4.7 4.58 1.11 6.47L12 17.42 6.19 20.48 7.3 14.01 2.6 9.43l6.5-.95Z'),
  download: lines(tray, 'M12 3v12m-5-5 5 5 5-5'),
  upload: lines(tray, 'M12 15V3M7 8l5-5 5 5'),
  external: lines('M19 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5', 'M14 3h7v7m0-7L10 14'),
  'log-out': lines('M10 21H6a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3h4', 'M16 7l5 5-5 5m5-5H9'),
  'bar-chart': lines('M5 20v-7m7 7V4m7 16V9'),
  sort: lines('M3 5h13M3 11h9M3 17h5', 'M17 10v10m-4-4 4 4 4-4'),
  filter: face('M3 4.5h18l-7 8.2v7.8l-4-2.3v-5.5Z'),
  list: lines('M9 5.5h12m-12 6.5h12m-12 6.5h12', 'M3 5.5h1M3 12h1m-1 6.5h1'),
  grid: face(tiles + box(14, 14, 6.5, 6.5, 1.5)),
  'grid-dense': face('M3 3h4v4H3ZM10 3h4v4h-4ZM17 3h4v4h-4ZM3 10h4v4H3Zm7 0h4v4h-4Zm7 0h4v4h-4ZM3 17h4v4H3Zm7 0h4v4h-4Zm7 0h4v4h-4Z'),

  // Devices, status and strategy symbols
  monitor: face(box(3, 4, 18, 13, 2.5), 'M8 21h8m-4 0v-4'),
  smartphone: face(box(5.5, 2.5, 13, 19, 2.5), 'M10.5 18h3'),
  laptop: face('M6 4.5h12a2 2 0 0 1 2 2v9H4v-9a2 2 0 0 1 2-2Z', 'M2 19.5h20'),
  keyboard: face(box(2, 5.5, 20, 13, 2), 'M6 10h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M8 14h8'),
  server: face(box(3, 3.5, 18, 7, 2) + box(3, 13.5, 18, 7, 2), 'M7 7h1M7 17h1'),
  moon: face('M21 13A9 9 0 1 1 11 3a7.5 7.5 0 0 0 10 10Z'),
  alert: face('M10 4a2.3 2.3 0 0 1 4 0l7.5 13.5a2 2 0 0 1-1.75 3H4.25a2 2 0 0 1-1.75-3Z', 'M12 9v4m0 4h.01'),
  clock: face(circle, 'M12 6.5V12l3.5 2.5'),
  help: face(circle, 'M9.2 9.3a2.85 2.85 0 1 1 4.6 2.5c-1.1.8-1.8 1.2-1.8 2.2m0 3h.01'),
  locate: face('M12 19a7 7 0 1 0 0-14 7 7 0 1 0 0 14Z', 'M12 2v3m0 14v3M2 12h3m14 0h3M12 12h.01'),
  pause: face('M6 4.5h3.5v15H6Zm8.5 0H18v15h-3.5Z'),
  play: face('M6 5a1 1 0 0 1 1.5-.87l12 7a1 1 0 0 1 0 1.74l-12 7A1 1 0 0 1 6 19Z'),
  stop: face(box(5, 5, 14, 14, 2)),
  eye: face('M2 12Q12-2 22 12 12 26 2 12Z', 'M12 15a3 3 0 1 0 0-6 3 3 0 1 0 0 6Z'),
  lock: face(box(4, 10, 16, 11, 2.5), 'M7.5 10V7a4.5 4.5 0 0 1 9 0v3M12 14v3'),
  'shield-check': face(shield, 'm8.5 11.5 2.5 2.5 4.5-5'),
  'shield-alert': face(shield, 'M12 8v4m0 3.5h.01'),
  'check-circle': lines('M21 11a9 9 0 1 1-6-7.5', 'm8 11 3.5 3.5L21 5'),
  'url-test': lines('M12 14l4-4', 'M3.8 18.5a9.5 9.5 0 1 1 16.4 0'),
  fallback: lines('M6 3v12M18 9a9 9 0 0 1-9 9', 'M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z'),
  'load-balance': lines('M16 3h5v5M8 3H3v5', 'M12 21v-7a5 5 0 0 0-1.5-3.5L3 3m12 6 6-6'),
  link: lines('m10 6 2.2-2.2a5.6 5.6 0 0 1 8 8L18 14M6 10l-2.2 2.2a5.6 5.6 0 0 0 8 8L14 18', 'm8.5 15.5 7-7'),
  code: lines('m7 6-5 6 5 6M17 6l5 6-5 6', 'M14 4 10 20'),
  'eye-off': lines('M9 5.5q7-2 13 6.5l-2.5 3M5.5 8.5 2 12q7.5 10.5 16 5.5M9 12a3 3 0 0 0 3 3', 'M3 3l18 18'),
  logo: lines('M3.5 8.1h14M4.9 12h14M6.3 15.9h14'),
  sparkles: face('m12 3 1.9 5.8a2 2 0 0 0 1.3 1.3L21 12l-5.8 1.9a2 2 0 0 0-1.3 1.3L12 21l-1.9-5.8a2 2 0 0 0-1.3-1.3L3 12l5.8-1.9a2 2 0 0 0 1.3-1.3Z'),
  github: lines('M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21'),
  pin: face('M12 17v5M7 3h10l-1.5 8 3 4v2h-13v-2l3-4Z'),
  undo: lines('M3 6v7h7', 'M3 13l4-4a8.3 8.3 0 0 1 14 6v3'),
  redo: lines('M21 6v7h-7', 'M21 13l-4-4a8.3 8.3 0 0 0-14 6v3'),
  'wrap-text': lines('M3 5.5h18M3 12h14.5a3.5 3.5 0 1 1 0 7h-5M3 19h4', 'm15 16-3 3 3 3'),
  wifi: lines('M2 8.5a16 16 0 0 1 20 0M5.5 12a10.5 10.5 0 0 1 13 0M9 15.5a5 5 0 0 1 6 0', 'M12 19.5h.1'),
}

// Kernel proxy-group types reuse the built-in group icons, so a group without a
// usable image still shows a type-accurate glyph (R33 fallback).
const ALIASES: Record<string, string> = {
  selector: 'route',
  relay: 'layers',
  urltest: 'url-test',
  loadbalance: 'load-balance',
  smart: 'sparkles',
}

export function iconGlyph(name: string): Glyph {
  const key = Object.hasOwn(ALIASES, name) ? ALIASES[name] : name
  return Object.hasOwn(glyphs, key) ? glyphs[key] : glyphs.info
}
