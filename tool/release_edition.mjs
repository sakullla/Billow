export const edition = process.env.BILLOW_EDITION || 'development'

if (!['development', 'mihomo', 'rust'].includes(edition)) {
  throw new Error('BILLOW_EDITION must be mihomo or rust')
}

export const shipsMihomo = edition !== 'rust'
export const shipsRust = edition !== 'mihomo'
