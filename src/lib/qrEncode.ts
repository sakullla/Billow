/**
 * On-demand QR SVG / matrix encoder.
 *
 * Dynamically imports `uqr` only when called so the initial app bundle stays
 * completely free of QR generation code.
 */

export type QrEccLevel = 'L' | 'M' | 'Q' | 'H'

export interface QrEncodeOptions {
  ecc?: QrEccLevel
  border?: number
  pixelSize?: number
  blackColor?: string
  whiteColor?: string
}

export interface QrMatrixResult {
  data: boolean[][]
  size: number
  version: number
}

function resolveEcc(text: string, requested?: QrEccLevel): QrEccLevel {
  if (requested) return requested
  return text.length > 1500 ? 'L' : 'M'
}

/** Render a UTF-8 string as a self-contained SVG QR code via lazily loaded `uqr`. */
export async function encodeQrSvg(text: string, options: QrEncodeOptions = {}): Promise<string> {
  if (!text) {
    throw new Error('Cannot encode an empty QR code payload')
  }
  const { renderSVG } = await import('uqr')
  return renderSVG(text, {
    ecc: resolveEcc(text, options.ecc),
    border: options.border ?? 2,
    pixelSize: options.pixelSize ?? 8,
    blackColor: options.blackColor ?? '#000000',
    whiteColor: options.whiteColor ?? '#ffffff',
  })
}

/** Encode a UTF-8 string into a boolean QR module matrix via lazily loaded `uqr`. */
export async function encodeQrMatrix(
  text: string,
  options: Pick<QrEncodeOptions, 'ecc' | 'border'> = {},
): Promise<QrMatrixResult> {
  if (!text) {
    throw new Error('Cannot encode an empty QR code payload')
  }
  const { encode } = await import('uqr')
  const result = encode(text, {
    ecc: resolveEcc(text, options.ecc),
    border: options.border ?? 2,
  })
  return {
    data: result.data,
    size: result.size,
    version: result.version,
  }
}
