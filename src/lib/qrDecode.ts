/**
 * On-demand QR image decoder.
 *
 * Keeps `jsqr` strictly behind a dynamic `import()` so zero decoder code enters
 * the initial bundle. Temporary Canvas / ImageBitmap / ObjectURL allocations
 * are bounded to `MAX_QR_IMAGE_DIMENSION` and explicitly released in `finally`.
 */

export const MAX_QR_IMAGE_DIMENSION = 1440
export const MAX_QR_IMAGE_BYTES = 20 * 1024 * 1024

export interface QrDecodeOptions {
  maxDimension?: number
  maxBytes?: number
}

export class QrImageTooLargeError extends Error {
  readonly size: number
  readonly maxBytes: number

  constructor(size: number, maxBytes: number) {
    super(`QR image size (${size} bytes) exceeds limit (${maxBytes} bytes)`)
    this.name = 'QrImageTooLargeError'
    this.size = size
    this.maxBytes = maxBytes
  }
}

interface BarcodeDetectorResultLike {
  rawValue?: string
}

interface BarcodeDetectorInstanceLike {
  detect(source: ImageBitmapSource): Promise<BarcodeDetectorResultLike[]>
}

interface BarcodeDetectorConstructorLike {
  new (options?: { formats?: string[] }): BarcodeDetectorInstanceLike
  getSupportedFormats?(): Promise<string[]>
}

type JsQrFn = (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  providedOptions?: { inversionAttempts?: 'dontInvert' | 'onlyInvert' | 'attemptBoth' | 'invertFirst' },
) => { data: string } | null

export function clampImageDimensions(
  width: number,
  height: number,
  maxDimension = MAX_QR_IMAGE_DIMENSION,
): { width: number; height: number } {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    return { width: 0, height: 0 }
  }
  const limit = Number.isFinite(maxDimension) && maxDimension > 0 ? maxDimension : MAX_QR_IMAGE_DIMENSION
  const longest = Math.max(width, height)
  if (longest <= limit) {
    return { width: Math.max(1, Math.round(width)), height: Math.max(1, Math.round(height)) }
  }
  const scale = limit / longest
  return {
    width: Math.max(1, Math.round(width * scale)),
    height: Math.max(1, Math.round(height * scale)),
  }
}

async function loadJsQr(): Promise<JsQrFn> {
  const mod = await import('jsqr')
  const candidate = (mod as unknown as { default?: unknown }).default ?? mod
  if (typeof candidate !== 'function') {
    throw new Error('jsqr module did not export a decoder function')
  }
  return candidate as JsQrFn
}

/** Decode a QR code directly from RGBA pixel data via lazily loaded `jsqr`. */
export async function decodeQrRgba(
  data: Uint8ClampedArray,
  width: number,
  height: number,
): Promise<string | null> {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    return null
  }
  if (data.length < width * height * 4) {
    return null
  }
  const jsQR = await loadJsQr()
  const result = jsQR(data, width, height, { inversionAttempts: 'attemptBoth' })
  return result && result.data.length > 0 ? result.data : null
}

async function tryNativeBarcodeDetector(source: ImageBitmapSource): Promise<string | null> {
  const ctor = (globalThis as { BarcodeDetector?: BarcodeDetectorConstructorLike }).BarcodeDetector
  if (typeof ctor !== 'function') return null
  try {
    if (typeof ctor.getSupportedFormats === 'function') {
      const formats = await ctor.getSupportedFormats()
      if (!formats.includes('qr_code')) return null
    }
    const detector = new ctor({ formats: ['qr_code'] })
    const results = await detector.detect(source)
    for (const item of results) {
      if (typeof item?.rawValue === 'string' && item.rawValue.length > 0) {
        return item.rawValue
      }
    }
    return null
  } catch {
    return null
  }
}

function releaseCanvas(canvas: HTMLCanvasElement | null): void {
  if (!canvas) return
  canvas.width = 0
  canvas.height = 0
}

async function decodeDrawableOnCanvas(
  drawable: CanvasImageSource,
  sourceWidth: number,
  sourceHeight: number,
  maxDimension: number,
): Promise<string | null> {
  const { width, height } = clampImageDimensions(sourceWidth, sourceHeight, maxDimension)
  if (width <= 0 || height <= 0) return null
  if (typeof document === 'undefined') {
    throw new Error('Canvas decoding requires a DOM environment')
  }
  const canvas = document.createElement('canvas')
  canvas.width = width
  canvas.height = height
  try {
    const ctx = canvas.getContext('2d', { willReadFrequently: true })
    if (!ctx) throw new Error('2D canvas context unavailable')
    // Paint white first so transparent QR PNGs/SVGs keep dark-on-light contrast.
    ctx.fillStyle = '#ffffff'
    ctx.fillRect(0, 0, width, height)
    ctx.drawImage(drawable, 0, 0, width, height)
    const imageData = ctx.getImageData(0, 0, width, height)
    return await decodeQrRgba(imageData.data, imageData.width, imageData.height)
  } finally {
    releaseCanvas(canvas)
  }
}

function loadHtmlImage(objectUrl: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image()
    img.decoding = 'async'
    img.onload = () => resolve(img)
    img.onerror = () => reject(new Error('Failed to load image for QR decoding'))
    img.src = objectUrl
  })
}

async function decodeViaImageBitmap(blob: Blob, maxDimension: number): Promise<string | null> {
  const bitmap = await createImageBitmap(blob)
  try {
    const native = await tryNativeBarcodeDetector(bitmap)
    if (native !== null) return native
    return await decodeDrawableOnCanvas(bitmap, bitmap.width, bitmap.height, maxDimension)
  } finally {
    if (typeof bitmap.close === 'function') {
      bitmap.close()
    }
  }
}

async function decodeViaHtmlImage(blob: Blob, maxDimension: number): Promise<string | null> {
  if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function' || typeof Image === 'undefined') {
    throw new Error('Image decoding is unavailable in this environment')
  }
  const objectUrl = URL.createObjectURL(blob)
  let img: HTMLImageElement | null = null
  try {
    img = await loadHtmlImage(objectUrl)
    const native = await tryNativeBarcodeDetector(img)
    if (native !== null) return native
    const width = img.naturalWidth || img.width
    const height = img.naturalHeight || img.height
    return await decodeDrawableOnCanvas(img, width, height, maxDimension)
  } finally {
    if (img) {
      img.onload = null
      img.onerror = null
      img.src = ''
    }
    if (typeof URL.revokeObjectURL === 'function') {
      URL.revokeObjectURL(objectUrl)
    }
  }
}

/**
 * Decode a QR code from an image `Blob` / `File`.
 * Prefers native `BarcodeDetector` when supported and falls back to lazy `jsqr`
 * on a canvas bounded to `MAX_QR_IMAGE_DIMENSION` pixels on its longest edge.
 */
export async function decodeQrFromBlob(blob: Blob, options: QrDecodeOptions = {}): Promise<string | null> {
  const maxBytes =
    options.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes > 0
      ? options.maxBytes
      : MAX_QR_IMAGE_BYTES
  if (blob.size > maxBytes) {
    throw new QrImageTooLargeError(blob.size, maxBytes)
  }
  const maxDimension = options.maxDimension ?? MAX_QR_IMAGE_DIMENSION
  if (typeof createImageBitmap === 'function') {
    try {
      return await decodeViaImageBitmap(blob, maxDimension)
    } catch {
      // Some WebViews reject SVG or exotic formats in createImageBitmap; fall back to HTMLImageElement.
    }
  }
  return await decodeViaHtmlImage(blob, maxDimension)
}
