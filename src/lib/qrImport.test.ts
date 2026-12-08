import { afterEach, describe, expect, it, vi } from 'vitest'
import { looksLikeCustomNodeInput } from './links'
import {
  MAX_QR_IMAGE_BYTES,
  MAX_QR_IMAGE_DIMENSION,
  QrImageTooLargeError,
  clampImageDimensions,
  decodeQrFromBlob,
  decodeQrRgba,
} from './qrDecode'
import { encodeQrMatrix, encodeQrSvg } from './qrEncode'
import {
  canScanNativeQr,
  classifyQrContent,
  extractImageFromClipboardData,
  importQrFromCamera,
  importQrFromClipboard,
  importQrFromClipboardEvent,
  importQrFromImage,
  scanNativeQr,
} from './qrImport'

function rasterizeMatrix(matrix: boolean[][], scale = 4): { data: Uint8ClampedArray; width: number; height: number } {
  const modules = matrix.length
  const size = modules * scale
  const data = new Uint8ClampedArray(size * size * 4)
  for (let my = 0; my < modules; my += 1) {
    const row = matrix[my]!
    for (let mx = 0; mx < modules; mx += 1) {
      const shade = row[mx] ? 0 : 255
      for (let py = 0; py < scale; py += 1) {
        for (let px = 0; px < scale; px += 1) {
          const offset = ((my * scale + py) * size + (mx * scale + px)) * 4
          data[offset] = shade
          data[offset + 1] = shade
          data[offset + 2] = shade
          data[offset + 3] = 255
        }
      }
    }
  }
  return { data, width: size, height: size }
}

function encodeBase64(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

const originalCreateImageBitmap = globalThis.createImageBitmap
const originalBarcodeDetector = (globalThis as Record<string, unknown>).BarcodeDetector
const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard')

afterEach(() => {
  vi.restoreAllMocks()
  delete window.BillowQr
  delete window.__billowQrCallback
  delete window.webkit
  if (originalCreateImageBitmap === undefined) {
    delete (globalThis as Record<string, unknown>).createImageBitmap
  } else {
    globalThis.createImageBitmap = originalCreateImageBitmap
  }
  if (originalBarcodeDetector === undefined) {
    delete (globalThis as Record<string, unknown>).BarcodeDetector
  } else {
    ;(globalThis as Record<string, unknown>).BarcodeDetector = originalBarcodeDetector
  }
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, 'clipboard', originalClipboardDescriptor)
  }
})

describe('links.ts scheme detection', () => {
  it('recognizes hysteria and socks5h share URIs as custom node inputs', () => {
    expect(looksLikeCustomNodeInput('hysteria://host.example.com:443?auth=secret#HY1')).toBe(true)
    expect(looksLikeCustomNodeInput('socks5h://user:pass@proxy.example.com:1080#Socks')).toBe(true)
    expect(looksLikeCustomNodeInput('https://sub.example.com/clash?token=abc')).toBe(false)
  })
})

describe('qrEncode & qrDecode', () => {
  it('encodes SVG and round-trips UTF-8 URIs through uqr and jsqr', async () => {
    const uri = 'vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=reality#香港节点'
    const svg = await encodeQrSvg(uri)
    expect(svg.startsWith('<svg')).toBe(true)
    expect(svg).toContain('viewBox=')

    const matrix = await encodeQrMatrix(uri, { border: 2 })
    const { data, width, height } = rasterizeMatrix(matrix.data, 4)
    const decoded = await decodeQrRgba(data, width, height)
    expect(decoded).toBe(uri)
  })

  it('rejects empty QR encode payloads', async () => {
    await expect(encodeQrSvg('')).rejects.toThrow(/empty/i)
    await expect(encodeQrMatrix('')).rejects.toThrow(/empty/i)
  })

  it('clamps oversized image dimensions proportionally to 1440px', () => {
    expect(clampImageDimensions(800, 600)).toEqual({ width: 800, height: 600 })
    expect(clampImageDimensions(2880, 1440)).toEqual({
      width: MAX_QR_IMAGE_DIMENSION,
      height: 720,
    })
    expect(clampImageDimensions(1080, 2880)).toEqual({
      width: 540,
      height: MAX_QR_IMAGE_DIMENSION,
    })
    expect(clampImageDimensions(0, 100)).toEqual({ width: 0, height: 0 })
  })

  it('clamps canvas to 1440px, decodes via jsqr, and releases Canvas and ImageBitmap in finally', async () => {
    const uri = 'clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fclash&name=Test'
    const matrix = await encodeQrMatrix(uri, { border: 2 })
    const raster = rasterizeMatrix(matrix.data, 4)

    const close = vi.fn()
    globalThis.createImageBitmap = vi.fn().mockResolvedValue({
      width: 2880,
      height: 1440,
      close,
    })

    let recordedWidth = 0
    let recordedHeight = 0
    const createdCanvases: HTMLCanvasElement[] = []
    const fillRect = vi.fn()
    const drawImage = vi.fn()

    const originalCreateElement = document.createElement.bind(document)
    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = originalCreateElement(tagName)
      if (tagName.toLowerCase() === 'canvas') {
        const canvas = el as HTMLCanvasElement
        createdCanvases.push(canvas)
        vi.spyOn(canvas, 'getContext').mockReturnValue({
          fillStyle: '',
          fillRect,
          drawImage,
          getImageData: () => {
            recordedWidth = canvas.width
            recordedHeight = canvas.height
            return { data: raster.data, width: raster.width, height: raster.height } as ImageData
          },
        } as unknown as CanvasRenderingContext2D)
      }
      return el
    }) as typeof document.createElement)

    const result = await decodeQrFromBlob(new Blob(['fake-image'], { type: 'image/png' }))
    expect(result).toBe(uri)
    expect(recordedWidth).toBe(1440)
    expect(recordedHeight).toBe(720)
    expect(fillRect).toHaveBeenCalledWith(0, 0, 1440, 720)
    expect(drawImage).toHaveBeenCalledOnce()
    expect(close).toHaveBeenCalledOnce()
    expect(createdCanvases).toHaveLength(1)
    expect(createdCanvases[0]!.width).toBe(0)
    expect(createdCanvases[0]!.height).toBe(0)
  })

  it('rejects oversized blobs before createImageBitmap or Image decoding', async () => {
    expect(MAX_QR_IMAGE_BYTES).toBe(20 * 1024 * 1024)
    const createImageBitmapSpy = vi.fn()
    globalThis.createImageBitmap = createImageBitmapSpy
    const createObjectUrlSpy = vi.spyOn(URL, 'createObjectURL')

    const oversized = new Blob([new Uint8Array(64)], { type: 'image/png' })
    await expect(decodeQrFromBlob(oversized, { maxBytes: 32 })).rejects.toSatisfy((error: unknown) => {
      return (
        error instanceof QrImageTooLargeError &&
        error.size === 64 &&
        error.maxBytes === 32
      )
    })
    expect(createImageBitmapSpy).not.toHaveBeenCalled()
    expect(createObjectUrlSpy).not.toHaveBeenCalled()
  })

  it('prefers native BarcodeDetector when available and still closes ImageBitmap', async () => {
    const close = vi.fn()
    globalThis.createImageBitmap = vi.fn().mockResolvedValue({
      width: 400,
      height: 400,
      close,
    })
    const detect = vi.fn().mockResolvedValue([{ rawValue: 'https://sub.example.com/yaml' }])
    class MockBarcodeDetector {
      static getSupportedFormats = vi.fn().mockResolvedValue(['qr_code'])
      detect = detect
    }
    ;(globalThis as Record<string, unknown>).BarcodeDetector = MockBarcodeDetector

    const createElSpy = vi.spyOn(document, 'createElement')
    const result = await decodeQrFromBlob(new Blob(['png'], { type: 'image/png' }))
    expect(result).toBe('https://sub.example.com/yaml')
    expect(detect).toHaveBeenCalledOnce()
    expect(close).toHaveBeenCalledOnce()
    expect(createElSpy).not.toHaveBeenCalledWith('canvas')
  })

  it('falls back to HTMLImageElement + ObjectURL and revokes URL in finally', async () => {
    delete (globalThis as Record<string, unknown>).createImageBitmap
    const uri = 'ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#HK'
    const matrix = await encodeQrMatrix(uri, { border: 2 })
    const raster = rasterizeMatrix(matrix.data, 4)

    const createObjectURL = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-qr')
    const revokeObjectURL = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})

    class MockImage {
      decoding = ''
      naturalWidth = 600
      naturalHeight = 600
      width = 600
      height = 600
      onload: (() => void) | null = null
      onerror: (() => void) | null = null
      private _src = ''
      get src() {
        return this._src
      }
      set src(value: string) {
        this._src = value
        if (value) queueMicrotask(() => this.onload?.())
      }
    }
    vi.stubGlobal('Image', MockImage)

    const createdCanvases: HTMLCanvasElement[] = []
    const originalCreateElement = document.createElement.bind(document)
    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = originalCreateElement(tagName)
      if (tagName.toLowerCase() === 'canvas') {
        const canvas = el as HTMLCanvasElement
        createdCanvases.push(canvas)
        vi.spyOn(canvas, 'getContext').mockReturnValue({
          fillStyle: '',
          fillRect: vi.fn(),
          drawImage: vi.fn(),
          getImageData: () => ({ data: raster.data, width: raster.width, height: raster.height }) as ImageData,
        } as unknown as CanvasRenderingContext2D)
      }
      return el
    }) as typeof document.createElement)

    try {
      const result = await decodeQrFromBlob(new Blob(['svg'], { type: 'image/svg+xml' }))
      expect(result).toBe(uri)
      expect(createObjectURL).toHaveBeenCalledOnce()
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock-qr')
      expect(createdCanvases).toHaveLength(1)
      expect(createdCanvases[0]!.width).toBe(0)
      expect(createdCanvases[0]!.height).toBe(0)
    } finally {
      vi.unstubAllGlobals()
    }
  })
})

describe('classifyQrContent', () => {
  it('routes billow:// and clash:// install links including optional name', () => {
    const billow = classifyQrContent(
      'billow://install-config?url=https%3A%2F%2Fsub.example.com%2Fclash&name=%E6%88%91%E7%9A%84%E8%AE%A2%E9%98%85',
    )
    expect(billow).toEqual({
      kind: 'install-link',
      scheme: 'billow',
      raw: 'billow://install-config?url=https%3A%2F%2Fsub.example.com%2Fclash&name=%E6%88%91%E7%9A%84%E8%AE%A2%E9%98%85',
      url: 'https://sub.example.com/clash',
      name: '我的订阅',
    })

    const clash = classifyQrContent(
      'CLASH://install-config/?url=https%3A%2F%2Fsub.example.com%2Fapi%3Fa%3D1%2B2&name=Team+Sub',
    )
    expect(clash).toEqual({
      kind: 'install-link',
      scheme: 'clash',
      raw: 'CLASH://install-config/?url=https%3A%2F%2Fsub.example.com%2Fapi%3Fa%3D1%2B2&name=Team+Sub',
      url: 'https://sub.example.com/api?a=1+2',
      name: 'Team Sub',
    })
  })

  it('rejects malformed billow:// or clash:// install links', () => {
    expect(classifyQrContent('clash://install-config?url=ftp://bad.example.com/sub')).toEqual({
      kind: 'unsupported',
      raw: 'clash://install-config?url=ftp://bad.example.com/sub',
      reason: 'invalid_install_link',
    })
    expect(classifyQrContent('billow://install-config?name=NoUrl')).toEqual({
      kind: 'unsupported',
      raw: 'billow://install-config?name=NoUrl',
      reason: 'invalid_install_link',
    })
    expect(
      classifyQrContent('clash://install-config?url=https://a.example.com&url=https://b.example.com'),
    ).toEqual({
      kind: 'unsupported',
      raw: 'clash://install-config?url=https://a.example.com&url=https://b.example.com',
      reason: 'invalid_install_link',
    })
  })

  it('routes plain HTTP(S) URLs as subscriptions and credentialed HTTP proxies as nodes', () => {
    expect(classifyQrContent('https://sub.example.com/clash?token=xyz')).toEqual({
      kind: 'subscription',
      raw: 'https://sub.example.com/clash?token=xyz',
      url: 'https://sub.example.com/clash?token=xyz',
    })
    expect(classifyQrContent('http://alice:secret@proxy.example.com:8080')).toEqual({
      kind: 'nodes',
      raw: 'http://alice:secret@proxy.example.com:8080',
    })
  })

  it('routes single/multi-line node URIs, YAML snippets, and Base64 node lists as nodes', () => {
    const single = 'hysteria://hy.example.com:443?auth=pw#HY1'
    expect(classifyQrContent(single)).toEqual({ kind: 'nodes', raw: single })

    const multi = 'socks5h://u:p@1.2.3.4:1080#S1\nvless://id@2.3.4.5:443#V1'
    expect(classifyQrContent(multi)).toEqual({ kind: 'nodes', raw: multi })

    const base64List = encodeBase64(multi)
    expect(classifyQrContent(base64List)).toEqual({ kind: 'nodes', raw: base64List })

    const base64UrlUnpadded = base64List.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
    expect(classifyQrContent(base64UrlUnpadded)).toEqual({ kind: 'nodes', raw: base64UrlUnpadded })

    const yaml = 'proxies:\n  - name: HK\n    type: ss\n    server: 1.2.3.4\n    port: 8388'
    expect(classifyQrContent(yaml)).toEqual({ kind: 'nodes', raw: yaml })
  })

  it('rejects empty, unrelated, and non-node base64 QR contents', () => {
    expect(classifyQrContent('   ')).toEqual({ kind: 'unsupported', raw: '', reason: 'empty' })
    expect(classifyQrContent('WIFI:T:WPA;S:HomeWifi;P:password;;')).toEqual({
      kind: 'unsupported',
      raw: 'WIFI:T:WPA;S:HomeWifi;P:password;;',
      reason: 'unsupported_content',
    })
    const plainBase64 = encodeBase64('hello world this is definitely not a proxy list')
    expect(classifyQrContent(plainBase64)).toEqual({
      kind: 'unsupported',
      raw: plainBase64,
      reason: 'unsupported_content',
    })
    expect(classifyQrContent('ABCDEFGHIJKLMNOPQRSTUVWX')).toEqual({
      kind: 'unsupported',
      raw: 'ABCDEFGHIJKLMNOPQRSTUVWX',
      reason: 'unsupported_content',
    })
  })
})

describe('native camera, image, and clipboard QR import', () => {
  it('reports unavailable when no native mobile QR bridge exists', async () => {
    expect(canScanNativeQr()).toBe(false)
    await expect(scanNativeQr()).resolves.toEqual({ status: 'unavailable' })
    await expect(importQrFromCamera()).resolves.toEqual({ status: 'unavailable', source: 'camera' })
  })

  it('scans via Android BillowQr bridge, respects isAvailable, and cleans up callback', async () => {
    window.BillowQr = { isAvailable: () => false, scan: vi.fn() }
    expect(canScanNativeQr()).toBe(false)

    const scan = vi.fn(() => {
      queueMicrotask(() => {
        window.__billowQrCallback?.({
          ok: true,
          status: 'ok',
          text: 'clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fa',
        })
      })
    })
    window.BillowQr = { isAvailable: () => true, scan }
    expect(canScanNativeQr()).toBe(true)

    const outcome = await importQrFromCamera()
    expect(scan).toHaveBeenCalledOnce()
    expect(outcome).toEqual({
      status: 'ok',
      source: 'camera',
      raw: 'clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fa',
      route: {
        kind: 'install-link',
        scheme: 'clash',
        raw: 'clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fa',
        url: 'https://sub.example.com/a',
        name: null,
      },
    })
    expect(window.__billowQrCallback).toBeUndefined()
  })

  it('scans via iOS billowNative bridge and handles denied / cancelled states', async () => {
    const postMessage = vi.fn(() => {
      queueMicrotask(() => {
        window.__billowQrCallback?.({ ok: false, status: 'denied', error: 'Camera permission denied' })
      })
    })
    window.webkit = { messageHandlers: { billowNative: { postMessage } } }
    expect(canScanNativeQr()).toBe(true)

    const denied = await importQrFromCamera()
    expect(postMessage).toHaveBeenCalledWith({ type: 'scanQr' })
    expect(denied).toEqual({
      status: 'denied',
      source: 'camera',
      message: 'Camera permission denied',
    })
    expect(window.__billowQrCallback).toBeUndefined()

    postMessage.mockImplementationOnce(() => {
      queueMicrotask(() => {
        window.__billowQrCallback?.({ ok: false, status: 'cancelled' })
      })
    })
    await expect(importQrFromCamera()).resolves.toEqual({ status: 'cancelled', source: 'camera' })
  })

  it('recovers cleanly when BillowQr.scan throws synchronously, postIosNativeMessage returns false, or callback fires synchronously', async () => {
    // 1. Synchronous throw from Android bridge must not hit TDZ or wedge activeNativeScan.
    let attempt = 0
    window.BillowQr = {
      scan: vi.fn(() => {
        attempt += 1
        if (attempt === 1) throw new Error('camera launch crashed')
        queueMicrotask(() => {
          window.__billowQrCallback?.({ ok: true, status: 'ok', text: 'https://sub.example.com/after-throw' })
        })
      }),
    }
    await expect(scanNativeQr()).resolves.toEqual({ status: 'error', message: 'camera launch crashed' })
    expect(window.__billowQrCallback).toBeUndefined()
    await expect(scanNativeQr()).resolves.toEqual({
      status: 'ok',
      text: 'https://sub.example.com/after-throw',
    })

    // 2. Synchronous callback inside BillowQr.scan must not wedge subsequent scans.
    let syncCall = 0
    window.BillowQr = {
      scan: vi.fn(() => {
        syncCall += 1
        window.__billowQrCallback?.({
          ok: true,
          status: 'ok',
          text: `https://sub.example.com/sync-${syncCall}`,
        })
      }),
    }
    await expect(scanNativeQr()).resolves.toEqual({ status: 'ok', text: 'https://sub.example.com/sync-1' })
    expect(window.__billowQrCallback).toBeUndefined()
    await expect(scanNativeQr()).resolves.toEqual({ status: 'ok', text: 'https://sub.example.com/sync-2' })

    // 3. iOS postMessage throwing makes postIosNativeMessage return false synchronously.
    delete window.BillowQr
    let iosCall = 0
    window.webkit = {
      messageHandlers: {
        billowNative: {
          postMessage: vi.fn(() => {
            iosCall += 1
            if (iosCall === 1) throw new Error('WKWebView detached')
            queueMicrotask(() => {
              window.__billowQrCallback?.({ ok: true, status: 'ok', text: 'https://sub.example.com/ios-ok' })
            })
          }),
        },
      },
    }
    await expect(scanNativeQr()).resolves.toEqual({ status: 'unavailable' })
    expect(window.__billowQrCallback).toBeUndefined()
    await expect(scanNativeQr()).resolves.toEqual({
      status: 'ok',
      text: 'https://sub.example.com/ios-ok',
    })
  })

  it('returns dedicated too_large outcome for oversized image and clipboard imports without decoding', async () => {
    const createImageBitmapSpy = vi.fn()
    globalThis.createImageBitmap = createImageBitmapSpy

    const oversizedBlob = new Blob([new Uint8Array(128)], { type: 'image/png' })
    await expect(importQrFromImage(oversizedBlob, { maxBytes: 64 })).resolves.toEqual({
      status: 'too_large',
      source: 'image',
      size: 128,
      maxBytes: 64,
    })

    const oversizedFile = new File([new Uint8Array(128)], 'huge.png', { type: 'image/png' })
    await expect(
      importQrFromClipboardEvent(
        {
          clipboardData: {
            items: [{ type: 'image/png', getAsFile: () => oversizedFile }],
            files: [oversizedFile],
          } as unknown as DataTransfer,
        },
        { maxBytes: 64 },
      ),
    ).resolves.toEqual({
      status: 'too_large',
      source: 'clipboard',
      size: 128,
      maxBytes: 64,
    })

    expect(createImageBitmapSpy).not.toHaveBeenCalled()
  })

  it('routes image file imports and clipboard paste/read images', async () => {
    const uri = 'vless://id@hk.example.com:443#HK01'
    const matrix = await encodeQrMatrix(uri, { border: 2 })
    const raster = rasterizeMatrix(matrix.data, 4)

    globalThis.createImageBitmap = vi.fn().mockResolvedValue({
      width: raster.width,
      height: raster.height,
      close: vi.fn(),
    })

    const originalCreateElement = document.createElement.bind(document)
    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = originalCreateElement(tagName)
      if (tagName.toLowerCase() === 'canvas') {
        const canvas = el as HTMLCanvasElement
        vi.spyOn(canvas, 'getContext').mockReturnValue({
          fillStyle: '',
          fillRect: vi.fn(),
          drawImage: vi.fn(),
          getImageData: () => ({ data: raster.data, width: raster.width, height: raster.height }) as ImageData,
        } as unknown as CanvasRenderingContext2D)
      }
      return el
    }) as typeof document.createElement)

    const blob = new Blob(['png'], { type: 'image/png' })
    const imageOutcome = await importQrFromImage(blob)
    expect(imageOutcome).toEqual({
      status: 'ok',
      source: 'image',
      raw: uri,
      route: { kind: 'nodes', raw: uri },
    })

    const textOnlyEvent = {
      clipboardData: {
        items: [{ type: 'text/plain', getAsFile: () => null }],
        files: [],
      } as unknown as DataTransfer,
    }
    expect(extractImageFromClipboardData(textOnlyEvent.clipboardData)).toBeNull()
    await expect(importQrFromClipboardEvent(textOnlyEvent)).resolves.toBeNull()

    const file = new File(['png'], 'qr.png', { type: 'image/png' })
    const imagePasteEvent = {
      clipboardData: {
        items: [{ type: 'image/png', getAsFile: () => file }],
        files: [file],
      } as unknown as DataTransfer,
    }
    const pasted = await importQrFromClipboardEvent(imagePasteEvent)
    expect(pasted).toEqual({
      status: 'ok',
      source: 'clipboard',
      raw: uri,
      route: { kind: 'nodes', raw: uri },
    })

    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        read: vi.fn().mockResolvedValue([
          {
            types: ['text/plain', 'image/png'],
            getType: vi.fn().mockResolvedValue(blob),
          },
        ]),
      },
    })
    const fromClipboard = await importQrFromClipboard()
    expect(fromClipboard).toEqual({
      status: 'ok',
      source: 'clipboard',
      raw: uri,
      route: { kind: 'nodes', raw: uri },
    })

    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        read: vi.fn().mockRejectedValue(Object.assign(new Error('Permission denied'), { name: 'NotAllowedError' })),
      },
    })
    await expect(importQrFromClipboard()).resolves.toEqual({
      status: 'denied',
      source: 'clipboard',
      message: 'Permission denied',
    })
  })
})
