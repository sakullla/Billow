// Minimal protobuf GeoSiteList and GeoIPList fixtures for pinned-kernel comparisons.
function varint(value) {
  const out = []
  let current = value
  do {
    let byte = current & 0x7f
    current >>>= 7
    if (current) byte |= 0x80
    out.push(byte)
  } while (current)
  return Buffer.from(out)
}

const fieldBytes = (field, bytes) => Buffer.concat([varint((field << 3) | 2), varint(bytes.length), bytes])
const fieldVarint = (field, value) => Buffer.concat([varint(field << 3), varint(value)])
const text = (value) => Buffer.from(value)

export function domain(type, value, attrs = []) {
  let out = Buffer.concat([fieldVarint(1, type), fieldBytes(2, text(value))])
  if (attrs.length) out = Buffer.concat([out, ...attrs.map((attr) => fieldBytes(3, fieldBytes(1, text(attr))))])
  return out
}

export function geositeDat(lists) {
  return Buffer.concat(lists.map((list) => fieldBytes(1, Buffer.concat([
    fieldBytes(1, text(list.code)),
    ...list.domains.map((entry) => fieldBytes(2, entry)),
  ]))))
}

export function geoipDat(countries) {
  return Buffer.concat(countries.map((country) => {
    const entry = Buffer.concat([
      fieldBytes(1, text(country.code)),
      ...country.cidrs.map(({ bytes, prefix }) => fieldBytes(2, Buffer.concat([
        fieldBytes(1, Buffer.from(bytes)),
        fieldVarint(2, prefix),
      ]))),
    ])
    return fieldBytes(1, entry)
  }))
}
