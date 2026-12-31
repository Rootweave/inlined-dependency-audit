// Is a package's code in another package's files? The files are searched for the package's distinctive string
// literals (24 to 120 characters with a space in them, from the .js files of its npm tarball): present if at least two
// are found (all, if it has fewer) and at least a tenth of them. Copied from action-dependency-audit (same method).
// Known weaknesses (measured 2026-12-30, docs/why.md): shared data tables (locales, spec tables) satisfy it without
// shared code, and it says nothing about which version of the package is present.
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gunzipSync } from 'node:zlib'

export type BytesFetcher = (url: string) => Promise<Uint8Array | null>

/** The files of a .tgz (gzip-compressed tar), as name -> bytes; entries larger than `maxFile` are skipped. */
export function untar (tgz: Uint8Array, maxFile = 4 * 1024 * 1024): Map<string, Uint8Array> {
  const tar = gunzipSync(tgz, { maxOutputLength: 256 * 1024 * 1024 })
  const out = new Map<string, Uint8Array>()
  const str = (a: number, b: number): string => new TextDecoder().decode(tar.subarray(a, b)).replace(/\0.*$/s, '')
  let off = 0
  let longName: string | null = null
  while (off + 512 <= tar.length) {
    const hdr = off
    const name = str(hdr, hdr + 100)
    if (name === '') break
    const sizeField = str(hdr + 124, hdr + 136).trim()
    // Octal sizes only (base-256 sizes are for files of 8 GB and more); anything else ends the archive.
    if (!/^[0-7]*$/.test(sizeField)) break
    const size = parseInt(sizeField || '0', 8)
    if (!Number.isSafeInteger(size) || size < 0 || hdr + 512 + size > tar.length) break
    const type = String.fromCharCode(tar[hdr + 156] ?? 0)
    const data = tar.subarray(hdr + 512, hdr + 512 + size)
    off += 512 + Math.ceil(size / 512) * 512
    // GNU long names ("L": the next entry's name) and PAX headers ("x": path=...).
    if (type === 'L') { longName = new TextDecoder().decode(data).replace(/\0.*$/s, ''); continue }
    if (type === 'x') { const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(new TextDecoder().decode(data)); if (m !== null) longName = m[1] as string; continue }
    const prefix = str(hdr + 345, hdr + 500)
    const full = longName ?? (prefix ? `${prefix}/${name}` : name)
    longName = null
    if ((type === '0' || type === '\0') && size <= maxFile) out.set(full, data)
  }
  return out
}

export function literals (files: Map<string, Uint8Array>): Set<string> {
  const out = new Set<string>()
  for (const [name, data] of files) {
    if (!/\.(c|m)?js$/.test(name) || /\/(test|tests|__tests__)\//.test(name)) continue
    const text = new TextDecoder().decode(data)
    for (const m of text.matchAll(/'([^'\\\n]{24,120})'|"([^"\\\n]{24,120})"/g)) {
      const s = m[1] ?? m[2] ?? ''
      if (s.includes(' ')) out.add(s)
    }
  }
  return out
}

/** True: the bundle contains the package; false: not found; null: the package has no literals to look for. */
export function inBundle (bundle: string, lits: Set<string>): boolean | null {
  if (lits.size === 0) return null
  const need = Math.max(Math.min(2, lits.size), Math.ceil(lits.size / 10))
  let hits = 0
  for (const l of lits) if (bundle.includes(l) && ++hits >= need) return true
  return false
}

/** A BytesFetcher that keeps npm tarballs (immutable) in `dir`. */
export function cachedBytes (dir: string | null): BytesFetcher {
  if (dir !== null) { try { mkdirSync(dir, { recursive: true }) } catch {} }
  return async (url) => {
    const file = dir === null ? null : join(dir, `${createHash('sha256').update(url).digest('hex')}.bin`)
    if (file !== null) { try { return new Uint8Array(readFileSync(file)) } catch {} }
    // A stalled or failed download is "not readable" (null), like a failed answer; 120 s per tarball.
    let res
    try { res = await fetch(url, { headers: { 'user-agent': 'inlined-dependency-audit' }, signal: AbortSignal.timeout(120_000) }) } catch { return null }
    if (!res.ok) return null
    // npm tarballs of real packages are far smaller; the registry's answer is not trusted to be.
    const MAX = 64 * 1024 * 1024
    if (Number(res.headers.get('content-length') ?? 0) > MAX) { await res.body?.cancel(); return null }
    const chunks: Uint8Array[] = []
    let size = 0
    const reader = res.body?.getReader()
    for (;;) {
      if (reader === undefined) break
      let chunk
      try { chunk = await reader.read() } catch { return null }
      const { done, value } = chunk
      if (done) break
      size += value.length
      if (size > MAX) { await reader.cancel(); return null }
      chunks.push(value)
    }
    const bytes = new Uint8Array(Buffer.concat(chunks))
    if (file !== null && /\.tgz$/.test(url)) { try { writeFileSync(`${file}.tmp`, bytes); renameSync(`${file}.tmp`, file) } catch {} }
    return bytes
  }
}
