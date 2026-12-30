// Is a package's code in another package's files? The files are searched for the package's distinctive string
// literals (24 to 120 characters with a space in them, from the .js files of its npm tarball): present if at least two
// are found (all, if it has fewer) and at least a tenth of them. Copied from action-dependency-audit (same method).
// Known weaknesses (measured 2026-12-30, docs/why.md): shared data tables (locales, spec tables) satisfy it without
// shared code, and it says nothing about which version of the package is present.
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gunzipSync } from 'node:zlib'

export type BytesFetcher = (url: string) => Promise<Uint8Array | null>

/** The files of a .tgz (gzip-compressed tar), as name -> bytes; entries larger than `maxFile` are skipped. */
export function untar (tgz: Uint8Array, maxFile = 4 * 1024 * 1024): Map<string, Uint8Array> {
  const tar = gunzipSync(tgz, { maxOutputLength: 256 * 1024 * 1024 })
  const out = new Map<string, Uint8Array>()
  const str = (a: number, b: number): string => new TextDecoder().decode(tar.subarray(a, b)).replace(/\0.*$/s, '')
  let off = 0
  while (off + 512 <= tar.length) {
    const name = str(off, off + 100)
    if (name === '') break
    const size = parseInt(str(off + 124, off + 136).trim() || '0', 8)
    const type = String.fromCharCode(tar[off + 156] ?? 0)
    const prefix = str(off + 345, off + 500)
    const full = prefix ? `${prefix}/${name}` : name
    if ((type === '0' || type === '\0') && size <= maxFile) out.set(full, tar.subarray(off + 512, off + 512 + size))
    off += 512 + Math.ceil(size / 512) * 512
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
  if (dir !== null) mkdirSync(dir, { recursive: true })
  return async (url) => {
    const file = dir === null ? null : join(dir, `${createHash('sha256').update(url).digest('hex')}.bin`)
    if (file !== null) { try { return new Uint8Array(readFileSync(file)) } catch {} }
    const res = await fetch(url, { headers: { 'user-agent': 'action-dependency-audit' } })
    if (!res.ok) return null
    // npm tarballs of real packages are far smaller; the registry's answer is not trusted to be.
    const MAX = 64 * 1024 * 1024
    if (Number(res.headers.get('content-length') ?? 0) > MAX) { await res.body?.cancel(); return null }
    const chunks: Uint8Array[] = []
    let size = 0
    const reader = res.body?.getReader()
    for (;;) {
      if (reader === undefined) break
      const { done, value } = await reader.read()
      if (done) break
      size += value.length
      if (size > MAX) { await reader.cancel(); return null }
      chunks.push(value)
    }
    const bytes = new Uint8Array(Buffer.concat(chunks))
    if (file !== null && /\.tgz$/.test(url)) writeFileSync(file, bytes)
    return bytes
  }
}
