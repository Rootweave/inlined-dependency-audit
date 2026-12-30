// The files of a package that its entry points load: main, module, browser, bin and exports, then the relative files
// they import or require (static specifiers), transitively. Packages often ship extra builds next to the ones Node or
// a bundler loads (a UMD or .min.js copy for CDNs); an inlined copy only in such a file is shipped but maybe unused.
// The answer is an approximation: dynamic requires and imports of computed paths are not followed.
import type { PackageManifest } from './detect.js'

const EXTENSIONS = ['', '.js', '.cjs', '.mjs', '/index.js', '/index.cjs', '/index.mjs']

/** Entry specifiers of a manifest ("./dist/index.js", ...), from main, module, browser, bin and exports. */
export function entrySpecifiers (manifest: PackageManifest & { main?: unknown, module?: unknown, browser?: unknown, bin?: unknown, exports?: unknown }): string[] {
  const out: string[] = []
  const strings = (v: unknown, depth = 0): void => {
    if (depth > 20) return
    if (typeof v === 'string') out.push(v)
    else if (Array.isArray(v)) for (const x of v) strings(x, depth + 1)
    else if (typeof v === 'object' && v !== null) for (const x of Object.values(v)) strings(x, depth + 1)
  }
  out.push(typeof manifest.main === 'string' ? manifest.main : 'index.js')
  strings(manifest.module); strings(manifest.browser); strings(manifest.bin); strings(manifest.exports)
  return out.filter((s) => !s.includes('*'))
}

const normalize = (parts: string[]): string | null => {
  const out: string[] = []
  for (const p of parts) {
    if (p === '' || p === '.') continue
    if (p === '..') { if (out.length === 0) return null; out.pop() } else out.push(p)
  }
  return out.join('/')
}

/** The package-relative paths of the files reachable from the entry points (only files in `files`). */
export function reachableFiles (manifest: PackageManifest, files: Map<string, string>, limit = 20000): Set<string> {
  const resolve = (fromDir: string, spec: string): string | null => {
    const base = normalize([...fromDir.split('/'), ...spec.split('/')])
    if (base === null) return null
    for (const ext of EXTENSIONS) if (files.has(base + ext)) return base + ext
    return null
  }
  const seen = new Set<string>()
  const queue: string[] = []
  for (const spec of entrySpecifiers(manifest as never)) {
    const f = resolve('', spec.replace(/^\.\//, ''))
    if (f !== null && !seen.has(f)) { seen.add(f); queue.push(f) }
  }
  for (let k = 0; k < queue.length && seen.size < limit; k++) {
    const file = queue[k] as string
    const text = files.get(file) ?? ''
    const dir = file.includes('/') ? file.slice(0, file.lastIndexOf('/')) : ''
    // require("./x"), import("./x"), import ... from "./x", export ... from "./x", import "./x".
    for (const m of text.matchAll(/(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s*|\bimport\s+)(["'])(\.{1,2}\/[^"'\n]{1,300})\1/g)) {
      const f = resolve(dir, m[2] as string)
      if (f !== null && !seen.has(f)) { seen.add(f); queue.push(f) }
    }
  }
  return seen
}
