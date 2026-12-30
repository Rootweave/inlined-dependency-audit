// Every registry package version a lockfile pins (development packages included: a bundling package inlines what
// it builds with, which its package.json lists as devDependencies): package-lock.json / npm-shrinkwrap.json (v1 to
// v3), yarn.lock (classic and Berry), pnpm-lock.yaml (v5 to v9), bun.lock.
import { parseYarnLock } from './yarn.js'

const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/

/** name -> the versions the lockfile pins; null if the text is not a lockfile of that kind. */
export function lockedVersions (file: string, text: string): Map<string, Set<string>> | null {
  const out = new Map<string, Set<string>>()
  const add = (name: unknown, version: unknown): void => {
    if (typeof name !== 'string' || typeof version !== 'string' || !VERSION.test(version)) return
    const set = out.get(name) ?? new Set<string>()
    set.add(version)
    out.set(name, set)
  }
  const base = file.slice(file.lastIndexOf('/') + 1)
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
    let lock: { packages?: Record<string, { name?: unknown, version?: unknown, link?: unknown }>, dependencies?: unknown }
    try { lock = JSON.parse(text) } catch { return null }
    if (typeof lock !== 'object' || lock === null) return null
    if (typeof lock.packages === 'object' && lock.packages !== null) {
      for (const [k, v] of Object.entries(lock.packages)) {
        if (!k.includes('node_modules/') || typeof v !== 'object' || v === null || v.link === true) continue
        add(typeof v.name === 'string' ? v.name : k.slice(k.lastIndexOf('node_modules/') + 'node_modules/'.length), v.version)
      }
    } else {
      const walk = (tree: unknown, depth: number): void => {
        if (typeof tree !== 'object' || tree === null || depth > 60) return
        for (const [n, v] of Object.entries(tree as Record<string, { version?: unknown, dependencies?: unknown }>)) {
          const alias = typeof v?.version === 'string' ? /^npm:((?:@[^@/]+\/)?[^@]+)@(.+)$/.exec(v.version) : null
          if (alias !== null) add(alias[1], alias[2]); else add(n, v?.version)
          walk(v?.dependencies, depth + 1)
        }
      }
      walk(lock.dependencies, 0)
    }
    return out
  }
  if (base === 'yarn.lock') {
    const lock = parseYarnLock(text)
    if (lock.size === 0) return null
    for (const e of lock.values()) if (!e.local) add(e.name, e.version)
    return out
  }
  if (base === 'pnpm-lock.yaml') {
    if (!/^lockfileVersion:/m.test(text)) return null
    let section = ''
    for (const line of text.split(/\r?\n/)) {
      if (/^\S/.test(line)) { section = line.replace(/:.*/, ''); continue }
      if (section !== 'packages' && section !== 'snapshots') continue
      // v9 "  name@1.2.3:" / "  '@s/n@1.2.3(peer@1)':"; v6 "  /name@1.2.3:"; v5 "  /name/1.2.3_peer@1:".
      const m = /^ {2}'?\/?((?:@[^@/\s']+\/)?[^@/\s':]+)[@/](\d+\.\d+\.\d+[^(:'_\s]*)/.exec(line)
      if (m !== null) add(m[1], m[2])
    }
    return out
  }
  if (base === 'bun.lock') {
    for (const m of text.matchAll(/:\s*\[\s*"((?:@[^@"/]+\/)?[^@"]+)@([^"]+)"/g)) add(m[1], m[2])
    return out.size > 0 || /"lockfileVersion"/.test(text) ? out : null
  }
  return null
}

/**
 * package-lock.json / npm-shrinkwrap.json v2/v3: install path ("node_modules/send/node_modules/debug", also in a
 * workspace: "packages/x/node_modules/debug") -> version. A
 * bundle that names a copy by its path in the repository's node_modules ("node_modules/send/node_modules/debug/...")
 * gets that copy's version. Null for other lockfiles.
 */
export function lockedPaths (file: string, text: string): Map<string, string> | null {
  const base = file.slice(file.lastIndexOf('/') + 1)
  if (base !== 'package-lock.json' && base !== 'npm-shrinkwrap.json') return null
  let lock: { packages?: Record<string, { version?: unknown, link?: unknown }> }
  try { lock = JSON.parse(text) } catch { return null }
  if (typeof lock?.packages !== 'object' || lock.packages === null) return null
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(lock.packages)) {
    if (!k.includes('node_modules/') || typeof v !== 'object' || v === null || v.link === true || typeof v.version !== 'string' || !VERSION.test(v.version)) continue
    out.set(k, v.version)
  }
  return out
}
