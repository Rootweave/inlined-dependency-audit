// The installed packages of a project (DIR/node_modules: npm and Yarn's nested layout, pnpm's .pnpm store, Bun),
// each read once (by real path), and what each has inlined.
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { detectInlined, type InlinedPackage, type PackageManifest } from './detect.js'
import { reachableFiles } from './reach.js'

export interface InstalledPackage {
  name: string
  version: string
  path: string
  inlined: InlinedPackage[]
  /** The names it declares (dependencies, optionalDependencies, peerDependencies). */
  declared: string[]
  /** Size of its JavaScript files (characters). */
  jsBytes: number
}

export interface ScanLimits {
  /** Files larger than this are skipped (bytes). */
  maxFile?: number
  /** At most this many packages are read. */
  maxPackages?: number
}

const READ = /\.(c|m)?js(\.map)?$|(^|\/)package\.json$/

/** The files of one package (relative path -> text), not descending into its node_modules. */
export function packageFiles (root: string, maxFile = 32 * 1024 * 1024, warnings?: string[]): Map<string, string> {
  const out = new Map<string, string>()
  const walk = (dir: string, depth: number): void => {
    if (depth > 30) return
    let entries: string[]
    try { entries = readdirSync(dir) } catch { return }
    for (const e of entries) {
      if (e === 'node_modules' || e === '.git') continue
      const p = join(dir, e)
      let st
      try { st = lstatSync(p) } catch { continue }
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) { walk(p, depth + 1); continue }
      const rel = relative(root, p).split(sep).join('/')
      if (!st.isFile() || !READ.test(rel)) continue
      if (st.size > maxFile) { warnings?.push(`${p}: larger than ${maxFile} bytes, not read`); continue }
      out.set(rel, readFileSync(p, 'utf8'))
    }
  }
  walk(root, 0)
  return out
}

/** Package roots under a node_modules directory (scoped packages, nested node_modules, pnpm's .pnpm store). */
export function packageRoots (nodeModules: string): string[] {
  const roots: string[] = []
  const seen = new Set<string>()
  const visit = (nm: string, depth: number): void => {
    if (depth > 40) return
    let entries: string[]
    try { entries = readdirSync(nm) } catch { return }
    for (const e of entries) {
      if (e === '.bin' || e === '.cache') continue
      if (e === '.pnpm' || e === '.bun') {
        // .pnpm/<name>@<version>/node_modules/<name> (Bun's isolated installs: .bun/...) holds the files; the other
        // entries there are links.
        let stores: string[] = []
        try { stores = readdirSync(join(nm, e)) } catch {}
        for (const s of stores) visit(join(nm, e, s, 'node_modules'), depth + 1)
        continue
      }
      if (e.startsWith('.')) continue
      const candidates = e.startsWith('@') ? (() => { try { return readdirSync(join(nm, e)).map((x) => join(nm, e, x)) } catch { return [] } })() : [join(nm, e)]
      for (const c of candidates) {
        let real: string
        try { real = realpathSync(c); if (!statSync(real).isDirectory()) continue } catch { continue }
        if (seen.has(real)) continue
        seen.add(real)
        try { statSync(join(real, 'package.json')); roots.push(real) } catch {}
        visit(join(real, 'node_modules'), depth + 1)
      }
    }
  }
  visit(nodeModules, 0)
  return roots
}

/** Every installed package under DIR/node_modules with what it has inlined (packages that inline nothing included). */
export function scanNodeModules (dir: string, limits: ScanLimits = {}, warnings: string[] = []): InstalledPackage[] {
  const out: InstalledPackage[] = []
  const roots = packageRoots(join(dir, 'node_modules'))
  const max = limits.maxPackages ?? 20000
  if (roots.length > max) warnings.push(`${roots.length} packages; only the first ${max} are read`)
  for (const root of roots.slice(0, max)) {
    let manifest: PackageManifest
    try { manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as PackageManifest } catch { warnings.push(`${root}/package.json: not readable`); continue }
    if (typeof manifest.name !== 'string' || typeof manifest.version !== 'string') continue
    const files = packageFiles(root, limits.maxFile, warnings)
    const declared = new Set<string>()
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies'] as const) {
      const deps = manifest[field]
      if (typeof deps === 'object' && deps !== null) for (const n of Object.keys(deps)) declared.add(n)
    }
    let jsBytes = 0
    for (const [f, t] of files) if (/\.(c|m)?js$/.test(f)) jsBytes += t.length
    const inlined = detectInlined(manifest, files)
    if (inlined.length > 0) {
      const reachable = reachableFiles(manifest, files)
      for (const i of inlined) {
        const shown = i.evidence.filter((e) => e.kind !== 'upstream-lockfile').map((e) => e.file.replace(/\.map$/, ''))
        // Conservative: only files that look like standalone builds (.min.js, UMD, IIFE, .global.js) and that nothing
        // reaches count as unused; frameworks load chunks and compiled modules by computed paths, which the
        // reachability does not see.
        const standalone = (f: string): boolean => /\.min\.(?:c|m)?js$|(?:^|[./-])umd(?:[./-]|$)|\.global\.js$|\.iife\./.test(f)
        i.inEntryFiles = shown.length === 0 || shown.some((f) => reachable.has(f) || !files.has(f) || !standalone(f))
      }
    }
    out.push({ name: manifest.name, version: manifest.version, path: root, inlined, declared: [...declared].sort(), jsBytes })
  }
  return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1))
}
