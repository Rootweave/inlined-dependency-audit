// yarn.lock (classic v1 and Berry) -> the production dependencies of a package: those reachable from package.json's
// "dependencies" (and "optionalDependencies") through the lockfile's dependency lists. yarn lockfiles do not mark
// development dependencies, so the closure is computed.

interface Entry { name: string, version: string, local: boolean, path: string | null, deps: Array<[string, string, boolean]> }

// Classic quotes each descriptor ("a@^1", "a@^2":), Berry the whole header ("a@npm:^1, a@npm:^2":): quotes are
// stripped from each part after splitting.
const unquote = (s: string): string => s.trim().replace(/^"/, '').replace(/"$/, '')

// "@scope/name@npm:^1.0.0" or "name@^1.0.0" -> [name, range] (Berry's "npm:" protocol dropped).
function descriptor (d: string): [string, string] | null {
  const s = unquote(d)
  const at = s.indexOf('@', s.startsWith('@') ? 1 : 0)
  if (at <= 0) return null
  // Berry adds "::locator=..." to file:, portal: and relative patch: descriptors; package.json does not.
  return [s.slice(0, at), s.slice(at + 1).replace(/^npm:/, '').replace(/::.*$/, '')]
}

// An npm alias's range after "npm:" is dropped: "lodash@^4.17.0" -> "lodash" (a git URL such as
// "git+ssh://git@github.com/..." is not a package name).
const aliasTarget = (range: string): string | null => /^((?:@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*)@/i.exec(range)?.[1] ?? null

/** The entries of a yarn.lock, keyed by each descriptor ("name@range") they resolve. */
export function parseYarnLock (text: string): Map<string, Entry> {
  const out = new Map<string, Entry>()
  const blocks = text.split(/\r?\n(?=\S)/)
  for (const block of blocks) {
    const lines = block.split(/\r?\n/)
    const head = lines[0] ?? ''
    if (!head.endsWith(':') || head.startsWith('#') || head.startsWith('__metadata')) continue
    const descriptors = head.slice(0, -1).split(',').map(descriptor).filter((d): d is [string, string] => d !== null)
    if (descriptors.length === 0) continue
    let version = ''
    let resolved: string | null = null
    const deps: Array<[string, string, boolean]> = []
    let inDeps: false | 'dependencies' | 'optionalDependencies' = false
    for (const line of lines.slice(1)) {
      const vm = /^ {2}version:? "?([^"\s]+)"?\s*$/.exec(line)
      if (vm !== null) { version = vm[1] as string; inDeps = false; continue }
      // Berry: resolution: "lodash@npm:4.17.21" names the real package (an alias's descriptor names the alias).
      const rm = /^ {2}resolution: "?((?:@[^@/"]+\/)?[^@"]+)@/.exec(line)
      if (rm !== null) { resolved = rm[1] as string; continue }
      const bm = /^ {2}(dependencies|optionalDependencies):\s*$/.exec(line)
      if (bm !== null) { inDeps = bm[1] as 'dependencies' | 'optionalDependencies'; continue }
      if (/^ {2}\S/.test(line)) { inDeps = false; continue }
      // "    name range" or '    "name": "range"': the rest of the line, quotes stripped afterwards (a single pattern
      // with optional quotes and trailing spaces backtracks polynomially on long lines).
      const dm = inDeps !== false ? /^ {4}("?[^"\s:]+"?):?[ \t]+(\S.*)$/.exec(line) : null
      if (dm !== null) deps.push([unquote(dm[1] as string), unquote(dm[2] as string).replace(/^npm:/, ''), inDeps === 'optionalDependencies'])
    }
    if (version === '') continue
    // Berry workspaces ("name@workspace:path", version 0.0.0-use.local): the repository's own code, followed.
    const local = version === '0.0.0-use.local' || descriptors.some(([, r]) => r.startsWith('workspace:'))
    // A workspace's directory: "name@workspace:packages/lib" (not "workspace:^" or "workspace:*").
    const path = local ? descriptors.map(([, r]) => r.slice('workspace:'.length)).find((r) => r !== '' && !/^[\^~*]$/.test(r) && !/^[\^~]?\d/.test(r)) ?? null : null
    // Classic aliases: "alias@npm:lodash@4.17.21" (the range, "npm:" dropped, names the real package).
    const entry = { name: resolved ?? aliasTarget(descriptors[0]?.[1] ?? '') ?? (descriptors[0]?.[0] as string), version, local, path, deps }
    for (const [n, r] of descriptors) out.set(`${n}@${r}`, entry)
  }
  return out
}

type Manifest = { dependencies?: Record<string, string>, optionalDependencies?: Record<string, string>, peerDependencies?: Record<string, string>, resolutions?: Record<string, string> }

const parseManifest = (text: string | null | undefined): Manifest | null => {
  if (typeof text !== 'string') return null
  try { const m = JSON.parse(text); return typeof m === 'object' && m !== null ? m as Manifest : null } catch { return null }
}

const manifestDeps = (m: Manifest): Array<[string, string, boolean]> => [
  ...Object.entries(m.peerDependencies ?? {}).map(([n, r]): [string, string, boolean] => [n, r, true]),
  ...Object.entries(m.optionalDependencies ?? {}).map(([n, r]): [string, string, boolean] => [n, r, true]),
  ...Object.entries(m.dependencies ?? {}).map(([n, r]): [string, string, boolean] => [n, r, false])
]

export interface YarnOptions {
  /** The repository root's package.json (Berry's `resolutions` live there), if not `packageJson` itself. */
  rootPackageJson?: string | null
  /** package.json texts of workspace directories (null: not readable), for their production dependencies. */
  workspaces?: Map<string, string | null>
  /** Filled with the workspace directories whose package.json is needed and not in `workspaces`. */
  needWorkspaces?: string[]
}

/**
 * The production dependencies (name, version) of package.json `pkg` according to yarn.lock `lock`. A dependency
 * that the lockfile does not resolve (other than an optional one) is added to `unresolved`, if given. Workspace
 * packages are followed through their own package.json (`options.workspaces`; Berry's lockfile entries for them mix
 * in their devDependencies), else through the lockfile's entry.
 */
export function yarnProductionDependencies (lockText: string, packageJson: string, unresolved?: string[], options: YarnOptions = {}): Array<{ name: string, version: string }> | null {
  const pkg = parseManifest(packageJson)
  if (pkg === null) return null
  const lock = parseYarnLock(lockText)
  if (lock.size === 0) return null
  const localByName = new Map<string, Entry>()
  const byName = new Map<string, Set<Entry>>()
  for (const e of lock.values()) {
    if (e.local) localByName.set(e.name, e)
    else { const set = byName.get(e.name) ?? new Set(); set.add(e); byName.set(e.name, set) }
  }
  // Berry's resolutions replace a package's descriptors in the lockfile ("ms": "2.1.2" leaves only ms@npm:2.1.2):
  // "ms", "debug/ms", "**/ms" or "ms@^2.1.0" as keys, by the package name they end in.
  const resolutions = new Map<string, string>()
  for (const [k, v] of Object.entries((parseManifest(options.rootPackageJson) ?? pkg).resolutions ?? {})) {
    const m = /((?:@[^/@]+\/)?[^/@]+)(?:@[^/]*)?$/.exec(k)
    if (m !== null && typeof v === 'string') resolutions.set(m[1] as string, v.replace(/^npm:/, ''))
  }
  const find = (name: string, range: string): Entry | undefined => {
    const r = range.replace(/^npm:/, '')
    const direct = lock.get(`${name}@${r}`) ?? (r.startsWith('workspace:') ? localByName.get(name) : undefined)
    if (direct !== undefined) return direct
    const res = resolutions.get(name)
    const viaResolution = res === undefined ? undefined : lock.get(`${name}@${res}`)
    if (viaResolution !== undefined) return viaResolution
    // One version of the package in the lockfile: that one (a resolution the patterns above do not cover).
    const only = byName.get(name)
    return only !== undefined && only.size === 1 ? [...only][0] : undefined
  }
  const seen = new Map<string, { name: string, version: string }>()
  const visited = new Set<Entry>()
  const stack: Array<[string, string, boolean]> = manifestDeps(pkg)
  while (stack.length > 0) {
    const [name, range, optional] = stack.pop() as [string, string, boolean]
    if (typeof range !== 'string') continue
    const entry = find(name, range)
    if (entry === undefined) { if (!optional) unresolved?.push(`${name}@${range}`); continue }
    if (visited.has(entry)) continue
    visited.add(entry)
    if (!entry.local) {
      seen.set(`${entry.name}@${entry.version}`, { name: entry.name, version: entry.version })
      stack.push(...entry.deps)
      continue
    }
    // A workspace package: its package.json's production dependencies, if known.
    if (entry.path !== null && options.workspaces !== undefined) {
      if (!options.workspaces.has(entry.path)) { options.needWorkspaces?.push(entry.path); continue }
      const m = parseManifest(options.workspaces.get(entry.path))
      if (m !== null) { stack.push(...manifestDeps(m)); continue }
    }
    stack.push(...entry.deps)
  }
  return [...seen.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1))
}
