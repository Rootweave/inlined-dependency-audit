// Which npm packages a published package has inlined into its own files, from what the files say exactly:
// - bundler path comments: esbuild and Bun write "// node_modules/<pkg>/<file>" before each module of an unminified
//   bundle, webpack writes module ids such as "./node_modules/<pkg>/index.js";
// - sourcemaps (.map files and inline data: URLs): their `sources` paths;
// - package paths that carry a version: pnpm's node_modules/.pnpm/<pkg>@<version>/ and Yarn's
//   .yarn/cache/<pkg>-npm-<version>-<hash>.zip/;
// - license banners kept by bundlers ("/*! name v1.2.3", "@license name v1.2.3");
// - package.json files of vendored copies (next/dist/compiled/<pkg>/package.json).
// Packages the package declares (dependencies, optionalDependencies, peerDependencies) and the package itself are not
// reported: they are installed separately, where scanners see them.

/** How an inlined package was recognized. */
export type EvidenceKind = 'bundler-comment' | 'sourcemap' | 'versioned-path' | 'license-banner' | 'vendored-package-json' | 'upstream-lockfile' | 'module-comparison' | 'fingerprint'

export interface Evidence { kind: EvidenceKind, file: string }

export interface InlinedPackage {
  name: string
  /** null: the files name the package but not its version. */
  version: string | null
  evidence: Evidence[]
  /**
   * When the version comes from the bundling package's repository lockfile and that lockfile pins several versions
   * of the package: all of them (which one was inlined is not known). `version` is then null.
   */
  candidates?: string[]
  /**
   * Where the bundle holds the package's modules (esbuild/Bun comments): the bundle file, the module's path inside
   * the package, and the module's code as character offsets in the bundle file (up to the next comment). At most 8.
   */
  modules?: Array<{ file: string, path: string, start: number, end: number }>
  /** How `version` was chosen among `candidates`, if it was (see versions.ts). */
  versionBy?: string
}

export interface PackageManifest {
  name?: unknown
  version?: unknown
  dependencies?: unknown
  optionalDependencies?: unknown
  peerDependencies?: unknown
}

const NAME = String.raw`(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*`
const VERSION = String.raw`\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?`
const isName = (s: string): boolean => new RegExp(`^${NAME}$`).test(s) && s.length <= 214
const isVersion = (s: string): boolean => new RegExp(`^${VERSION}$`).test(s)

/**
 * The package (and version, if the path carries one) that a path inside node_modules belongs to: the last
 * node_modules segment wins (nested installs), with the version from a pnpm (.pnpm/<name>@<version>) or Yarn
 * (.yarn/cache/<name>-npm-<version>-<hash>.zip) directory before it. Null if the path is not in node_modules.
 */
export function packageOfPath (path: string): { name: string, version: string | null, file: string } | null {
  const p = path.replace(/\\/g, '/')
  const i = p.lastIndexOf('node_modules/')
  if (i < 0) return null
  const rest = p.slice(i + 'node_modules/'.length).split('/')
  const first = rest[0] ?? ''
  if (first === '' || first.startsWith('.')) return null
  const name = first.startsWith('@') ? `${first}/${rest[1] ?? ''}` : first
  if (!isName(name) || rest.length < (first.startsWith('@') ? 3 : 2)) return null
  const file = rest.slice(first.startsWith('@') ? 2 : 1).join('/')
  const before = p.slice(0, i)
  let version: string | null = null
  // pnpm: .pnpm/@scope+name@1.2.3_peer@4.5.6/node_modules/@scope/name/ (also "(peer@4.5.6)" suffixes).
  const pnpm = new RegExp(String.raw`\.pnpm/([^/]+?)@(${VERSION})(?:[_(][^/]*)?/$`).exec(before)
  if (pnpm !== null && (pnpm[1] as string).replace('+', '/') === name) version = pnpm[2] as string
  // Yarn Berry cache: .yarn/cache/@scope-name-npm-1.2.3-0123456789.zip/node_modules/@scope/name/
  const yarn = new RegExp(String.raw`\.yarn/(?:berry/)?cache/([^/]+)-npm-(${VERSION})-[0-9a-f]+(?:-[0-9a-f]+)?\.zip/$`).exec(before)
  if (yarn !== null && (yarn[1] as string) === name.replace('/', '-')) version = yarn[2] as string
  return { name, version, file }
}

/** Sourcemap `sources` (and the files named in an inline data: URL map) of a JavaScript or .map file. */
function sourcemapSources (file: string, text: string): string[] {
  const parse = (json: string): string[] => {
    try {
      const m = JSON.parse(json) as { sources?: unknown, sourceRoot?: unknown, sections?: unknown }
      const root = typeof m.sourceRoot === 'string' ? m.sourceRoot : ''
      const own = Array.isArray(m.sources) ? m.sources.filter((s): s is string => typeof s === 'string').map((s) => root + s) : []
      // Index maps: { sections: [{ map: {...} }] }.
      const nested = Array.isArray(m.sections) ? m.sections.flatMap((s: { map?: unknown }) => (s?.map !== undefined ? parse(JSON.stringify(s.map)) : [])) : []
      return [...own, ...nested]
    } catch { return [] }
  }
  if (file.endsWith('.map')) return parse(text)
  const inline = /\/\/[#@] sourceMappingURL=data:application\/json(?:;charset=[\w-]+)?;base64,([A-Za-z0-9+/=]+)\s*$/.exec(text.slice(-8 * 1024 * 1024))
  return inline === null ? [] : parse(Buffer.from(inline[1] as string, 'base64').toString('utf8'))
}

/** The inlined packages in a package's files (path relative to the package root -> text). */
export function detectInlined (manifest: PackageManifest, files: Map<string, string>): InlinedPackage[] {
  const self = typeof manifest.name === 'string' ? manifest.name : ''
  const declared = new Set<string>()
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies'] as const) {
    const deps = manifest[field]
    if (typeof deps === 'object' && deps !== null) for (const n of Object.keys(deps)) declared.add(n)
  }
  const found = new Map<string, InlinedPackage>()
  const add = (name: string, version: string | null, kind: EvidenceKind, file: string): InlinedPackage | null => {
    if (name === self || declared.has(name) || !isName(name)) return null
    const key = `${name}@${version ?? ''}`
    let entry = found.get(key)
    if (entry === undefined) { entry = { name, version, evidence: [] }; found.set(key, entry) }
    if (!entry.evidence.some((e) => e.kind === kind && e.file === file) && entry.evidence.length < 20) entry.evidence.push({ kind, file })
    return entry
  }
  for (const [file, text] of files) {
    if (/(^|\/)package\.json$/.test(file) && file !== 'package.json') {
      // A vendored copy keeps its manifest (Next.js: dist/compiled/<pkg>/package.json).
      try {
        const m = JSON.parse(text) as { name?: unknown, version?: unknown }
        if (typeof m.name === 'string' && typeof m.version === 'string' && isVersion(m.version)) add(m.name, m.version, 'vendored-package-json', file)
      } catch {}
      continue
    }
    if (!/\.(c|m)?js(\.map)?$/.test(file)) continue
    for (const src of sourcemapSources(file, text)) {
      const pkg = packageOfPath(src)
      if (pkg !== null) add(pkg.name, pkg.version, 'sourcemap', file)
    }
    if (file.endsWith('.map')) continue
    // esbuild/Bun: "// node_modules/x/index.js" on its own line (also "../../node_modules/.pnpm/.../x/...").
    const comments = [...text.matchAll(/^\/\/ ((?:\.\.\/)*(?:[\w.@+-]+\/)*(?:node_modules\/\S+|src\/\S+|\S+\.(?:c|m)?[jt]sx?))$/gm)]
    comments.forEach((m, k) => {
      const pkg = packageOfPath(m[1] as string)
      if (pkg === null) return
      const entry = add(pkg.name, pkg.version, pkg.version === null ? 'bundler-comment' : 'versioned-path', file)
      // The module's code: from the end of its comment line to the next comment (any module's, also the bundling
      // package's own), at most 256 kB.
      const start = (m.index as number) + m[0].length + 1
      const next = comments[k + 1]
      const end = Math.min(next === undefined ? text.length : next.index as number, start + 256 * 1024)
      if (entry !== null && end > start && (entry.modules ??= []).length < 8) entry.modules.push({ file, path: pkg.file, start, end })
    })
    // webpack module ids: "./node_modules/x/lib/index.js" as an object key or in a "!*** ... ***!" banner.
    for (const m of text.matchAll(/(?:^|[\s"'!*])\.\/((?:[\w.@+-]+\/)*node_modules\/[^\s"'*]+\.(?:c|m)?js)(?=[\s"'*])/gm)) {
      const pkg = packageOfPath(m[1] as string)
      if (pkg !== null) add(pkg.name, pkg.version, pkg.version === null ? 'bundler-comment' : 'versioned-path', file)
    }
    // License banners kept by bundlers: "/*! name v1.2.3" or "@license name v1.2.3" (display names: lowercased,
    // kept only if they are valid package names).
    for (const m of text.matchAll(new RegExp(String.raw`(?:\/\*!|@license)\s*\*?\s*([A-Za-z0-9@][\w.@/-]{0,80}?)\s+v?(${VERSION})\b`, 'g'))) {
      const name = (m[1] as string).toLowerCase()
      if (isName(name)) add(name, m[2] as string, 'license-banner', file)
    }
  }
  // A package named both with and without a version: the versioned entries suffice.
  for (const [key, entry] of found) {
    if (entry.version === null && [...found.values()].some((e) => e.name === entry.name && e.version !== null)) {
      for (const e of found.values()) {
        if (e.name !== entry.name || e.version === null) continue
        for (const ev of entry.evidence) if (!e.evidence.some((x) => x.kind === ev.kind && x.file === ev.file) && e.evidence.length < 20) e.evidence.push(ev)
      }
      found.delete(key)
    }
  }
  return [...found.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : (a.version ?? '') < (b.version ?? '') ? -1 : 1))
}
