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
export type EvidenceKind = 'bundler-comment' | 'sourcemap' | 'versioned-path' | 'license-banner' | 'version-string' | 'vendored-package-json' | 'upstream-lockfile' | 'module-comparison' | 'fingerprint'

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
   * the package, and the module's code as character offsets in the bundle file (up to the next comment). At most 8
   * per bundle file, 64 in all.
   */
  modules?: Array<{ file: string, path: string, start: number, end: number }>
  /** How `version` was chosen among `candidates`, if it was (see versions.ts). */
  versionBy?: string
  /**
   * False if every file that shows the package (the .js file of a .map) is a standalone build (.min.js, UMD, IIFE)
   * that the package's entry points do not load (reach.ts): shipped, but maybe unused. Set by the scan.
   */
  inEntryFiles?: boolean
  /**
   * For a package named without a version: where its copy sits in the bundler's input (the node_modules path before
   * it, e.g. "node_modules/send/node_modules/"), so that two copies of one package are told apart.
   */
  copy?: string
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
export const isName = (s: string): boolean => s.length <= 214 && new RegExp(`^${NAME}$`).test(s)
export const isVersion = (s: string): boolean => s.length <= 256 && new RegExp(`^${VERSION}$`).test(s)

/**
 * The package (and version, if the path carries one) that a path inside node_modules belongs to: the last
 * node_modules segment wins (nested installs), with the version from a pnpm (.pnpm/<name>@<version>) or Yarn
 * (.yarn/cache/<name>-npm-<version>-<checksum>-<hash>.zip) directory before it. `file` is the path inside the
 * package, `copy` the node_modules path before it (from the first "node_modules/" on). Null if not in node_modules.
 */
export function packageOfPath (path: string): { name: string, version: string | null, file: string, copy: string } | null {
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
  const firstNm = p.indexOf('node_modules/')
  const copy = firstNm < i ? p.slice(firstNm, i) : ''
  let version: string | null = null
  // pnpm: .pnpm/@scope+name@1.2.3_peer@4.5.6/node_modules/@scope/name/ (also "(peer@4.5.6)" suffixes).
  const pnpm = new RegExp(String.raw`\.pnpm/([^/]+?)@(${VERSION})(?:[_(][^/]*)?/$`).exec(before)
  if (pnpm !== null && (pnpm[1] as string).replace('+', '/') === name) version = pnpm[2] as string
  // Bun's isolated store: .bun/<name>@<version>/node_modules/<name>/ (scopes as with pnpm).
  const bun = new RegExp(String.raw`\.bun/([^/]+?)@(${VERSION})/$`).exec(before)
  if (bun !== null && (bun[1] as string).replace('+', '/') === name) version = bun[2] as string
  // Yarn Berry cache: .yarn/cache/@scope-name-npm-1.2.3-<10 hex checksum>-<hash>.zip/node_modules/@scope/name/ (the
  // version's pre-release part is taken lazily, so that the checksum is not read as one).
  const yarn = /\.yarn\/(?:berry\/)?cache\/([^/]+)-npm-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+?)??)-[0-9a-f]{10}(?:-[0-9a-f]+)?\.zip\/$/.exec(before)
  if (yarn !== null && (yarn[1] as string) === name.replace('/', '-') && isVersion(yarn[2] as string)) version = yarn[2] as string
  return { name, version, file, copy: version === null ? copy : '' }
}

/** Sourcemap `sources` (and the files named in an inline data: URL map) of a JavaScript or .map file. */
function sourcemapSources (file: string, text: string): string[] {
  const parse = (json: string): string[] => {
    try {
      const m = JSON.parse(json) as { sources?: unknown, sourceRoot?: unknown, sections?: unknown }
      const root = typeof m.sourceRoot === 'string' ? m.sourceRoot : ''
      const own = Array.isArray(m.sources) ? m.sources.filter((s): s is string => typeof s === 'string').slice(0, 100000).map((s) => root + s) : []
      // Index maps: { sections: [{ map: {...} }] }.
      const nested = Array.isArray(m.sections) ? m.sections.slice(0, 1000).flatMap((s: { map?: unknown }) => (s?.map !== undefined ? parse(JSON.stringify(s.map)) : [])) : []
      return [...own, ...nested]
    } catch { return [] }
  }
  if (file.endsWith('.map')) return parse(text)
  const tail = text.slice(-8 * 1024 * 1024)
  const at = tail.lastIndexOf('sourceMappingURL=data:application/json')
  if (at < 0) return []
  const inline = /^sourceMappingURL=data:application\/json(?:;charset=[\w-]+)?;base64,([A-Za-z0-9+/=]+)\s*$/.exec(tail.slice(at))
  return inline === null ? [] : parse(Buffer.from(inline[1] as string, 'base64').toString('utf8'))
}

// Display names in license banners -> npm names.
const DISPLAY_NAMES: Record<string, string> = { 'uri.js': 'uri-js', 'vue.js': 'vue', 'vue': 'vue', 'engine.io': 'engine.io-client', 'socket.io': 'socket.io-client', 'moment.js': 'moment', 'chart.js': 'chart.js', 'three.js': 'three', 'video.js': 'video.js', 'highlight.js': 'highlight.js', 'uaparser.js': 'ua-parser-js', 'protobuf.js': 'protobufjs', 'angular': '@angular/core', 'jquery ui': 'jquery-ui', 'underscore.js': 'underscore', 'accounting.js': 'accounting', 'core-base': '@intlify/core-base', 'message-compiler': '@intlify/message-compiler', 'devtools-if': '@intlify/devtools-if', 'vue-devtools': '@intlify/vue-devtools', 'clipboard.js': 'clipboard', 'glide.js': '@glidejs/glide', 'hammer.js': 'hammerjs', 'angularjs': 'angular', 'jquery javascript library': 'jquery', 'moment-timezone.js': 'moment-timezone', 'bootstrap': 'bootstrap', 'jszip': 'jszip' }
// Banner names too generic to be a package's (vue-i18n's "shared" is @intlify/shared, not the npm package "shared").
const GENERIC_BANNER_NAMES = new Set(['shared', 'core', 'utils', 'util', 'common', 'index', 'main', 'app', 'lib', 'runtime', 'build', 'bundle', 'vendor', 'polyfill', 'polyfills', 'copyright', 'license', 'version'])

// Tests, fixtures and the like anywhere; documentation, website, demos and stories only at the package root
// (dist/doc/ can be runtime code: yaml@2).
const SKIP_DIRS = /(^|\/)(?:test|tests|__tests__|__mocks__|fixtures?|__fixtures__|examples?|templates?|benchmarks?)\/|^(?:docs|website|demos?|stories)\//

// Lines longer than this are not searched for comments and module ids (bundlers write those on short lines; a
// minified line of megabytes would only cost time).
const MAX_LINE = 4096

/** The inlined packages in a package's files (path relative to the package root -> text). */
export function detectInlined (manifest: PackageManifest, files: Map<string, string>, reachable?: Set<string>): InlinedPackage[] {
  const self = typeof manifest.name === 'string' ? manifest.name : ''
  const selfVersion = typeof manifest.version === 'string' ? manifest.version : ''
  const declared = new Set<string>()
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies'] as const) {
    const deps = manifest[field]
    if (typeof deps === 'object' && deps !== null) for (const n of Object.keys(deps)) declared.add(n)
  }
  const found = new Map<string, InlinedPackage>()
  // For versioned entries: the copies (node_modules paths) seen with a version, to merge unversioned mentions of the
  // same copy into them.
  const copiesOf = new Map<InlinedPackage, Set<string>>()
  // Every file that shows each entry (uncapped, unlike `evidence`), for the reachability rule and merging.
  const filesOf = new Map<InlinedPackage, Set<string>>()
  // Versioned entries from banners and vendored manifests: the files they are in (merged only with copies named in
  // the same file).
  const fileVersioned = new Map<InlinedPackage, Set<string>>()
  const add = (name: string, version: string | null, kind: EvidenceKind, file: string, copy = '', rawCopy: string | null = null): InlinedPackage | null => {
    if (name === self || declared.has(name) || !isName(name)) return null
    const key = version !== null ? `${name}@${version}` : `${name}#${copy}`
    let entry = found.get(key)
    if (entry === undefined) { entry = { name, version, evidence: [], ...(version === null && copy !== '' ? { copy } : {}) }; found.set(key, entry) }
    if (version !== null && rawCopy !== null) { const set = copiesOf.get(entry) ?? new Set<string>(); set.add(rawCopy); copiesOf.set(entry, set) }
    if (version !== null && rawCopy === null) { const set = fileVersioned.get(entry) ?? new Set<string>(); set.add(file); fileVersioned.set(entry, set) }
    { const set = filesOf.get(entry) ?? new Set<string>(); set.add(file.replace(/\.map$/, '')); filesOf.set(entry, set) }
    if (!entry.evidence.some((e) => e.kind === kind && e.file === file) && entry.evidence.length < 20) entry.evidence.push({ kind, file })
    return entry
  }
  const addPath = (path: string, kind: EvidenceKind, file: string): { entry: InlinedPackage | null, pkg: ReturnType<typeof packageOfPath> } => {
    const pkg = packageOfPath(path)
    if (pkg === null) return { entry: null, pkg }
    // The copy as the path names it, also for versioned paths (for merging).
    const p = path.replace(/\\/g, '/')
    // From the first node_modules (or Yarn's .yarn/ cache) to the package: the copy, with its store directory.
    const from = [p.indexOf('node_modules/'), p.indexOf('.yarn/')].filter((x) => x >= 0)
    const rawCopy = p.slice(Math.min(...from, p.lastIndexOf('node_modules/')), p.lastIndexOf('node_modules/'))
    const k: EvidenceKind = pkg.version !== null && kind !== 'sourcemap' ? 'versioned-path' : kind
    return { entry: add(pkg.name, pkg.version, k, file, pkg.copy, rawCopy), pkg }
  }
  for (const [file, text] of files) {
    // Tests, fixtures, examples and templates are not what the package runs (and name made-up packages).
    if (SKIP_DIRS.test(file) && reachable?.has(file.replace(/\.map$/, '')) !== true) continue
    // A front-end library file named with its version (vendor/jquery-3.4.0.min.js), for a few well-known libraries.
    const named = /(?:^|\/)(jquery|jquery-ui|bootstrap|moment|lodash|underscore|angular|vue|d3|dompurify|handlebars|knockout|backbone)(?:\.(?:runtime|bundle|slim))?[-.]v?(\d+\.\d+\.\d+)(?:\.(?:slim|bundle|runtime))?(?:\.min)?\.js$/i.exec(file)
    if (named !== null) add((named[1] as string).toLowerCase(), named[2] as string, 'versioned-path', file)
    if (/(^|\/)package\.json$/.test(file) && file !== 'package.json') {
      // A vendored copy keeps its manifest (Next.js: dist/compiled/<pkg>/package.json).
      try {
        const m = JSON.parse(text) as { name?: unknown, version?: unknown, private?: unknown }
        // Not the package's own sub-manifests: private ones (internal plugins) and directory stubs ("bin", "dist").
        if (typeof m === 'object' && m !== null && typeof m.name === 'string' && typeof m.version === 'string' && isVersion(m.version) && m.private !== true && !/^(?:bin|dist|lib|src|esm|cjs|es|build|types|module|node|browser)$/.test(m.name)) add(m.name, m.version, 'vendored-package-json', file)
      } catch {}
      continue
    }
    if (!/\.(c|m)?js(\.map)?$/.test(file)) continue
    for (const src of sourcemapSources(file, text)) addPath(src, 'sourcemap', file)
    if (file.endsWith('.map')) continue
    // Line by line: esbuild/Bun "// <path>" and Rolldown "//#region <path>" comments (module boundaries; "//#endregion"
    // ends one), and webpack module ids "./node_modules/x/lib/index.js".
    let offset = 0
    let open: { entry: InlinedPackage, path: string, start: number } | null = null
    const close = (end: number): void => {
      // At most 8 modules per bundle file and 64 in all (enough to compare, per file, with each candidate version).
      const mods = open !== null ? (open.entry.modules ??= []) : []
      if (open !== null && end > open.start && mods.length < 64 && mods.filter((m) => m.file === file).length < 8) mods.push({ file, path: open.path, start: open.start, end: Math.min(end, open.start + 256 * 1024) })
      open = null
    }
    for (const line of text.split('\n')) {
      const lineStart = offset
      offset += line.length + 1
      if (line.length > MAX_LINE) continue
      // esbuild's IIFE output indents its comments.
      const l = line.replace(/\r$/, '').trimStart()
      if (!l.startsWith('//') && !l.includes('./node_modules/')) continue
      if (l === '//#endregion') { close(lineStart); continue }
      const c = /^\/\/(?: |#region )(\S{1,2048})$/.exec(l)
      if (c !== null) {
        const path = c[1] as string
        // Any module path ends the previous module (also the bundling package's own modules).
        if (!/node_modules\/|\.(?:c|m)?[jt]sx?$/.test(path)) continue
        close(lineStart)
        const { entry, pkg } = addPath(path, 'bundler-comment', file)
        if (entry !== null && pkg !== null) open = { entry, path: pkg.file, start: offset }
        continue
      }
      for (const m of l.matchAll(/(?:^|[\s"'!*])\.\/([\w.@+/-]{0,512}?node_modules\/[^\s"'*]{1,512}?\.(?:c|m)?js)(?=[\s"'*]|$)/g)) addPath(m[1] as string, 'bundler-comment', file)
    }
    close(text.length)
    // License banners kept by bundlers: "/*! name v1.2.3" or "@license name v1.2.3". React's name its package on the
    // next line ("@license React v16.13.1 * react-is.production.min.js"); display names map to npm names; a banner
    // with the package's own version is the package itself under a display name.
    // Also: the name on the banner's next line ("/*!\n * Bootstrap v3.3.7"), "name - v1.2.3" (jQuery UI), and moment's
    // "//! moment.js\n//! version : 2.30.1".
    const banners = [
      ...text.matchAll(new RegExp(String.raw`(?:\/\*!|@license)([\s*]{0,20})([A-Za-z0-9@][\w.@/-]{0,80}?|jQuery UI|jQuery JavaScript Library)[ \t]{1,5}(?:-[ \t]{1,3})?v?(${VERSION})\b`, 'g')),
      ...[...text.matchAll(new RegExp(String.raw`\/\/! ()(moment(?:-timezone)?\.js)[ \t]*\r?\n\/\/! version : (${VERSION})\b`, 'g'))]
    ]
    // Library-specific version strings: axios's user agent ("axios/1.16.1"); a plain "/*" banner of a known display
    // name ("/* UAParser.js v1.0.36").
    for (const m of text.matchAll(new RegExp(String.raw`["'\[]axios\/(${VERSION})["'\]]`, 'gi'))) add('axios', m[1] as string, 'version-string', file)
    for (const m of text.matchAll(new RegExp(String.raw`\/\*[ \t]{0,3}(UAParser\.js|protobuf\.js|moment\.js)[ \t]{1,5}v?(${VERSION})\b`, 'g'))) add(DISPLAY_NAMES[(m[1] as string).toLowerCase()] as string, m[2] as string, 'version-string', file)
    for (const banner of banners) {
      // A name from the line after "/*!" counts only if it is already an npm-style (lowercase) name or a known display
      // name: GSAP's plugin banners ("/*!\n * Observer 3.14.2") are not the npm packages observer or draggable.
      const raw = banner[2] as string
      if ((banner[1] ?? '').includes('\n') && raw !== raw.toLowerCase() && DISPLAY_NAMES[raw.toLowerCase()] === undefined) continue
      const version = banner[3] as string
      let name = raw.toLowerCase()
      const end = (banner.index ?? 0) + banner[0].length
      const nextLine = /^[^\n]{0,200}\n[ \t]*\*[ \t]*((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*?)\.(?:production|development|profiling)\b/.exec(text.slice(end, end + 400))
      if (nextLine !== null) name = nextLine[1] as string
      name = DISPLAY_NAMES[name] ?? name
      // The package itself under a display name (its own version, and a name that is part of its own).
      if (version === selfVersion && self !== '' && (name === self || self.includes(name) || name.includes(self))) continue
      if (isName(name) && !GENERIC_BANNER_NAMES.has(name) && !name.endsWith('.css')) add(name, version, 'license-banner', file)
    }
  }
  // A copy named without a version that is also named with one: the same node_modules path, or (banners, vendored
  // manifests) the same file and only one such version of it there.
  for (const [key, entry] of found) {
    if (entry.version !== null) continue
    const mine = filesOf.get(entry) ?? new Set<string>()
    const byPath = [...found.values()].filter((e) => e.name === entry.name && e.version !== null && (copiesOf.get(e)?.has(entry.copy ?? '') ?? false))
    const byFile = (entry.copy ?? '') === '' ? [...found.values()].filter((e) => e.name === entry.name && e.version !== null && [...(fileVersioned.get(e) ?? [])].some((f) => mine.has(f))) : []
    const target = byPath.length === 1 ? byPath[0] : byPath.length === 0 && byFile.length === 1 ? byFile[0] : undefined
    if (target === undefined) continue
    for (const ev of entry.evidence) if (!target.evidence.some((x) => x.kind === ev.kind && x.file === ev.file) && target.evidence.length < 20) target.evidence.push(ev)
    for (const m of entry.modules ?? []) if ((target.modules ??= []).length < 64) target.modules.push(m)
    const tf = filesOf.get(target) ?? new Set<string>()
    for (const f of mine) tf.add(f)
    filesOf.set(target, tf)
    found.delete(key)
  }
  // Shipped but maybe unused: every file showing the package is a standalone build (.min.js, UMD, IIFE, .global.js)
  // that the entry points do not reach (frameworks load chunks by computed paths, which reach.ts does not follow).
  if (reachable !== undefined) {
    const standalone = (f: string): boolean => /\.min\.(?:c|m)?js$|(?:^|[./-])umd(?:[./-]|$)|\.global\.js$|\.iife\./.test(f)
    for (const e of found.values()) {
      const shown = [...(filesOf.get(e) ?? [])]
      e.inEntryFiles = shown.length === 0 || shown.some((f) => reachable.has(f) || !files.has(f) || !standalone(f))
    }
  }
  return [...found.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : (a.version ?? '') < (b.version ?? '') ? -1 : (a.version ?? '') > (b.version ?? '') ? 1 : (a.copy ?? '') < (b.copy ?? '') ? -1 : 1))
}
