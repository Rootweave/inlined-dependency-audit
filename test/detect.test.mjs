import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { auditNodeModules, detectInlined, packageOfPath, scanNodeModules } from '../dist/index.js'

const names = (list) => list.map((i) => `${i.name}@${i.version ?? '?'}:${[...new Set(i.evidence.map((e) => e.kind))].join('+')}`)

test('packageOfPath: plain, scoped, nested, pnpm (with peer suffixes), Yarn cache', () => {
  assert.deepEqual(packageOfPath('node_modules/ws/lib/websocket.js'), { name: 'ws', version: null, file: 'lib/websocket.js', copy: '' })
  assert.deepEqual(packageOfPath('../../node_modules/a/node_modules/@scope/b/index.js'), { name: '@scope/b', version: null, file: 'index.js', copy: 'node_modules/a/' })
  assert.deepEqual(packageOfPath('node_modules/.pnpm/undici@6.21.0/node_modules/undici/lib/core/errors.js'), { name: 'undici', version: '6.21.0', file: 'lib/core/errors.js', copy: '' })
  assert.deepEqual(packageOfPath('node_modules/.pnpm/@babel+core@7.24.0_supports-color@9.0.0/node_modules/@babel/core/lib/index.js'), { name: '@babel/core', version: '7.24.0', file: 'lib/index.js', copy: '' })
  assert.deepEqual(packageOfPath('node_modules/.pnpm/react-dom@18.3.1(react@18.3.1)/node_modules/react-dom/index.js'), { name: 'react-dom', version: '18.3.1', file: 'index.js', copy: '' })
  assert.deepEqual(packageOfPath('.yarn/cache/@scope-name-npm-1.2.3-0123abcdef-99.zip/node_modules/@scope/name/index.js'), { name: '@scope/name', version: '1.2.3', file: 'index.js', copy: '' })
  assert.equal(packageOfPath('src/index.js'), null)
  assert.equal(packageOfPath('node_modules/.bin/x'), null)
  // A pnpm directory of another package does not give its version to this one.
  assert.deepEqual(packageOfPath('node_modules/.pnpm/a@1.0.0/node_modules/b/index.js'), { name: 'b', version: null, file: 'index.js', copy: 'node_modules/.pnpm/a@1.0.0/' })
})

test('detectInlined: bundler comments, versioned paths, sourcemaps, banners, vendored manifests; declared and self skipped', () => {
  const manifest = { name: 'host', version: '1.0.0', dependencies: { declared: '^1' } }
  const map = JSON.stringify({ version: 3, sources: ['../node_modules/.pnpm/semver@7.5.0/node_modules/semver/index.js', '../src/a.ts'] })
  const files = new Map([
    ['dist/index.js', [
      '// node_modules/ws/lib/websocket.js',
      'var x = 1;',
      '// ../../node_modules/.pnpm/undici@6.21.0/node_modules/undici/index.js',
      '// node_modules/declared/index.js',
      '// node_modules/host/index.js',
      '/*! jQuery v3.7.1 | (c) OpenJS Foundation */',
      '/*! host v1.0.0 */',
      '/***/ "./node_modules/lodash/lodash.js":'
    ].join('\n')],
    ['dist/index.js.map', map],
    ['dist/inline.js', `var y;\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(JSON.stringify({ sources: ['webpack://x/./node_modules/qs/lib/parse.js'] })).toString('base64')}`],
    ['dist/compiled/picomatch/package.json', JSON.stringify({ name: 'picomatch', version: '2.3.1' })],
    ['dist/esm/package.json', JSON.stringify({ type: 'module' })],
    ['README.md', '// node_modules/not-js/index.js']
  ])
  assert.deepEqual(names(detectInlined(manifest, files)), [
    'jquery@3.7.1:license-banner', 'lodash@?:bundler-comment', 'picomatch@2.3.1:vendored-package-json', 'qs@?:sourcemap',
    'semver@7.5.0:sourcemap', 'undici@6.21.0:versioned-path', 'ws@?:bundler-comment'
  ])
})

test('detectInlined: the version of a banner and a comment of the same copy merge; other copies stay apart', () => {
  const files = new Map([['a.js', '/*! jquery v3.7.1 */\n// node_modules/jquery/dist/jquery.js\nvar x\n// node_modules/.pnpm/ws@8.0.0/node_modules/ws/lib/x.js\n// node_modules/.pnpm/send@0.17.1/node_modules/ws/index.js\n']])
  assert.deepEqual(names(detectInlined({ name: 'h' }, files)), ['jquery@3.7.1:license-banner+bundler-comment', 'ws@?:bundler-comment', 'ws@8.0.0:versioned-path'])
})

test('detectInlined: Rolldown regions, React banners, own-version banners, Yarn cache checksums', () => {
  const files = new Map([
    ['a.js', '//#region ../../node_modules/react-dom/cjs/react-dom.production.js\nvar a = 1;\n//#endregion\n/** @license React v16.13.1\n * react-is.production.min.js\n */\n/*! Engine.IO v6.6.9 */\n/*! URI.js v4.4.1 */'],
    ['b.js.map', JSON.stringify({ sources: ['../.yarn/cache/lodash-npm-4.17.21-6382451519-eb835a2e51.zip/node_modules/lodash/lodash.js'] })]
  ])
  const found = detectInlined({ name: 'engine.io-client', version: '6.6.9' }, files)
  assert.deepEqual(names(found), ['lodash@4.17.21:sourcemap', 'react-dom@?:bundler-comment', 'react-is@16.13.1:license-banner', 'uri-js@4.4.1:license-banner'])
  const rd = found.find((i) => i.name === 'react-dom')
  assert.equal(files.get('a.js').slice(rd.modules[0].start, rd.modules[0].end), 'var a = 1;\n')
})

test('detectInlined: long lines and hostile repetition stay fast', () => {
  const t0 = Date.now()
  const files = new Map([['a.js', './node_modules/a'.repeat(40000) + '\n// ' + 'a/'.repeat(40000) + '\n@license' + ' '.repeat(40000) + 'x\n' + ('./node_modules/x/y.js ').repeat(200)]])
  detectInlined({ name: 'h' }, files)
  assert.ok(Date.now() - t0 < 2000, `${Date.now() - t0} ms`)
})

const tree = (files) => {
  const root = mkdtempSync(join(tmpdir(), 'ida-'))
  for (const [p, text] of Object.entries(files)) { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), text) }
  return root
}

test('scan: npm nested layout, scoped packages, pnpm store with symlinks, each package once, nested node_modules not read as files', () => {
  const root = tree({
    'node_modules/a/package.json': JSON.stringify({ name: 'a', version: '1.0.0' }),
    'node_modules/a/dist/x.js': '// node_modules/.pnpm/ws@8.0.0/node_modules/ws/index.js\n',
    'node_modules/a/node_modules/b/package.json': JSON.stringify({ name: 'b', version: '2.0.0' }),
    'node_modules/a/node_modules/b/x.js': '// node_modules/qs/index.js\n',
    'node_modules/@s/c/package.json': JSON.stringify({ name: '@s/c', version: '3.0.0' }),
    'node_modules/.pnpm/d@4.0.0/node_modules/d/package.json': JSON.stringify({ name: 'd', version: '4.0.0' }),
    'node_modules/.pnpm/d@4.0.0/node_modules/d/i.js': '/*! foo v1.2.3 */'
  })
  symlinkSync(join(root, 'node_modules/.pnpm/d@4.0.0/node_modules/d'), join(root, 'node_modules/d'))
  const pkgs = scanNodeModules(root)
  assert.deepEqual(pkgs.map((p) => `${p.name}@${p.version}:${names(p.inlined).join(',')}`), [
    '@s/c@3.0.0:', 'a@1.0.0:ws@8.0.0:versioned-path', 'b@2.0.0:qs@?:bundler-comment', 'd@4.0.0:foo@1.2.3:license-banner'
  ])
})

test('audit: OSV findings for versioned inlined packages; a failed OSV answer is incomplete', async () => {
  const root = tree({
    'node_modules/a/package.json': JSON.stringify({ name: 'a', version: '1.0.0' }),
    'node_modules/a/dist/x.js': '// node_modules/.pnpm/ws@8.0.0/node_modules/ws/index.js\n// node_modules/qs/index.js\n'
  })
  const ok = async (url, init) => url.endsWith('querybatch') ? ({ status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.package.name === 'ws' ? { vulns: [{ id: 'GHSA-x' }] } : {})) }) }) : { status: 404, text: async () => '' }
  const r = await auditNodeModules(root, { fetch: ok })
  assert.equal(r.incomplete, false)
  assert.deepEqual(r.findings.map((f) => `${f.package}>${f.inlined}@${f.inlinedVersion}:${f.advisories}`), ['a>ws@8.0.0:GHSA-x'])
  assert.deepEqual(r.versionUnknown, [{ package: 'a', version: '1.0.0', inlined: 'qs' }])
  const short = async (url) => url.endsWith('querybatch') ? ({ status: 200, text: async () => JSON.stringify({ results: [] }) }) : { status: 404, text: async () => '' }
  assert.equal((await auditNodeModules(root, { fetch: short })).incomplete, true)
})

test('review 2: IIFE indentation; a host-version banner of another package kept; a banner in another file does not version a copy', () => {
  const files = new Map([
    ['dist/iife.js', '(() => {\n  // node_modules/foo/index.js\n  var foo = 1;\n})();\n/*! lodash v1.2.0 */'],
    ['dist/a.js', '// node_modules/bar/index.js\nvar bar\n'],
    ['dist/legacy.min.js', '/*! bar v1.0.0 */']
  ])
  const found = detectInlined({ name: 'host', version: '1.2.0' }, files)
  assert.deepEqual(found.map((i) => `${i.name}@${i.version ?? '?'}`), ['bar@?', 'bar@1.0.0', 'foo@?', 'lodash@1.2.0'])
})

test('review 2: evidence cap does not hide a reachable file; reachable test directories are searched', () => {
  const files = new Map()
  for (let k = 0; k < 25; k++) files.set(`dist/locales/l${k}.min.js`, '/*! foo v1.0.0 */')
  files.set('dist/main.js', '/*! foo v1.0.0 */')
  files.set('dist/test/index.js', '// node_modules/aria-query/index.js\nvar a\n')
  const found = detectInlined({ name: 'host' }, files, new Set(['dist/main.js', 'dist/test/index.js']))
  assert.equal(found.find((i) => i.name === 'foo').inEntryFiles, true)
  assert.ok(found.some((i) => i.name === 'aria-query'))
})

test('banners on the next line, "name - v1.2.3", moment, display names; axios user agent; versioned library files', async () => {
  const { detectInlined } = await import('../dist/index.js')
  const files = new Map([
    ['a.js', '/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */ x'],
    ['b.js', '/*! jQuery UI - v1.12.1 - 2016-09-14\n*/'],
    ['c.js', '//! moment.js\n//! version : 2.30.1\n'],
    ['d.js', '/* UAParser.js v1.0.36\n Copyright */'],
    ['e.js', '/*!\n * protobuf.js v6.11.0 (c) 2016'],
    ['f.js', '/** @license Angular v21.2.17 */'],
    ['g.js', 'b.set("User-Agent","axios/1.16.1",!1)'],
    ['vendor/jquery-3.4.0.min.js', 'x'],
    ['lib/app-1.2.3.js', 'x'],
    ['h.js', '/*! not a banner\n * some text v1.2.3 */']
  ])
  assert.deepEqual(detectInlined({ name: 'x', version: '0.0.1' }, files).map((i) => `${i.name}@${i.version}`).sort(), ['@angular/core@21.2.17', 'axios@1.16.1', 'bootstrap@3.3.7', 'jquery-ui@1.12.1', 'jquery@3.4.0', 'moment@2.30.1', 'protobufjs@6.11.0', 'ua-parser-js@1.0.36'])
})

test('banner names: display names mapped, generic words and CSS names left out', async () => {
  const { detectInlined } = await import('../dist/index.js')
  const files = new Map([['a.js', '/*!\n * core-base v9.7.1\n */ /*!\n * shared v9.7.1\n */ /*! Underscore.js 1.8.3 */ /*! Pico.css v1.5.6 */ /*!\n * accounting.js v0.4.1\n */']])
  assert.deepEqual(detectInlined({ name: 'x', version: '0' }, files).map((i) => `${i.name}@${i.version}`).sort(), ['@intlify/core-base@9.7.1', 'accounting@0.4.1', 'underscore@1.8.3'])
})

test('next-line banners: capitalized names only when known (GSAP plugins are not npm "observer"); more display names and file forms', async () => {
  const { detectInlined } = await import('../dist/index.js')
  const files = new Map([
    ['g.js', '/*!\n * Observer 3.14.2\n * https://gsap.com */ /*!\n * Draggable 3.14.2 */'],
    ['c.js', '/*!\n * clipboard.js v2.0.8\n */'], ['h.js', '/*! Hammer.JS - v2.0.7 - 2016-04-22 */'], ['a.js', '/**\n * @license AngularJS v1.8.2 */'],
    ['t.js', '//! moment-timezone.js\n//! version : 0.5.34\n'], ['j.js', '/*!\n * jQuery JavaScript Library v3.4.1\n */'], ['d.js', '/*!\n  * devtools-if v9.2.2 */'],
    ['handlebars.runtime-v4.0.11.js', 'x'], ['bootstrap.bundle-4.3.1.min.js', 'x']
  ])
  assert.deepEqual(detectInlined({ name: 'x', version: '0' }, files).map((i) => `${i.name}@${i.version}`).sort(), ['@intlify/devtools-if@9.2.2', 'angular@1.8.2', 'bootstrap@4.3.1', 'clipboard@2.0.8', 'hammerjs@2.0.7', 'handlebars@4.0.11', 'jquery@3.4.1', 'moment-timezone@0.5.34'])
})
