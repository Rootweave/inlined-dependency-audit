import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { auditNodeModules, detectInlined, packageOfPath, scanNodeModules } from '../dist/index.js'

const names = (list) => list.map((i) => `${i.name}@${i.version ?? '?'}:${[...new Set(i.evidence.map((e) => e.kind))].join('+')}`)

test('packageOfPath: plain, scoped, nested, pnpm (with peer suffixes), Yarn cache', () => {
  assert.deepEqual(packageOfPath('node_modules/ws/lib/websocket.js'), { name: 'ws', version: null, file: 'lib/websocket.js' })
  assert.deepEqual(packageOfPath('../../node_modules/a/node_modules/@scope/b/index.js'), { name: '@scope/b', version: null, file: 'index.js' })
  assert.deepEqual(packageOfPath('node_modules/.pnpm/undici@6.21.0/node_modules/undici/lib/core/errors.js'), { name: 'undici', version: '6.21.0', file: 'lib/core/errors.js' })
  assert.deepEqual(packageOfPath('node_modules/.pnpm/@babel+core@7.24.0_supports-color@9.0.0/node_modules/@babel/core/lib/index.js'), { name: '@babel/core', version: '7.24.0', file: 'lib/index.js' })
  assert.deepEqual(packageOfPath('node_modules/.pnpm/react-dom@18.3.1(react@18.3.1)/node_modules/react-dom/index.js'), { name: 'react-dom', version: '18.3.1', file: 'index.js' })
  assert.deepEqual(packageOfPath('.yarn/cache/@scope-name-npm-1.2.3-0123abcd.zip/node_modules/@scope/name/index.js'), { name: '@scope/name', version: '1.2.3', file: 'index.js' })
  assert.equal(packageOfPath('src/index.js'), null)
  assert.equal(packageOfPath('node_modules/.bin/x'), null)
  // A pnpm directory of another package does not give its version to this one.
  assert.deepEqual(packageOfPath('node_modules/.pnpm/a@1.0.0/node_modules/b/index.js'), { name: 'b', version: null, file: 'index.js' })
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

test('detectInlined: an unversioned mention merges into the versioned one', () => {
  const files = new Map([['a.js', '// node_modules/ws/index.js\n// node_modules/.pnpm/ws@8.0.0/node_modules/ws/lib/x.js\n']])
  assert.deepEqual(names(detectInlined({ name: 'h' }, files)), ['ws@8.0.0:versioned-path+bundler-comment'])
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
  const ok = async (url, init) => ({ status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.package.name === 'ws' ? { vulns: [{ id: 'GHSA-x' }] } : {})) }) })
  const r = await auditNodeModules(root, { fetch: ok })
  assert.equal(r.incomplete, false)
  assert.deepEqual(r.findings.map((f) => `${f.package}>${f.inlined}@${f.inlinedVersion}:${f.advisories}`), ['a>ws@8.0.0:GHSA-x'])
  assert.deepEqual(r.versionUnknown, [{ package: 'a', version: '1.0.0', inlined: 'qs' }])
  const short = async () => ({ status: 200, text: async () => JSON.stringify({ results: [] }) })
  assert.equal((await auditNodeModules(root, { fetch: short })).incomplete, true)
})
