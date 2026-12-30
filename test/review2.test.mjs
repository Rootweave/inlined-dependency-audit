import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { auditNodeModules, lockedPaths, toCycloneDX } from '../dist/index.js'

const tree = (files) => {
  const root = mkdtempSync(join(tmpdir(), 'ida-'))
  for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), t) }
  return root
}

test('lockedPaths keeps workspace keys apart from root keys', () => {
  const m = lockedPaths('package-lock.json', JSON.stringify({ packages: { 'node_modules/debug': { version: '2.6.8' }, 'packages/x/node_modules/debug': { version: '4.3.4' } } }))
  assert.equal(m.get('node_modules/debug'), '2.6.8')
  assert.equal(m.get('packages/x/node_modules/debug'), '4.3.4')
})

test('a copy whose path exists at the root and in the workspace with different versions keeps both as candidates', async () => {
  const root = tree({ 'node_modules/h/package.json': JSON.stringify({ name: 'h', version: '1.0.0' }), 'node_modules/h/d.js': '// node_modules/debug/src/index.js\nmodule.exports = 1\n' })
  const SHA = 'e'.repeat(40)
  const files = {
    'https://registry.npmjs.org/h/1.0.0': JSON.stringify({ gitHead: SHA, repository: { url: 'github:o/h', directory: 'packages/x' } }),
    [`https://raw.githubusercontent.com/o/h/${SHA}/package-lock.json`]: JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/debug': { version: '2.6.8' }, 'packages/x/node_modules/debug': { version: '4.3.4' }, 'node_modules/y/node_modules/debug': { version: '3.0.0' } } })
  }
  const fetch = async (url, init) => url.endsWith('querybatch')
    ? { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map(() => ({})) }) }
    : (url in files ? { status: 200, text: async () => files[url] } : { status: 404, text: async () => '' })
  const r = await auditNodeModules(root, { fetch })
  const d = r.packages[0].inlined.find((i) => i.name === 'debug')
  assert.deepEqual([d.version, d.candidates], [null, ['2.6.8', '4.3.4']])
})

test('CycloneDX: two copies of one version get distinct refs', () => {
  const inl = [{ name: 'debug', version: '4.3.4', evidence: [] }, { name: 'debug', version: '4.3.4', evidence: [], copy: 'node_modules/send/' }]
  const bom = toCycloneDX({ packages: [{ name: 'h', version: '1.0.0', path: '/p', inlined: inl, declared: [], jsBytes: 1 }], findings: [], versionUnknown: [], notes: [], warnings: [], incomplete: false }, '0', { name: 'app' })
  const refs = bom.components[0].components.map((c) => c['bom-ref'])
  assert.equal(new Set(refs).size, 2)
})
