import { test } from 'node:test'
import assert from 'node:assert/strict'
import { purl, toCycloneDX } from '../dist/index.js'

test('purl', () => {
  assert.equal(purl('@scope/name', '1.0.0'), 'pkg:npm/%40scope/name@1.0.0')
  assert.equal(purl('ws', null), 'pkg:npm/ws')
  assert.equal(purl('x', '1.0.0+build.1'), 'pkg:npm/x@1.0.0%2Bbuild.1')
})

test('toCycloneDX: nested inlined components with evidence, candidates without a version, unique refs, vulnerabilities', () => {
  const inl = [
    { name: 'undici', version: '6.21.0', evidence: [{ kind: 'versioned-path', file: 'dist/a.js' }] },
    { name: 'semver', version: null, candidates: ['6.3.1', '7.6.0'], evidence: [{ kind: 'bundler-comment', file: 'dist/a.js' }, { kind: 'upstream-lockfile', file: 'o/r@abc:pnpm-lock.yaml' }] }
  ]
  const result = {
    packages: [
      { name: 'host', version: '1.0.0', path: '/p/a', inlined: inl, declared: [], jsBytes: 1 },
      { name: 'host', version: '1.0.0', path: '/p/b', inlined: [], declared: [], jsBytes: 1 }
    ],
    findings: [
      { package: 'host', version: '1.0.0', path: '/p/a', inlined: 'undici', inlinedVersion: '6.21.0', advisories: ['GHSA-a'], evidence: [] },
      { package: 'host', version: '1.0.0', path: '/p/a', inlined: 'semver', inlinedVersion: '6.3.1', candidates: ['6.3.1', '7.6.0'], advisories: ['GHSA-b'], evidence: [] }
    ],
    versionUnknown: [], notes: [], warnings: [], incomplete: false
  }
  const bom = toCycloneDX(result, '0.0.0', { name: 'app' })
  assert.equal(bom.specVersion, '1.6')
  const refs = bom.components.map((c) => c['bom-ref'])
  assert.equal(new Set(refs).size, 2)
  const [u, s] = bom.components[0].components
  assert.equal(u.purl, 'pkg:npm/undici@6.21.0')
  assert.equal(u.evidence.identity[0].confidence, 1)
  assert.equal(s.version, undefined)
  assert.equal(s.purl, 'pkg:npm/semver')
  assert.deepEqual(s.properties.find((p) => p.name === 'ida:candidates').value, '6.3.1 7.6.0')
  assert.deepEqual(bom.vulnerabilities.map((v) => [v.id, v.affects.map((a) => a.ref)]), [
    ['GHSA-a', ['pkg:npm/host@1.0.0#inlined:pkg:npm/undici@6.21.0']],
    ['GHSA-b', ['pkg:npm/host@1.0.0#inlined:pkg:npm/semver']]
  ])
})
