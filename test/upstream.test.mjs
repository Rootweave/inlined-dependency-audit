import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { auditNodeModules, githubRepository, lockedVersions } from '../dist/index.js'

const flat = (m) => Object.fromEntries([...m].map(([k, v]) => [k, [...v].sort()]))

test('lockedVersions: npm v3 (aliases, links skipped), v1, yarn, pnpm v9/v6/v5, bun; dev packages included', () => {
  assert.deepEqual(flat(lockedVersions('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': { version: '1.0.0', dev: true }, 'node_modules/x/node_modules/a': { version: '2.0.0' }, 'node_modules/al': { name: 'lodash', version: '4.17.21' }, 'node_modules/ws-link': { link: true }, 'packages/p': { version: '0.0.1' } } }))),
    { a: ['1.0.0', '2.0.0'], lodash: ['4.17.21'] })
  assert.deepEqual(flat(lockedVersions('package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } }, f: { version: 'npm:lodash@4.17.15' } } }))),
    { a: ['1.0.0'], b: ['2.0.0'], lodash: ['4.17.15'] })
  assert.deepEqual(flat(lockedVersions('sub/yarn.lock', '__metadata:\n  version: 8\n\n"ws@npm:^8.0.0":\n  version: 8.18.0\n  resolution: "ws@npm:8.18.0"\n\n"me@workspace:.":\n  version: 0.0.0-use.local\n')), { ws: ['8.18.0'] })
  assert.deepEqual(flat(lockedVersions('pnpm-lock.yaml', "lockfileVersion: '9.0'\n\npackages:\n\n  '@s/n@1.2.3':\n    resolution: {}\n\nsnapshots:\n\n  '@s/n@1.2.3(react@18.0.0)':\n    dependencies: {}\n  ws@8.0.0: {}\n")), { '@s/n': ['1.2.3'], ws: ['8.0.0'] })
  assert.deepEqual(flat(lockedVersions('pnpm-lock.yaml', "lockfileVersion: '6.0'\n\npackages:\n\n  /ws@7.5.0:\n    dev: true\n\n  /@s/n@1.0.0(x@1.0.0):\n    dev: false\n")), { ws: ['7.5.0'], '@s/n': ['1.0.0'] })
  assert.deepEqual(flat(lockedVersions('pnpm-lock.yaml', 'lockfileVersion: 5.4\n\npackages:\n\n  /react-dom/18.0.0_react@18.0.0:\n    dev: false\n')), { 'react-dom': ['18.0.0'] })
  assert.deepEqual(flat(lockedVersions('bun.lock', '{ "lockfileVersion": 1, "packages": { "ws": ["ws@8.1.0", "", {}, "sha"], "x/ws": ["ws@7.0.0", "", {}, "sha"], "me": ["me@workspace:."], } }')), { ws: ['7.0.0', '8.1.0'] })
  assert.equal(lockedVersions('package-lock.json', 'not json'), null)
  assert.equal(lockedVersions('Cargo.lock', ''), null)
})

test('githubRepository', () => {
  assert.equal(githubRepository({ type: 'git', url: 'git+https://github.com/vitejs/vite.git', directory: 'packages/vite' }), 'vitejs/vite')
  assert.equal(githubRepository('github:prettier/prettier'), 'prettier/prettier')
  assert.equal(githubRepository('prettier/prettier'), 'prettier/prettier')
  assert.equal(githubRepository('https://github.com/o/r/tree/main/x'), 'o/r')
  assert.equal(githubRepository('https://gitlab.com/o/r'), null)
  assert.equal(githubRepository(undefined), null)
})

test('audit: versions from the upstream lockfile at gitHead (single -> version, several -> candidates)', async () => {
  const root = mkdtempSync(join(tmpdir(), 'ida-'))
  const put = (p, t) => { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), t) }
  put('node_modules/host/package.json', JSON.stringify({ name: 'host', version: '2.0.0' }))
  put('node_modules/host/dist/x.js', '// node_modules/ws/index.js\n// node_modules/semver/index.js\n// node_modules/absent/index.js\n')
  const SHA = 'a'.repeat(40)
  const files = {
    'https://registry.npmjs.org/host/2.0.0': JSON.stringify({ gitHead: SHA, repository: { url: 'git+https://github.com/o/host.git', directory: 'packages/host' } }),
    [`https://raw.githubusercontent.com/o/host/${SHA}/pnpm-lock.yaml`]: "lockfileVersion: '9.0'\n\npackages:\n\n  ws@8.0.0:\n    resolution: {}\n  semver@6.3.1:\n    resolution: {}\n  semver@7.6.0:\n    resolution: {}\n"
  }
  const fetch = async (url, init) => url.endsWith('querybatch')
    ? { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.version === '6.3.1' || q.package.name === 'ws' ? { vulns: [{ id: `GHSA-${q.package.name}` }] } : {})) }) }
    : (url in files ? { status: 200, text: async () => files[url] } : { status: 404, text: async () => '' })
  const r = await auditNodeModules(root, { fetch })
  assert.equal(r.incomplete, false)
  const host = r.packages[0]
  assert.deepEqual(host.inlined.map((i) => [i.name, i.version, i.candidates ?? null]), [['absent', null, null], ['semver', null, ['6.3.1', '7.6.0']], ['ws', '8.0.0', null]])
  assert.deepEqual(r.findings.map((f) => `${f.inlined}@${f.inlinedVersion}${f.candidates ? '?' : ''}`), ['semver@6.3.1?', 'ws@8.0.0'])
  assert.deepEqual(r.versionUnknown.map((v) => v.inlined), ['absent'])
  // Without the upstream step: nothing versioned.
  assert.equal((await auditNodeModules(root, { fetch, upstream: false })).findings.length, 0)
})

test('lockAtRefs: a repository field and version tags (editor extensions); bad refs skipped', async () => {
  const { lockAtRefs } = await import('../dist/index.js')
  const fetch = async (url) => url === 'https://raw.githubusercontent.com/o/ext/v1.2.3/package-lock.json'
    ? { status: 200, text: async () => JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/ws': { version: '8.0.0' } } }) }
    : { status: 404, text: async () => '' }
  const notes = []
  const lock = await lockAtRefs('pub.ext@1.2.3', { type: 'git', url: 'https://github.com/o/ext.git' }, [['../x', 'tag'], ['v1.2.3', 'tag'], ['1.2.3', 'tag']], fetch, notes)
  assert.equal(lock.ref, 'v1.2.3')
  assert.deepEqual([...lock.versions.get('ws')], ['8.0.0'])
  assert.equal(await lockAtRefs('x', 'https://gitlab.com/o/x', [['v1', 'tag']], fetch, notes), null)
})

test('repositoryLocation and lockAtRefs: gitlab.com repositories (subgroups too), other hosts not read', async () => {
  const { lockAtRefs, repositoryLocation } = await import('../dist/index.js')
  const loc = (r) => { const l = repositoryLocation(r); return l === null ? null : [l.repository, l.raw('v1.0.0', 'package-lock.json')] }
  assert.deepEqual(loc({ type: 'git', url: 'https://gitlab.com/gitlab-org/gitlab-vscode-extension' }), ['gitlab.com/gitlab-org/gitlab-vscode-extension', 'https://gitlab.com/gitlab-org/gitlab-vscode-extension/-/raw/v1.0.0/package-lock.json'])
  assert.deepEqual(loc('git+https://gitlab.com/a/b/c.git'), ['gitlab.com/a/b/c', 'https://gitlab.com/a/b/c/-/raw/v1.0.0/package-lock.json'])
  assert.deepEqual(loc('git@gitlab.com:a/b.git'), ['gitlab.com/a/b', 'https://gitlab.com/a/b/-/raw/v1.0.0/package-lock.json'])
  assert.deepEqual(loc('https://github.com/o/r'), ['o/r', 'https://raw.githubusercontent.com/o/r/v1.0.0/package-lock.json'])
  assert.equal(loc('https://gitlab.com/a/../b'), null)
  assert.equal(loc('https://gitlab.com/a/-/b'), null)
  assert.equal(loc('https://bitbucket.org/a/b'), null)
  const fetch = async (url) => (url === 'https://gitlab.com/g/ext/-/raw/v2.0.0/package-lock.json'
    ? { status: 200, text: async () => JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/ws': { version: '8.18.0' } } }) }
    : { status: 404, text: async () => '' })
  const lock = await lockAtRefs('g.ext@2.0.0', 'https://gitlab.com/g/ext', [['v2.0.0', 'tag']], fetch, [])
  assert.equal(lock.repository, 'gitlab.com/g/ext')
  assert.deepEqual([...lock.versions.get('ws')], ['8.18.0'])
})

test('lockAtRefs: a failed request is an error, not a missing lockfile', async () => {
  const { lockAtRefs } = await import('../dist/index.js')
  const notes = []; const errors = []
  const lock = await lockAtRefs('x@1.0.0', 'https://github.com/o/r', [['v1.0.0', 'tag']], async () => { throw new Error('getaddrinfo ENOTFOUND') }, notes, errors)
  assert.equal(lock, null)
  assert.equal(errors.length, 1)
  assert.match(errors[0], /ENOTFOUND/)
})
