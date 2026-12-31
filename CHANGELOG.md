# Changelog

## 0.1.1 (2026-12-31)

- Upstream lockfiles from gitlab.com repositories too (subgroups included; `repositoryLocation`).
- A failed request for an upstream lockfile (network error) makes the result incomplete instead of throwing; time limits
  per request (60 s) and per tarball (120 s).
- yarn.lock: dependency lines parsed with a linear pattern (code scanning js/polynomial-redos on long lines).
- `--deep` fingerprints: a JavaScript scanner replaces the single regular expression that lost its place on regex
  literals and backticks inside template expressions (a 5 MB bundle lost all its anchors; recall on the measurement set
  81% -> 86%); regex-or-division by context (`a++ / 2`, `if (x) /re/`, `${/re/}`, keywords as property names),
  line continuations with CRLF, Unicode spaces, binary/octal numbers; anchors computed while scanning (memory).
- Documentation, website, demo and stories folders at the package root are not searched (polished ships highlight.js
  in docs/), unless the entry points load them; the remedy and --deep paths use the entry points too.
- Registry URLs encode the whole package name.
- `lockAtRefs`: a repository's lockfile at given refs, for packages without an npm gitHead (editor extensions).

## 0.1.0 (2026-12-30)

First release.

- Inlined packages from bundler comments (esbuild, Bun, Rolldown regions, webpack module ids), sourcemaps,
  versioned paths (pnpm, Bun, Yarn cache), license banners and vendored package.json files in an installed
  node_modules; copies at different paths kept apart.
- Versions from the bundling package's repository lockfile at gitHead (npm install paths; candidates when it pins
  several), chosen among them by the bundled modules (per bundle file).
- `--deep`: code fingerprints (winnowing) for bundles that name nothing.
- OSV advisories; the first later release of the bundling package with a fixed copy (and in the installed major
  line); `--cyclonedx` SBOM with nested inlined components.
- Copies only in standalone builds that the entry points do not load are marked.
