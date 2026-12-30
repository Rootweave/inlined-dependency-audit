# Changelog

## Unreleased

- `--deep` fingerprints: a JavaScript scanner replaces the single regular expression that lost its place on regex
  literals and backticks inside template expressions (a 5 MB bundle lost all its anchors; recall on the measurement set
  81% -> 86%).
- Documentation, website, demo and stories folders are not searched (polished ships highlight.js in docs/), unless the
  entry points load them.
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
