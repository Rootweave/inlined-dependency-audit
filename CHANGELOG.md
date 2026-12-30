# Changelog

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
