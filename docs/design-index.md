# Design: an index of what popular npm packages inline (planned, not built)

## Why

The tool reads installed files. Two things it cannot do quickly from there:

1. Audit a lockfile without `node_modules` (CI before `npm ci`, a Renovate-style bot, a registry-side check): that
   needs the files of every locked package, a download per package.
2. Say what to update to: which release of the bundling package first ships a fixed copy. Today this is found per
   finding by fetching a few releases' tarballs (remedy.ts).

Both need the same data: for a bundling package's releases, which packages (and versions) each inlines. Inlining is
concentrated: in the 500 most depended-upon packages, 36 inline anything, and a handful (storybook, vite, next,
playwright, prettier...) inline hundreds. An index of those packages' releases covers most of what users install.

## What

Per (package, version): the inlined packages with versions or candidate sets, the evidence kinds, and whether the copy
is in files the entry points load. Built with the same code as the tool (detect.ts, upstream.ts, versions.ts), from
npm tarballs, so the index and a local scan agree.

Format: one JSON Lines file per bundling package, sorted by version, gzip; a manifest with the build date and the
tool version. Size estimate from the top-500 run: ~1,000 inlined entries for the latest releases of 36 packages; with
the last 50 releases of the ~100 packages that inline anything in the top few thousand, a few MB compressed.

## How it would be built and shipped

- A scheduled workflow in this repository (daily): new releases of indexed packages (registry `time` field) are
  scanned; the set of indexed packages is refreshed weekly from the most depended-upon packages (ecosyste.ms) by
  scanning their latest release.
- Shipped as a separate npm data package (versioned by date) that the tool reads if installed, or fetched from the
  repository's release assets with integrity checks; the tool works without it, as today.
- Advisories are not stored: OSV is queried at audit time, so the index does not go stale for new advisories.

## Open questions

- Releases built from commits without a lockfile (version candidates stay candidates).
- `--deep` (fingerprint) results in the index: costlier to build (tarballs of every vulnerable candidate), but would
  give remedies for minified bundles.
- Keeping the index honest: each entry carries the tool version that produced it; entries are rebuilt when detection
  changes.
