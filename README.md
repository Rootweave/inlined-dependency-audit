# inlined-dependency-audit

Version 0.1.0, the first release: the command-line interface, the JSON
output and the library API may still change. The first version of an npm
package under the `@rootweave` scope is published after a one-time
approval; until it is on npm, run it from a checkout (below).

Many npm packages publish bundled code: esbuild, Rollup, webpack or ncc copy
their dependencies into the package's own files, and package.json no longer
declares them. npm audit, Dependabot, osv-scanner and other scanners read
declared dependencies, lockfiles and the `package.json` files in
`node_modules`, so an inlined copy of a vulnerable package is invisible to
the projects that install the package that bundles it. A fix upstream
reaches them only when that package publishes a new release with the fixed
copy.

This tool finds the npm packages that your installed packages have inlined,
and their OSV advisories.

Measured on 2026-12-30 with this tool (default mode) on the latest release of
the 500 npm packages with the most dependent packages
(`docs/measurements/tool-top500-2026-12-30.jsonl`): 33 inline other npm
packages (993 inlined packages), and 8 inline versions with OSV advisories:
`storybook`, `@storybook/addon-docs`, `@storybook/react`, `next`,
`playwright`, `prettier`, `vite` and `rollup-plugin-typescript2`.

## Example (2026-12-30)

In a project with `next` 16.5.3, `vite` 8.4.6, `storybook` 11.1.2 and
`playwright` 1.66.1 installed (excerpt; long advisory lists shortened here):

```
$ inlined-dependency-audit
next@16.5.3 inlines 40 packages
  satori@0.29.0: GHSA-wx4j-mvgx-mqwp  [versioned-path]
  undici@6.21.0: GHSA-2m5v-pch6-74hx, GHSA-2mjp-6q6p-2qxm, ... (21 advisories)  [versioned-path]
storybook@11.1.2 inlines 336 packages
  launch-editor@2.14.1: GHSA-587h-7wmj-h5pm, GHSA-698v-4r3x-3vcv, GHSA-r825-w8mm-5pxw  [bundler-comment, upstream-lockfile]
  picomatch@2.3.1: GHSA-3v7f-55p6-f55p, GHSA-c2c7-rcm5-vvqj  [bundler-comment, upstream-lockfile, module-comparison]
  react-router@6.15.0: GHSA-2j2x-hqr9-3h42, GHSA-337j-9hxr-rhxg, ... (6 advisories)  [bundler-comment, upstream-lockfile]
vite@8.4.6 inlines 98 packages
  postcss-selector-parser@7.1.6: GHSA-67xj-gfww-g738  [versioned-path]
```

`next` ships a compiled copy of `@edge-runtime/primitives` that contains
undici 6.21.0 (`dist/compiled/@edge-runtime/primitives/fetch.js`); `vite`
ships postcss-selector-parser 7.1.6 in `dist/node/chunks/build.js`. Neither
is a declared dependency, so `npm audit` reports neither. storybook's
bundles name react-router without a version; its repository's lockfile at
the commit that 11.1.2 was published from pins react-router 6.15.0 and
nothing else; it pins four versions of picomatch, and the modules in one
of storybook's chunks match 2.3.1 (another chunk holds a 4.x copy). An
advisory here means that the inlined version is in an advisory's affected range, not that
the bundling package uses the vulnerable code in an exploitable way.

## Usage

```
npx @rootweave/inlined-dependency-audit [DIR] [--json | --cyclonedx] [--all] [--no-upstream] [--deep] [--no-remedy] [--no-cache]
```

From a checkout: `npm ci && npm run build`, then `node dist/cli.js` with the
same arguments. Node.js 22 or later; no runtime dependencies.

DIR is a project with an installed `node_modules` (npm, Yarn's
`node_modules` linker, pnpm, Bun including its isolated store). `--all`
lists every inlined package, not only those with advisories. Exit status: 2
if DIR has no `node_modules`, or if an answer needed to find inlined
packages or their versions could not be read (OSV, the registry or GitHub
for upstream lockfiles, npm tarballs with `--deep`; the result is
incomplete), else 1 if an inlined package has advisories, else 0. Answers
needed only to narrow candidate versions or to find remedies leave the
candidates or the remedy open and are counted as notes (`notes` in
`--json`). Contacted: api.osv.dev, and (unless `--no-upstream`, which also
turns remedies off) registry.npmjs.org and raw.githubusercontent.com. Files
at a commit, npm version metadata and npm tarballs are cached in
`$XDG_CACHE_HOME/inlined-dependency-audit` (default
`~/.cache/inlined-dependency-audit`); without a writable cache it runs
uncached.

## How it recognizes inlined packages

From what the published files say exactly:

- bundler path comments: esbuild and Bun write `// node_modules/<pkg>/<file>`
  before each module of an unminified bundle, Rolldown
  `//#region node_modules/<pkg>/<file>`; webpack keeps module ids such as
  `./node_modules/<pkg>/index.js`;
- sourcemaps (`.map` files and inline `data:` URLs): their `sources`;
- package paths with a version: pnpm's `node_modules/.pnpm/<pkg>@<version>/`,
  Bun's `node_modules/.bun/<pkg>@<version>/` and Yarn's
  `.yarn/cache/<pkg>-npm-<version>-<checksum>-<hash>.zip/`;
- license banners that bundlers keep (`/*! name v1.2.3`, `@license name v1.2.3`;
  React's banners name their package on the next line; a banner with the
  package's own version and a name that is part of its own, such as
  `Engine.IO` in `engine.io-client`, is taken for the package itself);
- `package.json` files of vendored copies (`next/dist/compiled/<pkg>/`).

Packages the bundling package declares as dependencies are not reported:
they are installed separately, where scanners see them. Copies of one
package at different paths in the bundler's input
(`node_modules/debug/` and `node_modules/send/node_modules/debug/`) are
kept apart and versioned separately.

When the files name a package without its version (most bundler comments
and sourcemaps), the version comes from the bundling package's repository
lockfile at the commit it was published from (npm's `gitHead`, else the tag
`v<version>`, `<version>` or `<name>@<version>`): `package-lock.json`,
`npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` or `bun.lock`, next to
the package (`repository.directory`) or at the repository root, on GitHub or
gitlab.com (other hosts are not read). If the
lockfile pins several versions of the package, all of them are reported as
candidates, each with its own advisories, unless the lockfile is npm's and
has the copy's install path (`node_modules/send/node_modules/debug`), or the
bundle's own modules decide (per bundle file first, since two files can hold
different copies): esbuild and Bun name each module's path inside the package, so each
candidate version's file at that path is compared with the bundled code; a
version without the file is out, and the closest one is chosen if it is
closer than every other by at least 0.02 (token difference). Measured on
bundles whose comments carry the version (docs/why.md): 18 of 23 such
choices made, all right; 5 left as candidates.

## CycloneDX SBOM (`--cyclonedx`)

`--cyclonedx` writes a CycloneDX 1.6 SBOM of the installed packages with the
packages each one has inlined as nested components (purls, and CycloneDX
`evidence` saying how each was recognized), plus the advisories found as
`vulnerabilities`. Scanners that read SBOMs then see the inlined packages:
checked on 2026-12-30 with osv-scanner 2 (`osv-scanner scan source -L
sbom.cdx.json`), which reported undici 6.21.0 (21 advisories) and satori
0.15.2 inside `next` 15.5.0. Inlined packages whose version is one of
several candidates are listed without a version (property `ida:candidates`),
so that consumers do not report advisories for a guessed version.

## What to update to

For each finding, the tool looks for the first later release of the
bundling package whose inlined copy is not affected by those advisories (or
that no longer inlines the package): the latest release first, then a
binary search over the releases in between, assuming that once a fixed copy
ships, later releases keep it (the release reported is checked itself).
`--no-remedy` skips this (it reads the npm tarballs of a few releases).

```
next@15.5.0 inlines 42 packages
  undici@6.21.0: GHSA-2m5v-pch6-74hx, ...  [versioned-path]
    -> no fixed release yet: next@16.5.3 (latest) inlines undici@6.21.0
```

The release found can be in a later major version; then the installed
major line is checked as well ("in 1.x: 1.4.2", or "no fixed 1.x
release"). For findings from `--deep`, later releases are fingerprinted
too, and a release counts as fixed only if a fixed version of the package is
found in it (fingerprints do not prove absence). A later release whose files
name nothing (minified) counts as unknown, not fixed.

## Bundles that name nothing (`--deep`)

Minified bundles and Rollup output carry no path comments. With `--deep`,
for each installed package with at least 100 kB of JavaScript, the packages
its repository lockfile pins (at the published commit) that it neither
declares nor already names, and that have OSV advisories, are looked for in
its files by code fingerprints: winnowed k-grams of the property names,
strings and numbers that minifiers keep, counting only k-grams with a
property name (code, not data tables such as locales). A package counts as
inlined if at least 30% of its fingerprints are found (or 50 and 15%, for
large packages that bundlers tree-shake); among the lockfile's versions of
it, the one with the highest share is chosen. Measured on bundles whose
comments name their packages (docs/why.md): 86% of the named packages with
at least 20 fingerprints found, 12% of a sample of other packages flagged
(nearly all plausibly real unnamed inlinings; the one false positive is
itself a bundle, which `--deep` does not look for). `--deep` downloads the npm tarball
of every vulnerable candidate (cached): the first run on a project with
`next` took about five minutes.

Packages often ship extra builds next to the ones Node or a bundler loads
(a UMD or `.min.js` copy for CDNs). An inlined package found only in such
standalone builds (`.min.js`, UMD, IIFE, `.global.js`) that the package's
entry points (`main`, `module`, `browser`, `bin`, `exports`, and the files
they import or require, also by the package's own name) do not load is
marked "only in files the entry points do not load" (`inEntryFiles: false`):
shipped, but maybe unused. Other files are never marked so: frameworks load
chunks and compiled modules by computed paths, which this cannot follow.
Tests, fixtures, examples, templates, documentation (`docs/`, `website/`)
and demos are not searched, unless the entry points load them.

## Limitations (so far)

- Without `--deep`, inlined packages in bundles that name nothing are not
  found. With it, only packages with advisories are looked for, packages
  with fewer than 20 fingerprints cannot be decided, and a candidate that is
  itself a bundle (it inlines 10 or more packages, like `pnpm`) is not
  looked for, since it would match through the libraries it shares with the
  host (noted in the JSON output's `notes`). At most 150 packages with
  advisories (and the newest 12 versions of each) are looked for per
  bundling package. Planned: an index of
  popular bundling packages that says which of their releases inline a
  fixed version (docs/design-index.md).
- Most bundler comments name a package without its version. With the
  upstream lockfiles, 6 of 791 inlined packages in the example project are
  left without one (no lockfile at the published commit, or the package not
  in it); they are listed in the JSON output (`versionUnknown`) and not
  checked against OSV. Where the lockfile pins several versions and neither
  install paths nor modules decide, all candidates are reported.
- The lockfile at the published commit says what the build could have used;
  if the published files were built differently, the version can differ (in
  2 of 124 cases measured against versions that the bundles state, the
  stated version was not in the lockfile).
- License banners use display names (`jQuery`); they are lowercased and kept
  only if they are valid npm package names.

Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
