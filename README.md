# inlined-dependency-audit

**Not released yet.** Work in progress; nothing is published on npm.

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

## Example (2026-12-30)

In a project with `next` 16.5.3 and `vite` 8.4.6 installed:

```
$ inlined-dependency-audit
next@16.5.3 inlines 41 packages
  satori@0.29.0: GHSA-wx4j-mvgx-mqwp  [versioned-path]
  undici@6.21.0: GHSA-2m5v-pch6-74hx, GHSA-2mjp-6q6p-2qxm, ... (21 advisories)  [versioned-path]
vite@8.4.6 inlines 98 packages
  postcss-selector-parser@7.1.6: GHSA-67xj-gfww-g738  [versioned-path]
```

`next` ships a compiled copy of `@edge-runtime/primitives` that contains
undici 6.21.0 (`dist/compiled/@edge-runtime/primitives/fetch.js`); `vite`
ships postcss-selector-parser 7.1.6 in `dist/node/chunks/build.js`. Neither
is a declared dependency, so `npm audit` reports neither. An advisory here
means that the inlined version is in an advisory's affected range, not that
the bundling package uses the vulnerable code in an exploitable way.

## Usage (on `main`)

```
npm ci && npm run build
node dist/cli.js [DIR] [--json] [--all]
```

DIR is a project with an installed `node_modules` (npm, Yarn's
`node_modules` linker, pnpm, Bun). `--all` lists every inlined package, not
only those with advisories. Exit status: 2 if an OSV answer could not be
read (the result is incomplete), else 1 if an inlined package has
advisories, else 0. Only api.osv.dev is contacted.

## How it recognizes inlined packages

From what the published files say exactly:

- bundler path comments: esbuild and Bun write `// node_modules/<pkg>/<file>`
  before each module of an unminified bundle; webpack keeps module ids such
  as `./node_modules/<pkg>/index.js`;
- sourcemaps (`.map` files and inline `data:` URLs): their `sources`;
- package paths with a version: pnpm's `node_modules/.pnpm/<pkg>@<version>/`
  and Yarn's `.yarn/cache/<pkg>-npm-<version>-<hash>.zip/`;
- license banners that bundlers keep (`/*! name v1.2.3`, `@license name v1.2.3`);
- `package.json` files of vendored copies (`next/dist/compiled/<pkg>/`).

Packages the bundling package declares as dependencies are not reported:
they are installed separately, where scanners see them.

## Limitations (so far)

- Minified bundles without comments or sourcemaps name nothing; such
  inlined packages are not found yet. Planned: the bundling package's
  repository lockfile at the published commit (npm's `gitHead`) for
  candidates and versions, confirmed by fingerprints of each candidate's
  code; and an index of popular bundling packages that says which of their
  releases inline a fixed version.
- Most bundler comments name a package without its version (593 of 742
  inlined packages in the example project). Those are listed in the JSON
  output (`versionUnknown`) and not checked against OSV yet.
- License banners use display names (`jQuery`); they are lowercased and kept
  only if they are valid npm package names.

Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
