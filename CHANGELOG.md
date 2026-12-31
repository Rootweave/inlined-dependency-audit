# Changelog

## 0.1.2 (2026-12-31)

- More version banners and strings: the name on the banner's next line ("/*!\n * Bootstrap v3.3.7"), "jQuery UI -
  v1.12.1", moment's "//! version :", plain "/*" banners of UAParser.js and protobuf.js, Angular's "@license Angular",
  axios's user agent string ("axios/1.16.1", evidence kind `version-string`), and front-end library files named with
  their version (vendor/jquery-3.4.0.min.js, .slim/.bundle/.runtime). A name on the banner's next line counts only if it
  is a lowercase npm name or a known display name (GSAP's "/*!\n * Observer 3.14.2" is not the npm package observer);
  display names mapped: underscore.js, accounting.js, clipboard.js, Hammer.JS, glide.js, AngularJS, moment-timezone.js,
  jQuery JavaScript Library, vue-i18n's @intlify packages; generic banner words and CSS names left out. Measured on the
  100 most-used Firefox add-ons: add-ons with vulnerable inlined versions found 11 -> 20 (retire.js: 25; it also
  matches minified code by library-specific patterns).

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
