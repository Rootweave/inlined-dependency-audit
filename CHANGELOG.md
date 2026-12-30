# Changelog

## Unreleased

- Inlined packages from bundler comments, sourcemaps, versioned paths, license banners and vendored
  package.json files in an installed node_modules; versions from the upstream lockfile at gitHead (candidates when
  it pins several), chosen among them by the bundled modules; --deep: code fingerprints (winnowing) for bundles that
  name nothing; OSV advisories; the first later release of the bundling package with a fixed copy; --cyclonedx.
