# npm

Service knowledge for the npm registry. No policy — see [`../README.md`](../README.md).

## `registry-reads`

| | |
| --- | --- |
| Upstream API | npm registry HTTP API (`registry.npmjs.org`), read-only subset |
| Source | recorded `npm`, `npx` (via `pacote`) and `corepack` traffic: `GET /{package}`, `GET /{package}/{tag\|version}`, `GET /{package}/-/{filename}` — see <https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md> |
| Authority | `registry.npmjs.org` |
| Mapping | `registry-reads.mapping.bg` |
| Schema | `registry-reads.actions.json` |

Emits four actions, all reads — no publishing, search, `audit`, or login. Each
carries a constant `resource.service = "npm"`, the same device the Anthropic
mappings use for `resource.service = "claude"`: a policy rule's only operators
are `==` and `contains`/`excludes` on string lists, there is no "any", and
nobody can enumerate every package a tool might ask for. Without a field
shared by all three actions, a rule can only ever name one package at a time —
it cannot say "refuse every read of the npm registry" or "allow the registry",
which is what a step with no network, or a step that installs dependencies,
actually wants. `resource.service == "npm"` is that handle; naming one
package is still possible via `resource.package`, unaffected by this field.

- **`npm.registry.packument.read`** — a package's full metadata document
  (`npm install`, `npm ls`), including pnpm's `HEAD` probe of the same URL.
  GET and HEAD use the same action and package-scoped policy.
  `resource.package` from the path.
- **`npm.registry.version.read`** — one version or dist-tag of a package, as
  corepack resolves before downloading the package manager a project pins.
  `resource.package`, `resource.version` (which may hold a dist-tag such as
  `latest`, not only a semver version) from the path.
- **`npm.registry.tarball.read`** — a tarball download. Two mappings emit it,
  one per URL shape, with different optional resource fields (see below):
  unscoped sets `resource.package`; scoped sets `resource.scope` and
  `resource.name` and no `package`. A rule on `resource.service == "npm"`
  covers both.

- **`npm.registry.attestation.read`** — the signed provenance of one package
  version (`GET /-/npm/v1/attestations/undici@6.28.1`), which pnpm requests and
  carries on without when absent. Two mappings, one per URL shape. The
  `name@version` pair is a single path segment, and a capture cannot split a
  segment, so the typed capture `npm-name-at-version` takes it whole (an npm
  name component, `@`, a semver version) and it lands in `resource.spec`
  (`undici@6.28.1`). Scoped: the scope is its own literal segment
  (`/-/npm/v1/attestations/@types/node@22.20.4`) in `resource.scope`
  (`@types`), `resource.spec` is `node@22.20.4`. GET only.

Packument and version reads (and attestations) also accept the conditional
headers `if-modified-since` and `if-none-match`, which pnpm sends to revalidate
a cached document. They are declared `metadata`, as in the crates catalog: the
language can pin a header's exact value or accept any value, not check a
format, so a request carrying them classifies exactly as the unconditional one.
Other unlisted headers (and a repeated conditional header) are still refused.

The recorded literal scoped version URLs `/@playwright/cli/{version}` and
`/@pnpm/exe.linux-arm64/{version}` also emit `npm.registry.version.read`, with
the full scoped name in `resource.package`. These are explicit package routes:
a general three-capture scoped version route would overlap the unscoped
tarball route. Other literal scoped version URLs remain unmapped; the encoded
form works for arbitrary scoped packages.

Packument GETs and HEAD probes accept Node fetch's `accept-language` and
`sec-fetch-mode`. Both tarball forms also accept npm/pacote's recorded
`npm-auth-type`, `npm-command`, `pacote-integrity`, `pacote-pkg-id` and
`pacote-version` metadata; `pacote-req-type`, when present, must be `tarball`.
Unknown or repeated headers, request bodies and write methods remain refused.

Scoped packages (`@types/node`) are covered. They arrive in two shapes on the
wire, and no path capture ever spans more than one raw path segment
(`mapping.rs`, `PathPattern::captures`):

- Packument and version/tag requests send a scoped name as *one* segment with
  the scope separator percent-encoded — `GET /@types%2fnode`,
  `GET /@types%2fnode/latest`. `{package:npm-package}` captures that segment
  (a plain name or the encoded scoped form) and `resource.package` holds the
  decoded name, `@types/node`.
- A tarball URL is the `dist.tarball` the metadata advertises, with a *literal*
  slash — `GET /@types/node/-/node-22.0.0.tgz`, four segments. That is its own
  mapping (`npm-registry-scoped-tarball-read-v1`) of two ordinary captures,
  `{scope:npm-scope}` (`@types`) and `{name:npm-name}` (`node`), emitting
  `resource.scope` and `resource.name`. It does not emit a joined `package`:
  the mapping language cannot join two captures. The unscoped tarball keeps
  the plain `/{package}/-/{filename}` capture.

So `resource.package == "@types/node"` matches a scoped packument or version
read but never a scoped tarball (a missing field never authorizes). To allow or
deny a scoped tarball, write a rule for the action `npm.registry.tarball.read`
with `where { resource.scope == "@types" and resource.name == "node" }`, or
cover every npm read, both tarball forms included, with
`where { resource.service == "npm" }`.

Typed captures decode the raw wire text exactly once, validate the result
against npm's own package-name grammar, and require it to re-encode to the one
canonical spelling it was sent as — a double-encoded, control-byte, non-ASCII,
or needlessly-encoded value is refused rather than silently accepted or
silently mangled. Resources always hold decoded values, never the wire form.
The grammar, the canonicalization rule, and why it matters are written down
where the typed captures are implemented, in `mapping.rs`.
