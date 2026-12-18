# GitHub

Service knowledge for GitHub. No policy — see [`../README.md`](../README.md).

## `repository-archives`

| | |
| --- | --- |
| Source | recorded `curl -L https://github.com/{owner}/{repo}/archive/{commit}.tar.gz`; GitHub answers `302` to `codeload.github.com/{owner}/{repo}/tar.gz/{commit}` |
| Authority | `github.com`, then `codeload.github.com` |
| Mapping | `repository-archives.mapping.bg` (`github-download-repository-archive-v1`, `github-fetch-repository-archive-v1`) |
| Schema | `repository-archives.actions.json` |

Source as a tarball over two plain GETs, in place of git's `POST git-upload-pack`
(which is not mapped). Reads only, no query, tarballs only (no `.zip`, and no
`refs/heads/...` spellings: a ref with a `/` is not one segment).

- **`github.repository_archive.download`** (`github.com`)
  - `resource`: `service` (`github-archives`), `owner`, `repo`, `archive` (the
    last path segment, e.g. `<commit>.tar.gz`: a capture spans a whole segment,
    so the extension cannot be split off)
- **`github.repository_archive.download.codeload`** (`codeload.github.com`, the redirect target)
  - `resource`: `service` (`github-codeload`), `owner`, `repo`, `ref`

A rule naming `resource.owner` and `resource.repo` allows exactly one repository;
add `resource.ref` / `resource.archive` to pin a commit.

## `pull-requests`

| | |
| --- | --- |
| Upstream API | GitHub REST API, version `2026-03-10` |
| Source | `POST /repos/{owner}/{repo}/pulls` — <https://docs.github.com/en/rest/pulls/pulls#create-a-pull-request> |
| Authority | `api.github.com` |
| Mapping | `pull-requests.mapping.bg` (`mapping github-create-pull-request-v1`) |
| Schema | `pull-requests.actions.json` |

Emits one action:

- **`github.pull_request.create`**
  - `resource`: `owner`, `repo` (from the path)
  - `attributes`: `title`, `head`, `base`, `draft` (required); `head_repo`,
    `body`, `maintainer_can_modify` (optional)

The mapping accepts a JSON body only, requires `content-type: application/json`,
treats `authorization` as a credential, and rejects any unmodelled field, header,
or query parameter (fail closed). It does **not** cover updating, merging, or
marking a PR ready, GraphQL, or any other route.

## `git-fetch`

| | |
| --- | --- |
| Upstream protocol | Git smart HTTP, protocol v2 (recorded from git 2.47.3) — <https://git-scm.com/docs/http-protocol> |
| Source | `GET /{owner}/{repository}/info/refs?service=git-upload-pack` |
| Authority | `github.com` |
| Mapping | `git-fetch.mapping.bg` (`mapping github-git-upload-pack-advertise-v1`) |
| Schema | `git-fetch.actions.json` |

Emits one action, **`git.repository.advertisements.read`**, with
`resource.service = "github-git"`, `owner` and `repository` (from the path). The `service`
query is pinned to `git-upload-pack`, so a push (`git-receive-pack`) never classifies.

**Not covered: the fetch itself.** `POST /{owner}/{repository}/git-upload-pack` (`ls-refs`,
then `fetch`) carries a binary pkt-line body, and a mapping can declare only a JSON object or
no body. It stays unmapped, so `git clone`/`git fetch` stop after the advertisement. A `.git`
suffix lands in `repository` (`gondolin.git`), so a policy naming `gondolin` does not match it.

## `packages`

| | |
| --- | --- |
| Upstream API | GitHub Packages npm registry (`npm.pkg.github.com`), read-only subset |
| Source | recorded `pnpm` / `npm` traffic for `@scope/name` packages and `302` tarball redirects to `pkg-npm.githubusercontent.com` |
| Authority | `npm.pkg.github.com`, then `pkg-npm.githubusercontent.com` |
| Mapping | `packages.mapping.bg` |
| Schema | `packages.actions.json` |

Emits five read-only actions:

- **`github.packages.npm.packument.read`** (`npm.pkg.github.com`) — `resource`: `service` (`github-packages-npm`), `package`
- **`github.packages.npm.version.read`** (`npm.pkg.github.com`) — `resource`: `service` (`github-packages-npm`), `package`, `version`
- **`github.packages.npm.attestation.read`** (`npm.pkg.github.com`) — `resource`: `service` (`github-packages-npm`), `scope` (optional), `spec`
- **`github.packages.npm.tarball.download`** (`npm.pkg.github.com`) — `resource`: `service` (`github-packages-npm`), `scope`, `name`, `version` (optional)
- **`github.packages.npm.tarball.fetch`** (`pkg-npm.githubusercontent.com`) — `resource`: `service` (`github-packages-npm-blobs`), `owner_id`, `name`, `version`, `blob`
