# Catalog — service knowledge

The catalog is Border Guard's library of *service knowledge*: mappings
(`*.mapping.bg`) that translate a buffered HTTP request into a typed semantic
action, and the action schemas (`*.actions.json`) that define the vocabulary
those mappings emit into. It ships with Border Guard so consumers never have to
re-decode the same API.

It contains **no policy**. What is allowed is the consumer's decision, expressed
as an egress policy in their own `borderguard.yaml` (`egress`). Border Guard ships
no default allow list. Example policies live in [`../examples/`](../examples/).

## Layout

One directory per **service**, not per domain — a service such as GitHub spans
several hosts (`api.github.com`, `uploads.github.com`, `github.com`), and each
mapping carries its own `authority`, so they all live under `github/`.

```
catalog/
  github/
    pull-requests.mapping.bg
    pull-requests.actions.json
    README.md            # provenance for this service
```

The launcher discovers `*.mapping.bg` / `*.actions.json` recursively under this
directory (and any `catalog` dirs a project adds). Duplicate action names
across files are a configuration error.

## Trust

Every mapping you load is parsing untrusted request bytes on Border Guard's
behalf — it is trusted code, and attack surface. Pull in the services you use,
review the `emit` blocks (they are the semantic contract), and keep project-local
additions under version control.

## Adding a service

Add `catalog/<service>/<surface>.mapping.bg` and a matching `.actions.json`, plus
a `README.md` recording the upstream API version and the source documentation the
mapping was decoded from. Run `just build-corpus` if you change anything the
conformance corpora depend on.
