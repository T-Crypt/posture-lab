# 10. Mutation packs load through entry points

Date: 2026-12-23

## Context

adr/0003 keeps the scme core stdlib-only, and the registries in
`scme/modules/__init__.py` are the plugin surface: a pack registers control
kinds, mutation ops, principal ops, and environment ops at import time. Until
now the only way to add a pack was to edit this repo and import the module
from `scme.modules`. Roadmap scme #4 asks for community modules that install
without editing the repo.

## Decision

- A pack is any importable module that registers kinds and ops at import time,
  published under the entry point group `scme.packs`. The entry point value
  names a module (`mypack.packs`) or `module:attribute`.
- `scme.modules.discover_packs()` loads every entry point in that group with
  `importlib.metadata.EntryPoint.load()` and runs once at package import.
  Discovery is stdlib, so the core stays stdlib-only; a pack may depend on
  whatever it likes.
- A pack that fails to import raises `RegistryError` naming the pack, so a
  broken install fails loudly at startup instead of hiding a missing op.
- Loading is idempotent: module imports are cached, so calling discovery again
  re-registers nothing.

## Consequences

- A community pack installs with `pip install mypack` and registers on the next
  `import scme`, with no repo edit and no scme change.
- The built-in core pack stays a direct import (`scme.modules.core`), so a bare
  checkout keeps working with no installed distributions.
- Entry points are distribution metadata: a bare checkout with no editable
  install discovers nothing. The tests patch `importlib.metadata.entry_points`
  to exercise the path.

## Alternatives

- A config file listing pack modules: works in a bare checkout but puts pack
  discovery in scme's config instead of in the pack's own distribution
  metadata.
- A hard-coded import list in `scme.modules`: the status quo, one repo edit
  per pack.