# 9. Optional YAML input via pyyaml

Date: 2026-12-23

## Context

adr/0003 kept the v0 core stdlib-only: JSON for environments and mutation
packs, no YAML. Roadmap scme #6 asks for YAML input now that both tracks are
stable. Environments and mutation packs are hand-authored, and YAML is friendlier
for that (comments, no quoting discipline), but a hard dependency would undo
adr/0003's zero-install guarantee.

## Decision

- YAML is an optional input format, not a core dependency. `scme.io.load_document`
  dispatches on the file suffix: `.json` (and any non-YAML suffix) is parsed with
  the stdlib `json` module; `.yaml`/`.yml` is parsed with `yaml.safe_load`.
- pyyaml is imported lazily, only when a YAML file is actually loaded. A checkout
  with no third-party packages still parses every `.json` input and runs the whole
  suite; the YAML tests skip cleanly via `pytest.importorskip("yaml")`.
- Both scme input loaders accept YAML: `SecurityEnvironment.load` (environments)
  and `load_mutations` (mutation packs). A parse error surfaces as the loader's
  existing error type (`ModelError` / `RegistryError`) with the path in the
  message, so callers see one error contract regardless of format.
- pyyaml is an optional extra (`pip install -e scme[yaml]`), declared in the
  package pyproject, not a runtime requirement.

## Consequences

Positive:

- adr/0003's zero-install, stdlib-only guarantee holds for the default JSON path.
- Humans can author environments and packs in YAML where it is clearer.
- One dispatch point (`scme.io.load_document`) keeps the JSON/YAML choice in one
  place, and the IR is identical either way (a YAML document loads to the same
  `SecurityEnvironment` as its JSON original).

Negative:

- YAML support is unavailable until pyyaml is installed; the error names the
  missing dependency and the `.json` fallback.
- `safe_load` plus the structural validation cover the shapes the IR uses; YAML
  features the IR does not model (anchors, tags, multi-doc streams) are not
  special-cased.
- sdg still loads JSON only. If sdg ever needs YAML input it gets its own copy of
  the dispatch, because the packages stay independent (adr/0001).