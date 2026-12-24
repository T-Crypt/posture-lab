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
  dispatches on the file suffix: it parses `.json` (and any non-YAML suffix) with
  the stdlib `json` module, and `.yaml`/`.yml` with `yaml.safe_load`.
- The loader imports pyyaml only when it parses a YAML file. A checkout with no
  third-party packages still parses every `.json` input and runs the whole suite;
  the YAML tests skip via `pytest.importorskip("yaml")`.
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

- The YAML path needs pyyaml installed; without it the error names the missing
  dependency and points at the `.json` fallback.
- `safe_load` plus structural validation cover the shapes the IR uses. The loader
  does not special-case YAML features the IR does not model, such as anchors,
  tags, or multi-document streams.
- sdg still loads JSON only. If sdg ever needs YAML input it gets its own copy of
  the dispatch, because the packages stay independent (adr/0001).