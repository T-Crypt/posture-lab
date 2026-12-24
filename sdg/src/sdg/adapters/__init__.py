"""Source adapters: convert provider audit exports into ChangeEvents.

Contract (AGENTS.md): an adapter yields ChangeEvent objects; replay and
genealogy stay source-agnostic. Adapters never import each other and never
touch the evaluator. Events may use the "audit:<id>" passthrough target kind
for activities that do not map onto a control, principal, or edge (adr/0005).
"""