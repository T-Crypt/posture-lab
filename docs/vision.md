# Vision

Source brief: Trev, 2026-12-23. The goal is a new category of security
tooling, not another scanner, EDR, SIEM, honeypot, threat intel platform, or
AI SOC. The test for inclusion: researchers, infrastructure engineers, red
teams, and defenders should say "I have not seen a tool approach this problem
that way." No idea can be proven never-discussed; targeted searches found no
direct matching implementation for the concepts below.

## The six candidates

| # | Project | Question it answers | Adoption | Research |
|---|---------|---------------------|----------|----------|
| 1 | Security Control Mutation Engine (scme) | What happens when our defenses become weaker, individually and in combination? | 9.5/10 | 9/10 |
| 2 | Security Drift Genealogy (sdg) | Which sequence of legitimate admin changes created the exploitable condition? | 9/10 | 9.5/10 |
| 3 | Revocation Reality Lab | Does disabling an account actually remove every avenue of access? | 9/10 | 8.5/10 |
| 4 | Administrative Workflow Abuse Fuzzer | Which combinations of legitimate admin workflows violate security boundaries? | 8.5/10 | 9.5/10 |
| 5 | Negative Evidence Auditor | When is "no evidence found" justified as "it did not happen"? | 8/10 | 10/10 |
| 6 | Firmware Behavior Delta Lab | What actually changes on a physical device after a firmware update? | 6.5/10 | 10/10 |

Ratings are Trev's subjective estimates, not market forecasts.

## Scope decision (2026-12-23)

Build scme first. Give sdg its own independent research track in the same
repo. They solve different problems (forward perturbation vs backward
reconstruction) and must be able to integrate later without becoming
dependent on each other. See `adr/0001-two-independent-tracks.md`.

The longer-term direction is a research category, not a standalone tool:
scme should support community-contributed mutation modules (identity,
endpoint, network policy, cloud permissions, operational workflows, recovery
and backup) and a shared library of security invariants. The registries in
`scme/src/scme/modules/` are the extension surface for that.

## Deliberately excluded as standalone projects

Already have substantial public development; not pitched as original:

- AI-agent authority graphs (active research and standardization)
- Autonomous honeypots (public implementations and research exist)
- Detection validation (existing attack simulation and SIEM products)
- Synthetic security logs (Cisco Talos EvidenceForge)
- PQC inventory scanners (multiple public scanners and toolkits)
- Generic ransomware recovery validation (established clean-room products)

## Later tracks

- Revocation Reality Lab: synthetic identities, authorized non-destructive
  checks, metric = Residual Access Window (how long access survives a
  believed-revoked account).
- Administrative Workflow Abuse Fuzzer: stateful workflow simulator over
  legitimate admin actions; finds weaknesses in operational design, not
  software bugs.
- Negative Evidence Auditor: formal evidence-coverage model; verdicts
  Supported / Unsupported / Indeterminate for investigative conclusions.
- Firmware Behavior Delta Lab: three-way comparison of vendor claims, image
  changes, and observed device behavior after updates.