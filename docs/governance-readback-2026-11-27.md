# Scoped governance readback - 2026-11-27

Refs #2, [Orchestrator#38](https://github.com/Yolol100/Orchestrator/issues/38), [programmeren#32](https://github.com/Yolol100/programmeren/issues/32), [transcriberen#13](https://github.com/Yolol100/transcriberen/issues/13), [ACF-Text-Manager#4](https://github.com/Yolol100/ACF-Text-Manager/issues/4).

This is evidence and an owner-review proposal, not an administrative change or a product release. Only the explicitly named repositories were inspected. The central issue remains open.

| Repository | Observed main | Active ruleset | Remaining gate |
|---|---|---|---|
| .github | `8de404db554ffd95de90fcee0ce3f4b7eead4b25` | 24222364 | PR and required-check policy not proven; classic endpoint not successful |
| Orchestrator | `2cfa2d4fad49418aa66e78b6a8f262422ed8c5be` | 24222355 | Classic validate and conversation resolution required; review count 0, admin enforcement false |
| programmeren | `c501b205a84e3e98b3a7bfa342e8c2c4aa2b8001` | 24222347 | PR gate and required checks not proven |
| transcriberen | `7959218f5e638b1a2a3132f467d30f69b34b625b` | 24222353 | Classic doctor and conversation resolution required; review count 0, admin enforcement false |
| ACF-Text-Manager | `2b91084ade9a8e366815b0762fc04c8aa34fc47f` | 24222323 | PR gate and required checks not proven |

All five main branches report protected; the named active rulesets prohibit deletion and non-fast-forward updates, and their admin readbacks show no bypass actors. A protected flag alone is not proof of required review or CI.

WordPress Connector #227 was closed on 2026-10-31. Main `3ff7a4f90f0b4c11b0e13e64e967cad9064bde02` has active rulesets 24222354 and 25757975: PR required, Required PR Gate, conversation resolution; review count 0. The merged Docker runner from #1030 is present on main. The scoped Docker contract run passed on that exact SHA; this is not site or distribution acceptance.

[Orchestrator PR #58](https://github.com/Yolol100/Orchestrator/pull/58) and [SooCool PR #21](https://github.com/Yolol100/soocool-for-woocommerce/pull/21) have independent review pending. The observed PR checks are all green (five each). No merge or approval is claimed.

## Owner acceptance and rollback

For each open issue, agree the exact mandatory check contexts against a representative successful PR, review-count and admin enforcement policy; authorize only that repository's scoped ruleset changes; read back effective protection; prove both rejected unapproved updates and accepted approved updates without writing directly to main. Keep the issue open until these checks pass. The existing central admin workflows are unchanged and must not be invoked as an account-wide remediation. No ruleset or workflow mutation is included here. Rollback: revert this document in a normal PR; retain the issue history. This Markdown-only record intentionally does not match the existing automation path filters, so no CI job is expected for the document itself.
