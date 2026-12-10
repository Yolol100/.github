# Repository standards

Deze repository levert standaard community-, security- en bijdragebestanden aan publieke repositories van `Yolol100` die geen eigen versie bevatten.

## Standaarden

- [SECURITY.md](SECURITY.md) — veilig melden van kwetsbaarheden.
- [CONTRIBUTING.md](CONTRIBUTING.md) — branches, tests en pull requests.
- [SUPPORT.md](SUPPORT.md) — supportgrenzen en geschikte kanalen.
- [Bugrapport](.github/ISSUE_TEMPLATE/bug_report.yml) — reproduceerbare defecten zonder gevoelige data.
- [Featureverzoek](.github/ISSUE_TEMPLATE/feature_request.yml) — probleemgestuurde verbeteringen.
- [Beveiligingscontact](.github/ISSUE_TEMPLATE/security_contact.yml) — alleen een veilig contactverzoek, zonder kwetsbaarheidsdetails.
- [Pull-requesttemplate](.github/PULL_REQUEST_TEMPLATE.md) — risico, bewijs en rollback.

Privérepositories erven deze bestanden niet automatisch en moeten ze expliciet kopiëren of een eigen repositoryspecifieke versie onderhouden. Een publieke repository met eigen bestanden onder `.github/ISSUE_TEMPLATE/` erft de centrale formulieren evenmin en moet daarom `security_contact.yml` lokaal kopiëren wanneer geen private vulnerability reporting beschikbaar is. Repositoryspecifieke bestanden hebben altijd voorrang op deze defaults. Runtime-, beveiligings- en releaseclaims moeten door de betreffende repository zelf worden bewezen.

## GitHub admin control

- [`github-admin.json`](github-admin.json) is the source of truth for repository descriptions, homepage URLs and topics that ChatGPT may safely maintain through the existing GitHub connector. Each repository entry can manage only the fields it declares, so description-only portfolio updates do not overwrite an existing homepage or topics.
- `inventory_exclusions` explicitly removes non-portfolio sandbox repositories from management and inventory drift checks; they receive no metadata, branch-safety or security writes from this control plane. Do not add a sandbox to `repositories` while excluded. Newly created repositories still fail the inventory check unless explicitly managed or excluded.
- [`.github/workflows/github-admin.yml`](.github/workflows/github-admin.yml) checks administrator authentication on scheduled and push runs and on the default manual invocation. Inventory checks and account-wide administration run only on an explicit `workflow_dispatch` on `main` with `apply_all=true`, after separate owner authorization for every managed target. That path validates first, previews the diff, applies only required changes, verifies readback and performs the documented rollback and drift checks. Do not use it to resolve a single repository's governance issue.
- [`.github/workflows/github-admin-ci.yml`](.github/workflows/github-admin-ci.yml) runs syntax, config and scenario tests without privileged credentials and audits the current public profile pins against the desired order in `github-admin.json`.
- [`.github/scripts/apply-github-admin.py`](.github/scripts/apply-github-admin.py) rejects malformed config, verifies desired pins reference managed repositories, refuses stale writes after preflight, supports read-only metadata drift checks, and locks the config owner to the GitHub account that owns this control repository.
- [`.github/scripts/apply-github-branch-safety.py`](.github/scripts/apply-github-branch-safety.py) keeps public default branches protected against deletion and non-fast-forward/force-push without forcing a pull-request-only workflow. Existing conflicting rulesets fail closed; partial newly created rulesets are rolled back on failure. Private repositories are skipped because the current account plan/API does not expose repository rulesets for them.
- External Actions are pinned to an immutable commit SHA and checkout credentials are not persisted.

- The control plane now also performs a read-only governance inventory across all configured repositories, distinguishing effective default-branch protection from classic branch-protection details that may be unavailable on private repositories.
- Public repositories receive a minimal `Protect main` ruleset that blocks branch deletion and non-fast-forward/force-push changes without changing the existing direct-to-`main` workflow into a mandatory pull-request workflow.
- Public repositories are checked for GitHub secret scanning and push protection; when those features are available but disabled, the admin workflow enables them and verifies the resulting state.

### Public repository security baseline

The baseline is deliberately narrow and evidence-driven. It does not claim that every repository has mandatory pull requests, required status checks, code scanning or identical dependency tooling. Those controls depend on the repository's actual CI, visibility, licensing/plan support and release model. Unsupported private-repository protection reads are recorded as blocked/unknown rather than treated as an unprotected repository.


### Scoped governance acceptance

Stronger default-branch policy is a repository-owner/admin decision, separate from the minimal protection baseline above.

- Verify the exact target and effective rules, including applicable classic branch protection, before classifying its acceptance. A protected flag alone does not prove required pull requests, independent reviews, conversation resolution or required checks.
- Confirm mandatory check names against representative pull requests, including path-filtered and conditional workflows. Set review-count, up-to-date, stale-review, admin-enforcement and bypass policy explicitly with the owner; do not replace existing safeguards.
- Before an authorized settings change, retain the prior settings and a scoped rollback plan. Afterward, read back effective policy and verify the intended positive and negative enforcement cases without pushing directly to the protected default branch.
- Keep owner trackers open until the required evidence exists. Record changing commit, check, review and rule-readback results in the responsible tracker or authorized external evidence store, not in this repository.
- Do not interpret absent permissions, unsupported endpoints or no reported checks as proof of acceptance. Account-wide automation must not be used to remediate an explicitly scoped target.

### One-time credential setup

The apply workflow requires a repository secret named `TH_ADMIN_TOKEN`. Use a **dedicated fine-grained personal access token** with **All repositories** access and repository permission **Administration: write** when you want this control repository to manage current and future repositories on the account. The same permission is used to maintain the minimal public default-branch ruleset. Do not reuse or pipe the broad OAuth token from `gh auth token` into this secret.

Create the fine-grained token in GitHub account settings, then store that token as the `TH_ADMIN_TOKEN` Actions secret on `Yolol100/.github`. The workflow maps `TH_ADMIN_TOKEN` to `GH_TOKEN` only inside the apply steps. The token is consumed only by the apply job and is never committed to this repository.

### Profile pins

The desired personal-profile pin order is stored in `github-admin.json` under `profile.desired_pins`. CI reads the current public pin state through GitHub's documented GraphQL fields and warns when it differs.

GitHub currently documents personal pin changes through **Profile → Customize your pins → Save pins**. Its public GraphQL profile surface exposes `pinnedItems`, `pinnedItemsRemaining` and `viewerCanChangePinnedItems` for inspection, but no supported personal-profile pin write mutation is documented. For that reason this repository does not automate undocumented browser requests; it keeps the desired state machine-readable and verifies drift.

## Privacy

Plaats nooit tokens, wachtwoorden, privélogs, klantinhoud, medische gegevens, accountgegevens of productieexports in publieke issues, pull requests of artifacts.
