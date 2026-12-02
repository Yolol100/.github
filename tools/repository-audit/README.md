# Repository Audit 2.1.0

A central, dependency-free read-only scanner for trusted Git snapshots. It complements the existing repository standards; it does not change repository metadata, permissions, source files, commits, or GitHub Actions settings. Use it from an authorized cloud workspace without a desktop browser or computer. Keep this implementation in one place.

## Scope and usage

Requires Python 3.10+ and Git for local checkout mode. Run the tests from this directory:

    python3 -m unittest -v

Scan a trusted, explicitly selected Git checkout (not the worktree contents):

    python3 extended_audit.py --repo project /approved/project HEAD

Compare two pinned commits in that checkout using the same scope and policy:

    python3 extended_audit.py --repo project /approved/project HEAD --base project /approved/project BASE_COMMIT_SHA

Use --deep for bounded Python function comparison and npm/Composer declared version-spec comparison. It reads pinned Git blobs, verifies their hashes, never executes the target code, and reports incomplete analysis explicitly. It does not cover untracked or uncommitted files.

A GitHub connector can acquire complete recursive Git tree metadata for multiple repositories at exact commit/tree SHAs. Provide the scanner a temporary JSON list of objects with repo, commit and tree (the complete Git Trees response). The caller must establish the commit/tree binding and authenticated source provenance; the scanner checks structure and completeness, not remote authentication.

    python3 extended_audit.py --manifest /approved/current-trees.json --base-manifest /approved/base-trees.json

Exit 0 = scan completed within requested scope (review findings may exist); 2 = blocked/incomplete; 3 = new unprotected members detected when --fail-on-new is explicitly enabled. Default is review-only. A changed path or mode can be reported as a new member.

## Detection layers

- Exact Git blob equality, file-name collisions, executable-mode differences and protected legacy/test/rollback paths from the original audit module.
- Exact workflow and dependency-configuration file duplicates, grouped separately.
- Comparison against a pinned baseline; new active copies of protected code are still signalled.
- Optional Python AST equality, relaxed token comparison and bounded near-miss function heuristics. The default minimum is 40 tokens, with near-miss threshold 0.85 and explicit caps on files, total bytes, functions, pairs and findings.
- Optional npm/Composer declared version-spec differences, fingerprinted without raw package names or version strings. They are advisory, not a dependency resolution, security or compatibility check.

Neither exact equality nor similarity authorizes deletion. Review entrypoints, imports, WordPress hooks, dynamic loading, manifests, tests, permissions, packaging, licenses, and runtime contracts before consolidation. Preserve the rollback-only repository and legacy migration source until their owners verify retirement. Sensitive-name filtering is not secret detection. Git metadata and fingerprints can be sensitive; keep actual results in a private, approved run workspace. No automatic delete, merge, publishing, secret transfer, installation or site mutation.

## Specialist integration

Controller: webactueel-workflow. Repository audit is a supporting capability, not a second controller. Designchecker remains browser QA, programmeren remains WordPress-plugin audit, Orchestrator remains guarded transport, Checklist remains rollback-only. Use an immutable reviewed source revision of this directory in a separate trusted checkout. Do not copy the implementation into every repository. A per-project caller must approve its exact target and scan scope. Use a reviewed base commit and collect evidence before deciding whether to gate new duplicate members. The current CI only tests this scanner with synthetic fixtures and a temporary Git repository; it does not scan customer projects or grant site access.

For multilingual code blocks, use a separately approved and version-pinned jscpd or PMD CPD runner. For JS/TS unused exports, files and dependencies use Knip with verified entrypoints and framework plugins; dynamic imports can make results incomplete. For dependency/security assurance use the existing specialist audit tools (e.g. Semgrep, Gitleaks, Trivy and SBOM tooling where applicable). SonarQube distinguishes new from existing code debt. None of these external detectors are automatically installed or invoked here. Do not report unexecuted external tools as passed.

Primary references:
- https://github.com/kucherenko/jscpd
- https://docs.pmd-code.org/pmd-doc-7.29.0/pmd_userdocs_cpd.html
- https://knip.dev/explanations/how-knip-works
- https://docs.sonarsource.com/sonarqube-server/user-guide/code-metrics/metrics-definition
- https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
- https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations

Release boundary: merge only after review and successful CI. The controller's installed skill, central admin configuration, existing workflows and all target repositories remain unchanged by this candidate. Rollback: reject or revert the isolated review commit; no existing source files are overwritten.

## Review queue (2.1.0)

    python3 review_plan.py --manifest /approved/current-trees.json --base-manifest /approved/base-trees.json --as-of YYYY-MM-DD

Use the trusted current date supplied by the controller. An optional --waivers file contains a JSON array with exact group fingerprint, ticket (owner/repo#number), expires (ISO date), and reason (compatibility, migration, distribution, or independent_runtime). The maximum forward horizon is 90 days. Changed group membership invalidates the match. Ticket references are declared, not authenticated owner approvals; expired and unmatched declarations are reported. No waiver suppresses the new-active-member gate. The four review priorities distinguish new active copies, existing active copies, mixed protected/active groups and fully protected groups. Every row requires owner, entrypoint, dependency, license, packaging and rollback/regression review; no automatic deletion is allowed. Use --fail-on-new only as an explicitly approved opt-in gate. Findings remain private run evidence.
