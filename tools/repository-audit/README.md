# Repository Audit 2.3.0

A central read-only scanner with a dependency-free metadata core and an optional pinned lexical scanner for trusted Git snapshots. It complements the existing repository standards; it does not change repository metadata, permissions, source files, commits, or GitHub Actions settings. Use it from an authorized cloud workspace without a desktop browser or computer. Keep this implementation in one place.

## Scope and usage

Requires Python 3.10+ and Git for local checkout mode. Run the tests from this directory:

    python3 -m unittest -v test_duplicate_audit test_extended_audit test_review_plan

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

## Optional multilingual lexical analysis (2.2.0)

The independent lexical scanner is opt-in. It compares windows of at least 40 language tokens spanning at least five lines using SHA-256 token fingerprints and exact sequence comparison. It covers PHP, JavaScript (including mjs/cjs), TypeScript, JSX, TSX, Lua, Bash, PowerShell and Python. Python AST analysis remains separate in extended_audit.py. Pools are kept separate; this is lexical review evidence, not semantic equivalence, syntax validation or unused-code proof. Optional normalized comparison treats identifiers and literals as placeholders and is advisory only. Protected legacy and test paths remain protected. No automatic refactor, deletion, target execution, checkout, or network access occurs.

In a trusted isolated Linux workspace with an approved installed wheel:

    python3 -m venv /approved/lexer-venv
    /approved/lexer-venv/bin/python -m pip --isolated install --disable-pip-version-check --no-cache-dir --no-deps --only-binary=:all: --require-hashes --index-url https://pypi.org/simple -r requirements-lexers.txt
    /approved/lexer-venv/bin/python -m unittest -v test_multilingual_audit
    /approved/lexer-venv/bin/python multilingual_audit.py --repo project /approved/project HEAD --normalized

The wheel is pinned to the locally verified Pygments 2.20.0, not an automatically moving version; verify new versions and advisories before changing the pin. The built-in lexers run one at a time in a separate Python process with a 5-second wall timeout, 3-second CPU limit, 256 MiB address-space limit and bounded input/tokens. Startup hooks and project imports are not loaded by the worker. There is a 120-second acquisition deadline as well as deterministic file, byte, token, match and comparison budgets. Bounded scans report PARTIAL/exit 2 when input, limits or a runtime error prevent completion. The resource constraints require a supported Unix runtime; tested on Linux only. These measures are not an OS sandbox and do not authorize execution on untrusted services. No source text or raw identifiers/literals are printed; report paths and fingerprints still require private handling. Only trusted, pinned Git snapshots are supported. Worktree changes and untracked files are not included. Lexer matching can ignore meaningful whitespace/comments and can miss clones; do not infer safe removal.

The separate GitHub Actions lexer job installs only the hash-locked wheel in a temporary venv with contents: read, no saved credentials, no admin secret and synthetic/temporary Git fixtures only. The core suite remains dependency-free. No target repository or public audit report is uploaded.

References: https://pygments.org/docs/lexers/ ; https://pygments.org/docs/security/ ; https://pypi.org/project/Pygments/2.20.0/ ; https://jscpd.dev/concepts/how-detection-works .

## Portfolio review across batches (2.3.0)

    python3 -B portfolio_audit.py --repo project /approved/project COMMIT_SHA --batch-size 40 --normalized

Repeat --repo LABEL ROOT COMMIT_SHA for authorized, already present trusted Git repositories. The temporary SQLite index compares every processed batch and repository within one invocation. Per-file receipts give the pinned blob, outcome and bounded diagnostic code; scope hash binds the input inventory and policy. Each input file must be a supported tracked blob. No acquisition, checkout, target-code execution, publication, deletion, or automatic refactoring. Report paths and fingerprints remain private. A GENERATED_OR_VENDOR_CANDIDATE hint is advisory. Fixed overlapping token-window groups are not independent maximal clones, semantic equivalence, or safe-removal findings. Inspect actual source and verify dependencies and relevant behavior before changing code.

Limits: 2,000 attempted files, 24 MiB source bytes, 2 million windows, 512 MiB SQLite main database, 510-second scan and 60-second comparison budgets. The initial Git inventory and individual bounded reads can add time; the database limit is not a total disk quota for SQLite helper files. The existing 256 KiB per-file and 20,000-token lexer limits, 5-second wall timeout, 3-second CPU and 256 MiB address-space limits remain. No weakened fallback. Exit 2/PARTIAL explicitly reports incomplete eligible-file coverage or comparison. Unsupported extensions and sensitive-name exclusions are counted separately; complete means only the declared scope. Python lexical analysis is separate from Python AST analysis. Whitespace/comment filtering may lose meaningful differences. This is not an OS sandbox and does not allow untrusted repository execution. No durable resume or full unused-code analysis is claimed.

    python3 -B -m unittest -v test_multilingual_audit test_portfolio_audit

CI runs only generic synthetic fixtures and temporary Git repositories, not customer targets. The existing dependency-free core and hash-pinned optional lexer wheel remain unchanged.
