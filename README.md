# dotnet-gap-probe

**Intentionally vulnerable** ASP.NET Core (net10.0) code for finding **false negatives and false positives** in the
C# SAST taint rules. Do not deploy.

It probes 7 rules: `cs/sql-injection`, `cs/command-line-injection`, `cs/path-injection`, `cs/web/xss`,
`cs/web/unvalidated-url-redirection`, `cs/information-exposure-through-exception`, `cs/log-forging`.

## Two layers, so a gap tells you *where* to fix

| Layer | Where | What varies | A miss / false alarm means |
|---|---|---|---|
| **engine** | `Controllers/EngineGapsController.cs`, `Engine/*.cs` | only the data-flow shape (dispatch, lambdas, fields, collections, out-params, sources, sensitivity); the sink is always `SqlCommand` ctor | fix the **engine** (data-flow propagation) |
| **rule** | `Controllers/*RulesController.cs` | sink APIs, source APIs, sanitizers, guards | fix the **rule** (its sink / source / sanitizer models) |

## Labels

Every probed sink line ends with a machine-readable marker:

    // @expect <rule-id> <TP|SAFE> <case-id> <engine|rule>:<topic>

- `TP`: the line **is** vulnerable. A finding there is a TP, no finding is a **FN**.
- `SAFE`: the line is **not** vulnerable (sanitized, guarded, safe API, non-string). A finding there is a **FP**, no finding is a TN.

Labels state whether the code is really exploitable. They do not encode what CodeQL happens to report. Running
CodeQL on this repo separates parity gaps (CodeQL misses the case too) from gaps where the tool under test falls behind.

## Run

1. Build it: `dotnet build` (net10.0).
2. Scan the repository with the SAST tool under test.
3. Export the findings as a tab-separated file, one finding per row, with the columns
   `ruleId, severity, cwe, title, path, line, col, endLine, endCol, nodeId, message`
   (only `ruleId`, `path` and `line` are used).
4. Score it against the markers:

       python3 tools/scorecard.py <repo-root> <findings.tsv> [--md scorecard.md]

To compare against the baseline, diff the scorecard with `BASELINE-SCORECARD.md`.

## Adding a case

Put the sink on a **single-line statement** (findings anchor at the statement's first line), add the marker on that
same line, and give the case a new id. Keep engine cases on the `SqlCommand` sink, so a result there only ever
reflects data flow.
