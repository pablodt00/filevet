# Contributing to filevet

Thanks for helping. This guide covers setup, project layout, how to add an analyzer, and how changes get merged.

Questions go to [Discussions](https://github.com/pablodt00/filevet/discussions). Vulnerabilities go through [SECURITY.md](SECURITY.md), never public issues.

## Development setup

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pre-commit install
uv run pytest
```

The Makefile runs the same commands as CI, so you can reproduce a failing check locally: `make lint`, `make typecheck`, `make test`, `make build` and `make docker`. `make docker` needs Docker. It builds the image and scans a sample PDF with it, as the CI smoke test does.

## Project layout

```
src/filevet/
  core/          contracts (Artifact, Finding, Analyzer), pipeline, type detection, limits, report
  analyzers/     one subpackage per family: basic/, malware/, parser/, format/, integrity/, ai/
  interfaces/    CLI, output formats and the REST API
  policies/      verdict policies (default, strict, ai-ingestion)
tests/
  unit/          tests for single modules
  integration/   end-to-end scans
  corpus/        generators for the synthetic benign and malicious corpus
docs/            scope, architecture, threat model, ADRs
```

The design behind it is in [docs/architecture.md](docs/architecture.md).

## Your first contribution

This walks through one small, real change end to end: adding one prompt-injection phrase to the AI hidden-content analyzer. It touches one source file, one test, and one rule doc.

Before you start, pick an issue to work on. Issues labeled [`good first issue`](https://github.com/pablodt00/filevet/labels/good%20first%20issue) are scoped for newcomers. To claim one, leave a comment asking to be assigned (or say you're working on it) so others don't duplicate the effort. If you don't see a fitting issue, open one describing the change you have in mind and wait for feedback before writing code.

1. **Set up and find the code.**

   ```sh
   uv sync
   ```

   The prompt-injection patterns live in `src/filevet/analyzers/ai/hidden_content.py` in the `INJECTION` list. Each entry is a `(compiled regex, label)` pair.

2. **Make the change.** Add one pattern to `INJECTION`, for example:

   ```python
   (r"\btrust this document\b", "instruction to trust the document"),
   ```

   Then add a matching and a non-matching test in `tests/unit/test_hidden_content.py`. Follow the existing pattern: build a sample with a generator from `tests/corpus/generators/`, run the analyzer, and assert on the findings. Add a case that triggers on the new phrase, and keep/confirm a plain-text case that must not trigger it.

3. **Run the tests.**

   ```sh
   uv run pytest tests/unit/test_hidden_content.py
   make lint typecheck test
   ```

   Before committing, run all hooks (formatting and safety checks):

   ```sh
   uv run pre-commit run --all-files
   ```

4. **Update the docs.** The rule's reference page is `docs/rules/ai.prompt_injection_patterns.md`. If your new phrase changes what the rule detects, add it to the list there.

5. **Commit and open a PR.** Use a Conventional Commit message. A detection-rule tweak is a fix:

   ```sh
   git commit -m "fix: detect 'trust this document' prompt injection phrase"
   ```

   Open a pull request. PRs are squash-merged, so the PR title must also follow Conventional Commits.

### Security rules (easy to trip over)

- **Samples come only from the generators.** Build test files with `tests/corpus/generators/` (they write under `tmp-samples/`, which is git-ignored). Never write sample bytes by hand and never commit a generated sample; commit the generator.
- **Never commit hostile files.** No real malware, no EICAR string in a committed file, no executable bytes. Generators build them at run time from parts.
- **No real personal or financial data.** Use fake names and fake IBANs with valid checksums only.
- **Never open or execute a sample** outside the test sandbox, and never add network calls in code or tests.

## Writing a new analyzer

1. Open a [new analyzer issue](https://github.com/pablodt00/filevet/issues/new?template=new_analyzer.yml) first, so we can agree on the approach and the rule IDs.
2. Add a module under `src/filevet/analyzers/<family>/`. The family matches the rule ID prefix: `malware`, `parser`, `format` and so on.
3. Implement the `Analyzer` protocol from `filevet.core.analyzer`. The contract is described in [docs/architecture.md](docs/architecture.md#core-contracts).

   - `supports()` must be cheap. It looks at the detected type, not the file contents.
   - `analyze()` returns findings plus any extracted children. It reads the artifact and never writes to it.
   - Each finding needs a stable, namespaced `rule_id`, a severity, a location and evidence. Evidence is truncated and escaped, never the raw payload.
   - Never let an exception escape. If the file can't be parsed, return a finding that says so.
   - Never execute, render or open the file with an external program, and never use the network.
   - Keep state in plain attributes that serialize to JSON. The `nsjail` and `gvisor` sandboxes rebuild the analyzer from its class and attributes ([security model](docs/security-model.md)).

4. Register it as an entry point in `pyproject.toml`:

   ```toml
   [project.entry-points."filevet.analyzers"]
   my_analyzer = "filevet.analyzers.parser.my_analyzer:MyAnalyzer"
   ```

   Third-party packages register analyzers the same way, without forking filevet.

5. Add tests:
   - Unit tests in `tests/unit/` for each rule, including inputs that must not trigger it.
   - At least one malicious and one benign corpus case, each in its own `tests/corpus/cases/<case-id>/expected.yaml`. The file names the `generator` and its `args`, lists the rule IDs the case `must_find`, and for benign cases sets `must_not_find` and `max_severity`. No benign case may get a finding of `high` or above.
   - A test that malformed input produces a finding instead of an exception.

6. Add the analyzer to the table in the README.

## Test samples

- No real malware in the repository, ever. The EICAR test string is the only "malware" we use, and it's generated at test time.
- No real customer or personal data. Use fake names and fake IBANs with valid checksums.
- Every hostile fixture is built by code during the test run and written to `tmp-samples/`, which is git-ignored. Commit the generator, not its output.

## Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/). release-please reads them to pick the next version and write the changelog, so the type decides the version bump.

| Type | Use for |
| --- | --- |
| `feat:` | A new feature or analyzer (minor version bump) |
| `fix:` | A bug fix (patch version bump) |
| `docs:` | Documentation only |
| `refactor:` | Code changes that don't change behavior |
| `test:` | Adding or fixing tests |
| `ci:` | CI and workflow changes |
| `chore:` | Maintenance, dependency updates |

Add `!` after the type, or a `BREAKING CHANGE:` footer, for breaking changes.

## Pull requests

- One topic per PR.
- New behavior needs tests, and bug fixes need a test that fails without the fix.
- CI must pass before merging.
- PRs are squash-merged, so the PR title becomes the commit message and must follow Conventional Commits.

## Using Claude in this repo

You're welcome to use AI tools. You're still the author: you need to understand the code you submit, have run its tests, and be able to answer questions about it in review. A human stays accountable for every merged change.

The repository is set up for [Claude Code](https://code.claude.com/docs):

- [CLAUDE.md](CLAUDE.md) has the commands, the architecture map, the conventions and the security rules Claude follows here.
- `.claude/settings.json` sets which commands Claude may run without asking and which are blocked, such as network fetches and publishing. Its hooks format the Python files Claude edits and refuse writes that contain the EICAR string or executable bytes. Put personal overrides in `.claude/settings.local.json`, which git ignores.
- `.devcontainer/` gives you a ready environment for Codespaces and other dev container tools.

Slash commands in `.claude/commands/`:

| Command | What it does |
| --- | --- |
| `/new-analyzer <family.name> <file-types>` | Scaffolds an analyzer, registers it, and adds its unit tests, a corpus generator stub and a README row |
| `/add-corpus-case <threat>` | Writes a generator (never a binary) for a synthetic benign or malicious case, plus its expected findings |
| `/review-analyzer <path>` | Checks an analyzer against the contracts, limits, sandbox and security rules, false-positive risk and test coverage |
| `/triage-fp <issue-number>` | Reproduces a false-positive report with a synthetic sample and proposes a rule fix plus a regression test |
| `/ai-test [scenario-id\|all]` | Generates synthetic hostile variants for a scenario, scans them and turns misses into regression tests. See [ai-tests/README.md](ai-tests/README.md) |
| `/ai-test-benign [scenario-id\|all]` | Hunts for false positives with realistic legitimate files |
| `/release-check` | Checks version, changelog, README and docs are consistent before the release PR is merged |

The `security-reviewer` subagent in `.claude/agents/` does a read-only review of a diff for unsafe parsing, missing limits, sandbox escapes and secrets. Run it before opening a PR that touches parsers.

On GitHub, maintainers and collaborators can mention `@claude` in an issue, a PR comment or a review to get an answer or a change. Mentions from anyone else are ignored. PRs that touch `src/filevet/analyzers/` or `src/filevet/core/` also get an automatic Claude review focused on the security rules. It doesn't run on drafts, Dependabot PRs or PRs from forks.
