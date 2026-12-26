![RepoProof cover](assets/cover.webp)

# RepoProof

Proof before praise. RepoProof checks whether a repository patch, an agent
trace, a SQL answer and a video annotation set actually hold up under
reproducible tests.

Live console: https://sharif899.github.io/RepoProof/

## Proof first

* Production code: 3,997 lines. Python package 2,975 lines. Web console
  1,022 lines.
* Tests: 44 tests passing locally. Continuous integration runs the same
  suite, the proof demo and a web script syntax check.
* Synthetic labelled cases: 4 patch cases across Python, Ruby and Node,
  2 trace cases, 2 SQL cases and 1 video case.
* Demo result on 26 Dec 2026: patch resolved, trace score 1.0, SQL match
  true, video score 0.96769, mean 0.991923 across 4 checks.
* Live model review on 26 Dec 2026: Gemini gemini 3.5 flash lite returned
  ACCEPT and Groq openai gpt oss 120b returned PASS on the evidence pack.
  Both flagged synthetic scope. Their scores are review opinions, not
  benchmark results, and RESULTS.md records them that way.

## What it checks

1. Patch reproduction. A fixture is copied to a fresh folder, tests run
   before the patch, the unified diff is applied with path traversal
   refusal, then tests run again. A case resolves only when every
   FAIL_TO_PASS check flips and every PASS_TO_PASS check stays green.
   Half fixes fail in public, with the failing phase named.
2. Agent traces. Tool sequence, argument shape, JSON payloads, SQL safety,
   repeated action loops and unsafe command shapes are scored
   deterministically. Unmeasured components report as unmeasured instead
   of earning silent credit.
3. SQL answers. Candidate and expected queries run read only on the same
   SQLite database and row sets compare with missing and extra rows named.
   Writes, stacked statements and tables outside the allowlist are refused.
4. Video annotation quality. Temporal intersection over union, greedy
   strongest overlap matching, label agreement, Cohen kappa, coverage,
   gaps, overlaps and a bounded frame sampling plan.
5. Score discipline. Group means with denominators, pass rates, percentile,
   calibration error and pass at k. Reports carry a SHA 256 fingerprint.
6. Audit store. Every recorded run joins a hash chain in SQLite. Editing a
   stored payload breaks verification, and a test proves it.
7. Model providers. Gemini and Groq adapters read keys from the
   environment only, demand strict JSON and redact secrets from errors.
   Deterministic checks stay in charge. Models review evidence, they do
   not replace tests.

## Run it

Python 3.11 or newer. No runtime dependencies.

```bash
python3 -m unittest discover -s tests -v
python3 -m repoproof demo
python3 -m repoproof trace
python3 -m repoproof video
python3 -m repoproof sql
python3 -m repoproof serve
```

The web console in docs runs fully in the browser. Paste a trace, two
annotation sets, a patch or SQL and JSON, then export a fingerprinted
report. Pasted content never leaves the page and raw input is not copied
into the exported report.

## Architecture choices and tradeoffs

* Standard library only. The toolkit installs anywhere and stays free.
  The cost is hand written metrics, kept small, deterministic and tested.
* Process isolation, not a security sandbox. Test scripts run with an
  allowlisted command shape, a timeout, capped output and a scrubbed
  environment. A hostile script can still touch the filesystem and
  network of the account running it, so untrusted repositories belong in
  a disposable container or virtual machine. SECURITY.md states this in
  full.
* Synthetic cases first. Original labelled fixtures prove the harness
  without copying any hiring assessment or benchmark item. They cannot
  prove performance on real repositories, and no such claim is made.
* Ruby is a first class case language. The Ruby fixture, gold patch and
  test commands ship in the dataset. Ruby was not installed on the build
  machine, so local execution of that case was skipped and the shape was
  tested instead. Continuous integration installs Ruby and runs it.

## Honest limits

* Four synthetic patch cases are a harness proof, not a benchmark score.
* Trace scoring checks structure and safety signals. It cannot know
  whether a final answer is true.
* SQL comparison proves row equality on one database state. Other states
  can separate queries that match here.
* Video quality uses supplied segment labels. It does not watch pixels.
* Model review opinions are recorded with their flags. They are second
  eyes, never ground truth.

## Roadmap

1. Permissioned real repository cases with published denominators.
2. Container runner profile for untrusted patches.
3. Blind human calibration for trace and video rubrics.
4. More languages where the test command stays allowlisted and honest.

## Built by

Sherif Olabode, Senior AI Evaluator and Software Engineer in Lagos.
RepoProof is independent portfolio work. It contains no hiring assessment
questions or answers.

GitHub: https://github.com/Sharif899
Portfolio: https://0xninofi.vercel.app

MIT licensed. Contributions welcome. See CONTRIBUTING.md.
