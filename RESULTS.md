# Results

Measured 26 Dec 2026 in Lagos. Synthetic labelled cases only.

## Local proof

* Tests: 44 passed, 0 failed.
* Demo checks: 4 scored.
* Patch: python_clamp_bounds resolved. FAIL_TO_PASS failed before and
  passed after. PASS_TO_PASS passed before and after.
* Trace: trace_good_lookup overall 1.0.
* SQL: sql_products_over_ten match true, rows desk and lamp.
* Video: video_product_demo overall 0.96769, F1 1.0, kappa 0.9447.
* Mean across the 4 demo checks: 0.991923.
* Ruby case: fixture, gold patch and commands verified by shape test.
  Ruby interpreter absent on the build machine, so execution was skipped
  locally. Continuous integration installs Ruby.

## Live model review

Both models received the same evidence pack: architecture, safeguards,
case counts, demo numbers, test count and stated limits. Neither received
secrets or assessment material.

* Gemini gemini 3.5 flash lite: verdict ACCEPT, score 99 of 100. Flag:
  Ruby execution skipped locally.
* Groq openai gpt oss 120b: verdict PASS, score 99.2 of 100. Flags:
  synthetic scope, Ruby execution skipped, environment scrubbing limits,
  path traversal handling.

Flag check by the builder: synthetic scope and Ruby execution are real
limits and stay in README.md. Path traversal refusal is implemented and
tested. Environment scrubbing is real but incomplete as isolation, so
SECURITY.md now states plainly that the runner is process isolation and
untrusted code needs a disposable container or virtual machine.

Model scores are reviewer opinions on an evidence pack. They are not
benchmark results and must not be quoted as accuracy.
