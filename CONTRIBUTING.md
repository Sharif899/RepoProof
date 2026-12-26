# Contributing

RepoProof welcomes small, tested improvements.

## Setup

Python 3.11 or newer is enough. There are no runtime dependencies.

```bash
python3 -m unittest discover -s tests -v
python3 -m repoproof demo --out results
```

## Rules that protect proof

1. Never present synthetic cases as real benchmark results. Label their source.
2. Never add assessment questions or answers from a hiring platform.
3. Deterministic checks come before model judgement.
4. Every score needs a denominator, an outcome count and a stated limit.
5. Hostile paths, commands, JSON, SQL and markup are test cases, not edge cases.
6. Secrets never enter fixtures, reports, logs or commits.

## Good first work

Open an issue with one scoped case, the expected verdict and the command that
proves it. A pull request should include the test that failed before the fix.
