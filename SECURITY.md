# Security

## Runner boundary

RepoProof runs test scripts from a copied fixture with an allowlisted
command shape, a timeout, capped output and a scrubbed environment.
That is process isolation for trusted fixtures. It is not a security
sandbox. A hostile Python, Ruby or Node script can still read files and
use the network as the account running RepoProof.

Run untrusted repositories and patches inside a disposable container or
virtual machine with no credentials mounted. Never run RepoProof against
a patch you would not execute yourself on the same machine.

## Patch boundary

Unified diff paths are validated before writing. Absolute paths, parent
traversal and repository metadata paths are refused. Context must match
exactly or the patch is refused. A test proves traversal refusal.

## Data boundary

* Provider keys come from environment variables only and are never stored
  in reports.
* Stored payloads and error details pass through secret redaction.
* SQL checks open SQLite read only and refuse writes and stacked
  statements.
* The web console renders pasted content through text nodes under a
  strict content security policy and exports fingerprints, not raw input.

## Reporting

Open a GitHub issue for a suspected flaw. Do not include real secrets,
private repository content or assessment material in the report.
