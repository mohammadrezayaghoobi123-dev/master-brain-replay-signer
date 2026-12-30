# D1 Signer Workflow Contract v1

**Status:** Validation-only / Draft. No signer identity is minted, no public transparency entry is written, and no external service is contacted.

## 1. Caller boundary

The caller supplies only an opaque operation_id. The CLI accepts exactly --operation-id <value> and rejects all other arguments. Event bytes, digest, namespace, identity, shard, sequence, predecessor, signer identity, and key identifiers are not caller inputs.

D1 reads one fixed local fixture from fixtures/synthetic-replay-event-v1.json. The fixture content is pinned by EXPECTED_FIXTURE_SHA256 after normalizing CRLF line endings to LF so the same reviewed content hashes identically on Windows and Linux. Invalid UTF-8, a byte-order mark, lone carriage returns, or any other content mutation fail closed. The expected hash is a fixed module constant and cannot be overridden by callers.

## 2. Frozen Replay Event v1 schema

The event contains exactly these own enumerable data fields:

- schema_version = integer 1.
- namespace = non-empty well-formed Unicode, at most 128 UTF-8 bytes.
- shard_map_version = replay-registry-v1.
- shard_id = one of replay-registry-v1-shard-00 through -31, independently recomputed from identity.
- epoch and sequence = positive safe integers.
- previous_event_hash and record_sha256 = lowercase 64-character SHA-256 hex.
- operation_id = 16–128 ASCII characters matching the pinned identifier grammar.
- identity = exact object with issuer, workflow_identity, repository_id, run_id, run_attempt; text fields are bounded Unicode (2,048 UTF-8 bytes maximum), numeric fields are positive safe integers.
- outcome = CONSUMED, REPLAY, or IDENTITY_CONFLICT.
- signer_id and key_id = non-empty well-formed Unicode, at most 128 UTF-8 bytes.

Unknown fields, missing fields, symbols, accessors, exotic prototypes, malformed Unicode, control characters, invalid integers, and invalid hashes are rejected. Sequence 1 must use the all-zero genesis predecessor.

### Shard assignment

Compute SHA-256 over compact JSON serialization of:

["replay-registry-v1", issuer, workflow_identity, repository_id, run_id, run_attempt]

Interpret the first four digest bytes as an unsigned big-endian integer, modulo 32, then format the exact two-digit shard identifier. The validator independently recomputes and compares the shard.

### Canonical encoding and event hash

The canonical tuple is:

["master-brain-replay-event-v1", schema_version, namespace, shard_map_version, shard_id, epoch, sequence, previous_event_hash, operation_id, [issuer, workflow_identity, repository_id, run_id, run_attempt], record_sha256, outcome, signer_id, key_id]

Canonical bytes are UTF-8 of compact JSON serialization of that tuple. This is the versioned Master Brain tuple encoding; it is not a claim of generic RFC 8785 compatibility.

The event hash is SHA-256 of UTF8("master-brain-replay-event-hash-v1\0") concatenated with canonical bytes.

## 3. Synthetic-only policy

The fixture wrapper must contain exactly synthetic=true, environment=non-production, event, canonical_utf8, and event_hash. The event namespace, identity tuple, signer ID, key ID, operation ID, epoch, sequence, predecessor, outcome, and record digest are pinned to fabricated values. No real user, tenant, repository, workflow run, credential, key, or Production metadata is included.

The validation report is redacted. Success returns only status, operation ID, event hash, and normalized fixture SHA-256. Failure returns stable error codes only. The event body and identity are never printed.

## 4. D1 workflow permissions and behavior

The GitHub Actions workflow runs tests and local fixture validation only. It grants contents: read and no other permission. It has no third-party actions, OIDC token, attestation permission, artifact metadata write permission, cloud credential, or publication step. The validator reads a fixed local file and has no network client.

The workflow targets pull requests into integration and manual dispatch. Exact PR HEAD da8497495fc19dc555f6756ac494ec64094ee29b was verified by GitHub Actions run 52772312909: SUCCESS. All six workflow steps completed successfully, including Node tests and pinned synthetic validation.

## 5. Repository branch governance note

The repository was created empty. When the first non-default branch was pushed, GitHub automatically selected integration as the repository default branch. It contains only the one-line bootstrap README; the D1 implementation remains in Draft PR #1 and is not merged. The main branch does not exist and has not been created or modified.

An attempt to restore the default branch name to main without creating a main ref was rejected by GitHub because the branch does not exist. No main branch was created. This automatic default-branch selection is a governance exception; do not change the default branch, create main, or push implementation directly to integration without separate authorization.

## 6. D2 is a separate trust-root change

D2 is not implemented here. A later separately reviewed change may add the minimum OIDC and attestation-write permissions to a dedicated protected workflow, pinned to an exact repository, workflow path, protected ref, and commit. It must publish only the exact approved synthetic fixture once and independently verify the complete Sigstore bundle, signer identity, predicate recovery, Rekor entry, signed checkpoint, and inclusion proof. No real event may be published under this approval.

Any D2 permission or workflow change requires its own Draft PR and exact-head verification. D1 cannot sign or publish by construction.

## 7. Failure semantics and status

Any schema, fixture pin, operation ID, synthetic policy, canonical byte, shard, hash, or runtime mismatch fails closed. Ambiguous or missing evidence is never treated as success.

anti_replay_status=NOT_IMPLEMENTED remains the required status until the live Witness, independent Anchor, durable recovery, and proof-verification path are implemented and qualified. D1 tests do not establish live anti-replay, durable storage, key custody, or Production readiness.
