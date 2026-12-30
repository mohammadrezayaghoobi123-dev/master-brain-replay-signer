# D2 Synthetic Sigstore Anchor Contract

**Status:** Draft / publication workflow not yet executable under current branch governance.

## Authorization boundary

The user explicitly approved permanent public disclosure of exactly one fabricated, non-sensitive synthetic Replay Event v1 fixture. This approval does not cover real user, tenant, repository workflow, key, credential, or Production metadata.

The only publication subject is `fixtures/synthetic-replay-event-v1.json`, whose content is pinned by the D1 constant `EXPECTED_FIXTURE_SHA256`. The custom predicate carries the complete synthetic event envelope, canonical tuple, event hash, synthetic marker, non-production marker, and fixed publication scope.

## D2 implementation

- GitHub Actions `workflow_dispatch` is the only event allowed to publish.
- The publication job requires the exact repository, default `integration` ref, actor `mohammadrezayaghoobi123-dev`, and explicit input `PUBLISH_ONLY_APPROVED_SYNTHETIC`.
- Pull-request runs receive only `contents: read`; the publishing job is skipped.
- Only the publication job receives `id-token: write`, `attestations: write`, and `artifact-metadata: write`.
- A repository-wide concurrency group serializes publication attempts. Before signing, the workflow queries the GitHub Attestations API for the exact subject digest and custom predicate type and refuses publication if any matching attestation already exists. After signing, it requires exactly one matching repository attestation.
- `actions/attest` is pinned to immutable commit `1e69f48acb82d1966a394da916b4c1698aa569d6` (v4.2.2).
- The public signer repository causes GitHub Artifact Attestations to use the Sigstore Public Good Instance and public transparency log.
- The workflow verifies the artifact with GitHub CLI using exact repository and signer-workflow identity, then validates the immutable repository ID, exact certificate SAN for the workflow/ref, subject digest, predicate type, full event contents, and non-empty verified timestamp evidence. The returned Sigstore bundle must also contain a DSSE Rekor tlog entry with a signed entry timestamp, inclusion proof hashes, and signed checkpoint envelope.
- The verifier emits only a redacted PASS report.

## Current execution blocker

GitHub requires a `workflow_dispatch` workflow to exist on the repository's default branch before it can be dispatched. The repository default is currently `integration`, whose bootstrap branch intentionally does not contain this workflow. The D2 PR can run its pull-request validation job, but the publication job cannot be dispatched until the workflow is integrated into the default branch.

The project governance prohibits changing the default branch or merging into it without explicit authorization. Therefore this PR does not attempt a publication, does not create a public Rekor entry, and remains Draft. No default/Main/Production branch was modified.

## Verification semantics

The publication workflow treats the attestation as untrusted until `gh attestation verify` succeeds with the exact repository and signer workflow. The subsequent local verifier requires:
- repository ID `1518185624`;
- exactly one attestation matching the fixed predicate type;
- non-empty verified timestamp evidence from the GitHub/Sigstore verification result;
- exactly one subject with the pinned fixture SHA-256;
- exact predicate keys and fixed synthetic/non-production scope;
- canonical event bytes and event hash identical to the pinned D1 fixture.

A successful D2 attestation proves only the publication of this synthetic event. It does not prove a live Witness, durable Registry, operational anti-replay, key custody for production, recovery, anti-rollback, or Production readiness.

`anti_replay_status=NOT_IMPLEMENTED` remains mandatory until the real Witness/Anchor/Registry protocol is integrated and qualified.
