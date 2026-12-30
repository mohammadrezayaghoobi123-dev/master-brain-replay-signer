# Master Brain Replay Signer

Independent public trust-boundary repository for the Master Brain Replay Registry.

## Current phase: D1 validation-only

This repository currently validates one exact, fabricated Replay Event v1 fixture. It does not sign events, fetch from a live Witness, call Sigstore or Rekor, publish attestations, or establish operational anti-replay protection.

- No OIDC token permission.
- No attestation-write permission.
- No external network client in the validator.
- No secrets, private keys, real tenant identities, or Production events.
- The only accepted operation ID is synthetic-op-000000000001.

See docs/D1-SIGNER-CONTRACT.md.

## Local verification

Requires Node.js 20 or later. No third-party npm dependencies are required.

    npm test
    npm run validate:synthetic

## Branch governance note

This repository was created empty. When the first non-default branch was pushed, GitHub automatically selected integration as the repository default branch. That branch contains only the one-line bootstrap README and no D1 implementation. The main branch does not exist and has not been created or modified. An attempt to restore the default branch name to main was rejected because no main ref exists. No main branch was created to avoid violating the no-Main/default-change rule.

The D1 implementation remains on feat/d1-synthetic-replay-event-validator in Draft PR #1. Do not push implementation code directly to integration or create a main branch without separate authorization.

## Phase D2

The synthetic-only Sigstore Anchor workflow and local proof verifier are in Draft PR #2. The workflow never publishes on branch pushes or pull requests. Publication is restricted to the explicitly approved synthetic fixture, the default `integration` ref, and a manual dispatch by the repository owner. No public attestation has been emitted.