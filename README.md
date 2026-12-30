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

The D1 GitHub Actions workflow grants contents: read only and has no third-party actions. Its pull-request trigger targets the isolated integration branch. Because the repository default branch is intentionally left empty and untouched, GitHub may not schedule this workflow until the workflow file is present in the base branch. Do not solve that by changing the default branch or pushing workflow code directly to it.
