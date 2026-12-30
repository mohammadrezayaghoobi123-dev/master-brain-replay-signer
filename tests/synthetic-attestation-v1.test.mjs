import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import {
  PREDICATE_TYPE,
  EXPECTED_SIGNER_REPOSITORY_ID,
  EXPECTED_SIGNER_WORKFLOW_IDENTITY,
  buildSyntheticPredicate,
  verifySyntheticAttestationResult,
} from '../src/synthetic-attestation-v1.mjs';
import { EXPECTED_FIXTURE_SHA256 } from '../src/validate-synthetic.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const fixtureBytes = await readFile(resolve(here, '../fixtures/synthetic-replay-event-v1.json'));
const fixture = JSON.parse(fixtureBytes.toString('utf8'));
const digest = EXPECTED_FIXTURE_SHA256;

function validVerification() {
  const predicate = buildSyntheticPredicate(fixtureBytes);
  return [{
    attestation: {
      bundle: {
        verificationMaterial: {
          tlogEntries: [{
            kindVersion: { kind: 'dsse', version: '0.0.1' },
            logIndex: '12345',
            logId: { keyId: 'synthetic-test-log-key-id' },
            inclusionPromise: { signedEntryTimestamp: 'synthetic-test-set' },
            inclusionProof: {
              logIndex: '12345',
              rootHash: 'synthetic-test-root-hash',
              treeSize: '12346',
              hashes: ['synthetic-test-inclusion-hash'],
              checkpoint: { envelope: 'synthetic-test-signed-checkpoint' },
            },
          }],
        },
      },
    },
    verificationResult: {
      signature: {
        certificate: {
          sourceRepositoryIdentifier: Number(EXPECTED_SIGNER_REPOSITORY_ID),
          subjectAlternativeName: EXPECTED_SIGNER_WORKFLOW_IDENTITY,
        },
      },
      verifiedTimestamps: [{ kind: 'transparency-log', integratedTime: 1798650000 }],
      statement: {
        subject: [{ name: 'fixtures/synthetic-replay-event-v1.json', digest: { sha256: digest } }],
        predicateType: PREDICATE_TYPE,
        predicate,
      },
    },
  }];
}

function expectCode(fn, code) {
  assert.throws(fn, (error) => error?.code === code);
}

test('builds one fixed synthetic-only predicate from the pinned fixture', () => {
  const predicate = buildSyntheticPredicate(fixtureBytes);
  assert.deepEqual(predicate, {
    schemaVersion: 1,
    publicationScope: 'single-approved-synthetic-event',
    fixtureSha256: digest,
    eventHash: fixture.event_hash,
    canonicalUtf8: fixture.canonical_utf8,
    event: fixture.event,
    synthetic: true,
    environment: 'non-production',
  });
});

test('verifies exact signer repository, subject digest, public timestamp and event predicate', () => {
  const report = verifySyntheticAttestationResult(validVerification(), fixtureBytes);
  assert.deepEqual(report, {
    status: 'VERIFIED',
    signer_repository_id: EXPECTED_SIGNER_REPOSITORY_ID,
    predicate_type: PREDICATE_TYPE,
    fixture_sha256: digest,
    event_hash: fixture.event_hash,
    verified_timestamp_count: 1,
    rekor_log_index: '12345',
    rekor_tree_size: '12346',
    rekor_inclusion_hash_count: 1,
  });
});

test('rejects malformed or missing verification results', () => {
  expectCode(() => verifySyntheticAttestationResult('not-json', fixtureBytes), 'VERIFICATION_JSON_INVALID');
  expectCode(() => verifySyntheticAttestationResult({}, fixtureBytes), 'VERIFICATION_RESULT_INVALID');
  expectCode(() => verifySyntheticAttestationResult([], fixtureBytes), 'ATTESTATION_CARDINALITY_INVALID');
});

test('rejects signer repository identity mismatch', () => {
  const result = validVerification();
  result[0].verificationResult.signature.certificate.sourceRepositoryIdentifier = 1;
  expectCode(() => verifySyntheticAttestationResult(result, fixtureBytes), 'SIGNER_REPOSITORY_ID_MISMATCH');
});

test('rejects absent public transparency timestamp evidence', () => {
  const result = validVerification();
  result[0].verificationResult.verifiedTimestamps = [];
  expectCode(() => verifySyntheticAttestationResult(result, fixtureBytes), 'PUBLIC_TRANSPARENCY_TIMESTAMP_MISSING');
});

test('rejects missing Rekor inclusion proof', () => {
  const result = validVerification();
  delete result[0].attestation.bundle.verificationMaterial.tlogEntries[0].inclusionProof;
  expectCode(() => verifySyntheticAttestationResult(result, fixtureBytes), 'REKOR_INCLUSION_PROOF_MISSING');
});

test('rejects signer workflow identity mismatch', () => {
  const result = validVerification();
  result[0].verificationResult.signature.certificate.subjectAlternativeName = 'https://github.com/attacker/repo/workflow.yml@refs/heads/integration';
  expectCode(() => verifySyntheticAttestationResult(result, fixtureBytes), 'SIGNER_WORKFLOW_IDENTITY_MISMATCH');
});

test('rejects subject digest mismatch and extra subjects', () => {
  const wrongDigest = validVerification();
  wrongDigest[0].verificationResult.statement.subject[0].digest.sha256 = '0'.repeat(64);
  expectCode(() => verifySyntheticAttestationResult(wrongDigest, fixtureBytes), 'SUBJECT_DIGEST_MISMATCH');
  const extraSubject = validVerification();
  extraSubject[0].verificationResult.statement.subject.push(extraSubject[0].verificationResult.statement.subject[0]);
  expectCode(() => verifySyntheticAttestationResult(extraSubject, fixtureBytes), 'SUBJECT_CARDINALITY_INVALID');
});

test('rejects predicate type, policy, extra-field and event tampering', () => {
  const wrongType = validVerification();
  wrongType[0].verificationResult.statement.predicateType = 'https://example.invalid/other';
  expectCode(() => verifySyntheticAttestationResult(wrongType, fixtureBytes), 'ATTESTATION_CARDINALITY_INVALID');

  const wrongPolicy = structuredClone(validVerification());
  wrongPolicy[0].verificationResult.statement.predicate.synthetic = false;
  expectCode(() => verifySyntheticAttestationResult(wrongPolicy, fixtureBytes), 'PREDICATE_POLICY_MISMATCH');

  const extra = structuredClone(validVerification());
  extra[0].verificationResult.statement.predicate.unapproved = true;
  expectCode(() => verifySyntheticAttestationResult(extra, fixtureBytes), 'PREDICATE_FIELDS_INVALID');

  const wrongEvent = structuredClone(validVerification());
  wrongEvent[0].verificationResult.statement.predicate.event.operation_id = 'synthetic-op-000000000002';
  expectCode(() => verifySyntheticAttestationResult(wrongEvent, fixtureBytes), 'ATTESTED_EVENT_MISMATCH');
});

test('verifier source is local-only and does not fetch remote data itself', async () => {
  const source = await readFile(resolve(here, '../src/synthetic-attestation-v1.mjs'), 'utf8');
  assert.equal(source.includes('fetch('), false);
  assert.equal(source.includes('node:http'), false);
  assert.equal(source.includes('node:https'), false);
});
