import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { canonicalizeReplayEvent } from './replay-event-v1.mjs';
import {
  EXPECTED_FIXTURE_SHA256,
  SYNTHETIC_OPERATION_ID,
  validateSyntheticFixture,
} from './validate-synthetic.mjs';

export const PREDICATE_TYPE = 'https://github.com/mohammadrezayaghoobi123-dev/master-brain-replay-signer/attestations/replay-event/v1';
export const EXPECTED_SIGNER_REPOSITORY_ID = '1518185624';
export const EXPECTED_SIGNER_WORKFLOW_IDENTITY = 'https://github.com/mohammadrezayaghoobi123-dev/master-brain-replay-signer/.github/workflows/d2-synthetic-publication.yml@refs/heads/integration';
const EXPECTED_PREDICATE_KEYS = [
  'schemaVersion', 'publicationScope', 'fixtureSha256', 'eventHash',
  'canonicalUtf8', 'event', 'synthetic', 'environment',
];

function fail(code) {
  const error = new Error(code);
  error.code = code;
  throw error;
}

function readFixture(rawBytes) {
  const report = validateSyntheticFixture(rawBytes, SYNTHETIC_OPERATION_ID);
  let fixture;
  try {
    fixture = JSON.parse(Buffer.from(rawBytes).toString('utf8').replace(/\r\n/g, '\n'));
  } catch {
    fail('FIXTURE_JSON_INVALID');
  }
  if (fixture.synthetic !== true || fixture.environment !== 'non-production') fail('FIXTURE_NOT_SYNTHETIC');
  return { fixture, report };
}

export function buildSyntheticPredicate(rawBytes) {
  const { fixture, report } = readFixture(rawBytes);
  const canonical = canonicalizeReplayEvent(fixture.event);
  if (canonical.eventHash !== report.event_hash || canonical.canonicalUtf8 !== fixture.canonical_utf8) {
    fail('FIXTURE_CANONICAL_MISMATCH');
  }
  return Object.freeze({
    schemaVersion: 1,
    publicationScope: 'single-approved-synthetic-event',
    fixtureSha256: report.fixture_sha256,
    eventHash: canonical.eventHash,
    canonicalUtf8: canonical.canonicalUtf8,
    event: fixture.event,
    synthetic: true,
    environment: 'non-production',
  });
}

function parseVerificationInput(input) {
  if (typeof input === 'string') {
    try { return JSON.parse(input); } catch { fail('VERIFICATION_JSON_INVALID'); }
  }
  return input;
}

export function verifySyntheticAttestationResult(input, rawFixtureBytes) {
  const resultSet = parseVerificationInput(input);
  if (!Array.isArray(resultSet)) fail('VERIFICATION_RESULT_INVALID');
  const matches = resultSet.filter((item) =>
    item?.verificationResult?.statement?.predicateType === PREDICATE_TYPE
  );
  if (matches.length !== 1) fail('ATTESTATION_CARDINALITY_INVALID');

  const verified = matches[0].verificationResult;
  const certificate = verified?.signature?.certificate;
  if (!certificate || String(certificate.sourceRepositoryIdentifier) !== EXPECTED_SIGNER_REPOSITORY_ID) {
    fail('SIGNER_REPOSITORY_ID_MISMATCH');
  }
  if (certificate.subjectAlternativeName !== EXPECTED_SIGNER_WORKFLOW_IDENTITY) {
    fail('SIGNER_WORKFLOW_IDENTITY_MISMATCH');
  }
  const attestation = matches[0].attestation;
  const bundle = attestation?.bundle ?? attestation;
  const tlogEntries = bundle?.verificationMaterial?.tlogEntries;
  const rekorEntry = Array.isArray(tlogEntries) ? tlogEntries.find((entry) =>
    entry?.kindVersion?.kind === 'dsse' &&
    (typeof entry.logIndex === 'string' || typeof entry.logIndex === 'number') &&
    typeof entry.logId?.keyId === 'string' &&
    typeof entry.inclusionPromise?.signedEntryTimestamp === 'string' &&
    typeof entry.inclusionProof?.logIndex === 'string' &&
    typeof entry.inclusionProof?.rootHash === 'string' &&
    typeof entry.inclusionProof?.treeSize === 'string' &&
    Array.isArray(entry.inclusionProof?.hashes) &&
    entry.inclusionProof.hashes.length > 0 &&
    typeof entry.inclusionProof?.checkpoint?.envelope === 'string'
  ) : undefined;
  if (!rekorEntry) fail('REKOR_INCLUSION_PROOF_MISSING');
  if (!Array.isArray(verified.verifiedTimestamps) || verified.verifiedTimestamps.length === 0) {
    fail('PUBLIC_TRANSPARENCY_TIMESTAMP_MISSING');
  }

  const { fixture, report } = readFixture(rawFixtureBytes);
  const statement = verified.statement;
  if (!Array.isArray(statement.subject) || statement.subject.length !== 1) fail('SUBJECT_CARDINALITY_INVALID');
  if (statement.subject[0]?.digest?.sha256 !== report.fixture_sha256) fail('SUBJECT_DIGEST_MISMATCH');

  const predicate = statement.predicate;
  if (!predicate || typeof predicate !== 'object' || Array.isArray(predicate)) fail('PREDICATE_INVALID');
  const keys = Reflect.ownKeys(predicate);
  if (keys.length !== EXPECTED_PREDICATE_KEYS.length ||
      keys.some((key) => typeof key !== 'string' || !EXPECTED_PREDICATE_KEYS.includes(key))) {
    fail('PREDICATE_FIELDS_INVALID');
  }
  if (predicate.schemaVersion !== 1 ||
      predicate.publicationScope !== 'single-approved-synthetic-event' ||
      predicate.fixtureSha256 !== EXPECTED_FIXTURE_SHA256 ||
      predicate.eventHash !== report.event_hash ||
      predicate.canonicalUtf8 !== fixture.canonical_utf8 ||
      predicate.synthetic !== true ||
      predicate.environment !== 'non-production') {
    fail('PREDICATE_POLICY_MISMATCH');
  }
  const actualCanonical = canonicalizeReplayEvent(predicate.event);
  const expectedCanonical = canonicalizeReplayEvent(fixture.event);
  if (actualCanonical.canonicalUtf8 !== expectedCanonical.canonicalUtf8 ||
      actualCanonical.eventHash !== expectedCanonical.eventHash) {
    fail('ATTESTED_EVENT_MISMATCH');
  }

  return Object.freeze({
    status: 'VERIFIED',
    signer_repository_id: EXPECTED_SIGNER_REPOSITORY_ID,
    predicate_type: PREDICATE_TYPE,
    fixture_sha256: report.fixture_sha256,
    event_hash: report.event_hash,
    verified_timestamp_count: verified.verifiedTimestamps.length,
    rekor_log_index: String(rekorEntry.logIndex),
    rekor_tree_size: rekorEntry.inclusionProof.treeSize,
    rekor_inclusion_hash_count: rekorEntry.inclusionProof.hashes.length,
  });
}

async function main(args) {
  const moduleDir = dirname(fileURLToPath(import.meta.url));
  const fixturePath = resolve(moduleDir, '../fixtures/synthetic-replay-event-v1.json');
  const rawFixture = await readFile(fixturePath);
  if (args.length === 2 && args[0] === '--build-predicate') {
    const output = resolve(args[1]);
    const predicate = buildSyntheticPredicate(rawFixture);
    await writeFile(output, JSON.stringify(predicate) + '\n', { encoding: 'utf8', flag: 'wx' });
    process.stdout.write(JSON.stringify({
      status: 'PREDICATE_READY',
      fixture_sha256: predicate.fixtureSha256,
      event_hash: predicate.eventHash,
    }) + '\n');
    return;
  }
  if (args.length === 2 && args[0] === '--verify-result') {
    const verificationPath = resolve(args[1]);
    const verification = await readFile(verificationPath, 'utf8');
    const report = verifySyntheticAttestationResult(verification, rawFixture);
    process.stdout.write(JSON.stringify(report) + '\n');
    return;
  }
  fail('CLI_ARGUMENTS_INVALID');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    process.stdout.write(JSON.stringify({
      status: 'FAIL',
      errors: [typeof error?.code === 'string' ? error.code : 'VALIDATION_FAILED'],
    }) + '\n');
    process.exitCode = 1;
  }
}
