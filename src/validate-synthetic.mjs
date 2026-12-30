import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { ReplayEventError, canonicalizeReplayEvent, OPERATION_ID_PATTERN } from './replay-event-v1.mjs';

export const EXPECTED_FIXTURE_SHA256 = '8d5766f50cefecf382d708ede692e2b20f7bf14823ec3ec4fa96ff9062a48fdd';
export const SYNTHETIC_OPERATION_ID = 'synthetic-op-000000000001';
const FIXTURE_KEYS = ['synthetic', 'environment', 'event', 'canonical_utf8', 'event_hash'];
const SYNTHETIC_IDENTITY = Object.freeze({
  issuer: 'https://synthetic.invalid/oidc',
  workflow_identity: 'https://synthetic.invalid/workflows/replay-signer/fixture-v1',
  repository_id: 123456789,
  run_id: 987654321,
  run_attempt: 1,
});
const SYNTHETIC_POLICY = Object.freeze({
  namespace: 'synthetic-master-brain-replay-signer-v1',
  shard_map_version: 'replay-registry-v1',
  epoch: 1,
  sequence: 1,
  previous_event_hash: '0'.repeat(64),
  record_sha256: '9d367005a53c6026143eb06955a8527383730aeec716895692ff2962687a986a',
  outcome: 'CONSUMED',
  signer_id: 'synthetic-signer-v1',
  key_id: 'synthetic-key-v1',
});

function fail(code) {
  throw new ReplayEventError(code);
}

function normalizeFixtureBytes(rawBytes) {
  const bytes = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);
  const decoded = bytes.toString('utf8');
  if (!Buffer.from(decoded, 'utf8').equals(bytes)) fail('FIXTURE_UTF8_INVALID');
  if (decoded.charCodeAt(0) === 0xfeff) fail('FIXTURE_BOM_INVALID');
  const normalizedText = decoded.replace(/\r\n/g, '\n');
  if (normalizedText.includes('\r')) fail('FIXTURE_LINE_ENDINGS_INVALID');
  return Buffer.from(normalizedText, 'utf8');
}

function exactRecord(input, expectedKeys, code) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) fail(code);
  let prototype;
  let keys;
  try {
    prototype = Object.getPrototypeOf(input);
    keys = Reflect.ownKeys(input);
  } catch {
    fail(code);
  }
  if (prototype !== Object.prototype && prototype !== null) fail(code);
  if (keys.length !== expectedKeys.length || keys.some((key) => typeof key !== 'string' || !expectedKeys.includes(key))) fail(code);
  const result = Object.create(null);
  for (const key of expectedKeys) {
    let descriptor;
    try { descriptor = Object.getOwnPropertyDescriptor(input, key); } catch { fail(code); }
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail(code);
    result[key] = descriptor.value;
  }
  return result;
}

export function validateSyntheticFixture(rawBytes, operationId, expectedFixtureSha256 = EXPECTED_FIXTURE_SHA256) {
  if (typeof operationId !== 'string' || !OPERATION_ID_PATTERN.test(operationId)) fail('OPERATION_ID_INVALID');
  if (operationId !== SYNTHETIC_OPERATION_ID) fail('OPERATION_ID_NOT_ALLOWLISTED');
  const bytes = normalizeFixtureBytes(rawBytes);
  const fixtureSha256 = createHash('sha256').update(bytes).digest('hex');
  if (fixtureSha256 !== expectedFixtureSha256) fail('FIXTURE_PIN_MISMATCH');

  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); } catch { fail('FIXTURE_JSON_INVALID'); }
  const fixture = exactRecord(parsed, FIXTURE_KEYS, 'FIXTURE_FIELDS_INVALID');
  if (fixture.synthetic !== true) fail('FIXTURE_NOT_SYNTHETIC');
  if (fixture.environment !== 'non-production') fail('FIXTURE_ENVIRONMENT_INVALID');
  if (typeof fixture.canonical_utf8 !== 'string' || typeof fixture.event_hash !== 'string') fail('FIXTURE_CANONICAL_FIELDS_INVALID');

  const event = exactRecord(fixture.event, [
    'schema_version', 'namespace', 'shard_map_version', 'shard_id', 'epoch', 'sequence',
    'previous_event_hash', 'operation_id', 'identity', 'record_sha256', 'outcome', 'signer_id', 'key_id',
  ], 'EVENT_FIELDS_INVALID');
  if (event.operation_id !== operationId) fail('OPERATION_ID_MISMATCH');
  if (event.namespace !== SYNTHETIC_POLICY.namespace || event.shard_map_version !== SYNTHETIC_POLICY.shard_map_version ||
      event.epoch !== SYNTHETIC_POLICY.epoch || event.sequence !== SYNTHETIC_POLICY.sequence ||
      event.previous_event_hash !== SYNTHETIC_POLICY.previous_event_hash || event.record_sha256 !== SYNTHETIC_POLICY.record_sha256 ||
      event.outcome !== SYNTHETIC_POLICY.outcome || event.signer_id !== SYNTHETIC_POLICY.signer_id || event.key_id !== SYNTHETIC_POLICY.key_id) {
    fail('SYNTHETIC_EVENT_POLICY_MISMATCH');
  }
  const identity = exactRecord(event.identity, ['issuer', 'workflow_identity', 'repository_id', 'run_id', 'run_attempt'], 'IDENTITY_FIELDS_INVALID');
  for (const key of Object.keys(SYNTHETIC_IDENTITY)) {
    if (identity[key] !== SYNTHETIC_IDENTITY[key]) fail('SYNTHETIC_IDENTITY_POLICY_MISMATCH');
  }

  const canonical = canonicalizeReplayEvent(fixture.event);
  if (canonical.canonicalUtf8 !== fixture.canonical_utf8) fail('CANONICAL_BYTES_MISMATCH');
  if (canonical.eventHash !== fixture.event_hash) fail('EVENT_HASH_MISMATCH');
  return Object.freeze({
    status: 'PASS',
    operation_id: operationId,
    event_hash: canonical.eventHash,
    fixture_sha256: fixtureSha256,
  });
}

async function main(args) {
  if (args.length !== 2 || args[0] !== '--operation-id') fail('CLI_ARGUMENTS_INVALID');
  const operationId = args[1];
  const moduleDir = dirname(fileURLToPath(import.meta.url));
  const fixturePath = resolve(moduleDir, '../fixtures/synthetic-replay-event-v1.json');
  const raw = await readFile(fixturePath);
  return validateSyntheticFixture(raw, operationId);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const report = await main(process.argv.slice(2));
    process.stdout.write(JSON.stringify(report) + '\n');
  } catch (error) {
    const code = error instanceof ReplayEventError ? error.code : 'VALIDATION_FAILED';
    process.stdout.write(JSON.stringify({ status: 'FAIL', errors: [code] }) + '\n');
    process.exitCode = 1;
  }
}
