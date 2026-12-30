import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import {
  canonicalizeReplayEvent,
  replayRegistryShardId,
  ReplayEventError,
  OPERATION_ID_PATTERN,
} from '../src/replay-event-v1.mjs';
import {
  EXPECTED_FIXTURE_SHA256,
  SYNTHETIC_OPERATION_ID,
  validateSyntheticFixture,
} from '../src/validate-synthetic.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const fixturePath = resolve(here, '../fixtures/synthetic-replay-event-v1.json');
const validatorPath = resolve(here, '../src/validate-synthetic.mjs');
const fixtureBytes = await readFile(fixturePath);
const fixture = JSON.parse(fixtureBytes.toString('utf8'));
const cloneEvent = () => structuredClone(fixture.event);
const hashBytes = (bytes) => createHash('sha256').update(bytes).digest('hex');
const normalizedHash = (bytes) => hashBytes(Buffer.from(bytes.toString('utf8').replace(/\r\n/g, '\n'), 'utf8'));

function expectCode(fn, code) {
  assert.throws(fn, (error) => error instanceof ReplayEventError && error.code === code);
}

test('synthetic golden vector pins shard, canonical tuple, and event hash', () => {
  const canonical = canonicalizeReplayEvent(fixture.event);
  assert.equal(canonical.shardId, 'replay-registry-v1-shard-20');
  assert.equal(replayRegistryShardId(fixture.event.identity), 'replay-registry-v1-shard-20');
  assert.equal(canonical.canonicalUtf8, fixture.canonical_utf8);
  assert.equal(canonical.eventHash, '4f1747863f781921c3bc98497657d7f885f20f7191e982091d60eafcb944bd81');
  assert.equal(hashBytes(Buffer.concat([Buffer.from('master-brain-replay-event-hash-v1\0'), canonical.canonicalBytes])), canonical.eventHash);
});

test('pinned fixture content validates and reports its normalized SHA-256', () => {
  const report = validateSyntheticFixture(fixtureBytes, SYNTHETIC_OPERATION_ID);
  assert.equal(report.fixture_sha256, EXPECTED_FIXTURE_SHA256);
  assert.deepEqual(report, {
    status: 'PASS',
    operation_id: SYNTHETIC_OPERATION_ID,
    event_hash: fixture.event_hash,
    fixture_sha256: EXPECTED_FIXTURE_SHA256,
  });
});

test('CRLF checkout normalization preserves the same pinned fixture content', () => {
  const crlfBytes = Buffer.from(fixtureBytes.toString('utf8').replace(/\r?\n/g, '\r\n'), 'utf8');
  const report = validateSyntheticFixture(crlfBytes, SYNTHETIC_OPERATION_ID);
  assert.equal(report.fixture_sha256, EXPECTED_FIXTURE_SHA256);
});

test('event and identity reject extra or missing own fields', () => {
  const extraEvent = cloneEvent();
  extraEvent.extra = true;
  expectCode(() => canonicalizeReplayEvent(extraEvent), 'EVENT_FIELDS_INVALID');
  const missingEvent = cloneEvent();
  delete missingEvent.key_id;
  expectCode(() => canonicalizeReplayEvent(missingEvent), 'EVENT_FIELDS_INVALID');
  const extraIdentity = cloneEvent();
  extraIdentity.identity.extra = true;
  expectCode(() => canonicalizeReplayEvent(extraIdentity), 'IDENTITY_FIELDS_INVALID');
});

test('arrays, exotic prototypes, symbols, and accessors are rejected', () => {
  expectCode(() => canonicalizeReplayEvent([]), 'EVENT_FIELDS_INVALID');
  const exotic = Object.assign(Object.create({ inherited: true }), cloneEvent());
  expectCode(() => canonicalizeReplayEvent(exotic), 'EVENT_FIELDS_INVALID');
  const symbolField = cloneEvent();
  symbolField[Symbol('hidden')] = 'nope';
  expectCode(() => canonicalizeReplayEvent(symbolField), 'EVENT_FIELDS_INVALID');
  const accessor = cloneEvent();
  Object.defineProperty(accessor, 'namespace', { enumerable: true, get() { throw new Error('getter executed'); } });
  expectCode(() => canonicalizeReplayEvent(accessor), 'EVENT_FIELDS_INVALID');
});

test('hostile proxy traps fail closed', () => {
  const proxy = new Proxy(cloneEvent(), { ownKeys() { throw new Error('trap'); } });
  expectCode(() => canonicalizeReplayEvent(proxy), 'EVENT_FIELDS_INVALID');
});

test('text validation rejects malformed Unicode, controls, and byte overflow', () => {
  const malformed = cloneEvent();
  malformed.namespace = '\ud800';
  expectCode(() => canonicalizeReplayEvent(malformed), 'NAMESPACE_INVALID');
  const control = cloneEvent();
  control.signer_id = 'bad\u0000value';
  expectCode(() => canonicalizeReplayEvent(control), 'SIGNER_ID_INVALID');
  const tooLong = cloneEvent();
  tooLong.namespace = '🧠'.repeat(33);
  expectCode(() => canonicalizeReplayEvent(tooLong), 'NAMESPACE_INVALID');
  const issuerTooLong = cloneEvent();
  issuerTooLong.identity.issuer = 'x'.repeat(2049);
  expectCode(() => canonicalizeReplayEvent(issuerTooLong), 'IDENTITY_ISSUER_INVALID');
});

test('operation IDs and safe integer boundaries are enforced', () => {
  assert.equal(OPERATION_ID_PATTERN.test(SYNTHETIC_OPERATION_ID), true);
  for (const operationId of ['short', 'é'.repeat(16), 'a'.repeat(129), '-'.repeat(16)]) {
    const event = cloneEvent();
    event.operation_id = operationId;
    expectCode(() => canonicalizeReplayEvent(event), 'OPERATION_ID_INVALID');
  }
  const unsafe = cloneEvent();
  unsafe.sequence = Number.MAX_SAFE_INTEGER + 1;
  expectCode(() => canonicalizeReplayEvent(unsafe), 'SEQUENCE_INVALID');
  const zeroEpoch = cloneEvent();
  zeroEpoch.epoch = 0;
  expectCode(() => canonicalizeReplayEvent(zeroEpoch), 'EPOCH_INVALID');
});

test('wrong shard, wrong genesis, and malformed hashes fail closed', () => {
  const wrongShard = cloneEvent();
  wrongShard.shard_id = 'replay-registry-v1-shard-21';
  expectCode(() => canonicalizeReplayEvent(wrongShard), 'SHARD_IDENTITY_MISMATCH');
  const wrongGenesis = cloneEvent();
  wrongGenesis.previous_event_hash = '1'.repeat(64);
  expectCode(() => canonicalizeReplayEvent(wrongGenesis), 'GENESIS_HASH_INVALID');
  const uppercaseHash = cloneEvent();
  uppercaseHash.record_sha256 = 'A'.repeat(64);
  expectCode(() => canonicalizeReplayEvent(uppercaseHash), 'RECORD_HASH_INVALID');
});

test('tampered canonical bytes and event hashes are rejected after a matching test pin is supplied', () => {
  const tamperedCanonical = JSON.parse(fixtureBytes.toString('utf8'));
  tamperedCanonical.canonical_utf8 += ' ';
  const canonicalBytes = Buffer.from(JSON.stringify(tamperedCanonical, null, 2) + '\n');
  expectCode(() => validateSyntheticFixture(canonicalBytes, SYNTHETIC_OPERATION_ID, normalizedHash(canonicalBytes)), 'CANONICAL_BYTES_MISMATCH');

  const tamperedHash = JSON.parse(fixtureBytes.toString('utf8'));
  tamperedHash.event_hash = '0'.repeat(64);
  const hashBytesRaw = Buffer.from(JSON.stringify(tamperedHash, null, 2) + '\n');
  expectCode(() => validateSyntheticFixture(hashBytesRaw, SYNTHETIC_OPERATION_ID, normalizedHash(hashBytesRaw)), 'EVENT_HASH_MISMATCH');
});

test('fixture pin rejects any content mutation before parsing', () => {
  const changed = Buffer.from(fixtureBytes);
  changed[0] = changed[0] === 0x7b ? 0x5b : 0x7b;
  expectCode(() => validateSyntheticFixture(changed, SYNTHETIC_OPERATION_ID), 'FIXTURE_PIN_MISMATCH');
});

test('non-synthetic marker, environment, operation, and wrapper fields are rejected', () => {
  for (const [field, value, code] of [
    ['synthetic', false, 'FIXTURE_NOT_SYNTHETIC'],
    ['environment', 'production', 'FIXTURE_ENVIRONMENT_INVALID'],
    ['extra', true, 'FIXTURE_FIELDS_INVALID'],
  ]) {
    const changed = JSON.parse(fixtureBytes.toString('utf8'));
    changed[field] = value;
    const bytes = Buffer.from(JSON.stringify(changed, null, 2) + '\n');
    expectCode(() => validateSyntheticFixture(bytes, SYNTHETIC_OPERATION_ID, normalizedHash(bytes)), code);
  }
  expectCode(() => validateSyntheticFixture(fixtureBytes, 'synthetic-op-000000000002'), 'OPERATION_ID_NOT_ALLOWLISTED');
});

test('caller cannot supply event content or extra CLI parameters', () => {
  const result = spawnSync(process.execPath, [validatorPath, '--operation-id', SYNTHETIC_OPERATION_ID, '--event-json', '{}'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.deepEqual(JSON.parse(result.stdout), { status: 'FAIL', errors: ['CLI_ARGUMENTS_INVALID'] });
  assert.equal(result.stdout.includes('namespace'), false);
});

test('validation implementation contains no network client or fetch path', async () => {
  const source = await readFile(resolve(here, '../src/validate-synthetic.mjs'), 'utf8');
  assert.equal(source.includes('fetch('), false);
  assert.equal(source.includes('node:http'), false);
  assert.equal(source.includes('node:https'), false);
  assert.equal(source.includes('node:net'), false);
});
