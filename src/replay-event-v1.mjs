import { createHash } from 'node:crypto';

export const SHARD_MAP_VERSION = 'replay-registry-v1';
export const EVENT_HASH_DOMAIN = Buffer.from('master-brain-replay-event-hash-v1\0', 'utf8');
export const GENESIS_EVENT_HASH = '0'.repeat(64);
export const EVENT_FIELDS = Object.freeze([
  'schema_version', 'namespace', 'shard_map_version', 'shard_id', 'epoch', 'sequence',
  'previous_event_hash', 'operation_id', 'identity', 'record_sha256', 'outcome', 'signer_id', 'key_id',
]);
export const IDENTITY_FIELDS = Object.freeze([
  'issuer', 'workflow_identity', 'repository_id', 'run_id', 'run_attempt',
]);
export const OPERATION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const HASH_PATTERN = /^[0-9a-f]{64}$/;
const SHARD_PATTERN = /^replay-registry-v1-shard-(?:0[0-9]|[12][0-9]|3[01])$/;
const OUTCOMES = new Set(['CONSUMED', 'REPLAY', 'IDENTITY_CONFLICT']);
const encoder = new TextEncoder();

export class ReplayEventError extends Error {
  constructor(code) {
    super(code);
    this.name = 'ReplayEventError';
    this.code = code;
  }
}

function fail(code) {
  throw new ReplayEventError(code);
}

function readExactDataRecord(input, expectedKeys, code) {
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
  const values = Object.create(null);
  for (const key of expectedKeys) {
    let descriptor;
    try { descriptor = Object.getOwnPropertyDescriptor(input, key); } catch { fail(code); }
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail(code);
    values[key] = descriptor.value;
  }
  return values;
}

function requireText(value, maxBytes, code) {
  if (typeof value !== 'string' || value.length === 0) fail(code);
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) fail(code);
      index += 1;
      continue;
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) fail(code);
    if (unit <= 0x1f || unit === 0x7f) fail(code);
  }
  if (encoder.encode(value).byteLength > maxBytes) fail(code);
  return value;
}

function requirePositiveSafeInteger(value, code) {
  if (!Number.isSafeInteger(value) || value <= 0) fail(code);
  return value;
}

function requireHash(value, code) {
  if (typeof value !== 'string' || !HASH_PATTERN.test(value)) fail(code);
  return value;
}

export function replayRegistryShardId(identityInput) {
  const identity = readExactDataRecord(identityInput, IDENTITY_FIELDS, 'IDENTITY_FIELDS_INVALID');
  requireText(identity.issuer, 2048, 'IDENTITY_ISSUER_INVALID');
  requireText(identity.workflow_identity, 2048, 'IDENTITY_WORKFLOW_INVALID');
  requirePositiveSafeInteger(identity.repository_id, 'IDENTITY_REPOSITORY_ID_INVALID');
  requirePositiveSafeInteger(identity.run_id, 'IDENTITY_RUN_ID_INVALID');
  requirePositiveSafeInteger(identity.run_attempt, 'IDENTITY_RUN_ATTEMPT_INVALID');
  const tuple = [
    SHARD_MAP_VERSION,
    identity.issuer,
    identity.workflow_identity,
    identity.repository_id,
    identity.run_id,
    identity.run_attempt,
  ];
  const digest = createHash('sha256').update(JSON.stringify(tuple), 'utf8').digest();
  const shard = digest.readUInt32BE(0) % 32;
  return 'replay-registry-v1-shard-' + String(shard).padStart(2, '0');
}

export function canonicalizeReplayEvent(eventInput) {
  const event = readExactDataRecord(eventInput, EVENT_FIELDS, 'EVENT_FIELDS_INVALID');
  if (event.schema_version !== 1) fail('SCHEMA_VERSION_UNSUPPORTED');
  requireText(event.namespace, 128, 'NAMESPACE_INVALID');
  if (event.shard_map_version !== SHARD_MAP_VERSION) fail('SHARD_MAP_VERSION_UNSUPPORTED');
  if (typeof event.shard_id !== 'string' || !SHARD_PATTERN.test(event.shard_id)) fail('SHARD_ID_INVALID');
  requirePositiveSafeInteger(event.epoch, 'EPOCH_INVALID');
  requirePositiveSafeInteger(event.sequence, 'SEQUENCE_INVALID');
  requireHash(event.previous_event_hash, 'PREVIOUS_EVENT_HASH_INVALID');
  if (event.sequence === 1 && event.previous_event_hash !== GENESIS_EVENT_HASH) fail('GENESIS_HASH_INVALID');
  if (typeof event.operation_id !== 'string' || !OPERATION_ID_PATTERN.test(event.operation_id)) fail('OPERATION_ID_INVALID');

  const identity = readExactDataRecord(event.identity, IDENTITY_FIELDS, 'IDENTITY_FIELDS_INVALID');
  requireText(identity.issuer, 2048, 'IDENTITY_ISSUER_INVALID');
  requireText(identity.workflow_identity, 2048, 'IDENTITY_WORKFLOW_INVALID');
  requirePositiveSafeInteger(identity.repository_id, 'IDENTITY_REPOSITORY_ID_INVALID');
  requirePositiveSafeInteger(identity.run_id, 'IDENTITY_RUN_ID_INVALID');
  requirePositiveSafeInteger(identity.run_attempt, 'IDENTITY_RUN_ATTEMPT_INVALID');
  const expectedShard = replayRegistryShardId(identity);
  if (event.shard_id !== expectedShard) fail('SHARD_IDENTITY_MISMATCH');

  requireHash(event.record_sha256, 'RECORD_HASH_INVALID');
  if (typeof event.outcome !== 'string' || !OUTCOMES.has(event.outcome)) fail('OUTCOME_UNSUPPORTED');
  requireText(event.signer_id, 128, 'SIGNER_ID_INVALID');
  requireText(event.key_id, 128, 'KEY_ID_INVALID');

  const tuple = [
    'master-brain-replay-event-v1',
    event.schema_version,
    event.namespace,
    event.shard_map_version,
    event.shard_id,
    event.epoch,
    event.sequence,
    event.previous_event_hash,
    event.operation_id,
    [identity.issuer, identity.workflow_identity, identity.repository_id, identity.run_id, identity.run_attempt],
    event.record_sha256,
    event.outcome,
    event.signer_id,
    event.key_id,
  ];
  const canonicalUtf8 = JSON.stringify(tuple);
  const canonicalBytes = Buffer.from(canonicalUtf8, 'utf8');
  const eventHash = createHash('sha256').update(EVENT_HASH_DOMAIN).update(canonicalBytes).digest('hex');
  return Object.freeze({ canonicalUtf8, canonicalBytes, eventHash, shardId: expectedShard });
}
