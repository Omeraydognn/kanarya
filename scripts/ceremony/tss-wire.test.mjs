import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { signingBytes, sealBroadcast, openBroadcast, newEd25519Identity, COORDINATOR, hex } from './tss-wire.mjs';

test('signingBytes matches the Rust vector', () => {
  const d = signingBytes('sess-1', 'sign-request', COORDINATOR, null, 3, new Uint8Array(), new TextEncoder().encode('{"a":1}'));
  const expected = readFileSync(new URL('../tss/testdata/signing_bytes_vector.txt', import.meta.url), 'utf8').trim();
  assert.equal(hex(d), expected);
});

test('seal/open broadcast and tamper detection', () => {
  const id = newEd25519Identity();
  const env = sealBroadcast(id.secret, 's', 'sign-request', COORDINATOR, 0, { requests: [] });
  assert.deepEqual(openBroadcast(env, id.public), { requests: [] });
  assert.throws(() => openBroadcast({ ...env, seq: 1 }, id.public));
  assert.throws(() => openBroadcast({ ...env, phase: 'x' }, id.public));
  assert.throws(() => openBroadcast(env, newEd25519Identity().public));
});
