import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { DelegationGate } from '../src/delegation_gate.mjs';

test('1. Valid delegation chain succeeds', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-1',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100,
    nonce: 'nonce-a'
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const result = gate.validate({
    chain: [token],
    action: { capability: 'compute:run', cost: 50, nonce: 'nonce-exec-1' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, true);
  assert.equal(result.cumulativeSpend, 50);
});

test('2. Over-spend beyond spend limit fails', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-2',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 40,
    nonce: 'nonce-b'
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const result = gate.validate({
    chain: [token],
    action: { capability: 'compute:run', cost: 50, nonce: 'nonce-exec-2' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /Cumulative spend cap exceeded/);
});

test('3. Sibling combined cap / cumulative parent spend enforced', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const kp2 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const parentToken = {
    id: 'tok-parent',
    issuer: 'did:key:root',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100,
    nonce: 'nonce-p'
  };
  parentToken.signature = DelegationGate.sign(parentToken, kp1.privateKey);

  const childToken = {
    id: 'tok-child',
    issuer: 'did:key:agent1',
    audience: 'did:key:subagent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 5000,
    spendLimit: 100, // Attempting to widen or keep 100, but parent has 100
    nonce: 'nonce-c'
  };
  childToken.signature = DelegationGate.sign(childToken, kp2.privateKey);

  const result = gate.validate({
    chain: [parentToken, childToken],
    action: { capability: 'compute:run', cost: 60, nonce: 'nonce-exec-3' },
    publicKeys: {
      'did:key:root': kp1.publicKey,
      'did:key:agent1': kp2.publicKey
    }
  });

  assert.equal(result.valid, true);
  assert.equal(result.cumulativeSpend, 60);

  // Second execution with 50 more should exceed parent spend limit of 100 (60 + 50 = 110 > 100)
  const result2 = gate.validate({
    chain: [parentToken, childToken],
    action: { capability: 'compute:run', cost: 50, nonce: 'nonce-exec-4' },
    publicKeys: {
      'did:key:root': kp1.publicKey,
      'did:key:agent1': kp2.publicKey
    }
  });
  assert.equal(result2.valid, false);
});

test('4. Self-redelegation reset blocked (spend limit widening)', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const kp2 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const parentToken = {
    id: 'tok-p2',
    issuer: 'did:key:root',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 50,
    nonce: 'nonce-p2'
  };
  parentToken.signature = DelegationGate.sign(parentToken, kp1.privateKey);

  const childToken = {
    id: 'tok-c2',
    issuer: 'did:key:agent1',
    audience: 'did:key:subagent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 5000,
    spendLimit: 100, // Widened spend limit!
    nonce: 'nonce-c2'
  };
  childToken.signature = DelegationGate.sign(childToken, kp2.privateKey);

  const result = gate.validate({
    chain: [parentToken, childToken],
    action: { capability: 'compute:run', cost: 10, nonce: 'nonce-exec-5' },
    publicKeys: {
      'did:key:root': kp1.publicKey,
      'did:key:agent1': kp2.publicKey
    }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /Spend limit cannot be widened/);
});

test('5. Nonce replay blocker prevents reuse', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-nonce',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100,
    nonce: 'unique-nonce-123'
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const context = {
    chain: [token],
    action: { capability: 'compute:run', cost: 10, nonce: 'exec-nonce-99' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  };

  const res1 = gate.validate(context);
  assert.equal(res1.valid, true);

  // Replay same token/action nonce
  const res2 = gate.validate(context);
  assert.equal(res2.valid, false);
  assert.match(res2.error, /Nonce replayed/);
});

test('6. Revocation set blocks revoked token', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate({ revocations: ['tok-revoked'] });

  const token = {
    id: 'tok-revoked',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const result = gate.validate({
    chain: [token],
    action: { capability: 'compute:run', cost: 10, nonce: 'nonce-rev' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /is revoked/);
});

test('7. Expiry validation rejects expired tokens', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-expired',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() - 1000, // already expired
    spendLimit: 100
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const result = gate.validate({
    chain: [token],
    action: { capability: 'compute:run', cost: 10, nonce: 'nonce-exp' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /Token expired/);
});

test('8. Widened capability in delegation chain is rejected', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const kp2 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const parentToken = {
    id: 'tok-p3',
    issuer: 'did:key:root',
    audience: 'did:key:agent1',
    attenuation: 'storage:read', // restricted
    expiry: Date.now() + 10000,
    spendLimit: 100
  };
  parentToken.signature = DelegationGate.sign(parentToken, kp1.privateKey);

  const childToken = {
    id: 'tok-c3',
    issuer: 'did:key:agent1',
    audience: 'did:key:subagent1',
    attenuation: 'compute:run', // widened!
    expiry: Date.now() + 5000,
    spendLimit: 100
  };
  childToken.signature = DelegationGate.sign(childToken, kp2.privateKey);

  const result = gate.validate({
    chain: [parentToken, childToken],
    action: { capability: 'compute:run', cost: 10, nonce: 'nonce-widen' },
    publicKeys: {
      'did:key:root': kp1.publicKey,
      'did:key:agent1': kp2.publicKey
    }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /Attenuation widened capability/);
});

test('9. Tampered signature fails verification', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-tamper',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);
  token.spendLimit = 9999; // Tampered after signing!

  const result = gate.validate({
    chain: [token],
    action: { capability: 'compute:run', cost: 10, nonce: 'nonce-tamp' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /Invalid signature/);
});

test('10. Tanaka Menu allowlist denies unlisted capabilities', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-menu',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'dangerous:exploit',
    expiry: Date.now() + 10000,
    spendLimit: 100
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const result = gate.validate({
    chain: [token],
    action: { capability: 'dangerous:exploit', cost: 10, nonce: 'nonce-menu' },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /denied by Tanaka Menu allowlist/);
});

test('11. MASIF tainted-ref guard blocks privilege escalation', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-masif',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  // Attempting administrative capability with tainted inputs
  const result = gate.validate({
    chain: [token],
    action: {
      capability: 'admin:override',
      cost: 10,
      nonce: 'nonce-masif',
      taintedRefs: ['ref://untrusted/data']
    },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, false);
  assert.match(result.error, /MASIF taint guard violation/);
});

test('12. MASIF tainted-ref guard allows safe capabilities with tainted refs', () => {
  const kp1 = DelegationGate.generateKeyPair();
  const gate = new DelegationGate();

  const token = {
    id: 'tok-masif-safe',
    issuer: 'did:key:issuer1',
    audience: 'did:key:agent1',
    attenuation: 'compute:run',
    expiry: Date.now() + 10000,
    spendLimit: 100
  };
  token.signature = DelegationGate.sign(token, kp1.privateKey);

  const result = gate.validate({
    chain: [token],
    action: {
      capability: 'compute:run',
      cost: 10,
      nonce: 'nonce-masif-safe',
      taintedRefs: ['ref://untrusted/data']
    },
    publicKeys: { 'did:key:issuer1': kp1.publicKey }
  });

  assert.equal(result.valid, true);
});
