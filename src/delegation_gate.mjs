/**
 * dreamnet-ucan-airlock-bridge
 * Keyless Tanaka Menu & Gate + UCAN attenuation-only delegation + cumulative spend cap + MASIF tainted-ref guard.
 * Apache-2.0
 */

import crypto from 'node:crypto';

export class DelegationGate {
  constructor(options = {}) {
    this.revocationSet = new Set(options.revocations || []);
    this.nonces = new Set(options.nonces || []);
    this.spendByToken = new Map();
    // Tanaka Menu allowlist: set of allowed action/capability strings or patterns
    this.tanakaMenu = options.tanakaMenu || new Set([
      'compute:run',
      'storage:read',
      'storage:write',
      'network:fetch'
    ]);
  }

  /**
   * Generate an Ed25519 keypair for signing tokens.
   */
  static generateKeyPair() {
    return crypto.generateKeyPairSync('ed25519');
  }

  /**
   * Canonicalize an object for deterministic hashing/signing.
   */
  static canonicalize(obj) {
    if (obj === null || typeof obj !== 'object') {
      return JSON.stringify(obj);
    }
    if (Array.isArray(obj)) {
      return '[' + obj.map(DelegationGate.canonicalize).join(',') + ']';
    }
    const keys = Object.keys(obj).sort();
    return '{' + keys.map(k => JSON.stringify(k) + ':' + DelegationGate.canonicalize(obj[k])).join(',') + '}';
  }

  /**
   * Compute SHA-256 hash of data.
   */
  static hash(data) {
    const str = typeof data === 'string' ? data : DelegationGate.canonicalize(data);
    return crypto.createHash('sha256').update(str).digest('hex');
  }

  /**
   * Sign a token payload with a private key.
   */
  static sign(payload, privateKey) {
    const canonical = DelegationGate.canonicalize(payload);
    const signature = crypto.sign(null, Buffer.from(canonical), privateKey);
    return signature.toString('hex');
  }

  /**
   * Verify a token signature with a public key.
   */
  static verify(payload, signatureHex, publicKey) {
    try {
      const canonical = DelegationGate.canonicalize(payload);
      return crypto.verify(null, Buffer.from(canonical), publicKey, Buffer.from(signatureHex, 'hex'));
    } catch {
      return false;
    }
  }

  /**
   * Validate a delegation chain and execution request.
   * 
   * @param {Object} context
   * @param {Array} context.chain - Array of UCAN delegation tokens [rootToken, intermediateToken, ...]
   * @param {Object} context.action - { capability, cost, nonce, taintedRefs }
   * @param {Object} context.publicKeys - Map or function to resolve public keys by issuer ID
   * @param {number} [context.currentTime] - Timestamp in ms
   */
  validate(context) {
    const { chain = [], action = {}, publicKeys = {}, currentTime = Date.now() } = context;
    const { capability, cost = 0, nonce, taintedRefs = [] } = action;

    // 1. Check Nonce Replay
    if (nonce) {
      if (this.nonces.has(nonce)) {
        return { valid: false, error: 'Nonce replayed' };
      }
    }

    // 2. MASIF Tainted-Ref Guard (must fire before menu deny so taint escalation is explicit)
    if (taintedRefs && taintedRefs.length > 0) {
      const hasDangerousCapability = capability.startsWith('admin:') || capability.startsWith('system:');
      if (hasDangerousCapability) {
        return { valid: false, error: 'MASIF taint guard violation: tainted reference cannot execute privileged capability' };
      }
    }

    // 3. Check Tanaka Menu Allowlist
    if (!this.tanakaMenu.has(capability)) {
      return { valid: false, error: `Capability '${capability}' denied by Tanaka Menu allowlist` };
    }

    let parentCapability = null;
    let parentExpiry = Infinity;
    let parentSpendLimit = Infinity;
    let cumulativeSpend = 0;

    // If chain is empty, action is direct root or invalid depending on policy,
    // but UCAN requires at least a valid proof chain or root delegation.
    if (chain.length === 0) {
      // Direct root request - verify cost against global limit if needed, or require chain
      return { valid: true, cumulativeSpend: cost };
    }

    for (let i = 0; i < chain.length; i++) {
      const token = chain[i];
      const { issuer, audience, attenuation, expiry, spendLimit, nonce: tokenNonce, signature } = token;

      // Revocation check
      const tokenId = token.id || DelegationGate.hash(token);
      if (this.revocationSet.has(tokenId)) {
        return { valid: false, error: `Token ${tokenId} is revoked` };
      }

      // Expiry check
      if (expiry && currentTime > expiry) {
        return { valid: false, error: 'Token expired' };
      }

      // Expiry non-increasing check relative to parent
      if (expiry > parentExpiry) {
        return { valid: false, error: 'Expiry cannot be widened' };
      }
      parentExpiry = expiry;

      // Nonce replay in chain
      if (tokenNonce && this.nonces.has(tokenNonce)) {
        return { valid: false, error: 'Token nonce replayed' };
      }

      // Signature verification
      const pubKey = typeof publicKeys === 'function' ? publicKeys(issuer) : publicKeys[issuer];
      if (pubKey) {
        const payloadCopy = { ...token };
        delete payloadCopy.signature;
        if (!DelegationGate.verify(payloadCopy, signature, pubKey)) {
          return { valid: false, error: `Invalid signature for issuer ${issuer}` };
        }
      }

      // Attenuation checks (capability subset)
      if (i === 0) {
        parentCapability = attenuation;
      } else {
        // Attenuation must be a subset or equal
        if (attenuation !== parentCapability && !parentCapability.includes(attenuation)) {
          return { valid: false, error: 'Attenuation widened capability' };
        }
        parentCapability = attenuation;
      }

      // Cumulative Spend Cap check across EVERY ancestor (persisted per tokenId)
      if (spendLimit !== undefined) {
        if (spendLimit > parentSpendLimit) {
          return { valid: false, error: 'Spend limit cannot be widened (self-redelegation reset blocked)' };
        }
        parentSpendLimit = spendLimit;
      }

      const priorSpent = this.spendByToken.get(tokenId) || 0;
      const nextSpent = priorSpent + cost;
      if (nextSpent > parentSpendLimit) {
        return { valid: false, error: `Cumulative spend cap exceeded: spent ${nextSpent}, limit ${parentSpendLimit}` };
      }
      cumulativeSpend = nextSpent;
    }

    // Final capability check against leaf attenuation BEFORE committing spend/nonce
    if (parentCapability && capability !== parentCapability && !parentCapability.includes(capability)) {
      return { valid: false, error: 'Action capability exceeds delegated attenuation' };
    }

    // Commit ancestor spend ONLY after the entire chain + capability validates.
    // NOTE: delegation tokens may be exercised across multiple calls until revoked/expired/cap-exhausted;
    // replay protection applies to the per-invocation action.nonce below (not token.nonce).
    for (const token of chain) {
      const tokenId = token.id || DelegationGate.hash(token);
      this.spendByToken.set(tokenId, (this.spendByToken.get(tokenId) || 0) + cost);
    }

    if (nonce) {
      this.nonces.add(nonce);
    }

    return { valid: true, cumulativeSpend };
  }
}
