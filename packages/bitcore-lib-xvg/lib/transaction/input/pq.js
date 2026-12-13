'use strict';

const Input = require('./input');
const Script = require('../../script');
const { PrivateKey, MultisigPolicy } = require('../../pq/keys');
const Spend = require('../../pq/spend');
const Replay = require('../replay');

class PQInput extends Input {
  constructor(params) {
    super(params);
    if (params.pqPolicy) this.setPolicy(params.pqPolicy);
  }

  setPolicy(value) {
    const policy = value instanceof MultisigPolicy ? value :
      MultisigPolicy.fromBuffer(typeof value === 'string' ? Buffer.from(value, 'hex') : value);
    if (!this.output.script.isPQMultisigOut() || !policy.toPolicyId().equals(this.output.script.chunks[1].buf)) {
      throw new Error('PQ policy does not match the funding output');
    }
    this.pqPolicy = policy;
    return this;
  }

  toObject() {
    const obj = super.toObject();
    if (this.pqPolicy) obj.pqPolicy = this.pqPolicy.toBuffer().toString('hex');
    return obj;
  }

  toJSON() { return this.toObject(); }

  getSignatures(transaction, key, inputIndex, sigtype) {
    if (!(key instanceof PrivateKey)) return [];
    const policy = this.policy();
    const publicKey = key.toPublicKey();
    const id = publicKey.toKeyId();
    const memberIndex = policy ? policy.members.findIndex(member => member.equals(id)) : undefined;
    if (policy ? memberIndex < 0 : !id.equals(this.output.script.chunks[1].buf)) return [];

    const type = Replay.hashType(transaction, 1);
    if (sigtype !== type) throw new Error('PQ signatures require the appropriate SIGHASH_ALL mode');
    if (policy && !transaction._signingContext?.activationHeight && policy.threshold > 2) {
      throw new Error('PQ spending with three or more signatures requires PoS activation');
    }
    const digest = Spend.signatureHash(transaction, inputIndex, this.output.script, this.output.satoshis);
    return [{ inputIndex, index: memberIndex, publicKey, sigtype: type, signature: key.sign(digest, Spend.DOMAIN) }];
  }

  isValidSignature(transaction, proof) {
    const policy = this.policy();
    const keyId = policy ? policy.members[proof.index] : this.output.script.chunks[1].buf;
    if (!keyId || transaction.inputs[proof.inputIndex] !== this) return false;
    const digest = Spend.signatureHash(transaction, proof.inputIndex, this.output.script, this.output.satoshis);
    return Spend.checkProof(proof, keyId, Replay.hashType(transaction, 1), digest);
  }

  addSignature(transaction, proof) {
    if (!this.isValidSignature(transaction, proof)) throw new Error('Invalid PQ signature');
    const policy = this.policy();
    if (!policy) return this.setScript(Spend.makeScript([proof]));

    const { proofs } = Spend.readScript(this.script, true);
    const valid = proofs.filter(item => item.index !== proof.index &&
      this.isValidSignature(transaction, { ...item, inputIndex: proof.inputIndex }));
    valid.push(proof);
    valid.sort((a, b) => a.index - b.index);
    return this.setScript(Spend.makeScript(valid.slice(0, policy.threshold), policy));
  }

  policy() {
    if (!this.output.script.isPQMultisigOut()) return undefined;
    if (!this.pqPolicy) {
      const { policy } = Spend.readScript(this.script, true);
      if (!policy) throw new Error('PQ multisig signing requires the funding policy');
      this.setPolicy(policy);
    }
    return this.pqPolicy;
  }

  clearSignatures() {
    if (this.output.script.isPQMultisigOut() && this.script.chunks.length) this.policy();
    return this.setScript(Script.empty());
  }

  isFullySigned() {
    const { policy, proofs } = Spend.readScript(this.script, this.output.script.isPQMultisigOut());
    return proofs.length === (policy ? policy.threshold : 1);
  }

  _estimateSize() {
    const multisig = this.output.script.isPQMultisigOut();
    const threshold = this.pqPolicy?.threshold || 5;
    const policySize = this.pqPolicy ? this.pqPolicy.toBuffer().length : 163;
    const policyPushSize = policySize + (policySize < 76 ? 1 : 2);
    const proofSize = multisig ? policyPushSize + (Spend.PROOF_SIZE + 1) * threshold : Spend.PROOF_SIZE;
    return this._serializedSize(proofSize);
  }
}

module.exports = PQInput;
