'use strict';

const { ml_dsa44 } = require('@noble/post-quantum/ml-dsa.js');
const Address = require('../address');
const Hash = require('../crypto/hash');
const BufferWriter = require('../encoding/bufferwriter');
const { networkRules, validateId } = require('./address');
const Random = require('../crypto/random');

function bytes(value, size, description) {
  if (typeof value === 'string' && value.length === size * 2 && /^[0-9a-f]+$/i.test(value)) {
    value = Buffer.from(value, 'hex');
  }
  if (!(value instanceof Uint8Array) || value.length !== size) {
    throw new TypeError(description + ' must be ' + size + ' bytes');
  }
  return Buffer.from(value);
}

function domainHash(domain, content) {
  const writer = new BufferWriter();
  const tag = Buffer.from(domain, 'ascii');
  writer.writeVarintNum(tag.length).write(tag);
  writer.writeVarintNum(content.length).write(content);
  return Hash.sha256sha256(writer.toBuffer());
}

class PublicKey {
  #bytes;

  constructor(key) {
    this.#bytes = bytes(key, 1312, 'ML-DSA-44 public key');
  }

  toBuffer() { return Buffer.from(this.#bytes); }
  toString() { return this.#bytes.toString('hex'); }

  toKeyId() {
    return domainHash('Verge/PQKey/MLDSA44/v1', this.#bytes);
  }

  toAddress(network) {
    return Address.fromPQKeyId(this.toKeyId(), network);
  }

  verify(message, signature, context) {
    return ml_dsa44.verify(bytes(signature, 2420, 'ML-DSA-44 signature'), message, this.#bytes, { context });
  }
}

class PrivateKey {
  #seed;
  #publicKey;
  #secretKey;

  #network;

  constructor(seed = Random.getRandomBuffer(32), network) {
    if (network !== undefined) networkRules(network);
    this.#network = network;
    this.#seed = bytes(seed, 32, 'ML-DSA-44 seed');
    const { publicKey, secretKey } = ml_dsa44.keygen(this.#seed);
    this.#publicKey = new PublicKey(publicKey);
    this.#secretKey = secretKey;
  }

  toBuffer() { return Buffer.from(this.#seed); }
  toString() { return this.#seed.toString('hex'); }
  toPublicKey() { return this.#publicKey; }
  toAddress(network = this.#network) { return this.#publicKey.toAddress(network); }

  sign(message, context) {
    return Buffer.from(ml_dsa44.sign(message, this.#secretKey, { context }));
  }
}

class MultisigPolicy {
  #members;
  #threshold;

  constructor(members, threshold) {
    if (!Array.isArray(members) || members.length > 5 || !Number.isInteger(threshold) ||
        threshold < 1 || threshold > members.length) {
      throw new TypeError('PQ multisig needs a threshold between 1 and the number of members (maximum 5)');
    }
    this.#threshold = threshold;
    this.#members = members.map(member => validateId(member instanceof PublicKey ? member.toKeyId() : member))
      .sort(Buffer.compare);
    if (this.#members.some((id, i) => i > 0 && id.equals(this.#members[i - 1]))) {
      throw new TypeError('PQ multisig members must be unique');
    }
  }

  get threshold() { return this.#threshold; }
  get members() { return this.#members.map(id => Buffer.from(id)); }

  static fromBuffer(value) {
    if (!(value instanceof Uint8Array) || value.length < 3 || value[0] !== 1 || value.length !== 3 + value[2] * 32) {
      throw new TypeError('Invalid version-1 PQ multisig policy');
    }
    const members = [];
    for (let offset = 3; offset < value.length; offset += 32) members.push(value.subarray(offset, offset + 32));
    const policy = new MultisigPolicy(members, value[1]);
    if (!policy.toBuffer().equals(Buffer.from(value))) throw new TypeError('Noncanonical PQ multisig policy');
    return policy;
  }

  toBuffer() {
    return Buffer.concat([Buffer.from([1, this.#threshold, this.#members.length]), ...this.#members]);
  }

  toPolicyId() {
    return domainHash('Verge/PQMultisigPolicy/v1', this.toBuffer());
  }

  toAddress(network) {
    return Address.fromPQPolicyId(this.toPolicyId(), network);
  }
}

module.exports = { PrivateKey, PublicKey, MultisigPolicy };
