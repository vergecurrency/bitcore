'use strict';

const { hkdf } = require('@noble/hashes/hkdf.js');
const { sha512 } = require('@noble/hashes/sha2.js');
const BufferWriter = require('../encoding/bufferwriter');
const Networks = require('../networks');
const { networkRules } = require('./address');
const { PrivateKey } = require('./keys');

function checkIndex(index, name) {
  if (!Number.isInteger(index) || index < 0 || index > 0x7fffffff) {
    throw new TypeError(name + ' must be an integer between 0 and 2147483647');
  }
}

class HDPrivateKey {
  #accountSeed;
  #network;

  constructor(bip39Seed, network = Networks.defaultNetwork, account = 0) {
    if (!(bip39Seed instanceof Uint8Array) || bip39Seed.length !== 64) {
      throw new TypeError('BIP39 seed must be 64 bytes');
    }
    checkIndex(account, 'Account');
    const { id, genesis } = networkRules(network);
    const info = new BufferWriter()
      .write(Buffer.from('Verge/PQWallet/Account/v1', 'ascii'))
      .writeUInt32BE(id).write(Buffer.from(genesis, 'hex')).writeUInt32BE(account)
      .toBuffer();
    this.#accountSeed = hkdf(sha512, bip39Seed, Buffer.from('Verge/PQWallet/Recovery/v1', 'ascii'), info, 64);
    this.#network = network;
  }

  static fromSeed(bip39Seed, network, account) {
    return new HDPrivateKey(bip39Seed, network, account);
  }

  deriveChild(branch, index) {
    if (branch !== 0 && branch !== 1) throw new TypeError('PQ wallet branch must be 0 or 1');
    checkIndex(index, 'Index');
    const info = new BufferWriter().write(Buffer.from('key', 'ascii'))
      .writeUInt32BE(branch).writeUInt32BE(index).toBuffer();
    const seed = hkdf(sha512, this.#accountSeed, Buffer.from('Verge/PQWallet/MLDSA44/v1', 'ascii'), info, 32);
    return new PrivateKey(seed, this.#network);
  }
}

module.exports = HDPrivateKey;
