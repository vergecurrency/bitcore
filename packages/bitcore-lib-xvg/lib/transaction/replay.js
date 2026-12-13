'use strict';

const Hash = require('../crypto/hash');
const BufferWriter = require('../encoding/bufferwriter');
const { networkRules } = require('../pq/address');

const VERSION = 0x05475658;
const MARKER = 0x47565800;
const FORKID = 0x40;

function context(network, activationHeight) {
  const { id } = networkRules(network);
  if (!Number.isInteger(activationHeight) || activationHeight < 0 || activationHeight > 0x7fffffff) {
    throw new TypeError('Activation height must be a nonnegative int32');
  }
  return Object.freeze({ networkId: id, activationHeight });
}

function hashType(transaction, requested) {
  const protectedVersion = transaction.version === VERSION;
  const signingContext = transaction._signingContext;
  if (protectedVersion !== Boolean(signingContext?.activationHeight)) {
    throw new Error('Transaction version requires a matching signing context');
  }
  if (!protectedVersion && (requested & FORKID)) {
    throw new Error('PoS fork-ID signatures require a replay-protected transaction');
  }
  return (requested || 1) | (protectedVersion ? FORKID : 0);
}

function checkHashType(transaction, type) {
  if ((transaction.version === VERSION || (type & FORKID)) && type !== hashType(transaction, type)) {
    throw new Error('A protected signature requires SIGHASH_POS_FORKID');
  }
}

function wrapHash(transaction, hash) {
  if (transaction.version !== VERSION) return hash;
  const signingContext = transaction._signingContext;
  return Hash.sha256sha256(new BufferWriter()
    .write(Buffer.from('VergePoS/TxSignature/v1', 'ascii'))
    .writeUInt32LE(signingContext.networkId)
    .writeInt32LE(signingContext.activationHeight)
    .write(hash).toBuffer());
}

module.exports = { VERSION, MARKER, FORKID, context, hashType, checkHashType, wrapHash };
