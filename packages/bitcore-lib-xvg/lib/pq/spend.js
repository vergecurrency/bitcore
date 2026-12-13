'use strict';

const BN = require('../crypto/bn');
const Hash = require('../crypto/hash');
const BufferWriter = require('../encoding/bufferwriter');
const Opcode = require('../opcode');
const Script = require('../script');
const Sighash = require('../transaction/sighash');
const Replay = require('../transaction/replay');
const { MultisigPolicy, PublicKey } = require('./keys');

const DOMAIN = Buffer.from('Verge/Transaction/MLDSA44/v1', 'ascii');
const PROOF_SIZES = [520, 520, 520, 520, 341, 520, 520, 272];
const PROOF_SIZE = 3757;

function signatureHash(transaction, inputIndex, script, amount) {
  const context = transaction._signingContext;
  if (!context) throw new Error('PQ signing requires the network and PoS activation context');
  if (!Number.isSafeInteger(amount) || amount < 0) throw new TypeError('Invalid prevout amount');
  const type = Replay.hashType(transaction, 1);
  const inner = Sighash.sighash(transaction, type, inputIndex, script).reverse();
  return wrapHash(context, amount, inner);
}

function wrapHash(context, amount, inner) {
  return Hash.sha256sha256(new BufferWriter()
    .writeVarintNum(DOMAIN.length).write(DOMAIN)
    .writeUInt32LE(context.networkId).writeInt32LE(context.activationHeight)
    .writeUInt64LEBN(new BN(amount)).write(inner).toBuffer());
}

function addProof(script, proof) {
  const bytes = Buffer.concat([proof.signature, Buffer.from([proof.sigtype]), proof.publicKey.toBuffer()]);
  let offset = 0;
  for (const size of PROOF_SIZES) {
    script.add(bytes.subarray(offset, offset + size));
    offset += size;
  }
}

function readProof(chunks) {
  if (chunks.length !== PROOF_SIZES.length ||
      !chunks.every((chunk, i) => chunk.buf?.length === PROOF_SIZES[i] &&
        chunk.opcodenum === Opcode.OP_PUSHDATA2)) {
    throw new Error('Noncanonical PQ signature proof');
  }
  const bytes = Buffer.concat(chunks.map(chunk => chunk.buf));
  return {
    signature: bytes.subarray(0, 2420),
    sigtype: bytes[2420],
    publicKey: new PublicKey(bytes.subarray(2421))
  };
}

function readScript(script, multisig) {
  if (script.chunks.length === 0) return { proofs: [] };
  if (!multisig) return { proofs: [readProof(script.chunks)] };

  const [first, ...chunks] = script.chunks;
  const policy = MultisigPolicy.fromBuffer(first.buf);
  const compactPushOpcode = first.buf.length < 76 ? first.buf.length : Opcode.OP_PUSHDATA1;
  if (first.opcodenum !== compactPushOpcode || chunks.length % 9 !== 0 || chunks.length / 9 > policy.threshold) {
    throw new Error('Noncanonical PQ multisig proof');
  }
  const proofs = [];
  let lastIndex = -1;
  for (let offset = 0; offset < chunks.length; offset += 9) {
    const opcode = chunks[offset].opcodenum;
    const index = opcode === Opcode.OP_0 ? 0 : opcode - Opcode.OP_1 + 1;
    if ((opcode !== Opcode.OP_0 && opcode < Opcode.OP_1) || index <= lastIndex || index >= policy.members.length) {
      throw new Error('Invalid PQ multisig signer index');
    }
    proofs.push({ index, ...readProof(chunks.slice(offset + 1, offset + 9)) });
    lastIndex = index;
  }
  return { policy, proofs };
}

function makeScript(proofs, policy) {
  const script = Script.empty();
  if (policy) script.add(policy.toBuffer());
  for (const proof of proofs) {
    if (policy) script.add(proof.index === 0 ? Opcode.OP_0 : Opcode.OP_1 + proof.index - 1);
    addProof(script, proof);
  }
  return script;
}

function checkProof(proof, keyId, type, digest) {
  return proof.sigtype === type && proof.publicKey.toKeyId().equals(keyId) &&
    proof.publicKey.verify(digest, proof.signature, DOMAIN);
}

function verifyInput(transaction, index, output, amount, script, witness) {
  try {
    if (witness?.length || transaction.inputs[index].hasWitnesses() ||
        (transaction.version !== Replay.VERSION && script.toBuffer().length > 10000)) return false;
    const { policy, proofs } = readScript(script, output.isPQMultisigOut());
    const id = output.chunks[1].buf;
    const digest = signatureHash(transaction, index, output, amount);
    const type = Replay.hashType(transaction, 1);
    if (policy) {
      return policy.toPolicyId().equals(id) && proofs.length === policy.threshold &&
        proofs.every(proof => checkProof(proof, policy.members[proof.index], type, digest));
    }
    return proofs.length === 1 && checkProof(proofs[0], id, type, digest);
  } catch {
    return false;
  }
}

module.exports = { DOMAIN, PROOF_SIZE, signatureHash, wrapHash, readScript, makeScript, checkProof, verifyInput };
