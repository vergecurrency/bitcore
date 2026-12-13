const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { test } = require('node:test');
const { bech32, bech32m } = require('bech32');
const { Address, Networks, PQ, PrivateKey, Script, Transaction, Unit, URI, crypto } = require('../..');
const Spend = require('../../lib/pq/spend');
const acvp = require('./mldsa44.json');

const timestamp = 1700000000;
const amount = 10000000;
const activation = 1500;
const network = Networks.regtest;
const keys = [1, 2, 3, 4, 5].map(n => new PQ.PrivateKey(Buffer.alloc(32, n)));
const [alice, bob, carol] = keys;
const legacy = new PrivateKey('0000000000000000000000000000000000000000000000000000000000000001');

function utxo(address, outputIndex = 0, value = amount) {
  return {
    txId: '0123456789abcdef'.repeat(4),
    outputIndex,
    script: Script.fromAddress(address).toHex(),
    satoshis: value
  };
}

function spend(inputs, height = activation, destination = carol.toAddress(network)) {
  const tx = Transaction.forSigning(network, height);
  tx.timestamp = timestamp;
  return tx.from(inputs).to(destination, amount - 1500000).fee(1500000);
}

function verify(tx, index, output, amount, input = tx.inputs[index].script, witness = []) {
  return new Script.Interpreter().verify(input, output, tx, index, 0, witness, amount);
}

test('generates, exports, and reimports legacy mainnet keys and verifies a legacy spend', () => {
  const key = new PrivateKey();
  const address = key.toAddress(Networks.mainnet);
  assert.equal(new PrivateKey(key.toWIF()).toAddress().toString(), address.toString());
  assert.equal(Address.fromString(address.toString(), Networks.mainnet).toString(), address.toString());
  const prevout = utxo(address);
  const tx = new Transaction().from(prevout).to(legacy.toAddress(), amount - 100000).fee(100000).sign(key);
  assert.equal(tx.isFullySigned(), true);
  assert.equal(verify(tx, 0, new Script(prevout.script), amount), true);
});

test('matches NIST ACVP ML-DSA-44 key generation and external signature vectors', () => {
  const generated = new PQ.PrivateKey(acvp.keygen.seed);
  assert.equal(generated.toPublicKey().toString().toUpperCase(), acvp.keygen.public_key);
  for (const { public_key, message, signature, context, valid } of acvp.verify) {
    assert.equal(new PQ.PublicKey(public_key).verify(Buffer.from(message, 'hex'),
      Buffer.from(signature, 'hex'), Buffer.from(context, 'hex')), valid);
  }
});

test('generates distinct PQ keys and restores the same address from an exported seed', () => {
  const key = new PQ.PrivateKey();
  const restored = new PQ.PrivateKey(key.toString());
  assert.equal(key.toBuffer().length, 32);
  assert.equal(key.toPublicKey().toBuffer().length, 1312);
  assert.equal(restored.toAddress().toString(), key.toAddress().toString());
  assert.equal(new PQ.PublicKey(key.toPublicKey().toString()).toAddress().toString(), key.toAddress().toString());
  assert.notEqual(new PQ.PrivateKey().toAddress().toString(), key.toAddress().toString());
  assert.throws(() => new PQ.PrivateKey(Buffer.alloc(33)), /32 bytes/);
  assert.throws(() => new PQ.PublicKey('00'), /1312 bytes/);
});

test('binds PQ message signatures to the message, context, and public key', () => {
  const message = Buffer.from('Verge payment receipt');
  const context = Buffer.from('example/receipt/v1');
  const signature = alice.sign(message, context);
  assert.equal(signature.length, 2420);
  assert.equal(alice.toPublicKey().verify(message, signature, context), true);
  assert.equal(alice.toPublicKey().verify(message, signature, Buffer.alloc(0)), false);
  assert.equal(alice.toPublicKey().verify(Buffer.from('changed'), signature, context), false);
  assert.equal(bob.toPublicKey().verify(message, signature, context), false);
});

for (const [name, prefix, previous] of [
  ['mainnet', 'vergeqx', 'xvgpq'],
  ['testnet', 'vergeqxtest', 'xvgtpq'],
  ['regtest', 'vergeqxreg', 'xvgrpq']
]) {
  test('round-trips PQ key and multisig addresses on ' + name, () => {
    const policy = new PQ.MultisigPolicy([bob.toPublicKey(), alice.toPublicKey()], 2);
    const addresses = [alice.toAddress(name), policy.toAddress(name)];
    for (const address of addresses) {
      const encoded = address.toString();
      assert(encoded.startsWith(prefix + '1'));
      assert.equal(Address.fromString(encoded.toUpperCase(), name).toString(), encoded);
      assert.equal(Address.fromObject(address.toObject()).toString(), encoded);
      assert.equal(Address.fromBuffer(address.toBuffer(), name).toString(), encoded);
      const script = Script.fromAddress(encoded);
      assert.equal(script.toHex(), (address.isPayToPQKey() ? '5320' : '5420') + address.hashBuffer.toString('hex') + 'b3');
      assert.equal(Address.fromScript(script, name).toString(), encoded);
      assert.equal(script.toAddress().toString(), encoded);
      const words = bech32m.decode(encoded).words;
      assert.equal(new Address(bech32m.encode(previous, words)).toString(), encoded);
      assert.equal(Address.isValid(bech32.encode(prefix, words)), false);
      assert.equal(Address.isValid(encoded[0].toUpperCase() + encoded.slice(1)), false);
      assert.equal(Address.isValid(encoded.slice(0, -1) + (encoded.at(-1) === 'q' ? 'p' : 'q')), false);
      const differentNetwork = name === 'mainnet' ? 'regtest' : 'mainnet';
      assert.equal(Address.isValid(encoded, differentNetwork), false);
      assert.equal(Address.isValid(address, differentNetwork), false);
      assert.equal(Address.isValid(encoded, name, Address.PayToPublicKeyHash), false);
    }
  });
}

test('rejects invalid PQ identifiers and address payloads', () => {
  for (const bytes of [Buffer.alloc(32), Buffer.alloc(31, 1), Buffer.alloc(33, 2), Buffer.alloc(34, 1)]) {
    const encoded = bech32m.encode('vergeqx', bech32m.toWords(bytes));
    assert.equal(Address.isValid(encoded), false);
  }
  assert.throws(() => Address.fromPQKeyId(Buffer.alloc(32, 1), 'unknown'), TypeError);
  assert.throws(() => Address.fromObject({ ...alice.toAddress().toObject(), network: 'unknown' }), TypeError);
  assert.throws(() => new Address({ ...alice.toAddress().toObject(), hash: '01'.repeat(32) + 'z' }), /identifier/);
});

test('canonicalizes multisig members and rejects malformed policies', () => {
  const memberIds = keys.map(key => key.toPublicKey().toKeyId());
  const policy = new PQ.MultisigPolicy(memberIds, 3);
  assert.deepEqual(policy.members, memberIds.slice().sort(Buffer.compare));
  assert.deepEqual(new PQ.MultisigPolicy(memberIds.slice().reverse(), 3).toBuffer(), policy.toBuffer());
  assert.deepEqual(PQ.MultisigPolicy.fromBuffer(policy.toBuffer()).toPolicyId(), policy.toPolicyId());
  const unsorted = Buffer.concat([Buffer.from([1, 3, 5]), ...policy.members.reverse()]);
  assert.throws(() => PQ.MultisigPolicy.fromBuffer(unsorted), /Noncanonical/);
  assert.throws(() => new PQ.MultisigPolicy([memberIds[0], memberIds[0]], 1), /unique/);
  assert.throws(() => new PQ.MultisigPolicy(memberIds, 0), /threshold/);
  assert.throws(() => new PQ.MultisigPolicy(memberIds, 6), /threshold/);
  assert.throws(() => new PQ.MultisigPolicy([...memberIds, memberIds[0]], 1), /maximum/);
});

test('derives Verge Core PQ wallet recovery vectors across networks, accounts, and branches', () => {
  const seed = Buffer.from('035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa', 'hex');
  for (const [name, account, branch, index, expected] of [
    ['mainnet', 0, 0, 0, '7aec92b0534e2e6e8afa0d81fd01bee490c01eca12184ac8bc973a1ea7ba5553'],
    ['mainnet', 0, 1, 0, '3fc72fc27d5c333783d277284691b3d53bcc73223f7d53e3fff9323b96423f1c'],
    ['mainnet', 1, 0, 19, 'e63796bd6a2610297e0e4ae9ea6de6abf2e1b00b995184dc643cee833e47e4d3'],
    ['testnet', 0, 0, 0, '45ee2518c9c187bf7a4d7bc470156eb41da9798ffdbd8229aec8b3ae34211ccb'],
    ['regtest', 0, 0, 0, '84df3f39ef5e2ee29ba175a7f44d565e5df34a26af1e233834ebe54e53466373']
  ]) {
    const key = PQ.HDPrivateKey.fromSeed(seed, name, account).deriveChild(branch, index);
    assert.equal(key.toString(), expected);
    assert.equal(key.toAddress().network, Networks.get(name));
  }
  const wallet = PQ.HDPrivateKey.fromSeed(seed);
  assert.throws(() => wallet.deriveChild(2, 0), /branch/);
  assert.throws(() => wallet.deriveChild(0, 0x80000000), /Index/);
  assert.throws(() => PQ.HDPrivateKey.fromSeed(Buffer.alloc(32)), /64 bytes/);
});

test('matches Verge Core replay-protected wire and signature hash vectors', () => {
  const wire = '5856470500f15365005856470101000000000000000000000000000000000000000000000000000000000000000000000000ffffffff0130517d0100000000015100000000';
  const tx = new Transaction(wire).setSigningContext('mainnet', 15000000);
  const script = new Script('76a914751e76e8199196d454941c45d1b3a323f1433bd688ac');
  assert.equal(tx.uncheckedSerialize(), wire);
  assert.equal(Transaction.sighash.sighash(tx, 0x41, 0, script).toString('hex'),
    'f01c4c99170e98487365ecf490cdc61bd33840bed7ba6f44c2297bad31f4c289');
  assert.throws(() => Transaction.sighash.sighash(tx, 1, 0, script), /FORKID/);
  assert.throws(() => new Transaction(wire.replace('00585647', '01585647')), /marker/i);
  assert.throws(() => tx.setSigningContext('mainnet', 0), /version/);
  assert.throws(() => new Transaction().setSigningContext('mainnet', 15000000), /version/);
});

test('matches the Verge Core PQ signature wrapper vector', () => {
  const inner = Buffer.alloc(32);
  inner[0] = 0xcd;
  inner[1] = 0xab;
  const wrapped = Spend.wrapHash({ networkId: 3, activationHeight: 1500 }, 1000000, inner);
  assert.equal(wrapped.reverse().toString('hex'),
    '42ac79d4c4bd346d3d341e63e97e9c497c50e852ae5b24b2a6becabcf63ef308');
});

for (const height of [0, activation]) {
  test('signs, serializes, and verifies a single-key PQ spend with activation height ' + height, () => {
    const prevout = utxo(alice.toAddress(network));
    const output = new Script(prevout.script);
    const tx = spend(prevout, height);
    assert.equal(tx.isFullySigned(), false);
    assert.equal(tx.getSignatures(bob).length, 0);
    assert.throws(() => tx.sign(alice, crypto.Signature.SIGHASH_NONE), /SIGHASH_ALL/);
    const [proof] = tx.getSignatures(alice);
    assert.equal(proof.sigtype, height ? 0x41 : 0x01);
    assert(tx.isValidSignature(proof));
    tx.applySignature(proof);
    assert.equal(tx.inputs[0].script.toBuffer().length, 3757);
    assert(tx.isFullySigned());
    const wire = tx.serialize();
    const decoded = new Transaction(wire).setSigningContext(network, height);
    assert.equal(decoded.uncheckedSerialize(), wire);
    assert(verify(decoded, 0, output, amount));
    assert.equal(verify(decoded, 0, output, amount + 1), false);
    assert.equal(verify(decoded, 0, output, amount, decoded.inputs[0].script, [Buffer.from([1])]), false);
    decoded.setSigningContext('mainnet', height);
    assert.equal(verify(decoded, 0, output, amount), false);
    decoded.setSigningContext(network, height);
    decoded.outputs[0].satoshis--;
    assert.equal(verify(decoded, 0, output, amount), false);
  });
}

test('uses one protected transaction for both legacy and PQ inputs and outputs', () => {
  const inputs = [utxo(legacy.toAddress(), 0), utxo(alice.toAddress(network), 1)];
  const tx = spend(inputs).to(legacy.toAddress(), amount).sign([legacy, alice]);
  assert.equal(tx.inputs[0].script.chunks[0].buf.at(-1), 0x41);
  assert.equal(tx.inputs[1].script.toBuffer().length, 3757);
  assert(tx.isFullySigned());
  const decoded = new Transaction(tx.serialize()).setSigningContext(network, activation);
  inputs.forEach((input, i) => assert(verify(decoded, i, new Script(input.script), amount)));
  decoded.setSigningContext('mainnet', activation);
  inputs.forEach((input, i) => assert.equal(verify(decoded, i, new Script(input.script), amount), false));
});

test('preserves partially signed 2-of-3 PQ transactions across JSON and supports incremental signing', () => {
  const policy = new PQ.MultisigPolicy(keys.slice(0, 3).map(key => key.toPublicKey()), 2);
  const prevout = { ...utxo(policy.toAddress(network)), pqPolicy: policy };
  const partial = Transaction.forSigning(network, activation);
  partial.timestamp = timestamp;
  partial.from(prevout).to(carol.toAddress(network), 3000000)
    .feePerByte(10).change(policy.toAddress(network)).sign(carol);
  const fee = partial.getFee();
  assert(partial.getChangeOutput());
  assert(fee > 75000);
  assert.equal(partial.isFullySigned(), false);
  assert.equal(verify(partial, 0, new Script(prevout.script), amount), false);
  assert.throws(() => partial.serialize(), /signature/i);
  const restored = new Transaction(JSON.parse(JSON.stringify(partial))).setSigningContext(network, activation);
  assert.equal(restored.uncheckedSerialize(), partial.uncheckedSerialize());
  restored.sign(alice);
  assert(restored.isFullySigned());
  assert.equal(restored.getFee(), fee);
  assert.equal(fee, restored.toBuffer().length * 10);
  assert.equal(restored.serialize(), restored.uncheckedSerialize());
  assert(verify(restored, 0, new Script(prevout.script), amount));
  restored.sign(carol);
  assert(verify(restored, 0, new Script(prevout.script), amount));
  restored.inputs[0].clearSignatures();
  assert.equal(restored.isFullySigned(), false);
  restored.sign([alice, bob]);
  assert(verify(restored, 0, new Script(prevout.script), amount));
});

test('enforces multisig funding policy and pre-PoS script size limits', () => {
  const policy = new PQ.MultisigPolicy(keys.map(key => key.toPublicKey()), 3);
  const prevout = utxo(policy.toAddress(network));
  assert.throws(() => spend(prevout).sign(alice), /funding policy/);
  assert.throws(() => spend({ ...prevout, pqPolicy: new PQ.MultisigPolicy([alice.toPublicKey()], 1) }), /funding output/);
  assert.throws(() => spend({ ...prevout, pqPolicy: policy }, 0).sign(alice), /requires PoS activation/);
  const tx = spend({ ...prevout, pqPolicy: policy }).sign(keys.slice(0, 3));
  assert(tx.inputs[0].script.toBuffer().length > 10000);
  assert(verify(tx, 0, new Script(prevout.script), amount));
});

test('rejects tampered proofs, wrong keys, and noncanonical PQ encodings', () => {
  const prevout = utxo(alice.toAddress(network));
  const tx = spend(prevout);
  assert.throws(() => tx.applySignature({ ...tx.getSignatures(alice)[0], publicKey: bob.toPublicKey() }), /Invalid PQ signature/);
  tx.sign(alice);
  const output = new Script(prevout.script);
  const nonminimal = tx.inputs[0].script.toBuffer();
  const firstPush = nonminimal.subarray(0, 3);
  const widerPush = Buffer.from([0x4e, firstPush[1], firstPush[2], 0, 0]);
  assert.equal(verify(tx, 0, output, amount, new Script(Buffer.concat([widerPush, nonminimal.subarray(3)]))), false);
  const tampered = Buffer.from(nonminimal);
  tampered[10] ^= 1;
  assert.equal(verify(tx, 0, output, amount, new Script(tampered)), false);
  const nonNative = new Script(Buffer.concat([output.toBuffer(), Buffer.from([0x51])]));
  assert.equal(verify(tx, 0, nonNative, amount, Script.empty()), false);
  assert.equal(verify(new Transaction(tx.toBuffer()), 0, output, amount), false);
});

test('estimates the signed PQ input size and returns PQ change', () => {
  const prevout = utxo(alice.toAddress(network));
  const tx = Transaction.forSigning(network, activation).from(prevout)
    .to(bob.toAddress(network), 3000000).feePerKb(10000).change(carol.toAddress(network));
  const fee = tx.getFee();
  tx.sign(alice);
  assert(fee >= tx.toBuffer().length * 10);
  assert.equal(tx.getChangeOutput().script.toAddress(network).toString(), carol.toAddress(network).toString());
  assert.equal(tx.getChangeOutput().satoshis, amount - 3000000 - fee);
});

test('formats PQ payment URIs and converts XVG amounts to six decimal places', () => {
  const address = alice.toAddress(network);
  assert.equal(Unit.fromXVG(1.123456).toSatoshis(), 1123456);
  const uri = new URI('verge:' + address + '?amount=1.123456&label=invoice');
  assert.equal(uri.amount, 1123456);
  assert.equal(uri.address.toString(), address.toString());
  assert.equal(new URI(uri.toString()).amount, uri.amount);
});

test('computes standard message hashes without a native addon', () => {
  const data = Buffer.from('verge-sdk');
  for (const [name, algorithm] of [['sha256', 'sha256'], ['sha512', 'sha512'], ['ripemd160', 'ripemd160']]) {
    assert.deepEqual(crypto.Hash[name](data), createHash(algorithm).update(data).digest());
  }
});

test('checks dust against Verge Core policy for both native output types', () => {
  const policy = new PQ.MultisigPolicy([alice.toPublicKey(), bob.toPublicKey()], 2);
  for (const [destination, dust] of [[alice.toAddress(network), 38440], [policy.toAddress(network), 200920]]) {
    for (const value of [dust - 1, dust]) {
      const tx = Transaction.forSigning(network, activation).from(utxo(legacy.toAddress()))
        .to(destination, value).change(legacy.toAddress()).sign(legacy);
      if (value < dust) assert.throws(() => tx.serialize(), /dust/i);
      else assert.doesNotThrow(() => tx.serialize());
    }
  }
});
