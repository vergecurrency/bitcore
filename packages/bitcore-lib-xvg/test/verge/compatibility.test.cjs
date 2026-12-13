const assert = require('node:assert/strict');
const { test } = require('node:test');
const { Address, Networks, PQ, PrivateKey, Script, Transaction, crypto, encoding } = require('../..');

const keys = [1, 2, 3].map(n => new PrivateKey(n.toString(16).padStart(64, '0')));
const [alice, bob, carol] = keys;
const pqKeys = [1, 2, 3].map(n => new PQ.PrivateKey(Buffer.alloc(32, n)));
const sats = 1000000;

function utxo(script, amount = sats) {
  return { txId: 'ab'.repeat(32), outputIndex: 0, script: script.toHex(), satoshis: amount };
}

test('uses Verge Core legacy address and WIF prefixes on each network', () => {
  for (const [network, pubkeyhash, scripthash, wif] of [
    [Networks.mainnet, 30, 33, 158],
    [Networks.testnet, 115, 198, 243],
    [Networks.regtest, 111, 196, 239]
  ]) {
    const key = new PrivateKey(alice.toString(), network);
    const p2pkh = key.toAddress().toString();
    const p2sh = Address.payingTo(Script.buildMultisigOut([key.publicKey], 1), network).toString();
    assert.equal(encoding.Base58Check.decode(p2pkh)[0], pubkeyhash);
    assert.equal(encoding.Base58Check.decode(p2sh)[0], scripthash);
    assert.equal(encoding.Base58Check.decode(key.toWIF())[0], wif);
    assert.equal(new Address(p2pkh).network, network);
    assert.equal(new Address(p2sh).network, network);
    const restored = PrivateKey.fromWIF(key.toWIF());
    assert.equal(restored.network, network);
    assert.equal(restored.toString(), key.toString());
  }
});

test('removes custom networks by object and alias while preserving shared lookups', () => {
  const first = Networks.add({ name: 'constructor', alias: 'constructor', pubkeyhash: 199, scripthash: 199 });
  const second = Networks.add({ name: 'custom', alias: 'custom-alias', pubkeyhash: 199 });
  try {
    assert.equal(Networks.get('constructor'), first);
    assert.equal(Networks.get(199), first);
    Networks.remove(first);
    assert.equal(Networks.get('constructor'), undefined);
    assert.equal(Networks.get(199), second);
    Networks.remove('custom-alias');
    assert.equal(Networks.get(199), undefined);
    assert.equal(Networks.get('custom'), undefined);
  } finally {
    Networks.remove(first);
    Networks.remove(second);
  }
});

test('reads unsigned big numbers from a Uint8Array view in both byte orders', () => {
  const bytes = Uint8Array.of(0, 0x12, 0x34, 0x56, 0);
  const view = bytes.subarray(1, 4);
  assert.equal(crypto.BN.fromBuffer(view).toNumber(), 0x123456);
  assert.equal(crypto.BN.fromBuffer(view, { endian: 'little' }).toNumber(), 0x563412);
  assert.deepEqual(bytes, Uint8Array.of(0, 0x12, 0x34, 0x56, 0));
});

for (const nested of [false, true]) {
  const type = nested ? 'P2SH' : 'bare';
  test('signs ' + type + ' legacy multisig with mixed public-key encodings', () => {
    const publicKeys = [carol.publicKey, alice.publicKey.toBuffer(), bob.publicKey.toString().toUpperCase()];
    const original = [...publicKeys];
    const redeem = Script.buildMultisigOut(publicKeys, 2);
    assert(redeem.equals(Script.buildMultisigOut(keys.map(key => key.publicKey), 2)));
    const funding = nested ? Script.buildScriptHashOut(redeem) : redeem;
    const tx = new Transaction().from(utxo(funding), publicKeys, 2).to(alice.toAddress(), 800000)
      .feePerByte(10).change(bob.toAddress()).sign(carol);
    assert.deepEqual(publicKeys, original);
    assert.equal(tx.isFullySigned(), false);
    tx.sign(bob);
    assert(tx.isFullySigned());
    assert.equal(tx._estimateSize(), tx.toBuffer().length);
    assert(tx.getFee() >= tx.toBuffer().length * 10);
    const flags = nested ? Script.Interpreter.SCRIPT_VERIFY_P2SH : 0;
    assert(new Script.Interpreter().verify(tx.inputs[0].script, funding, tx, 0, flags, [], sats));
  });

  test('restores ' + type + ' legacy multisig with explicit redeem key order', () => {
    const publicKeys = [carol.publicKey.toBuffer(), bob.publicKey, alice.publicKey.toString()];
    const opts = { noSorting: true };
    const redeem = Script.buildMultisigOut(publicKeys, 2, opts);
    const funding = nested ? Script.buildScriptHashOut(redeem) : redeem;
    const partial = new Transaction().from(utxo(funding), publicKeys, 2, false, opts)
      .to(carol.toAddress(), 800000).feePerKb(10000).change(alice.toAddress()).sign(alice);
    const restored = new Transaction(JSON.parse(JSON.stringify(partial)));
    assert.equal(restored.uncheckedSerialize(), partial.uncheckedSerialize());
    assert.equal(restored.isFullySigned(), false);
    restored.sign(carol);
    const flags = nested ? Script.Interpreter.SCRIPT_VERIFY_P2SH : 0;
    assert(new Script.Interpreter().verify(restored.inputs[0].script, funding, restored, 0, flags, [], sats));
    assert.equal(restored.getFee(), partial.getFee());
    assert.equal(restored.serialize(), restored.uncheckedSerialize());
  });
}

test('accounts for both script and output-count CompactSize boundaries', () => {
  const output = new Transaction.Output({ satoshis: 1000, script: Buffer.alloc(253, 0x51) });
  assert.equal(output.calculateSize(), 264);
  const tx = new Transaction();
  for (let i = 0; i < 252; i++) tx.addOutput(output);
  assert.equal(tx._estimateSize(), tx.toBuffer().length);
  const withChange = tx._estimateSize(output);
  assert.equal(withChange, tx.toBuffer().length + output.calculateSize() + 2);
  tx.addOutput(output);
  assert.equal(withChange, tx.toBuffer().length);
});

test('estimates uncompressed legacy pubkey spends and preserves change across output edits', () => {
  const uncompressed = new PrivateKey({ bn: alice.bn, network: alice.network, compressed: false });
  const funding = Script.fromAddress(uncompressed.toAddress());
  const tx = new Transaction().from(utxo(funding)).to(bob.toAddress(), 300000)
    .to(alice.toAddress(), 400000).feePerByte(10).change(carol.toAddress());
  tx.removeOutput(0);
  assert.equal(tx.outputs.length, 2);
  assert.equal(tx.outputs[0].satoshis, 400000);
  assert.equal(tx.getChangeOutput(), tx.outputs[1]);
  assert.equal(tx.getFee(), tx._estimateSize() * 10);
  tx.sign(uncompressed);
  assert.equal(tx._estimateSize(), tx.toBuffer().length);
  assert(tx.getFee() >= tx._estimateSize() * 10);
  assert.equal(tx.serialize(), tx.uncheckedSerialize());
});

test('uses Verge Core dust thresholds for legacy, PQ-key, and PQ-multisig outputs', () => {
  const policy = new PQ.MultisigPolicy(pqKeys.map(key => key.toPublicKey()), 2);
  const p2sh = Address.payingTo(Script.buildMultisigOut([alice.publicKey], 1));
  for (const [address, threshold] of [
    [alice.toAddress(), 1820], [p2sh, 1800],
    [pqKeys[0].toAddress(), 38440], [policy.toAddress(), 200920]
  ]) {
    const tx = new Transaction().from(utxo(Script.fromAddress(bob.toAddress()))).feePerByte(10)
      .to(address, threshold).change(bob.toAddress()).sign(bob);
    assert.equal(tx.outputs[0].getDustThreshold(10000), threshold);
    assert.equal(tx.serialize(), tx.uncheckedSerialize());
    tx.outputs[0].satoshis--;
    assert.throws(() => tx.serialize(), /dust/i);
  }
  const data = new Transaction().addData('verge').outputs[0];
  assert.equal(data.getDustThreshold(10000), 0);
});

test('drops dust change and reports the remainder as the actual fee', () => {
  const source = utxo(Script.fromAddress(alice.toAddress()));
  const destination = bob.toAddress();
  const change = carol.toAddress();
  // The unused remainder can fund change at the policy threshold, including its output fee.
  const template = new Transaction().from(source).to(destination, 300000).feePerByte(10);
  const changeOutput = new Transaction.Output({ satoshis: 0, script: Script.fromAddress(change) });
  const requiredFee = template._estimateFee(changeOutput);
  const changeThreshold = Transaction.DUST_AMOUNT;
  const tx = new Transaction().from(source).feePerByte(10).change(change)
    .to(destination, sats - requiredFee - changeThreshold);
  assert.equal(tx.getChangeOutput().satoshis, changeThreshold);
  tx.removeOutput(0);
  tx.to(destination, sats - requiredFee - changeThreshold + 1);
  assert.equal(tx.getChangeOutput(), null);
  assert.equal(tx.getFee(), requiredFee + changeThreshold - 1);
  assert.equal(tx.sign(alice).serialize(), tx.uncheckedSerialize());
});

test('keeps explicit fees exact when change is dust', () => {
  const source = utxo(Script.fromAddress(alice.toAddress()));
  const tx = new Transaction().from(source).to(bob.toAddress(), sats - 26000)
    .fee(25000).change(alice.toAddress()).sign(alice);
  assert.equal(tx.getChangeOutput(), null);
  assert.equal(tx.getFee(), 25000);
  assert.throws(() => tx.serialize(), /specified fee/);
});
