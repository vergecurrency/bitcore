const assert = require('node:assert/strict');
const { test } = require('node:test');
const { PrivateKey, Script, Transaction, crypto } = require('../..');
const vectors = require('./legacy-sighash.json');

const keys = [1, 2, 3].map(n => new PrivateKey(n.toString(16).padStart(64, '0'), 'regtest'));
const publicKeys = keys.map(key => key.publicKey);
const redeemScript = Script.buildMultisigOut(publicKeys, 2);
const fundingScripts = [
  Script.buildPublicKeyOut(publicKeys[0]),
  Script.fromAddress(keys[0].toAddress()),
  redeemScript,
  Script.buildScriptHashOut(redeemScript)
];
const scriptCodes = [...fundingScripts.slice(0, 3), redeemScript];
const inputTypes = ['P2PK', 'P2PKH', 'bare multisig', 'P2SH multisig'];

// Digests from Verge Core SignatureHash with SigVersion::BASE on regtest.
// legacy-sighash.json records the Core revision and the exact transaction bytes.
for (const { height, wire, hashes } of vectors.contexts) {
  test('matches Core legacy signature hashes at activation height ' + height, () => {
    const tx = Transaction.forSigning('regtest', height);
    tx.timestamp = 1700000000;
    tx.nLockTime = 12345;
    fundingScripts.forEach((script, i) => {
      const utxo = {
        txId: (i + 1).toString(16).repeat(64),
        outputIndex: i + 3,
        script: script.toHex(),
        satoshis: 2000000 + 10000 * i
      };
      if (i < 2) tx.from(utxo);
      else tx.from(utxo, publicKeys, 2);
      tx.inputs[i].sequenceNumber = 0xfffffffa + i;
      tx.to(keys[i % keys.length].toAddress(), 1500000 + 20000 * i);
    });
    assert.equal(tx.uncheckedSerialize(), wire);

    vectors.modes.forEach((mode, j) => {
      const proofs = tx.getSignatures(keys[0], mode);
      assert.equal(proofs.length, fundingScripts.length);
      proofs.forEach((proof, index) => {
        const expected = hashes[index][j];
        const type = mode | (height ? 0x40 : 0);
        const description = inputTypes[index] + ' hash type ' + type;
        assert.equal(proof.inputIndex, index, description);
        assert.equal(proof.sigtype, type, description);
        assert.equal(Transaction.sighash.sighash(tx, type, index, scriptCodes[index]).toString('hex'),
          expected, description);
        assert(crypto.ECDSA.verify(Buffer.from(expected, 'hex'), proof.signature, proof.publicKey, 'little'),
          description);
      });
    });
  });
}
