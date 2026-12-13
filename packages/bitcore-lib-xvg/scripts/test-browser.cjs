const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

for (const file of ['bitcore-lib.js', 'bitcore-lib.min.js']) {
  const sandbox = { crypto: webcrypto, console, TextEncoder, TextDecoder };
  sandbox.window = sandbox;
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'dist', file), 'utf8'), sandbox, { filename: file });
  const { Address, Networks, PrivateKey, Script } = sandbox.bitcore;
  const address = new PrivateKey().toAddress(Networks.mainnet);
  assert(Address.isValid(address.toString(), Networks.mainnet));
  assert.equal(Script.fromAddress(address).toAddress(Networks.mainnet).toString(), address.toString());
  assert.equal(vm.runInNewContext(`
    const pqKey = new bitcore.PQ.PrivateKey();
    const pqAddress = pqKey.toAddress(bitcore.Networks.regtest);
    const message = new TextEncoder().encode('Verge browser smoke test');
    const signature = pqKey.sign(message);
    bitcore.Address.isValid(pqAddress.toString(), bitcore.Networks.regtest) &&
      bitcore.Script.fromAddress(pqAddress).toAddress().toString() === pqAddress.toString() &&
      pqKey.toPublicKey().verify(message, signature);
  `, sandbox), true);
  assert.equal(vm.runInNewContext(`
    (() => {
      const { PQ, Networks, Script, Transaction } = bitcore;
      const keys = Array.from({ length: 3 }, () => new PQ.PrivateKey());
      const policy = new PQ.MultisigPolicy(keys.map(key => key.toPublicKey()), 2);
      const height = 1500;
      const network = Networks.regtest;
      const address = policy.toAddress(network);
      const script = Script.fromAddress(address);
      const satoshis = 1000000;
      const partial = Transaction.forSigning(network, height).from({
        txId: '01'.repeat(32), outputIndex: 0, script: script.toHex(), satoshis, pqPolicy: policy
      }).to(keys[0].toAddress(network), 500000).feePerByte(10).change(address).sign(keys[2]);
      if (partial.isFullySigned()) return false;
      const signed = new Transaction(JSON.parse(JSON.stringify(partial)))
        .setSigningContext(network, height).sign(keys[0]);
      return signed.isFullySigned() && signed.serialize() === signed.uncheckedSerialize() &&
        new Script.Interpreter().verify(signed.inputs[0].script, script, signed, 0, 0, [], satoshis);
    })()
  `, sandbox), true);
  console.log(file + ' passed legacy, PQ, and PQ multisig browser tests');
}
