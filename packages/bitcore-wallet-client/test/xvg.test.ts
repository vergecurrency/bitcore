import assert from 'node:assert/strict';
import { BitcoreLib, BitcoreLibXvg, Deriver, Transactions, getXvgReplayProtectionHeight } from '@bitpay-labs/crypto-wallet-core';
import Stealth from 'bitcore-stealth';
import { Utils } from '../src/lib/common/utils';
import { Key } from '../src/lib/key';

require('@bitpay-labs/bitcore-wallet-service');
const { XvgChain } = require('@bitpay-labs/bitcore-wallet-service/ts_build/src/lib/chain/xvg');
const { TxProposal } = require('@bitpay-labs/bitcore-wallet-service/ts_build/src/lib/model/txproposal');

describe('Verge wallet compatibility', function() {
  const seed = Buffer.alloc(32, 1);
  const accountPath = "m/44'/0'/0'";
  const master = BitcoreLibXvg.HDPrivateKey.fromSeed(seed);
  const account = master.deriveChild(accountPath);
  const legacyAccount = BitcoreLib.HDPrivateKey.fromSeed(seed).deriveChild(accountPath);
  const key = new Key({ seedType: 'extendedPrivateKey', seedData: master.toString() });
  const xpub = account.hdPublicKey.toString();
  const recipient = account.deriveChild('m/0/1').privateKey.toAddress().toString();
  const inputKey = account.deriveChild('m/0/0').privateKey;
  const changeAddress = account.deriveChild('m/1/0').privateKey.toAddress().toString();
  const input = {
    txid: '11'.repeat(32),
    vout: 0,
    satoshis: 200000,
    path: 'm/0/0',
    scriptPubKey: BitcoreLibXvg.Script.buildPublicKeyHashOut(inputKey.toAddress()).toHex()
  };

  it('restores the original account path and derives addresses from both xpub formats', function() {
    const credentials = key.createCredentials(undefined, { coin: 'xvg', network: 'livenet', account: 0, n: 1 });
    assert.equal(credentials.rootPath, accountPath);
    assert.equal(credentials.xPubKey, xpub);
    assert.equal(Deriver.deriveAddress('XVG', 'mainnet', xpub, 1, false), recipient);
    assert.equal(Deriver.deriveAddress('XVG', 'mainnet', legacyAccount.hdPublicKey.toString(), 1, false), recipient);
  });

  it('switches when the next block reaches activation', function() {
    assert.equal(getXvgReplayProtectionHeight('mainnet', 9779998), undefined);
    assert.equal(getXvgReplayProtectionHeight('livenet', 9779999), 9780000);
    assert.equal(getXvgReplayProtectionHeight('testnet', 4999), 5000);
    assert.equal(getXvgReplayProtectionHeight('regtest', 720, 721), 721);
    assert.equal(getXvgReplayProtectionHeight('regtest', 720), undefined);
  });

  for (const [stealth, posActivationHeight] of [[false, undefined], [true, undefined], [true, 9780000]] as const) {
    const format = posActivationHeight ? 'replay-protected' : 'legacy';
    it(`rebuilds and signs a saved ${format} ${stealth ? 'stealth' : 'standard'} proposal`, async function() {
      const destination = stealth
        ? new Stealth.Address(inputKey.publicKey, account.deriveChild('m/0/1').privateKey.publicKey).toString()
        : recipient;
      const proposal = TxProposal.create({
        coin: 'xvg',
        network: 'livenet',
        posActivationHeight,
        walletM: 1,
        walletN: 1,
        fee: 30000,
        noShuffleOutputs: true,
        changeAddress: { address: changeAddress },
        outputs: [{ toAddress: destination, amount: 100000 }],
        inputs: [input]
      });
      const saved = TxProposal.fromObj({ ...proposal.toObject(), timestamp: undefined });
      const chain = new XvgChain();
      const serverTx = chain.getBitcoreTx(saved, { signed: false });
      assert.equal(serverTx.timestamp, proposal.createdOn);
      assert.equal(Utils.buildTx(saved).uncheckedSerialize(), serverTx.uncheckedSerialize());
      assert.equal(serverTx.outputs.length, stealth ? 3 : 2);
      const signatures = await key.sign(accountPath, saved);
      chain.addSignaturesToBitcoreTx(serverTx, saved.inputs, saved.inputPaths, signatures, legacyAccount.hdPublicKey.toString(), 'ecdsa');
      assert.ok(serverTx.isFullySigned());
      assert.equal(serverTx.version, posActivationHeight ? BitcoreLibXvg.Transaction.POS_REPLAY_PROTECTED_VERSION : 1);
    });
  }

  it('creates and signs a replay-protected transaction directly from its wire bytes', async function() {
    const opts = { chain: 'XVG', network: 'livenet', posActivationHeight: 9780000, utxos: [input] };
    const tx = Transactions.create({ ...opts, recipients: [{ address: recipient, amount: 100000 }], change: changeAddress, fee: 30000 });
    const signed = await Transactions.sign({ ...opts, tx, keys: [{ privKey: inputKey.toWIF() }] });
    const parsed = new BitcoreLibXvg.Transaction(signed);
    assert.equal(parsed.version, BitcoreLibXvg.Transaction.POS_REPLAY_PROTECTED_VERSION);
    assert.equal(parsed.inputs[0].script.chunks[0].buf.at(-1), 0x41);
    assert.match(Transactions.getSighash({ ...opts, tx, index: 0 }), /^[0-9a-f]{64}$/);
  });
});
