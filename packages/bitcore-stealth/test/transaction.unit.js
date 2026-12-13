'use strict';

const assert = require('node:assert/strict');
const { PrivateKey, Transaction } = require('bitcore-lib-xvg');
const Stealth = require('../');

const scanKey = new PrivateKey('01'.padStart(64, '0'));
const spendKey = new PrivateKey('02'.padStart(64, '0'));
const secondSpendKey = new PrivateKey('03'.padStart(64, '0'));
const ephemeral = new PrivateKey('04'.padStart(64, '0'));
const amount = 10000;

describe('Stealth Transaction', function() {
  it('pays a Verge Core stealth address and exposes the ephemeral public key', function() {
    const address = new Stealth.Address(scanKey.publicKey, spendKey.publicKey);
    const tx = new Stealth.Transaction().to(address.toString(), amount, ephemeral, true);

    assert.ok(tx instanceof Transaction);
    assert.equal(tx.outputs.length, 2);
    assert.equal(tx.outputs[0].satoshis, amount);
    assert.equal(tx.outputs[1].satoshis, 0);
    assert.ok(tx.outputs[0].script.isPublicKeyHashOut());
    assert.ok(tx.outputs[1].script.isDataOut());
    const ephemeralPubKey = Stealth.Transaction.getEphemeral(tx.outputs[1]);
    assert.equal(ephemeralPubKey.toString(), ephemeral.publicKey.toString());
    const scannedAddress = Stealth.Address.getPubkeyHashPaymentAddress(ephemeralPubKey, scanKey, spendKey.publicKey);
    assert.equal(tx.outputs[0].script.toAddress().toString(), scannedAddress.toString());
  });

  it('preserves the legacy stealth multisig format', function() {
    const spendKeys = [spendKey.publicKey, secondSpendKey.publicKey];
    const address = new Stealth.Address(scanKey.publicKey, spendKeys, 2);
    const tx = new Stealth.Transaction().to(address, amount, ephemeral, true);

    assert.equal(tx.outputs.length, 2);
    assert.equal(tx.outputs[0].satoshis, amount);
    assert.ok(tx.outputs[0].script.isScriptHashOut());
    const ephemeralPubKey = Stealth.Transaction.getEphemeral(tx.outputs[1]);
    const scannedAddress = Stealth.Address.getMultisigPaymentAddress(ephemeralPubKey, scanKey, spendKeys, 2);
    assert.equal(tx.outputs[0].script.toAddress().toString(), scannedAddress.toString());
  });

  it('keeps the historical explicit signature count in a legacy address', function() {
    const legacy = new Stealth.Address(scanKey.publicKey, spendKey.publicKey, 1).toString();
    const parsed = new Stealth.Address(legacy);

    assert.equal(parsed.signatures, 1);
    assert.equal(parsed.toString(), legacy);
    assert.ok(Stealth.Address.isValid(legacy));
    assert.ok(!Stealth.Address.isValid(scanKey.publicKey.toString()));
  });
});
