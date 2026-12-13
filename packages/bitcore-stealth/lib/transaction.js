'use strict';

var _ = require('lodash');

var bitcore = require('bitcore-lib-xvg');
var Address = require('./address');
var inherits = require('util').inherits;

function Transaction() {
  bitcore.Transaction.apply(this, arguments);
}
inherits(Transaction, bitcore.Transaction);

Transaction.fromProposal = function(proposal) {
  var tx = new Transaction();
  tx.timestamp = proposal.timestamp ?? proposal.createdOn;
  if (proposal.posActivationHeight !== undefined) {
    tx.setVersion(bitcore.Transaction.POS_REPLAY_PROTECTED_VERSION);
    tx.setSigningContext(proposal.network, proposal.posActivationHeight);
  } else {
    tx.setVersion(proposal.version >= 4 ? 2 : 1);
  }
  if (proposal.version >= 4 && proposal.lockUntilBlockHeight) {
    tx.lockUntilBlockHeight(proposal.lockUntilBlockHeight);
  }
  return tx;
};


/**
 * Get ephemeral public key from a stealth metadata output
 *
 * @param {Object} output - OP_RETURN metadata output
 * @return {PublicKey} ephemeral
 */
Transaction.getEphemeral = function(output) {
  if (!output.script.isDataOut()) {
    throw new Error('output must have an OP_RETURN script');
  }
  var data = output.script.chunks[1].buf;
  if (data.length === 38) {
    data = data.slice(5);
  }
  return new bitcore.PublicKey(data);
};

/**
 * Add an input to this transaction. This is a high level interface
 * to add an input, for more control, use @{link Transaction#addInput}.
 *
 * @param {Object} utxo
 * @param {Array=} pubkeys
 * @param {number=} threshold
 */
Transaction.prototype.from = function(utxo, pubkeys, threshold) {
  // Add Stealth address suport ??
  // Check If Stealth -> Do somehting
  return bitcore.Transaction.prototype.from.apply(this, arguments);
};


/**
 * Add an output to the transaction.
 *
 * Beware that this resets all the signatures for inputs (in further versions,
 * SIGHASH_SINGLE or SIGHASH_NONE signatures will not be reset).
 *
 * @param {string|Address} address
 * @param {number} amount in satoshis
 * @return {Transaction} this, for chaining
 */
Transaction.prototype.to = function(address, amount, ephemeralPrivateKey, stealth) {
  if (!stealth) {
    return bitcore.Transaction.prototype.to.apply(this, arguments);
  }

  var ephemeral = new bitcore.PrivateKey(ephemeralPrivateKey);
  var paymentAddress = Address.isValid(address) ? new Address(address).toPaymentAddress(ephemeral) : address;
  this.to(paymentAddress, amount);
  this.addData(ephemeral.publicKey.toDER());

  return this;
};

Transaction.prototype.inspect = function() {
  return '<Stealth Transaction: ' + this.toString() + '>';
};


module.exports = Transaction;
