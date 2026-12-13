import { BitcoreLibXvg, Constants, getXvgHDPublicKey } from '@bitpay-labs/crypto-wallet-core';
import Stealth from 'bitcore-stealth';
import { BtcChain } from '../btc';
import { Errors } from '../../errors/errordefinitions';
import { Utils } from '../../common/utils';

export class XvgChain extends BtcChain {
  constructor() {
    super(BitcoreLibXvg);
  }

  getEstimatedSize(txp, opts) {
    const stealthOutputs = (txp.outputs || []).filter(output =>
      output.stealth || Stealth.Address.isValid(output.toAddress)
    );
    return super.getEstimatedSize(txp, opts) + (txp.posActivationHeight === undefined ? 4 : 8) + stealthOutputs.length * 44;
  }

  convertFeePerKb(p, feePerKb) {
    return [p, Utils.strip(feePerKb * Constants.UNITS.xvg.toSatoshis)];
  }

  protected createTransaction(txp) {
    return Stealth.Transaction.fromProposal(txp);
  }

  protected getSignatureHashType(tx) {
    const { SIGHASH_ALL, SIGHASH_POS_FORKID } = BitcoreLibXvg.crypto.Signature;
    /* eslint-disable no-bitwise */
    return tx.version === BitcoreLibXvg.Transaction.POS_REPLAY_PROTECTED_VERSION
      ? SIGHASH_ALL | SIGHASH_POS_FORKID
      : SIGHASH_ALL;
    /* eslint-enable no-bitwise */
  }

  addSignaturesToBitcoreTx(tx, inputs, inputPaths, signatures, xpub, signingMethod) {
    super.addSignaturesToBitcoreTx(tx, inputs, inputPaths, signatures, getXvgHDPublicKey(xpub).toString(), signingMethod);
  }

  validateAddress(wallet, address, opts) {
    if (opts?.changeAddress === address || !Stealth.Address.isValid(address)) {
      return super.validateAddress(wallet, address, opts);
    }
    const stealthAddress = new Stealth.Address(address);
    if (!(stealthAddress.coreEncoding && stealthAddress.network === BitcoreLibXvg.Networks.livenet)
      && !this._isCorrectNetwork(wallet, stealthAddress)) {
      throw Errors.INCORRECT_ADDRESS_NETWORK;
    }
  }
}
