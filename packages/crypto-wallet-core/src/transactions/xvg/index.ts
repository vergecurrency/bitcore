import BitcoreLibXvg from 'bitcore-lib-xvg';
import { BTCTxProvider } from '../btc';

export function getXvgReplayProtectionHeight(network: string, tipHeight: number, regtestActivationHeight = 0x7fffffff) {
  const chainNetwork = BitcoreLibXvg.Networks.get(network);
  if (!chainNetwork || !Number.isInteger(tipHeight) || tipHeight < 0) {
    throw new Error('Verge requires a valid network and chain tip height');
  }
  if (!Number.isInteger(regtestActivationHeight) || regtestActivationHeight < 721 || regtestActivationHeight > 0x7fffffff) {
    throw new Error('Invalid Verge regtest proof-of-stake activation height');
  }
  // These consensus heights are fixed by Verge Core on mainnet and testnet.
  const activationHeight = chainNetwork.name === 'livenet' ? 9780000
    : chainNetwork.name === 'testnet' ? 5000
    : regtestActivationHeight;
  return tipHeight + 1 >= activationHeight ? activationHeight : undefined;
}

export class XVGTxProvider extends BTCTxProvider {
  lib = BitcoreLibXvg;

  protected createTransaction(params: { network?: string; posActivationHeight?: number }) {
    return this.lib.Transaction.forSigning(params.network ?? 'mainnet', params.posActivationHeight ?? 0);
  }

  protected loadTransaction(params: {
    tx: Parameters<BTCTxProvider['sign']>[0]['tx'];
    network?: string;
    posActivationHeight?: number;
  }) {
    const tx = super.loadTransaction(params);
    if (tx.version === this.lib.Transaction.POS_REPLAY_PROTECTED_VERSION && params.posActivationHeight != null) {
      tx.setSigningContext(params.network ?? 'mainnet', params.posActivationHeight);
    }
    return tx;
  }

  getSighash(params: Parameters<BTCTxProvider['getSighash']>[0]) {
    const tx = params.tx instanceof this.lib.Transaction ? params.tx : this.loadTransaction(params);
    if (tx.version !== this.lib.Transaction.POS_REPLAY_PROTECTED_VERSION) {
      return super.getSighash({ ...params, tx });
    }
    if (params.posActivationHeight != null) {
      tx.setSigningContext(params.network ?? 'mainnet', params.posActivationHeight);
    }
    const { SIGHASH_ALL, SIGHASH_POS_FORKID } = this.lib.crypto.Signature;
    // eslint-disable-next-line no-bitwise
    const sigtype = (params.sigtype ?? SIGHASH_ALL) | SIGHASH_POS_FORKID;
    return super.getSighash({ ...params, tx, sigtype });
  }
}
