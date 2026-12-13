import BitcoreLibXvg from 'bitcore-lib-xvg';
import BitcoreLib from '@bitpay-labs/bitcore-lib';
import { AbstractBitcoreLibDeriver } from '../btc';

export function getXvgHDPublicKey(xpub: string, network?: string) {
  const networks = network ? [network] : ['livenet', 'testnet', 'regtest'];
  if (networks.some(candidate => BitcoreLibXvg.HDPublicKey.isValidSerialized(xpub, candidate))) {
    return new BitcoreLibXvg.HDPublicKey(xpub);
  }
  const { checksum, xpubkey, ...key } = new BitcoreLib.HDPublicKey(xpub).toObject();
  return new BitcoreLibXvg.HDPublicKey({ ...key, network: network ?? key.network });
}

export class XvgDeriver extends AbstractBitcoreLibDeriver {
  bitcoreLib = BitcoreLibXvg;

  deriveAddressWithPath(network: string, xpubKey: string, path: string, addressType: string) {
    return super.deriveAddressWithPath(network, getXvgHDPublicKey(xpubKey, network).toString(), path, addressType);
  }

  derivePrivateKeyWithPath(network: string, xprivKey: string, path: string, addressType: string) {
    if (!BitcoreLibXvg.HDPrivateKey.isValidSerialized(xprivKey, network)) {
      const { checksum, xprivkey, ...key } = new BitcoreLib.HDPrivateKey(xprivKey).toObject();
      xprivKey = new BitcoreLibXvg.HDPrivateKey({ ...key, network }).toString();
    }
    return super.derivePrivateKeyWithPath(network, xprivKey, path, addressType);
  }
}
