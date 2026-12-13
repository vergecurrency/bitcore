import BitcoreLibXvg from 'bitcore-lib-xvg';
import type { IValidation } from '../../types/validation';

export class XvgValidation implements IValidation {
  validateAddress(network: string, address: string): boolean {
    return BitcoreLibXvg.Address.isValid(address, network);
  }

  validateUri(uri: string): boolean {
    return BitcoreLibXvg.URI.isValid(uri);
  }
}
