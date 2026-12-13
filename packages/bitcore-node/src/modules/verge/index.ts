import { ChainStateProvider } from '../../providers/chain-state';
import { InternalStateProvider } from '../../providers/chain-state/internal/internal';
import { Libs } from '../../providers/libs';
import { P2P } from '../../services/p2p';
import { Verification } from '../../services/verification';
import { RegisterModule } from '../../types/Module';
import { BitcoinP2PWorker } from '../bitcoin/p2p';
import { VerificationPeer } from '../bitcoin/VerificationPeer';

const registerModule: RegisterModule = ({ chain, network }) => {
  Libs.register(chain, 'bitcore-lib-xvg', '@bitpay-labs/bitcore-p2p', {
    protocolVersion: 90010,
    verge: true
  });
  P2P.register(chain, network, BitcoinP2PWorker);
  ChainStateProvider.registerService(chain, network, new InternalStateProvider(chain));
  Verification.register(chain, network, VerificationPeer);
};

export default registerModule;
