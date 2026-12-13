# Verge Bitcore SDK

JavaScript keys, addresses, scripts, and transaction building for Verge. The SDK supports existing secp256k1 addresses and native ML-DSA-44 single-key and multisig addresses.

## Development

Use Node.js 22.12 or later. From the repository root, run:

```sh
cd packages/bitcore-lib
npm ci
npm test
npm run build
npm run test:build
npm pack --dry-run
```

GitHub Actions runs these checks on pushes and pull requests using Node.js 22, 24, and 26. The build creates `dist/bitcore-lib.js` and `dist/bitcore-lib.min.js`. Both expose the `bitcore` browser global and use Web Crypto for randomness.

The inherited Bitcore suite runs with a checked-in baseline for failures reproduced on the original Verge fork. New failures fail CI. The Verge suite checks legacy compatibility, native PQ payments, multisig, deterministic recovery, message signatures, and fixed Verge Core and NIST vectors. Every Verge test is required to pass. Use `npm run test:upstream` for the full inherited report with individual failures.

## Receive addresses

The original legacy key API remains available.

```js
const bitcore = require('bitcore-lib-xvg');
const { mainnet } = bitcore.Networks;

const legacyKey = new bitcore.PrivateKey();
const legacyAddress = legacyKey.toAddress(mainnet).toString();

const pqKey = new bitcore.PQ.PrivateKey();
const pqAddress = pqKey.toAddress(mainnet).toString();
```

Store the PQ key's 32-byte seed securely using `pqKey.toBuffer()` or its hex form from `pqKey.toString()`. Restore it with `new bitcore.PQ.PrivateKey(seed)`. For deterministic wallets, use `bitcore.PQ.HDPrivateKey.fromSeed(bip39Seed, mainnet, account).deriveChild(branch, index)` with a 64-byte BIP39 seed. Branch `0` is for receiving and branch `1` is for change. Back up the BIP39 recovery material and retain derivation indexes.

Use `Address.isValid(address, network)` for validation and `Script.fromAddress(address).toHex()` to derive a funding script for either address family. PQ addresses support the same `Address.fromString`, `fromBuffer`, `fromObject`, and `fromScript` interfaces. PQ seed backups and PQ message signatures use ML-DSA-44. WIF, BIP32 xpubs, and recoverable legacy message signatures are secp256k1 formats.

Verge testnet uses Base58 prefixes 115 for P2PKH, 198 for P2SH, and 243 for WIF. Legacy test keys and addresses generated with the previous SDK testnet configuration use the prefixes now associated with `Networks.regtest`.

## Spend UTXOs

Pass the network and the chain's configured PoS activation height when signing. Use height `0` for an already PQ-enabled chain while it still uses the pre-PoS wire format. After PoS activates, pass its configured activation height. A node determines which format and address types it accepts at its current chain height.

Use integer base units for `satoshis`, outputs, and fees. One XVG is 1,000,000 base units. `Unit.fromXVG(value).toSatoshis()` converts XVG amounts.

```js
const tx = bitcore.Transaction.forSigning(mainnet, activationHeight)
  .from({ txId, outputIndex, script: scriptPubKeyHex, satoshis: prevoutBaseUnits })
  .to(recipientAddress, paymentBaseUnits)
  .feePerKb(feeRateBaseUnitsPerKb)
  .change(changeAddress)
  .sign(pqKey);

const rawTransaction = tx.serialize();
```

Use `sign([legacyKey, pqKey])` for a transaction spending both kinds of input. When loading a transaction from hex or JSON for signature verification or further signing, attach the chain context with `setSigningContext(network, activationHeight)`. Raw transaction hex omits the funding outputs. Retain their scripts and amounts for verification or signing.

For a native multisig output, construct `new bitcore.PQ.MultisigPolicy(publicKeys, threshold)` using PQ public keys or their binary key IDs. Fund `policy.toAddress(network)` and pass `pqPolicy: policy` alongside the UTXO when spending. Preserve the policy and partial signatures with `tx.toObject()` as each signer adds a signature. Three or more signatures require the PoS transaction format.

## License

MIT. Copyright 2013?2019 BitPay, Inc.
