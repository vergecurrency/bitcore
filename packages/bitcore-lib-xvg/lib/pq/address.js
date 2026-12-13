'use strict';

const { bech32m } = require('bech32');
const Networks = require('../networks');

const KEY = 'pqkey';
const POLICY = 'pqmultisig';
const rules = {
  livenet: { prefixes: ['vergeqx', 'xvgpq'], id: 1, genesis: '00000fc63692467faeb20cdb3b53200dc601d75bdfa1001463304cc790d77278' },
  testnet: { prefixes: ['vergeqxtest', 'xvgtpq'], id: 2, genesis: '000005e0bb94e3a30a565d1a14ad95a189d47ca45c5bbbe48ee7a32eab8cb980' },
  regtest: { prefixes: ['vergeqxreg', 'xvgrpq'], id: 3, genesis: '65b4e101cacf3e1e4f3a9237e3a74ffd1186e595d8b78fa8ea22c21ef5bf9347' }
};

function networkRules(value) {
  const network = Networks.get(value === undefined ? Networks.defaultNetwork : value);
  if (!network || !Object.hasOwn(rules, network.name) || network !== Networks[network.name]) {
    throw new TypeError('Unknown Verge PQ network');
  }
  return rules[network.name];
}

function validateId(value) {
  if (!(value instanceof Uint8Array) || value.length !== 32 || !value.some(byte => byte !== 0)) {
    throw new TypeError('PQ identifier must be 32 bytes and cannot be all zero');
  }
  return Buffer.from(value);
}

function fromPayload(bytes, network, expectedType) {
  const type = bytes.length === 33 && bytes[0] === 1 ? POLICY : KEY;
  if (expectedType && type !== expectedType) {
    throw new TypeError('Address has mismatched type');
  }
  networkRules(network);
  return {
    type,
    network: Networks.get(network) || Networks.defaultNetwork,
    hashBuffer: validateId(type === POLICY ? bytes.slice(1) : bytes)
  };
}

function toPayload(hash, type) {
  return type === POLICY ? Buffer.concat([Buffer.from([1]), hash]) : Buffer.from(hash);
}

function detect(value) {
  const prefix = value.toLowerCase().slice(0, value.lastIndexOf('1'));
  return Object.keys(rules).find(name => rules[name].prefixes.includes(prefix));
}

function decode(value, networkName, network, type) {
  const { words } = bech32m.decode(value);
  if (network !== undefined && Networks.get(network) !== Networks[networkName]) {
    throw new TypeError('Address has mismatched network type');
  }
  return fromPayload(Buffer.from(bech32m.fromWords(words)), Networks[networkName], type);
}

module.exports = {
  KEY, POLICY, validateId, fromPayload, toPayload, detect, decode, networkRules,
  isType: type => type === KEY || type === POLICY,
  encode: (hash, type, network) => bech32m.encode(networkRules(network).prefixes[0], bech32m.toWords(toPayload(hash, type)))
};
