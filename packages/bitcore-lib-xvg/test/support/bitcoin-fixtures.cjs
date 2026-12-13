// Historical tests include Bitcoin WIF and address fixtures.
const { Networks } = require('../..');
Networks.add({
  name: 'bitcoin-fixtures',
  pubkeyhash: 0,
  privatekey: 128,
  scripthash: 5,
  xpubkey: 0x0488b21e,
  xprivkey: 0x0488ade4
});
