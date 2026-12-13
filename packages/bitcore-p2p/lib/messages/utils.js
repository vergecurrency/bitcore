'use strict';

const bitcore = require('@bitpay-labs/bitcore-lib');

const BufferUtil = bitcore.util.buffer;
const $ = bitcore.util.preconditions;
let utils;

module.exports = utils = {
  checkInventory: function(arg) {
    $.checkArgument(
      arg == null ||
      (Array.isArray(arg) &&
        (arg.length === 0 || (arg[0].type != null && arg[0].hash != null))),
      'Argument is expected to be an array of inventory objects'
    );
  },
  checkFinished: function checkFinished(parser) {
    if (!parser.finished()) {
      throw new Error('Data still available after parsing');
    }
  },
  getNonce: function getNonce() {
    return bitcore.crypto.Random.getRandomBuffer(8);
  },
  writeIP: function writeIP(ip, bw) {
    const words = ip.v6.split(':').map(function(s) {
      return Buffer.from(s, 'hex');
    });
    for (let i = 0; i < words.length; i++) {
      const word = words[i];
      bw.write(word);
    }
  },
  writeAddr: function writeAddr(addr, bw, ipLength = 0, withTime = false) {
    if (withTime) {
      bw.writeUInt32LE(addr?.time ? Math.floor(addr.time.getTime() / 1000) : 0);
    }
    if (addr == null) {
      bw.write(Buffer.alloc(10 + (ipLength || 16)));
      return;
    }

    bw.writeUInt64LEBN(addr.services);
    if (ipLength === 41) {
      const ip = addr.ip.tor;
      $.checkArgument(Buffer.isBuffer(ip) && ip.length === ipLength, 'Expected a 41-byte Verge peer address');
      bw.write(ip);
    } else {
      utils.writeIP(addr.ip, bw);
    }
    bw.writeUInt16BE(addr.port);
  },
  writeInventory: function writeInventory(inventory, bw) {
    bw.writeVarintNum(inventory.length);
    for (const value of inventory) {
      bw.writeUInt32LE(value.type);
      bw.write(value.hash);
    }
  },
  parseIP: function parseIP(parser) {
    let ipv6 = [];
    let ipv4 = [];
    for (let a = 0; a < 8; a++) {
      const word = parser.read(2);
      ipv6.push(word.toString('hex'));
      if (a >= 6) {
        ipv4.push(word[0]);
        ipv4.push(word[1]);
      }
    }
    ipv6 = ipv6.join(':');
    ipv4 = ipv4.join('.');
    return {
      v6: ipv6,
      v4: ipv4
    };
  },
  parseAddr: function parseAddr(parser, ipLength = 0, withTime = false) {
    const time = withTime ? new Date(parser.readUInt32LE() * 1000) : undefined;
    const services = parser.readUInt64LEBN();
    const ip = ipLength === 41 ? { tor: parser.read(ipLength) } : utils.parseIP(parser);
    const port = parser.readUInt16BE();
    return {
      services: services,
      ip: ip,
      port: port,
      ...(withTime ? { time } : {})
    };
  },
  sanitizeStartStop: function sanitizeStartStop(obj) {
    /* jshint maxcomplexity: 10 */
    /* jshint maxstatements: 20 */
    $.checkArgument(obj?.starts == null || Array.isArray(obj?.starts));
    let starts = obj.starts;
    let stop = obj.stop;
    if (starts) {
      starts = starts.map(function(hash) {
        if (typeof hash === 'string') {
          return BufferUtil.reverse(Buffer.from(hash, 'hex'));
        } else {
          return hash;
        }
      });
    } else {
      starts = [];
    }

    for (let i = 0; i < starts.length; i++) {
      if (starts[i].length !== 32) {
        throw new Error('Invalid hash ' + i + ' length: ' + starts[i].length);
      }
    }

    stop = obj.stop;
    if (typeof stop === 'string') {
      stop = BufferUtil.reverse(Buffer.from(stop, 'hex'));
    }
    if (!stop) {
      stop = BufferUtil.NULL_HASH;
    }
    obj.starts = starts;
    obj.stop = stop;

    return obj;
  }
};
