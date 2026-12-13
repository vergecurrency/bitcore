'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { test } = require('node:test');
const { Block, BlockHeader } = require('../..');

test('matches the Verge Core mainnet genesis hash', () => {
  const header = BlockHeader.fromObject({
    version: 1,
    prevHash: '00'.repeat(32),
    merkleRoot: '1c83275d9151711eec3aec37d829837cc3c2730b2bdfd00ec5e8e5dce675fd00',
    time: 1412878964,
    bits: 0x1e0fffff,
    nonce: 1473191
  });

  assert.equal(header.toBuffer().length, 80);
  assert.equal(header.id, '00000fc63692467faeb20cdb3b53200dc601d75bdfa1001463304cc790d77278');
});

test('commits to PoS header data and preserves the block extension', () => {
  const headerBytes = Buffer.alloc(112);
  headerBytes.writeInt32LE(1 << 15);
  headerBytes[80] = 0x9a;
  const extension = Buffer.from('000401020304', 'hex');
  const blockBytes = Buffer.concat([headerBytes, Buffer.from([0]), extension]);
  const block = Block.fromBuffer(blockBytes);
  const headerHash = createHash('sha256').update(headerBytes).digest();
  const expectedHash = createHash('sha256').update(headerHash).digest().reverse().toString('hex');

  assert.equal(block.header.id, expectedHash);
  assert.deepEqual(block.header.toBuffer(), headerBytes);
  assert.deepEqual(block.toBuffer(), blockBytes);
  assert.deepEqual(Block.fromObject(block.toObject()).toBuffer(), blockBytes);
});
