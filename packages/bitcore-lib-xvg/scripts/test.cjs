const { createHash } = require('node:crypto');
const { readdirSync } = require('node:fs');
const { join, relative, sep } = require('node:path');
const { Mocha } = require('mocha');
const known = require('../test/support/upstream-failures.json');

require('../test/support/bitcoin-fixtures.cjs');

const root = join(__dirname, '..', 'test');
const mocha = new Mocha({ reporter: function() {} });
for (const file of readdirSync(root, { recursive: true }).sort()) {
  if (file.endsWith('.js') && !file.startsWith('verge' + sep)) {
    mocha.addFile(join(root, file));
  }
}

async function main() {
  await mocha.loadFilesAsync();
  const runner = mocha.run();
  let knownFailures = 0;
  let regressions = 0;
  runner.on('fail', (test, error) => {
    const file = relative(root, test.file).split(sep).join('/');
    const id = createHash('sha256').update(test.fullTitle()).digest('hex').slice(0, 20);
    if (known[file]?.[id] > 0) {
      known[file][id]--;
      knownFailures++;
      return;
    }
    regressions++;
    console.error(file + ' - ' + test.fullTitle());
    console.error(error.stack);
  });
  runner.on('end', () => {
    console.log(runner.stats.passes + ' inherited tests passed. ' + knownFailures +
      ' pre-existing failures reproduced. ' + regressions + ' new failures.');
    if (regressions > 0 || runner.stats.passes === 0 || runner.stats.pending > 0) process.exitCode = 1;
  });
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
