const path = require('node:path');
const { build } = require('esbuild');

async function main() {
  const root = path.join(__dirname, '..');
  for (const minify of [false, true]) {
    await build({
      absWorkingDir: root,
      entryPoints: ['index.js'],
      outfile: minify ? 'dist/bitcore-lib.min.js' : 'dist/bitcore-lib.js',
      bundle: true,
      platform: 'browser',
      format: 'iife',
      globalName: 'bitcore',
      alias: { assert: require.resolve('assert/'), buffer: require.resolve('buffer/'), url: require.resolve('url/') },
      define: { global: 'globalThis' },
      inject: [path.join(__dirname, 'browser-globals.mjs')],
      target: 'es2020',
      minify
    });
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
