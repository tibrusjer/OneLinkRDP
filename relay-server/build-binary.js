'use strict';

// Builds the standalone relay: one executable with Node.js, server.js and the browser viewer inside,
// so people can self-host without installing Node or Docker.
//
//   node relay-server/build-binary.js [output-file]
//
// Uses Node's single executable application support (Node 20.12+/22) and postject from npm.
// Builds for the platform it runs on: OneLinkRelay.exe on Windows, onelink-relay on Linux/macOS.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const here = __dirname;
const isWin = process.platform === 'win32';
const out = path.resolve(process.argv[2] || path.join(here, '..', 'dist', isWin ? 'OneLinkRelay.exe' : 'onelink-relay'));
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'onelink-relay-sea-'));

function run(cmd, args) {
  console.log('> ' + cmd + ' ' + args.join(' '));
  execFileSync(cmd, args, { stdio: 'inherit', shell: isWin && /\.cmd$/i.test(cmd) });
}

try {
  const blob = path.join(work, 'relay.blob');
  const config = {
    main: path.join(here, 'server.js'),
    output: blob,
    disableExperimentalSEAWarning: true,
    useCodeCache: false,
    assets: {
      'web/index.html': path.join(here, 'web', 'index.html'),
      'web/onelink-core.js': path.join(here, 'web', 'onelink-core.js'),
    },
  };
  const configFile = path.join(work, 'sea-config.json');
  fs.writeFileSync(configFile, JSON.stringify(config, null, 2));
  run(process.execPath, ['--experimental-sea-config', configFile]);

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.copyFileSync(process.execPath, out);
  fs.chmodSync(out, 0o755);
  if (isWin) {
    // node.exe is signed by the Node.js project; injecting the blob invalidates that signature, so drop it.
    try { run('signtool', ['remove', '/s', out]); } catch (_) { console.log('signtool not found; keeping the stale signature'); }
  } else if (process.platform === 'darwin') {
    run('codesign', ['--remove-signature', out]);
  }

  const npx = isWin ? 'npx.cmd' : 'npx';
  const postjectArgs = ['--yes', 'postject@1.0.0-alpha.6', out, 'NODE_SEA_BLOB', blob,
    '--sentinel-fuse', 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2'];
  if (process.platform === 'darwin') postjectArgs.push('--macho-segment-name', 'NODE_SEA');
  run(npx, postjectArgs);
  if (process.platform === 'darwin') run('codesign', ['--sign', '-', out]);

  console.log('Built ' + out + ' (' + Math.round(fs.statSync(out).size / 1048576) + ' MB)');
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
