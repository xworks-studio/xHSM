#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

if (process.platform !== 'win32') {
  console.error('xhsm currently supports Windows (win32 x64) only.');
  process.exit(1);
}

const binPath = path.join(__dirname, 'xhsm.exe');
if (!fs.existsSync(binPath)) {
  console.error(`xhsm binary not found at ${binPath}. Reinstall the package or run "npm run build".`);
  process.exit(1);
}

const result = spawnSync(binPath, process.argv.slice(2), {
  stdio: 'inherit',
  windowsHide: false,
});

if (result.error) {
  console.error(`Failed to launch xhsm.exe: ${result.error.message}`);
  process.exit(1);
}

process.exit(result.status === null ? 1 : result.status);
