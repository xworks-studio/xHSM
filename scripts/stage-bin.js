'use strict';

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const src = path.join(root, 'dist', 'xhsm.exe');
const dst = path.join(root, 'bin', 'xhsm.exe');

if (!fs.existsSync(src)) {
  console.error(`Missing ${src}. Run "npm run build" before packing or publishing.`);
  process.exit(1);
}

fs.mkdirSync(path.dirname(dst), { recursive: true });
fs.copyFileSync(src, dst);
console.log(`Staged ${src} -> ${dst}`);
