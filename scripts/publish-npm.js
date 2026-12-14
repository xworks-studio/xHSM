'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const basePkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const distExe = path.join(root, 'dist', 'xhsm.exe');

if (!fs.existsSync(distExe)) {
  console.error(`Missing ${distExe}. Run "npm run build" first.`);
  process.exit(1);
}

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const targetArg = args.find((a) => !a.startsWith('-')) || 'all';

const ALL_NAMES = ['xhsm-cli', '@xworks/xhsm'];
const targets = targetArg === 'all' ? ALL_NAMES : [targetArg];

for (const pkgName of targets) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xhsm-npm-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'bin'), { recursive: true });
    fs.copyFileSync(path.join(root, 'bin', 'xhsm.js'), path.join(tmpDir, 'bin', 'xhsm.js'));
    fs.copyFileSync(distExe, path.join(tmpDir, 'bin', 'xhsm.exe'));
    fs.copyFileSync(path.join(root, 'README.md'), path.join(tmpDir, 'README.md'));
    fs.copyFileSync(path.join(root, 'USER_MANUAL.md'), path.join(tmpDir, 'USER_MANUAL.md'));

    const pkg = Object.assign({}, basePkg, {
      name: pkgName,
      scripts: undefined,
    });
    delete pkg.scripts;
    fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n', 'utf8');

    const npmArgs = ['publish', '--access', 'public'];
    if (dryRun) {
      npmArgs.push('--dry-run', '--cache', path.join(os.tmpdir(), 'npm-cache'));
    }

    console.log(`\n=== Publishing ${pkgName}@${pkg.version}${dryRun ? ' (dry-run)' : ''} ===`);
    const res = process.platform === 'win32'
      ? spawnSync('cmd.exe', ['/d', '/s', '/c', 'npm', ...npmArgs], { cwd: tmpDir, stdio: 'inherit' })
      : spawnSync('npm', npmArgs, { cwd: tmpDir, stdio: 'inherit' });
    if (res.status !== 0) {
      console.error(`Failed to publish ${pkgName} (exit ${res.status}).`);
      process.exit(res.status || 1);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
