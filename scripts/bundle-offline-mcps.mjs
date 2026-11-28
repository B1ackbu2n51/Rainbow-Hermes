#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');
const outDir = path.join(repoRoot, 'default-state', 'optional-mcps', 'bundled');

const TARGETS = [
  {
    pkg: '@modelcontextprotocol/server-filesystem',
    outfile: 'server-filesystem.cjs',
  },
  {
    pkg: '@modelcontextprotocol/server-memory',
    outfile: 'server-memory.cjs',
  },
];

function runNpm(cwd, args) {
  if (process.platform === 'win32') {
    execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/c', 'npm', ...args], {
      cwd,
      stdio: 'inherit',
    });
  } else {
    execFileSync('npm', args, {
      cwd,
      stdio: 'inherit',
    });
  }
}

function resolveBinEntry(tmpDir, pkgName) {
  const pkgDir = path.join(tmpDir, 'node_modules', ...pkgName.split('/'));
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
  let binRel = null;
  if (typeof pkgJson.bin === 'string') {
    binRel = pkgJson.bin;
  } else if (pkgJson.bin && typeof pkgJson.bin === 'object') {
    const vals = Object.values(pkgJson.bin).filter((v) => typeof v === 'string');
    if (vals.length > 0) binRel = vals[0];
  }
  if (!binRel) {
    binRel = pkgJson.main || 'index.js';
  }
  const resolved = path.resolve(pkgDir, binRel);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Entrypoint for ${pkgName} not found at ${resolved}`);
  }
  return { version: pkgJson.version, entry: resolved };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hermes-bundle-mcp-'));
  try {
    console.log(`[bundle-mcps] Arbeitsverzeichnis: ${tmpDir}`);
    runNpm(tmpDir, ['init', '-y']);
    runNpm(tmpDir, [
      'install',
      '--no-audit',
      '--no-fund',
      ...TARGETS.map((t) => t.pkg),
      'esbuild',
    ]);

    const esbuildCli = path.join(tmpDir, 'node_modules', 'esbuild', 'bin', 'esbuild');
    fs.mkdirSync(outDir, { recursive: true });
    const pkgVersions = {};

    for (const target of TARGETS) {
      const { version, entry } = resolveBinEntry(tmpDir, target.pkg);
      pkgVersions[target.pkg] = version;
      const outPath = path.join(outDir, target.outfile);
      execFileSync(
        process.execPath,
        [
          esbuildCli,
          entry,
          '--bundle',
          '--platform=node',
          '--format=cjs',
          '--target=node20',
          '--minify',
          '--define:import.meta.url=__hermes_meta_url',
          '--banner:js=var __hermes_meta_url=require("url").pathToFileURL(__filename).href;',
          `--outfile=${outPath}`,
          '--log-level=warning',
        ],
        { cwd: tmpDir, stdio: 'inherit' }
      );
      const stat = fs.statSync(outPath);
      console.log(
        `[bundle-mcps] OK ${target.pkg}@${version} -> ${outPath} (${(stat.size / 1024).toFixed(1)} KiB)`
      );
    }

    const bundlePkgPath = path.join(outDir, 'package.json');
    fs.writeFileSync(
      bundlePkgPath,
      JSON.stringify(
        {
          name: 'rusty-hermes-bundled-mcps',
          private: true,
          version: pkgVersions['@modelcontextprotocol/server-filesystem'] || '1.0.0',
          bundledPackages: pkgVersions,
        },
        null,
        2
      ) + '\n',
      'utf8'
    );
    console.log(`[bundle-mcps] OK Metadaten -> ${bundlePkgPath}`);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // ignore lingering OS temp handle
    }
  }
}

main().catch((err) => {
  console.error('[bundle-mcps] FEHLER:', err);
  process.exit(1);
});
