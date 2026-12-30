#!/usr/bin/env node
/**
 * NexusWAN Unified Monorepo Version Synchronizer
 *
 * Usage:
 *   node scripts/sync-version.mjs --current             # Print current version
 *   node scripts/sync-version.mjs 0.2.0                 # Set explicit version across all manifests
 *   node scripts/sync-version.mjs --bump patch          # Bump patch (0.1.0 -> 0.1.1)
 *   node scripts/sync-version.mjs --bump minor          # Bump minor (0.1.0 -> 0.2.0)
 *   node scripts/sync-version.mjs --bump major          # Bump major (0.1.0 -> 1.0.0)
 *   node scripts/sync-version.mjs --bump auto           # Infer major/minor/patch from latest git commit
 */

import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;

function readCurrentVersion() {
  const versionFile = path.join(ROOT_DIR, 'VERSION');
  if (fs.existsSync(versionFile)) {
    const raw = fs.readFileSync(versionFile, 'utf8').trim();
    if (SEMVER_RE.test(raw)) return raw;
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  return String(pkg.version || '0.1.0').trim();
}

function inferBumpFromGit() {
  try {
    const msg = execSync('git log -1 --pretty=%B', {
      cwd: ROOT_DIR,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .toString('utf8')
      .trim();
    if (/BREAKING CHANGE|^[a-z]+(\([^)]+\))?!:|\[major\]/im.test(msg)) {
      return 'major';
    }
    if (/^feat(\([^)]+\))?:|\[minor\]/im.test(msg)) {
      return 'minor';
    }
  } catch {
    // Fallback to patch when git history is unavailable
  }
  return 'patch';
}

function computeBumpedVersion(current, kind) {
  const match = current.match(SEMVER_RE);
  if (!match) {
    throw new Error(`Invalid current version: ${current}`);
  }
  let major = Number(match[1]);
  let minor = Number(match[2]);
  let patch = Number(match[3]);

  const resolvedKind = kind === 'auto' ? inferBumpFromGit() : kind;
  if (resolvedKind === 'major') {
    major += 1;
    minor = 0;
    patch = 0;
  } else if (resolvedKind === 'minor') {
    minor += 1;
    patch = 0;
  } else if (resolvedKind === 'patch') {
    patch += 1;
  } else {
    throw new Error(`Unsupported --bump mode: ${kind} (expected patch, minor, major, or auto)`);
  }
  return `${major}.${minor}.${patch}`;
}

function updateJsonPackageVersion(relPath, nextVersion) {
  const fullPath = path.join(ROOT_DIR, relPath);
  if (!fs.existsSync(fullPath)) return;
  const raw = fs.readFileSync(fullPath, 'utf8');
  const parsed = JSON.parse(raw);
  parsed.version = nextVersion;
  fs.writeFileSync(fullPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
}

function updateRegexInFile(relPath, replacer) {
  const fullPath = path.join(ROOT_DIR, relPath);
  if (!fs.existsSync(fullPath)) return;
  const before = fs.readFileSync(fullPath, 'utf8');
  const after = replacer(before);
  if (after !== before) {
    fs.writeFileSync(fullPath, after, 'utf8');
  }
}

function syncAllFiles(nextVersion) {
  const match = nextVersion.match(SEMVER_RE);
  if (!match) {
    throw new Error(`Invalid target SemVer version: ${nextVersion}`);
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);

  // 1. Root VERSION file
  fs.writeFileSync(path.join(ROOT_DIR, 'VERSION'), `${nextVersion}\n`, 'utf8');

  // 2. All Node / Frontend / Tauri JSON manifests
  for (const rel of [
    'package.json',
    'packages/shared/package.json',
    'packages/ui/package.json',
    'panel/package.json',
    'client/package.json',
    'mobile/package.json',
    'client/src-tauri/tauri.conf.json',
  ]) {
    updateJsonPackageVersion(rel, nextVersion);
  }

  // 3. Rust Workspace Cargo.toml & Cargo.lock workspace crates
  updateRegexInFile('client/src-tauri/Cargo.toml', (src) =>
    src.replace(
      /(\[workspace\.package\][\s\S]*?\nversion\s*=\s*")([^"]+)(")/,
      `$1${nextVersion}$3`,
    ),
  );

  const workspaceCrates = new Set([
    'nexuswan-client',
    'nexuswan-core',
    'nexuswan-daemon',
    'nexuswan-cli',
    'nexuswan-android-jni',
  ]);
  updateRegexInFile('client/src-tauri/Cargo.lock', (src) =>
    src.replace(
      /(\[\[package\]\]\r?\nname = "([^"]+)"\r?\nversion = ")([^"]+)(")/g,
      (full, prefix, crateName, _oldVer, suffix) =>
        workspaceCrates.has(crateName) ? `${prefix}${nextVersion}${suffix}` : full,
    ),
  );

  // 4. Android Gradle versionName & monotonic integer versionCode
  updateRegexInFile('mobile/android/app/build.gradle', (src) => {
    const prevNameMatch = src.match(/versionName\s+"([^"]+)"/);
    const prevCodeMatch = src.match(/versionCode\s+(\d+)/);
    const prevName = prevNameMatch ? prevNameMatch[1] : '';
    const prevCode = prevCodeMatch ? Number(prevCodeMatch[1]) : 1;
    const semverCode = Math.max(1, major * 10000 + minor * 100 + patch);
    const nextCode =
      prevName === nextVersion
        ? Math.max(prevCode, semverCode)
        : Math.max(prevCode + 1, semverCode);

    return src
      .replace(/versionCode\s+\d+/, `versionCode ${nextCode}`)
      .replace(/versionName\s+"[^"]+"/, `versionName "${nextVersion}"`);
  });

  // 5. Go Edge Agent & Server built-in Client Downloads catalog version
  for (const rel of [
    'agent/internal/driver/wireguard/driver_linux.go',
    'agent/internal/driver/wireguard/driver_other.go',
  ]) {
    updateRegexInFile(rel, (src) =>
      src.replace(/const AgentVersion = "[^"]+"/, `const AgentVersion = "${nextVersion}"`),
    );
  }

  updateRegexInFile('server/internal/service/system_service.go', (src) =>
    src.replace(/const defaultClientReleaseVersion = "[^"]+"/, `const defaultClientReleaseVersion = "${nextVersion}"`),
  );

  // 6. Web Panel ClientDownloadsEditor default version constant
  updateRegexInFile('panel/src/features/downloads/ClientDownloadsEditor.tsx', (src) =>
    src.replace(/const DEFAULT_CLIENT_VERSION = '[^']+';/, `const DEFAULT_CLIENT_VERSION = '${nextVersion}';`),
  );
}

function main() {
  const args = process.argv.slice(2);
  const current = readCurrentVersion();

  if (args.includes('--current')) {
    process.stdout.write(`${current}\n`);
    return;
  }

  let targetVersion = '';
  const bumpIdx = args.indexOf('--bump');
  if (bumpIdx !== -1) {
    const mode = args[bumpIdx + 1] || 'patch';
    targetVersion = computeBumpedVersion(current, mode);
  } else if (args[0]) {
    targetVersion = args[0].trim().replace(/^v/i, '');
  } else {
    throw new Error(
      'Usage: node scripts/sync-version.mjs <version> | --bump <patch|minor|major|auto> | --current',
    );
  }

  syncAllFiles(targetVersion);
  process.stdout.write(`${targetVersion}\n`);
}

main();
