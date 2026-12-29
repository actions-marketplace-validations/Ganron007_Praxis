/**
 * SupplyChainAudit Agent
 * =======================
 *
 * Comprehensive supply chain security analysis.
 * Goes beyond npm audit: checks for dependency confusion,
 * typosquatting, malicious install scripts, lockfile integrity,
 * EPSS scoring, and KEV flagging.
 */

import { logSwallowed } from '../core/errors.js';
import fs from 'fs';
import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import { ThreatIntel } from '../utils/threat-intel.js';

export function cmpSemver(a, b) {
  const pa = String(a).replace(/^v/i, '').split('.').map(n => parseInt(n, 10) || 0);
  const pb = String(b).replace(/^v/i, '').split('.').map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function matchesGhsaRange(ver, rangeStr) {
  if (!ver || !rangeStr) return true;
  // Support both comma-separated (`>= 1.0.0, < 1.2.5`) and space-separated
  // (`>= 1.0.0 < 1.2.5` or `>=1.0.0 <1.2.5`) GHSA clauses.
  const raw = String(rangeStr).trim();
  const clauses = [];
  const clauseRe = /(<=|>=|<|>|=)\s*([\d.]+)/g;
  let cm;
  while ((cm = clauseRe.exec(raw)) !== null) {
    clauses.push({ op: cm[1], target: cm[2] });
  }
  if (clauses.length === 0) return true;
  return clauses.every(({ op, target }) => {
    const cmp = cmpSemver(ver, target);
    if (op === '<') return cmp < 0;
    if (op === '<=') return cmp <= 0;
    if (op === '>') return cmp > 0;
    if (op === '>=') return cmp >= 0;
    return cmp === 0;
  });
}

// =============================================================================
// KNOWN-COMPROMISED PACKAGE IOC LIST
// Source: TeamPCP/CanisterWorm campaign (March 2026) + prior incidents
// Format: { name, badVersions: [exact], note }
// =============================================================================
const COMPROMISED_PACKAGES = [
  {
    name: 'litellm',
    badVersions: ['1.82.7', '1.82.8'],
    note: 'TeamPCP supply chain attack (Mar 24 2026). Multi-stage credential stealer targeting SSH keys, cloud tokens, and AI API keys.',
  },
  {
    name: 'axios',
    badVersions: ['1.8.2'],
    note: 'TeamPCP/CanisterWorm campaign (Mar 31 2026). Attributed to Sapphire Sleet (North Korean state actor) by Microsoft Threat Intelligence. Malicious publish connected to C2 domain delivering a second-stage RAT with persistence.',
  },
  {
    name: 'telnyx',
    badVersions: ['2.1.5'],
    note: 'TeamPCP campaign (Mar 27 2026). Compromised PyPI release exfiltrated credentials.',
  },
];

// Packages that have no reason to depend on ICP/Internet Computer blockchain
// but CanisterWorm injected @dfinity/agent as its decentralized C2 mechanism
const ICP_BLOCKCHAIN_PACKAGES = [
  '@dfinity/agent',
  '@dfinity/candid',
  '@dfinity/principal',
  'ic-agent',
];

// Common packages that are often typosquatted
const POPULAR_PACKAGES = [
  'lodash', 'express', 'react', 'axios', 'moment', 'request',
  'chalk', 'commander', 'debug', 'uuid', 'dotenv', 'cors',
  'body-parser', 'jsonwebtoken', 'bcrypt', 'mongoose', 'sequelize',
  'webpack', 'babel', 'eslint', 'prettier', 'typescript',
  'next', 'nuxt', 'svelte', 'vue', 'angular',
];

// Well-known packages that happen to be close to other popular names
// (not typosquats — verified legitimate packages)
const KNOWN_SAFE = new Set([
  'ora', 'got', 'ink', 'yup', 'joi', 'ava', 'tap', 'npm', 'nwb',
  'pug', 'koa', 'hap', 'ejs', 'csv', 'ws', 'pg', 'ms',
]);

// Known malicious package name patterns
export const SUSPICIOUS_NAME_PATTERNS = [
  /^@[^/]+\/[^/]+-[0-9]+$/,       // @scope/package-123 (random suffix)
  /^[a-z]+-[a-z]+-[a-z]+-[a-z]+$/, // overly-generic multi-word names
];

export class SupplyChainAudit extends BaseAgent {
  constructor() {
    super('SupplyChainAudit', 'Comprehensive supply chain security audit', 'supply-chain');
  }

  async analyze(context) {
    const { rootPath } = context;
    const findings = [];

    // ── 1. Check package.json ─────────────────────────────────────────────────
    const pkgPath = path.join(rootPath, 'package.json');
    // CODE-11: parse the root package.json once per run (was re-read and
    // re-parsed at 7 separate lanes below).
    let _rootPkgCache;
    let _rootPkgLoaded = false;
    const loadRootPkg = () => {
      if (!_rootPkgLoaded) {
        _rootPkgLoaded = true;
        _rootPkgCache = this.readJson(pkgPath);
      }
      return _rootPkgCache;
    };

    // QUAL-04 symlink policy for node_modules dep dirs, applied by EVERY lane
    // that reads installed-dep manifests/entries (2, 5, 5b, 9, 10): a dep dir
    // symlink resolving INSIDE the project tree is scanned normally
    // (workspace/pnpm links are legitimate); one resolving outside the tree
    // — or dangling — is flagged TROJAN_SYMLINK_ESCAPE once per dep and NOT
    // followed. Silently skipping left an unverifiable blind spot; following
    // read outside the scan boundary (DES-01) — a hostile repo could symlink
    // a dep to /etc or ~/.ssh-adjacent config and have its package.json/hook
    // content ingested as if it were a dependency.
    let rootReal = path.resolve(rootPath);
    try { rootReal = fs.realpathSync(rootReal); } catch { /* keep resolved path */ }
    if (process.platform === 'win32') rootReal = rootReal.toLowerCase();
    const flaggedSymlinkDeps = new Set();
    const resolveDepDir = (depName) => {
      const depDir = path.join(rootPath, 'node_modules', depName);
      let st;
      try { st = fs.lstatSync(depDir); } catch { return null; } // not installed
      if (!st.isSymbolicLink()) return depDir;
      let resolved;
      try { resolved = fs.realpathSync(depDir); } catch { resolved = null; }
      const cmp = resolved && process.platform === 'win32' ? resolved.toLowerCase() : resolved;
      if (cmp && (cmp === rootReal || cmp.startsWith(rootReal + path.sep))) return depDir;
      if (!flaggedSymlinkDeps.has(depName)) {
        flaggedSymlinkDeps.add(depName);
        findings.push(createFinding({
          file: depDir,
          line: 0,
          severity: 'medium',
          category: 'supply-chain',
          rule: 'TROJAN_SYMLINK_ESCAPE',
          title: `Dependency Symlink Escapes Project Tree: ${depName}`,
          description: `"${depName}" in node_modules is a symlink${resolved ? ` resolving to ${resolved}, outside the scanned project root` : ' whose target cannot be resolved'}. Its install hooks and transitive dependencies cannot be verified without leaving the scan boundary, so they are not scanned.`,
          matched: depName,
          fix: 'Replace the symlink with a real copy of the dependency, or move the target inside the project tree so it can be audited.',
        }));
      }
      return null;
    };
    // Entry files named by a dep's package.json main must resolve inside the
    // (already gated) dep dir — blocks `main: "../../x"` traversal and entry
    // symlinks pointing outside, matching discoverFiles' symlink refusal.
    const entryInsideDep = (depDir, entryPath) => {
      try {
        const norm = p => (process.platform === 'win32' ? p.toLowerCase() : p);
        const depReal = norm(fs.realpathSync(depDir));
        const entryReal = norm(fs.realpathSync(entryPath));
        return entryReal === depReal || entryReal.startsWith(depReal + path.sep);
      } catch { return false; }
    };
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = loadRootPkg();
        const allDeps = {
          ...(pkg.dependencies || {}),
          ...(pkg.devDependencies || {}),
          ...(pkg.optionalDependencies || {}),
        };

        // ── Typosquatting detection ───────────────────────────────────────────
        for (const depName of Object.keys(allDeps)) {
          if (KNOWN_SAFE.has(depName)) continue;
          for (const popular of POPULAR_PACKAGES) {
            const distance = this.levenshtein(depName, popular);
            if (distance > 0 && distance <= 2 && depName !== popular) {
              findings.push(createFinding({
                file: pkgPath,
                line: 0,
                severity: 'high',
                category: 'supply-chain',
                rule: 'TYPOSQUAT_SUSPECT',
                title: `Possible Typosquat: "${depName}" (similar to "${popular}")`,
                description: `Package "${depName}" is ${distance} character(s) away from popular package "${popular}". This could be a typosquatting attempt.`,
                matched: depName,
                fix: `Verify this is the intended package. Did you mean "${popular}"?`,
              }));
            }
          }
        }

        // ── Deprecated/suspicious version pins ───────────────────────────────
        for (const [name, version] of Object.entries(allDeps)) {
          if (typeof version === 'string' && version.startsWith('git+')) {
            findings.push(createFinding({
              file: pkgPath,
              line: 0,
              severity: 'high',
              category: 'supply-chain',
              rule: 'GIT_DEPENDENCY',
              title: `Git Dependency: ${name}`,
              description: `"${name}" is installed from a git URL. Git dependencies bypass registry integrity checks.`,
              matched: `${name}: ${version}`,
              fix: 'Pin to a specific commit hash or use a published npm package version',
            }));
          }

          if (typeof version === 'string' && version.startsWith('http')) {
            findings.push(createFinding({
              file: pkgPath,
              line: 0,
              severity: 'critical',
              category: 'supply-chain',
              rule: 'URL_DEPENDENCY',
              title: `URL Dependency: ${name}`,
              description: `"${name}" is installed from a URL. This bypasses npm registry and integrity checks.`,
              matched: `${name}: ${version}`,
              fix: 'Publish the package to npm or use a private registry',
            }));
          }

          if (typeof version === 'string' && version === '*') {
            findings.push(createFinding({
              file: pkgPath,
              line: 0,
              severity: 'high',
              category: 'supply-chain',
              rule: 'WILDCARD_VERSION',
              title: `Wildcard Version: ${name}`,
              description: `"${name}" uses "*" version which accepts any version including malicious updates.`,
              matched: `${name}: *`,
              fix: 'Pin to a specific version or use a caret range: "^x.y.z"',
            }));
          }
        }

        // ── Install scripts ──────────────────────────────────────────────────
        if (pkg.scripts) {
          const dangerousScripts = ['preinstall', 'postinstall', 'preuninstall', 'postuninstall'];
          for (const script of dangerousScripts) {
            if (pkg.scripts[script]) {
              const cmd = pkg.scripts[script];
              const suspicious = /curl|wget|bash|sh\s|powershell|eval|base64|nc\s|ncat/i.test(cmd);
              if (suspicious) {
                findings.push(createFinding({
                  file: pkgPath,
                  line: 0,
                  severity: 'critical',
                  category: 'supply-chain',
                  rule: 'SUSPICIOUS_INSTALL_SCRIPT',
                  title: `Suspicious ${script} Script`,
                  description: `The ${script} script contains potentially dangerous commands: ${cmd.slice(0, 100)}`,
                  matched: cmd,
                  fix: 'Review and remove suspicious install scripts',
                }));
              }
            }
          }
        }

      } catch (err) { logSwallowed(err, 'supply-chain:parse'); /* skip parse errors */ }
    }

    // ── 2. Dependency confusion detection ─────────────────────────────────────
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = loadRootPkg();
        const allDeps = {
          ...(pkg.dependencies || {}),
          ...(pkg.devDependencies || {}),
        };

        // Check for scoped packages without registry pinning
        const scopedPkgs = Object.keys(allDeps).filter(n => n.startsWith('@'));
        if (scopedPkgs.length > 0) {
          const npmrcPath = path.join(rootPath, '.npmrc');
          const yarnrcPath = path.join(rootPath, '.yarnrc');
          const yarnrcYmlPath = path.join(rootPath, '.yarnrc.yml');
          const hasRegistryConfig = [npmrcPath, yarnrcPath, yarnrcYmlPath].some(p => {
            if (!fs.existsSync(p)) return false;
            const content = this.readFile(p) || '';
            // Check if any scope is pinned to a registry
            return /@[^:]+:registry/i.test(content) || /npmRegistryServer/i.test(content);
          });

          // Extract unique scopes
          const scopes = [...new Set(scopedPkgs.map(n => n.split('/')[0]))];
          // Check if this looks like an internal scope (not well-known public ones)
          const publicScopes = new Set([
            '@types', '@babel', '@eslint', '@jest', '@testing-library',
            '@react-native', '@angular', '@vue', '@nuxt', '@next',
            '@emotion', '@mui', '@radix-ui', '@tanstack', '@trpc',
            '@prisma', '@supabase', '@aws-sdk', '@azure', '@google-cloud',
            '@octokit', '@sentry', '@stripe', '@anthropic-ai', '@openai',
          ]);
          const internalScopes = scopes.filter(s => !publicScopes.has(s));

          if (internalScopes.length > 0 && !hasRegistryConfig) {
            findings.push(createFinding({
              file: pkgPath,
              line: 0,
              severity: 'high',
              category: 'supply-chain',
              rule: 'DEPCONF_NO_SCOPE_REGISTRY',
              title: `Scoped Packages Without Registry Pin: ${internalScopes.join(', ')}`,
              description: `Scoped packages (${internalScopes.join(', ')}) found without a .npmrc pinning the scope to a private registry. An attacker could claim the scope on the public npm registry.`,
              matched: internalScopes.join(', '),
              confidence: 'medium',
              fix: 'Add to .npmrc: @yourscope:registry=https://your-private-registry.com/',
            }));
          }
        }

        // Check for suspicious install scripts in dependencies
        const nodeModulesPath = path.join(rootPath, 'node_modules');
        if (fs.existsSync(nodeModulesPath)) {
          for (const depName of Object.keys(allDeps).slice(0, 50)) {
            const depDir = resolveDepDir(depName);
            if (!depDir) continue;
            const depPkgPath = path.join(depDir, 'package.json');
            if (!fs.existsSync(depPkgPath)) continue;
            try {
              const depPkg = this.readJson(depPkgPath);
              const scripts = depPkg.scripts || {};
              for (const hook of ['preinstall', 'install', 'postinstall']) {
                const cmd = scripts[hook];
                if (!cmd) continue;
                if (/(?:curl|wget|powershell|base64\s|eval\s|nc\s|ncat|\.sh\b)/i.test(cmd)) {
                  findings.push(createFinding({
                    file: depPkgPath,
                    line: 0,
                    severity: 'critical',
                    category: 'supply-chain',
                    rule: 'DEPCONF_SUSPICIOUS_INSTALL_SCRIPT',
                    title: `Suspicious ${hook} in ${depName}`,
                    description: `Dependency "${depName}" has a suspicious ${hook} script: ${cmd.slice(0, 120)}`,
                    matched: cmd.slice(0, 200),
                    fix: 'Review the script. If untrusted, remove the dependency or use npm with --ignore-scripts',
                  }));
                }
              }
            } catch (err) { logSwallowed(err, 'supply-chain:entry'); /* skip */ }
          }
        }
      } catch (err) { logSwallowed(err, 'supply-chain:lockfile'); /* skip */ }
    }

    // ── 3. Check lockfile integrity ── ───────────────────────────────────────────
    const lockFiles = [
      { file: 'package-lock.json', manager: 'npm' },
      { file: 'yarn.lock', manager: 'yarn' },
      { file: 'pnpm-lock.yaml', manager: 'pnpm' },
      { file: 'bun.lockb', manager: 'bun' },
    ];

    const hasPackageJson = fs.existsSync(pkgPath);
    let hasLockfile = false;

    for (const { file } of lockFiles) {
      if (fs.existsSync(path.join(rootPath, file))) {
        hasLockfile = true;
      }
    }

    if (hasPackageJson && !hasLockfile) {
      findings.push(createFinding({
        file: pkgPath,
        line: 0,
        severity: 'high',
        category: 'supply-chain',
        rule: 'MISSING_LOCKFILE',
        title: 'No Lock File Found',
        description: 'No package-lock.json, yarn.lock, or pnpm-lock.yaml found. Without a lockfile, installs are non-deterministic and vulnerable to dependency confusion.',
        matched: 'package.json without lockfile',
        fix: 'Run npm install, yarn install, or pnpm install to generate a lockfile, then commit it',
      }));
    }

    // ── 4. Check .npmrc for security settings ─────────────────────────────────
    const npmrcPath = path.join(rootPath, '.npmrc');
    if (fs.existsSync(npmrcPath)) {
      const content = this.readFile(npmrcPath) || '';
      if (content.includes('ignore-scripts=true')) {
        // Good — scripts are disabled
      }
      if (content.includes('registry=') && !content.includes('registry=https://registry.npmjs.org')) {
        findings.push(createFinding({
          file: npmrcPath,
          line: 0,
          severity: 'medium',
          category: 'supply-chain',
          rule: 'CUSTOM_REGISTRY',
          title: 'Custom NPM Registry Configured',
          description: 'A custom npm registry is configured. Verify it is trusted and uses HTTPS.',
          matched: content.match(/registry=.*/)?.[0] || '',
          confidence: 'medium',
          fix: 'Verify the registry URL is trusted and uses HTTPS',
        }));
      }
    }

    // ── 5. Package behavioral signals (Socket-style) ─────────────────────────
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = loadRootPkg();
        const allDeps = {
          ...(pkg.dependencies || {}),
          ...(pkg.devDependencies || {}),
        };

        // Scan node_modules for behavioral red flags
        const nodeModulesPath = path.join(rootPath, 'node_modules');
        if (fs.existsSync(nodeModulesPath)) {
          for (const depName of Object.keys(allDeps).slice(0, 50)) {
            const depDir = resolveDepDir(depName);
            if (!depDir) continue;
            const depPkgPath = path.join(depDir, 'package.json');
            if (!fs.existsSync(depPkgPath)) continue;
            try {
              const depPkg = this.readJson(depPkgPath);

              // Check for postinstall scripts with network/eval calls
              const scripts = depPkg.scripts || {};
              for (const hook of ['preinstall', 'install', 'postinstall']) {
                const cmd = scripts[hook];
                if (!cmd) continue;
                if (/node\s+-e|node\s+--eval/.test(cmd)) {
                  findings.push(createFinding({
                    file: depPkgPath,
                    line: 0,
                    severity: 'high',
                    category: 'supply-chain',
                    rule: 'BEHAVIORAL_INLINE_EVAL',
                    title: `Inline Code Execution in ${hook}: ${depName}`,
                    description: `Dependency "${depName}" runs inline Node.js code during ${hook}. This is a common pattern in malicious packages.`,
                    matched: cmd.slice(0, 200),
                    fix: 'Review the inline code. Consider using --ignore-scripts or removing the dependency.',
                  }));
                }
              }
            } catch (err) { logSwallowed(err, 'supply-chain:entry'); /* skip */ }
          }
        }

        // Detect obfuscated code patterns in direct dependencies under node_modules
        let codeFiles = (context.files || []).filter(f =>
          f.includes('node_modules') &&
          !f.includes('node_modules/.cache') &&
          path.extname(f).toLowerCase() === '.js' &&
          !path.basename(f).endsWith('.min.js')
        ).slice(0, 30);
        if (codeFiles.length === 0 && fs.existsSync(pkgPath) && fs.existsSync(path.join(rootPath, 'node_modules'))) {
          try {
            const rootPkg = loadRootPkg();
            const depNames = Object.keys({ ...(rootPkg.dependencies || {}), ...(rootPkg.devDependencies || {}) });
            for (const depName of depNames) {
              if (codeFiles.length >= 30) break;
              const depDir = resolveDepDir(depName);
              if (!depDir) continue;
              const depPkgFile = path.join(depDir, 'package.json');
              if (!fs.existsSync(depPkgFile)) continue;
              try {
                const depPkg = this.readJson(depPkgFile);
                const mainRel = typeof depPkg.main === 'string' ? depPkg.main : 'index.js';
                const entryPath = path.resolve(depDir, mainRel);
                const relEntry = path.relative(depDir, entryPath);
                if (!relEntry.startsWith('..') && !path.isAbsolute(relEntry) && fs.existsSync(entryPath) && entryInsideDep(depDir, entryPath) && path.extname(entryPath) === '.js' && !entryPath.endsWith('.min.js')) {
                  codeFiles.push(entryPath);
                }
              } catch (err) { logSwallowed(err, 'supply-chain:manifest'); /* skip */ }
            }
          } catch (err) { logSwallowed(err, 'supply-chain:manifest'); /* skip */ }
        }

        for (const file of codeFiles) {
          const content = this.readFile(file);
          if (!content || content.length < 100) continue;

          // Excessive hex encoding
          const hexMatches = (content.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
          if (hexMatches > 20) {
            findings.push(createFinding({
              file,
              line: 1,
              severity: 'high',
              category: 'supply-chain',
              rule: 'BEHAVIORAL_HEX_OBFUSCATION',
              title: 'Obfuscated Code: Excessive Hex Encoding',
              description: `File contains ${hexMatches} hex-encoded sequences. Common in malicious packages trying to hide payload.`,
              matched: `${hexMatches} hex sequences detected`,
              fix: 'Inspect the deobfuscated code. Consider removing this dependency.',
            }));
          }

          // Excessive String.fromCharCode
          const charCodeMatches = (content.match(/String\.fromCharCode/g) || []).length;
          if (charCodeMatches > 5) {
            findings.push(createFinding({
              file,
              line: 1,
              severity: 'high',
              category: 'supply-chain',
              rule: 'BEHAVIORAL_CHARCODE_OBFUSCATION',
              title: 'Obfuscated Code: Excessive String.fromCharCode',
              description: `File contains ${charCodeMatches} String.fromCharCode calls. Common obfuscation technique in malicious packages.`,
              matched: `${charCodeMatches} String.fromCharCode calls`,
              fix: 'Inspect the deobfuscated code. Consider removing this dependency.',
            }));
          }

          // Base64 decode chains
          const base64Matches = (content.match(/Buffer\.from\s*\([^,]+,\s*['"]base64['"]\)/g) || []).length;
          if (base64Matches > 3) {
            findings.push(createFinding({
              file,
              line: 1,
              severity: 'medium',
              category: 'supply-chain',
              rule: 'BEHAVIORAL_BASE64_DECODE',
              title: 'Suspicious: Multiple Base64 Decode Operations',
              description: `File contains ${base64Matches} base64 decode operations. May indicate hidden payload.`,
              matched: `${base64Matches} base64 decode operations`,
              confidence: 'medium',
              fix: 'Review what data is being decoded. Legitimate use is possible but warrants inspection.',
            }));
          }
        }

        // Detect unused dependencies (in package.json but never imported)
        const projectFiles = (context.files || []).filter(f =>
          !f.includes('node_modules') &&
          ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'].includes(path.extname(f).toLowerCase())
        );

        if (projectFiles.length > 0 && projectFiles.length < 500) {
          const allImports = new Set();
          for (const file of projectFiles) {
            const content = this.readFile(file);
            if (!content) continue;
            // Capture import/require module names
            const importMatches = content.matchAll(/(?:from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))/g);
            for (const m of importMatches) {
              const mod = (m[1] || m[2] || '').split('/')[0]; // Get package name (not subpath)
              if (mod && !mod.startsWith('.')) allImports.add(mod);
              // Handle scoped packages
              const fullMod = m[1] || m[2] || '';
              if (fullMod.startsWith('@')) {
                const scopedPkg = fullMod.split('/').slice(0, 2).join('/');
                allImports.add(scopedPkg);
              }
            }
          }

          const prodDeps = Object.keys(pkg.dependencies || {});
          for (const dep of prodDeps) {
            if (!allImports.has(dep) && !dep.startsWith('@types/')) {
              findings.push(createFinding({
                file: pkgPath,
                line: 0,
                severity: 'low',
                category: 'supply-chain',
                rule: 'UNUSED_DEPENDENCY',
                title: `Unused Dependency: ${dep}`,
                description: `"${dep}" is in dependencies but never imported in project code. Unused dependencies increase attack surface.`,
                matched: dep,
                confidence: 'low',
                fix: `Remove if unused: npm uninstall ${dep}`,
              }));
            }
          }
        }

      } catch (err) { logSwallowed(err, 'supply-chain:parse'); /* skip */ }
    }

    // ── 6. npm token scope in .npmrc ──────────────────────────────────────────
    if (fs.existsSync(npmrcPath)) {
      const content = this.readFile(npmrcPath) || '';
      // Detect auth tokens stored in .npmrc — a prerequisite for worm spread
      const tokenLines = content.split('\n').filter(l => /_authToken\s*=/.test(l));
      for (const line of tokenLines) {
        const isScopedToPackage = /\/\/registry\.npmjs\.org\/.+:_authToken/.test(line);
        // Flag tokens that appear to be publish-level (not scoped to a single package)
        findings.push(createFinding({
          file: npmrcPath,
          line: 0,
          severity: 'high',
          category: 'supply-chain',
          rule: 'NPMRC_AUTH_TOKEN_EXPOSED',
          title: 'npm Auth Token in .npmrc',
          description: `An npm auth token is stored in .npmrc. ${isScopedToPackage ? 'Verify it is scoped to only the packages it needs to publish.' : 'If this token has publish rights, a compromised install script or dependency can steal it and spread a worm (CanisterWorm attack pattern).'} Commit this file only if absolutely necessary; prefer CI secret injection.`,
          matched: line.replace(/=.+/, '=***'),
          fix: 'Use npm token create --cidr-whitelist or scope tokens per-package. Never commit .npmrc with auth tokens.',
        }));
      }
    }

    // ── 7. Check Python requirements ──────────────────────────────────────────
    const reqPath = path.join(rootPath, 'requirements.txt');
    if (fs.existsSync(reqPath)) {
      const content = this.readFile(reqPath) || '';
      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith('#')) continue;

        // Unpinned versions
        if (!line.includes('==') && !line.includes('>=') && !line.includes('~=') && !line.includes('@')) {
          findings.push(createFinding({
            file: reqPath,
            line: i + 1,
            severity: 'medium',
            category: 'supply-chain',
            rule: 'UNPINNED_PYTHON_DEP',
            title: `Unpinned Python Dependency: ${line}`,
            description: 'Python dependency without version pin. Pin to a specific version for reproducible builds.',
            matched: line,
            fix: `Pin version: ${line}==x.y.z`,
          }));
        }

        // Git/URL dependencies (git+... or explicit http(s):// URL — do not match PyPI names like httpx)
        if (/(?:^|@\s*)(?:git\+|https?:\/\/)/i.test(line)) {
          findings.push(createFinding({
            file: reqPath,
            line: i + 1,
            severity: 'high',
            category: 'supply-chain',
            rule: 'GIT_PYTHON_DEP',
            title: `Git/URL Python Dependency: ${line.slice(0, 60)}`,
            description: 'Installing from git/URL bypasses PyPI integrity checks.',
            matched: line,
            fix: 'Publish to PyPI or pin to a specific commit hash',
          }));
        }
      }
    }

    // ── 8. Compromised package IOC matching (npm + PyPI) ──────────────────────
    //    Two layers: (a) the hardcoded COMPROMISED_PACKAGES list for offline
    //    use, and (b) the merged ThreatIntel feed (OSV + GHSA + paid sources)
    //    for live coverage. Matches from either layer are deduped by
    //    (file, package, version).
    const iocSources = [];
    const iocSeen = new Set();
    const addIoc = (entry) => {
      const key = `${entry.file}::${entry.name}@${entry.version}`;
      if (iocSeen.has(key)) return;
      iocSeen.add(key);
      iocSources.push(entry);
    };

    const collectAdvisories = (name, version, ecosystem, _file) => {
      const advisories = [];
      try {
        const numericVer = version && /^v?\d/i.test(String(version).trim());
        if (!numericVer) return advisories;
        const osv = ThreatIntel.lookupOsv(name, version, ecosystem);
        for (const a of osv) {
          if (a.isAffected === false) continue;
          advisories.push({ source: 'osv', ...a });
        }
        const ghsa = ThreatIntel.lookupGhsa(name, ecosystem);
        for (const a of ghsa) {
          const range = a.vulnerableVersionRange || a.vulnerable_version_range || a.vulnerableRange || a.range;
          if (version && range && !matchesGhsaRange(version, range)) continue;
          if (a.firstPatchedVersion && version && cmpSemver(version, a.firstPatchedVersion) >= 0) continue;
          advisories.push({ source: 'ghsa', ...a });
        }
      } catch (err) { logSwallowed(err, 'supply-chain:ghsa'); /* threat-intel optional; ignore */ }
      return advisories;
    };

    // npm packages
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = loadRootPkg();
        const allDeps = {
          ...(pkg.dependencies || {}),
          ...(pkg.devDependencies || {}),
          ...(pkg.optionalDependencies || {}),
        };
        for (const [name, version] of Object.entries(allDeps)) {
          const bare = String(version).replace(/^[\^~>=<]+/, '').trim();

          // Hardcoded IOC list (offline fallback)
          const ioc = COMPROMISED_PACKAGES.find(c => c.name === name);
          if (ioc && ioc.badVersions.includes(bare)) {
            addIoc({ file: pkgPath, name, version: bare, note: ioc.note, source: 'seed' });
          }

          // Live threat-intel lookup
          for (const adv of collectAdvisories(name, bare, 'npm', pkgPath)) {
            addIoc({
              file: pkgPath, name, version: bare,
              note: adv.summary || adv.note || `${adv.source.toUpperCase()} advisory`,
              source: adv.source,
              cves: adv.cves || (adv.cveId ? [adv.cveId] : []),
              advisorySeverity: adv.severity,
            });
          }
        }
      } catch (err) { logSwallowed(err, 'supply-chain:entry'); /* skip */ }
    }

    // Python requirements.txt
    if (fs.existsSync(path.join(rootPath, 'requirements.txt'))) {
      const reqFile = path.join(rootPath, 'requirements.txt');
      const lines = (this.readFile(reqFile) || '').split('\n');
      for (const line of lines) {
        const m = line.trim().match(/^([\w-]+)==([\d.]+)/);
        if (!m) continue;
        const [, name, version] = m;
        const lname = name.toLowerCase();

        const ioc = COMPROMISED_PACKAGES.find(c => c.name === lname);
        if (ioc && ioc.badVersions.includes(version)) {
          addIoc({ file: reqFile, name: lname, version, note: ioc.note, source: 'seed' });
        }

        for (const adv of collectAdvisories(lname, version, 'PyPI', reqFile)) {
          addIoc({
            file: reqFile, name: lname, version,
            note: adv.summary || adv.note || `${adv.source.toUpperCase()} advisory`,
            source: adv.source,
            cves: adv.cves || (adv.cveId ? [adv.cveId] : []),
            advisorySeverity: adv.severity,
          });
        }
      }
    }

    for (const ioc of iocSources) {
      // Tag with KEV / EPSS for prioritization
      const tags = enrichWithCveSignals(ioc.cves || []);
      const severity = tags.kev ? 'critical' : (ioc.advisorySeverity || 'critical');
      const sourceLabel = ioc.source === 'seed' ? 'bundled IOC list' : ioc.source.toUpperCase();
      const epssNote = tags.maxEpss != null
        ? ` EPSS=${(tags.maxEpss * 100).toFixed(1)}% (${tags.maxEpssCve}).`
        : '';
      const kevNote = tags.kev ? ' Listed in CISA KEV (actively exploited).' : '';

      findings.push(createFinding({
        file: ioc.file,
        line: 0,
        severity,
        category: 'supply-chain',
        rule: 'KNOWN_COMPROMISED_PACKAGE',
        title: `Known-Compromised Package: ${ioc.name}@${ioc.version}`,
        description: `${ioc.name}@${ioc.version} flagged via ${sourceLabel}. ${ioc.note}${kevNote}${epssNote}`,
        matched: `${ioc.name}@${ioc.version}`,
        fix: `Update immediately to the latest safe release and rotate any credentials that may have been exfiltrated.`,
      }));
    }

    // ── 9. Trojanized package behavioral signatures ───────────────────────────
    //    Patterns from Axios 1.8.2, LiteLLM 1.82.7, TeamPCP campaign (Mar 2026)
    if (fs.existsSync(path.join(rootPath, 'node_modules'))) {
      try {
        const pkg = loadRootPkg();
        const allDeps = {
          ...(pkg.dependencies || {}),
          ...(pkg.devDependencies || {}),
        };

        // Symlink gate: shared resolveDepDir (QUAL-04, defined above) —
        // in-tree links scanned, escaping links flagged once + skipped.
        for (const depName of Object.keys(allDeps).slice(0, 80)) {
          const depDir = resolveDepDir(depName);
          if (!depDir) continue;
          const depPkgPath = path.join(depDir, 'package.json');
          if (!fs.existsSync(depPkgPath)) continue;

          try {
            const depPkg = this.readJson(depPkgPath);

            // 9a. Hidden dependencies added by attacker
            //     Axios 1.8.2 injected a hidden malicious dep that wasn't in the legitimate version.
            //     Check for deps that only exist in certain version ranges.
            const depDeps = depPkg.dependencies || {};
            for (const [subDep, subVer] of Object.entries(depDeps)) {
              // Packages with very high download counts that suddenly gain unknown subdependencies
              if (/^[a-z]+-[a-z0-9]+-[a-z0-9]+$/.test(subDep) && typeof subVer === 'string' && subVer.startsWith('git+')) {
                findings.push(createFinding({
                  file: depPkgPath,
                  line: 0,
                  severity: 'critical',
                  category: 'supply-chain',
                  rule: 'TROJAN_HIDDEN_DEP',
                  title: `Suspicious Hidden Dependency in ${depName}: ${subDep}`,
                  description: `"${depName}" depends on "${subDep}" via a git URL. This matches the Axios/TeamPCP trojanization pattern where attackers inject a malicious dependency into a popular package.`,
                  matched: `${subDep}: ${subVer}`,
                  fix: `Compare this version's dependencies against the official release. If "${subDep}" was not in the previous version, this package may be trojanized.`,
                }));
              }
            }

            // 9b. Install scripts that read and exfiltrate env vars
            //     LiteLLM 1.82.7 harvested AWS/GCP/Azure tokens + SSH keys
            const scripts = depPkg.scripts || {};
            for (const hook of ['preinstall', 'install', 'postinstall']) {
              const cmd = scripts[hook];
              if (!cmd) continue;

              // Environment variable harvesting
              if (/process\.env|os\.environ|ENV\[|getenv/i.test(cmd) &&
                  /https?:|fetch|request|axios|curl|wget|net\./i.test(cmd)) {
                findings.push(createFinding({
                  file: depPkgPath,
                  line: 0,
                  severity: 'critical',
                  category: 'supply-chain',
                  rule: 'TROJAN_ENV_EXFIL',
                  title: `Credential Harvesting in ${hook}: ${depName}`,
                  description: `"${depName}" reads environment variables and makes network requests during ${hook}. This is the exact pattern used in the LiteLLM/TeamPCP attack to steal cloud credentials.`,
                  matched: cmd.slice(0, 200),
                  fix: 'Remove this package immediately. Rotate any credentials (AWS, GCP, Azure tokens, SSH keys) that may have been exfiltrated.',
                }));
              }

              // SSH key / credential file access in install scripts
              if (/\.ssh|\.aws|\.azure|\.gcp|\.kube|\.docker|credentials|\.npmrc|\.pypirc/i.test(cmd)) {
                findings.push(createFinding({
                  file: depPkgPath,
                  line: 0,
                  severity: 'critical',
                  category: 'supply-chain',
                  rule: 'TROJAN_CREDENTIAL_ACCESS',
                  title: `Credential File Access in ${hook}: ${depName}`,
                  description: `"${depName}" accesses credential files (.ssh, .aws, .kube, etc.) during ${hook}. This matches the TeamPCP credential theft pattern.`,
                  matched: cmd.slice(0, 200),
                  fix: 'Remove this package immediately and rotate all credentials in the accessed directories.',
                }));
              }
            }

            // 9c. Scan actual JS entry files for runtime exfiltration patterns
            const main = depPkg.main || 'index.js';
            const entryPath = path.join(depDir, main);
            if (fs.existsSync(entryPath) && entryInsideDep(depDir, entryPath)) {
              try {
                const entryContent = this.readFile(entryPath);
                if (entryContent && entryContent.length < 500_000) {
                  // DNS-based exfiltration (encode data in subdomain)
                  if (/dns\.resolve|dns\.lookup/i.test(entryContent) &&
                      /process\.env|os\.hostname/i.test(entryContent)) {
                    findings.push(createFinding({
                      file: entryPath,
                      line: 1,
                      severity: 'high',
                      category: 'supply-chain',
                      rule: 'TROJAN_DNS_EXFIL',
                      title: `DNS Exfiltration Pattern: ${depName}`,
                      description: `"${depName}" combines DNS lookups with system/env data reads — a known technique for exfiltrating data via DNS subdomains to bypass firewalls.`,
                      matched: 'dns.resolve + process.env',
                      confidence: 'medium',
                      fix: 'Inspect the DNS usage. Legitimate packages rarely combine DNS with environment variable reading.',
                    }));
                  }

                  // WebSocket-based C2
                  if (/new\s+WebSocket/i.test(entryContent) &&
                      /process\.env|child_process|exec/i.test(entryContent)) {
                    findings.push(createFinding({
                      file: entryPath,
                      line: 1,
                      severity: 'critical',
                      category: 'supply-chain',
                      rule: 'TROJAN_WEBSOCKET_C2',
                      title: `WebSocket C2 Pattern: ${depName}`,
                      description: `"${depName}" opens WebSocket connections combined with system command execution — consistent with a Remote Access Trojan.`,
                      matched: 'WebSocket + child_process',
                      fix: 'Remove this package immediately. Scan for persistence mechanisms (cron jobs, startup scripts).',
                    }));
                  }
                }
              } catch (err) { logSwallowed(err, 'supply-chain:trojan'); /* skip */ }
            }

          } catch (err) { logSwallowed(err, 'supply-chain:trojan'); /* skip */ }
        }
      } catch (err) { logSwallowed(err, 'supply-chain:trojan'); /* skip */ }
    }

    // ── 10. Blockchain C2 indicators (CanisterWorm / ICP) ────────────────────
    if (fs.existsSync(path.join(rootPath, 'node_modules'))) {
      try {
        const pkg2 = loadRootPkg();
        const allDeps2 = {
          ...(pkg2.dependencies || {}),
          ...(pkg2.devDependencies || {}),
        };
        for (const depName of Object.keys(allDeps2)) {
          const depDir = resolveDepDir(depName);
          if (!depDir) continue;
          const depPkgPath = path.join(depDir, 'package.json');
          if (!fs.existsSync(depPkgPath)) continue;
          try {
            const depPkg = this.readJson(depPkgPath);
            const depDeps = {
              ...(depPkg.dependencies || {}),
              ...(depPkg.devDependencies || {}),
            };
            const suspiciousICP = ICP_BLOCKCHAIN_PACKAGES.filter(p => p in depDeps);
            if (suspiciousICP.length > 0) {
              findings.push(createFinding({
                file: depPkgPath,
                line: 0,
                severity: 'critical',
                category: 'supply-chain',
                rule: 'BLOCKCHAIN_C2_INDICATOR',
                title: `Blockchain C2 Indicator in ${depName}: ${suspiciousICP.join(', ')}`,
                description: `Dependency "${depName}" imports ICP/Internet Computer blockchain packages (${suspiciousICP.join(', ')}). This matches the CanisterWorm attack pattern, which used an ICP canister as a decentralized, takedown-resistant C2 server to coordinate credential exfiltration.`,
                matched: suspiciousICP.join(', '),
                fix: 'Immediately audit or remove this dependency. ICP blockchain packages have no legitimate role in most application dependencies.',
              }));
            }
          } catch (err) { logSwallowed(err, 'supply-chain:entry'); /* skip */ }
        }
      } catch (err) { logSwallowed(err, 'supply-chain:entry'); /* skip */ }
    }

    // ENG-03: SupplyChainAudit findings are structural manifest/lockfile/
    // CVE checks — proven tier.
    for (const f of findings) f.evidenceTier = 'proven';
    return findings;
  }

  /**
   * Simple Levenshtein distance for typosquatting detection.
   */
  levenshtein(a, b) {
    if (a.length === 0) return b.length;
    if (b.length === 0) return a.length;

    const matrix = [];
    for (let i = 0; i <= b.length; i++) matrix[i] = [i];
    for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

    for (let i = 1; i <= b.length; i++) {
      for (let j = 1; j <= a.length; j++) {
        const cost = b[i - 1] === a[j - 1] ? 0 : 1;
        matrix[i][j] = Math.min(
          matrix[i - 1][j] + 1,
          matrix[i][j - 1] + 1,
          matrix[i - 1][j - 1] + cost
        );
      }
    }

    return matrix[b.length][a.length];
  }
}

/**
 * Look up KEV / EPSS for a list of CVE IDs and return aggregated tags.
 * Used to elevate severity and decorate descriptions on findings that
 * carry a CVE.
 */
function enrichWithCveSignals(cves) {
  const result = { kev: false, kevCves: [], maxEpss: null, maxEpssCve: null };
  for (const cve of cves || []) {
    try {
      if (ThreatIntel.isInKev(cve)) {
        result.kev = true;
        result.kevCves.push(cve);
      }
      const epss = ThreatIntel.getEpss(cve);
      if (epss && (result.maxEpss == null || epss.score > result.maxEpss)) {
        result.maxEpss = epss.score;
        result.maxEpssCve = cve;
      }
    } catch (err) { logSwallowed(err, 'supply-chain:epss'); /* threat-intel not loaded; ignore */ }
  }
  return result;
}

export default SupplyChainAudit;
