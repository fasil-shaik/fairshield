import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const HOOK_MARKER = '# fairshield-managed-pre-commit';

const HOOK_SCRIPT = `#!/bin/sh
${HOOK_MARKER}
if command -v fairshield >/dev/null 2>&1; then
  fairshield scan . --staged --format console
else
  npx --yes fairshield scan . --staged --format console
fi
`;

/**
 * Installs a FairShield pre-commit hook into `<repoDir>/.git/hooks/pre-commit`.
 */
export function installPreCommitHook(repoDir: string): { ok: boolean; path: string; message: string } {
  const gitDir = join(resolve(repoDir), '.git');
  if (!existsSync(gitDir)) {
    return { ok: false, path: '', message: `Not a git repository: ${resolve(repoDir)}` };
  }
  const hooksDir = join(gitDir, 'hooks');
  mkdirSync(hooksDir, { recursive: true });
  const hookPath = join(hooksDir, 'pre-commit');

  if (existsSync(hookPath)) {
    const existing = readFileSync(hookPath, 'utf8');
    if (!existing.includes(HOOK_MARKER)) {
      return {
        ok: false,
        path: hookPath,
        message: `Existing non-FairShield pre-commit hook found at ${hookPath}; refusing to overwrite.`,
      };
    }
  }

  writeFileSync(hookPath, HOOK_SCRIPT, 'utf8');
  try {
    chmodSync(hookPath, 0o755);
  } catch {
    // chmod is a no-op on Windows
  }
  return { ok: true, path: hookPath, message: `Installed FairShield pre-commit hook at ${hookPath}` };
}

/**
 * Uninstalls a FairShield-managed pre-commit hook if present.
 */
export function uninstallPreCommitHook(repoDir: string): { ok: boolean; message: string } {
  const hookPath = join(resolve(repoDir), '.git', 'hooks', 'pre-commit');
  if (!existsSync(hookPath)) {
    return { ok: true, message: 'No pre-commit hook found.' };
  }
  const content = readFileSync(hookPath, 'utf8');
  if (!content.includes(HOOK_MARKER)) {
    return { ok: false, message: `Hook at ${hookPath} is not managed by FairShield; leaving untouched.` };
  }
  unlinkSync(hookPath);
  return { ok: true, message: `Removed FairShield pre-commit hook at ${hookPath}` };
}
