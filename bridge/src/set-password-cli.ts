import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { getDefaultDataDir, loadBridgeConfig } from './config.js';
import { BridgeIdentityStore, validateAccessPasswordStrength } from './e2ee.js';
import { BridgeStorage } from './storage.js';

interface SetPasswordFlags {
  configPath?: string;
  dataDir?: string;
  fromStdinForTest: boolean;
  skipDpapiForTest: boolean;
  clear: boolean;
}

function parseArgs(argv: string[]): SetPasswordFlags {
  const flags: SetPasswordFlags = {
    fromStdinForTest: false,
    skipDpapiForTest: false,
    clear: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config' && argv[i + 1]) {
      flags.configPath = argv[++i];
    } else if (a === '--data-dir' && argv[i + 1]) {
      flags.dataDir = argv[++i];
    } else if (a === '--from-stdin-for-test') {
      flags.fromStdinForTest = true;
    } else if (a === '--skip-dpapi-for-test') {
      flags.skipDpapiForTest = true;
    } else if (a === '--clear') {
      flags.clear = true;
    } else if (a.startsWith('--password') || a === '-p') {
      throw new Error('Passing passwords via CLI arguments is strictly forbidden for security.');
    }
  }
  return flags;
}

function isSameDir(a: string, b: string): boolean {
  const normA = path.resolve(a).replace(/[\\/]+$/, '').toLowerCase();
  const normB = path.resolve(b).replace(/[\\/]+$/, '').toLowerCase();
  return normA === normB;
}

/**
 * Interactive masked `*` password prompt on TTY (supports Backspace, Enter, Ctrl+C, Cyrillic/UTF-8).
 */
async function readMaskedPassword(promptText: string): Promise<string> {
  if (!process.stdin.isTTY) {
    throw new Error(
      'Интерактивный терминал (TTY) недоступен. Запустите `npm run set-password` напрямую в окне PowerShell.'
    );
  }
  return new Promise<string>((resolve, reject) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    stdout.write(promptText);

    const wasRaw = Boolean(stdin.isRaw);
    stdin.setRawMode(true);
    stdin.resume();

    const chars: string[] = [];

    const cleanup = () => {
      stdin.off('data', onData);
      try {
        stdin.setRawMode(wasRaw);
      } catch {}
      stdin.pause();
    };

    const onData = (chunk: Buffer) => {
      const str = chunk.toString('utf8');
      for (const ch of str) {
        const code = ch.charCodeAt(0);
        if (ch === '\u0003') {
          // Ctrl+C
          cleanup();
          stdout.write('\n');
          reject(new Error('Отменено пользователем.'));
          return;
        }
        if (ch === '\r' || ch === '\n') {
          cleanup();
          stdout.write('\n');
          resolve(chars.join(''));
          return;
        }
        if (code === 8 || code === 127) {
          // Backspace / DEL
          if (chars.length > 0) {
            chars.pop();
            stdout.write('\b \b');
          }
          continue;
        }
        if (code < 32) {
          continue;
        }
        chars.push(ch);
        stdout.write('*');
      }
    };

    stdin.on('data', onData);
  });
}

async function readSingleLineFromStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
  }
  const text = Buffer.concat(chunks).toString('utf8');
  const firstLine = text.split(/\r?\n/)[0] ?? '';
  return firstLine;
}

async function notifyRunningBridgeReload(dataDir: string): Promise<boolean> {
  const adminFile = path.join(dataDir, 'admin.json');
  if (!fs.existsSync(adminFile)) return false;
  try {
    const admin = JSON.parse(fs.readFileSync(adminFile, 'utf8')) as {
      port?: number;
      secret?: string;
    };
    if (!admin.port || !admin.secret) return false;
    const resp = await fetch(`http://127.0.0.1:${admin.port}/admin/auth/reload`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Bridge-Admin': admin.secret,
      },
      body: JSON.stringify({ resetLockout: true }),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

export async function runSetPasswordCli(argv = process.argv.slice(2)): Promise<void> {
  const flags = parseArgs(argv);
  const config = loadBridgeConfig(flags.configPath);
  const targetDataDir = flags.dataDir ? path.resolve(flags.dataDir) : config.dataDir;
  const defaultDataDir = getDefaultDataDir();
  const isCustomTestDir = Boolean(flags.dataDir) && !isSameDir(targetDataDir, defaultDataDir);

  if (flags.fromStdinForTest && !isCustomTestDir) {
    throw new Error(
      '--from-stdin-for-test is strictly allowed only when --data-dir points outside default %LOCALAPPDATA%.'
    );
  }
  if (flags.skipDpapiForTest && !isCustomTestDir) {
    throw new Error(
      '--skip-dpapi-for-test is strictly allowed only when --data-dir points outside default %LOCALAPPDATA%.'
    );
  }

  const identity = new BridgeIdentityStore(targetDataDir, {
    skipDpapi: flags.skipDpapiForTest && isCustomTestDir,
  });
  const storage = new BridgeStorage(targetDataDir, { skipAcl: isCustomTestDir });

  try {
    if (flags.clear) {
      const cleared = identity.clearAccessPassword();
      storage.resetPasswordLoginLockState();
      storage.appendAudit(
        'auth.v3_password_cleared',
        'operator-cli',
        `Password cleared via CLI locatorRotated=${cleared.locatorRotated}`
      );
      await notifyRunningBridgeReload(targetDataDir);
      console.log(
        '✓ Пароль доступа очищен, ключ локатора (kLoc) перевыпущен. Старые коды arl-loc:// и встроенные в персональный APK бандлы локатора больше не действительны; уже подключённые телефоны продолжают работать.'
      );
      return;
    }

    let chosenPassword = '';
    if (flags.fromStdinForTest) {
      chosenPassword = await readSingleLineFromStdin();
      const check = validateAccessPasswordStrength(chosenPassword);
      if (!check.ok) {
        console.error(`✗ ${check.messageRu}`);
        process.exit(1);
      }
    } else {
      console.log('');
      console.log('=== Настройка пароля доступа Antigravity Remote Lite (v0.3.0) ===');
      console.log('Требования: минимум 10 символов, не только цифры и не простые шаблоны.');
      console.log('Пароль защищается Windows DPAPI локально и никогда не сохраняется в облаке.');
      console.log('');

      while (true) {
        const first = await readMaskedPassword('Введите новый пароль доступа: ');
        const check = validateAccessPasswordStrength(first);
        if (!check.ok) {
          console.log(`✗ ${check.messageRu}\n`);
          continue;
        }
        const second = await readMaskedPassword('Повторите пароль: ');
        if (first !== second) {
          console.log('✗ Пароли не совпадают. Попробуйте ещё раз.\n');
          continue;
        }
        chosenPassword = first;
        break;
      }
    }

    console.log('Сохранение и криптографическая защита (PBKDF2 600 000 + DPAPI)...');
    const hadPassword = identity.hasAccessPassword();
    const saved = identity.setAccessPassword(chosenPassword, {
      rotateLocatorKey: hadPassword,
    });
    storage.resetPasswordLoginLockState();
    storage.appendAudit(
      'auth.v3_password_set',
      'operator-cli',
      `kdfIter=${saved.kdfIter} locatorRotated=${saved.locatorRotated}`
    );
    const reloaded = await notifyRunningBridgeReload(targetDataDir);
    if (reloaded) {
      console.log('✓ Запущенный Bridge подхватил новый пароль без перезапуска.');
    }
    console.log(
      saved.locatorRotated
        ? '✓ Пароль доступа обновлён, ключ локатора перевыпущен (защищено Windows DPAPI). Откройте Start-Remote-Lite.cmd и нажмите [L], чтобы скопировать новый код-локатор.'
        : '✓ Пароль доступа сохранён (защищён Windows DPAPI). Откройте Setup Wizard (Start-Remote-Lite.cmd) и нажмите [L], чтобы скопировать код-локатор для входа на телефоне.'
    );
  } finally {
    storage.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runSetPasswordCli().catch((err) => {
    console.error(`[set-password] Ошибка: ${(err as Error).message}`);
    process.exit(1);
  });
}
