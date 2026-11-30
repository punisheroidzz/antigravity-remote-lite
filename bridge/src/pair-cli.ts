import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import QRCode from 'qrcode';
import { loadBridgeConfig } from './config.js';
import type { QrPairingPayload } from './server.js';

export function buildCompactQrText(payload: QrPairingPayload): string {
  if (payload.remote && !payload.lan) {
    return `${payload.remote}|${payload.pairCode}`;
  }
  const compact: Record<string, unknown> = {
    pairCode: payload.pairCode,
  };
  if (payload.lan) compact.lan = payload.lan;
  if (payload.remote) compact.remote = payload.remote;
  if (payload.lan && payload.lanSpkiSha256) compact.lanSpkiSha256 = payload.lanSpkiSha256;
  return JSON.stringify(compact);
}

export async function renderTerminalQr(payload: QrPairingPayload): Promise<void> {
  const qrText = buildCompactQrText(payload);
  const qr = await QRCode.toString(qrText, {
    type: 'terminal',
    small: true,
    errorCorrectionLevel: 'L',
    margin: 1,
  });
  console.log('\n=========== SCAN QR IN ANTIGRAVITY REMOTE LITE ===========');
  console.log(qr);
  // RT-AUTH-02 / RT-AUTH-05: Never write plaintext pairing HTML files to disk!
  console.log('==========================================================\n');
}

export async function promptSasApproval(info: {
  deviceName: string;
  sasCode: string;
}): Promise<boolean> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    console.log('\n[pair] Incoming pairing request:');
    console.log(`       Device Name : ${info.deviceName}`);
    console.log(`       6-Digit SAS : ${info.sasCode}`);
    const answer = await rl.question(
      'Verify this 6-digit SAS code matches the code shown on your phone BEFORE approving. Approve? [y/N]: '
    );
    return /^y(es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

async function runPairCli(): Promise<void> {
  const args = process.argv.slice(2);
  const configIdx = args.indexOf('--config');
  const configPath = configIdx >= 0 ? args[configIdx + 1] : undefined;
  const legacyMode = args.includes('--legacy-v1');
  const config = loadBridgeConfig(configPath);
  const adminFile = path.join(config.dataDir, 'admin.json');

  if (!fs.existsSync(adminFile)) {
    console.error('[pair] Running Bridge not found. Start the Bridge first (`npm start`).');
    process.exit(1);
  }

  if (!legacyMode) {
    console.log(
      '[pair] Note: v0.3.0 uses Zero-QR autonomous login (`npm run set-password`). Fallback terminal QR below:'
    );
  }

  const admin = JSON.parse(fs.readFileSync(adminFile, 'utf8')) as {
    port: number;
    secret: string;
  };
  const baseUrl = `http://127.0.0.1:${admin.port}`;
  const headers = {
    'Content-Type': 'application/json',
    'X-Bridge-Admin': admin.secret,
  };

  if (!legacyMode) {
    const resp = await fetch(`${baseUrl}/admin/setup-card/data`, { headers });
    if (!resp.ok) {
      throw new Error(`Failed to fetch Setup Card data (HTTP ${resp.status}).`);
    }
    const data = (await resp.json()) as { setupUri: string; keyId: string };
    const qr = await QRCode.toString(data.setupUri, {
      type: 'terminal',
      small: true,
      errorCorrectionLevel: 'L',
      margin: 1,
    });
    console.log(`\n=========== ANTIGRAVITY REMOTE v0.2.0 SETUP QR (keyId=${data.keyId}) ===========`);
    console.log(qr);
    console.log('Enrollment window open for 15 minutes (no terminal y/N needed).');
    console.log('=========================================================================\n');
    return;
  }

  const startResp = await fetch(`${baseUrl}/admin/pair/start`, {
    method: 'POST',
    headers,
  });
  if (!startResp.ok) {
    throw new Error(`Failed to start legacy pairing window (HTTP ${startResp.status}).`);
  }
  const started = (await startResp.json()) as {
    pairCode: string;
    expiresAt: number;
    qrPayload: QrPairingPayload;
  };

  await renderTerminalQr(started.qrPayload);
  console.log('[pair] Legacy pairing window active for 90 seconds. Waiting for phone scan...');

  const onInterrupt = async () => {
    try {
      await fetch(`${baseUrl}/admin/pair/cancel`, { method: 'POST', headers });
    } catch {}
    process.exit(0);
  };
  process.on('SIGINT', () => void onInterrupt());

  while (Date.now() < started.expiresAt + 30_000) {
    await new Promise((r) => setTimeout(r, 400));
    const stResp = await fetch(`${baseUrl}/admin/pair/status`, { headers });
    if (!stResp.ok) break;
    const status = (await stResp.json()) as {
      active: boolean;
      pendingSas: { deviceName: string; sasCode: string } | null;
      completed: boolean;
    };

    if (status.pendingSas) {
      const approved = await promptSasApproval(status.pendingSas);
      await fetch(`${baseUrl}/admin/pair/confirm`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ approved }),
      });
      console.log(approved ? '[pair] Device paired successfully.' : '[pair] Pairing rejected by operator.');
      return;
    }
    if (status.completed) {
      console.log('[pair] Device paired successfully.');
      return;
    }
    if (!status.active) {
      console.log('[pair] Pairing window expired or closed without pairing.');
      return;
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runPairCli().catch((err) => {
    console.error(`[pair] Error: ${(err as Error).message}`);
    process.exit(1);
  });
}
