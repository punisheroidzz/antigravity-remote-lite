import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import QRCode from 'qrcode';
import { loadBridgeConfig } from './config.js';

async function showNativeApkQrWindow(pngBase64: string): Promise<void> {
  if (process.platform !== 'win32') return;
  const psScript = `
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$b64 = [Console]::In.ReadToEnd().Trim()
if (-not $b64) { exit 1 }
$ms = [System.IO.MemoryStream]::new([Convert]::FromBase64String($b64))
$img = [System.Drawing.Image]::FromStream($ms)
$form = New-Object System.Windows.Forms.Form
$form.Text = 'Antigravity Remote Lite — Обновление APK'
$form.Size = New-Object System.Drawing.Size(360, 420)
$form.StartPosition = 'CenterScreen'
$form.BackColor = [System.Drawing.Color]::FromArgb(18, 18, 22)
$form.ForeColor = [System.Drawing.Color]::White
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$pb = New-Object System.Windows.Forms.PictureBox
$pb.Size = New-Object System.Drawing.Size(280, 280)
$pb.Location = New-Object System.Drawing.Point(32, 24)
$pb.SizeMode = 'Zoom'
$pb.Image = $img
$lbl = New-Object System.Windows.Forms.Label
$lbl.Text = 'Наведите камеру телефона для загрузки обновления APK (действует 15 мин)'
$lbl.Size = New-Object System.Drawing.Size(300, 56)
$lbl.Location = New-Object System.Drawing.Point(22, 316)
$lbl.TextAlign = 'MiddleCenter'
$lbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
$form.Controls.Add($pb)
$form.Controls.Add($lbl)
[void]$form.ShowDialog()
$pb.Dispose(); $img.Dispose(); $ms.Dispose()
`;
  await new Promise<void>((resolve) => {
    const child = spawn(
      'powershell.exe',
      ['-STA', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', psScript],
      { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true }
    );
    child.stdin.write(pngBase64);
    child.stdin.end();
    child.on('exit', () => resolve());
    child.on('error', () => resolve());
  });
}

async function main(): Promise<void> {
  const config = loadBridgeConfig();
  const adminFile = path.join(config.dataDir, 'admin.json');
  if (!fs.existsSync(adminFile)) {
    console.error('[apk-dl] Running Bridge not found.');
    process.exit(1);
  }
  const admin = JSON.parse(fs.readFileSync(adminFile, 'utf8')) as {
    port: number;
    secret: string;
  };
  const resp = await fetch(`http://127.0.0.1:${admin.port}/admin/apk/start`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Admin': admin.secret,
    },
    body: JSON.stringify({}),
  });
  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`Failed to create APK download link: ${txt}`);
  }
  const { downloadUrl } = (await resp.json()) as { downloadUrl: string };
  const pngDataUrl = await QRCode.toDataURL(downloadUrl, {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 280,
  });
  const pngBase64 = pngDataUrl.replace(/^data:image\/png;base64,/, '');

  // RT-AUTH-05: Never write plaintext apk-update-qr.html to %LOCALAPPDATA% on disk!
  const staleHtml = path.join(config.dataDir, 'apk-update-qr.html');
  try {
    if (fs.existsSync(staleHtml)) fs.unlinkSync(staleHtml);
  } catch {}

  if (process.platform === 'win32' && !process.argv.includes('--terminal-only')) {
    console.log('[apk-dl] Opening native in-memory QR window (15 min link, zero HTML on disk)...');
    await showNativeApkQrWindow(pngBase64);
    return;
  }

  const qr = await QRCode.toString(downloadUrl, {
    type: 'terminal',
    small: true,
    errorCorrectionLevel: 'L',
    margin: 1,
  });
  console.log('\n========= НАВЕДИТЕ КАМЕРУ ТЕЛЕФОНА ДЛЯ ОБНОВЛЕНИЯ APK =========');
  console.log(qr);
  console.log('Ссылка действует 15 мин (HTML-файл на диск не записывается).');
  console.log('===============================================================\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`[apk-dl] Error: ${(err as Error).message}`);
    process.exit(1);
  });
}
