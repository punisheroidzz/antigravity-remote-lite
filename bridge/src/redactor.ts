import fs from 'node:fs';
import os from 'node:os';

const ANSI_REGEX = /\u001B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g;
const BIDI_AND_CTRL_REGEX =
  /[\u0000-\u0008\u000B-\u001F\u007F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

const PEM_PRIVATE_KEY_LABEL_REGEX = /^(?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)$/;
const IPV4_REGEX = /\b(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const IPV6_REGEX = /(?<![0-9a-zA-Z_:])(?!(?:::1|::)(?![0-9a-zA-Z_:]))(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}(?![0-9a-zA-Z_:])/g;
const IPV6_COMPRESSED_REGEX =
  /(?<![0-9a-zA-Z_:])(?!(?:::1|::)(?![0-9a-zA-Z_:]))(?:(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?|:(?::[0-9a-fA-F]{1,4}){1,7})(?![0-9a-zA-Z_:])/g;
const UUID_REGEX = /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g;
const EMAIL_REGEX = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
// RT-R1-06: Redact bare single-segment Base64 JSON Cloudflare Named Tunnel tokens ({"a":"...","t":"...","s":"..."})
const CLOUDFLARE_TUNNEL_TOKEN_REGEX =
  /(?<![A-Za-z0-9+/=_-])eyJ(?:hIjoi|0Ijoi|zIjoi)[A-Za-z0-9+/=_-]{48,512}(?![A-Za-z0-9+/=_-])/g;
const KNOWN_TOKEN_REGEX =
  /\b(?:ya29\.[0-9A-Za-z._-]+|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|sk-[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|\d{8,10}:AA[0-9A-Za-z_-]{30,})\b/g;
const AG2_SETUP_URI_REGEX = /\bag2:\/\/[^\s"'<>|]+/gi;
const ARL_LOC_URI_REGEX = /arl-loc:\/\/[^\s"'<>|]+/gi;
const AG_DISCOVERY_BUNDLE_REGEX =
  /\b(AG_DISCOVERY_BUNDLE)\s*([:=])\s*(?:\{[^\r\n}]*\}|"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;]+)/gi;
const AUTH_V3_JSON_FIELD_REGEX =
  /"(kLoc|pwdProof|pwdKey|kdfSalt|deviceDiscKey)"\s*:\s*"[^"\r\n]+"/gi;
const AUTH_V3_KV_FIELD_REGEX =
  /\b(kLoc|pwdProof|pwdKey|kdfSalt|deviceDiscKey)\s*([:=])\s*("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;}]+)/gi;
// RT-R2-01: Zero-backtracking negative lookahead prevents O(N^2) ReDoS on repeated `Bearer `/`ARL2 ` runs
const BEARER_REGEX =
  /\b((?:Bearer|Basic|ARL2)[ \t]+)(?!(?:Bearer|Basic|ARL2)(?:[ \t]|$))[A-Za-z0-9._~+/=-]{12,}/gi;
const ADMIN_OR_CSRF_HEADER_REGEX =
  /\b(X-Bridge-Admin|X-[A-Za-z0-9-]*Csrf-Token|X-Api-Key)\s*:\s*[^\s,;'"<>]+/gi;
const CLI_SECRET_FLAG_REGEX =
  /(--?(?:csrf[_-]?token|extension[_-]?server[_-]?csrf[_-]?token|admin[_-]?secret|auth[_-]?token|api[_-]?key|password|secret|token))(?:\s*=|\s+)("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;'"<>]+)/gi;
const KV_SECRET_REGEX =
  /\b([A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS_?PHRASE|API_?KEY|PRIVATE_?KEY|PRESHARED_?KEY|ACCESS_?KEY|AUTH_?KEY|CSRF_?TOKEN)[A-Za-z0-9_]*)\s*([:=])\s*("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;]+)/gi;
const TRYCLOUDFLARE_URL_REGEX =
  /(?<![a-z0-9-])(?:https?:\/\/)?[a-z0-9-]{1,63}\.trycloudflare\.com(?:\/[^\s"'<>]*)?/gi;
const GIST_URL_REGEX =
  /(?:https?:\/\/)?(?:api\.github\.com\/gists\/[0-9a-fA-F]{16,64}|gist\.githubusercontent\.com\/[^\s"'<>]+|gist\.github\.com\/[^\s"'<>]+)/gi;
const HUB_PORT_FILE_REGEX = /\bhub_\d{4,5}\.json\b/gi;
const SUSPICIOUS_PORT_REGEX =
  /(?<![a-zA-Z0-9._-])([a-zA-Z0-9._-]{1,253}|\[[0-9a-fA-F:]{2,45}\]):(\d{4,5})\b/g;
const REDACTED_IP_PORT_REGEX = /(\[?<redacted-ip>\]?):(\d{4,5})\b/g;
const PORT_FLAG_REGEX = /(^|[\s,(])((?:--)?port|-p)(\s*[=:]?\s*)(\d{4,5})\b/gi;

export function stripUnsafeDisplayChars(input: string): string {
  let out = input;
  if (out.includes('\u001B')) {
    out = out.replace(ANSI_REGEX, '');
  }
  return out.replace(BIDI_AND_CTRL_REGEX, '');
}

/**
 * Normalizes Windows tool paths reported by agy acp (P10 / RT-P0-4):
 * strips stray leading slash before drive letters (e.g. "/C:/Users/..." -> "C:/Users/...").
 */
export function normalizeWindowsToolPath(rawPath: string): string {
  const cleaned = stripUnsafeDisplayChars(rawPath).trim();
  if (/^\/[A-Za-z]:[\\/]/.test(cleaned)) {
    return cleaned.slice(1);
  }
  return cleaned;
}

export class Redactor {
  private readonly userProfile: string;
  private readonly userProfileFwd: string;
  private readonly userProfileBackRegex: RegExp | null;
  private readonly userProfileFwdRegex: RegExp | null;
  private readonly customPatterns: RegExp[] = [];
  private readonly ephemeralSecrets = new Set<string>();

  constructor(options?: { userProfile?: string; customPatternsFile?: string; extraPatterns?: RegExp[] }) {
    this.userProfile = options?.userProfile ?? process.env.USERPROFILE ?? os.homedir();
    this.userProfileFwd = this.userProfile.replace(/\\/g, '/');
    if (this.userProfile && this.userProfile.length >= 4) {
      this.userProfileBackRegex = new RegExp(escapeRegex(this.userProfile), 'gi');
      this.userProfileFwdRegex = new RegExp(escapeRegex(this.userProfileFwd), 'gi');
    } else {
      this.userProfileBackRegex = null;
      this.userProfileFwdRegex = null;
    }

    if (options?.extraPatterns) {
      this.customPatterns.push(...options.extraPatterns);
    }

    if (options?.customPatternsFile && fs.existsSync(options.customPatternsFile)) {
      const lines = fs.readFileSync(options.customPatternsFile, 'utf8').split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) continue;
        try {
          this.customPatterns.push(new RegExp(line, 'gi'));
        } catch {
          // Ignore malformed user regex lines safely
        }
      }
    }
  }

  /**
   * Registers a live runtime secret literal (e.g. LS CSRF token, admin secret, active tunnel host)
   * so it is unconditionally redacted from all outputs even if its format is non-standard (RT-SYNC-03).
   */
  registerEphemeralSecret(secret: string): void {
    if (typeof secret !== 'string') return;
    const trimmed = secret.trim();
    if (trimmed.length < 8) return;
    if (this.ephemeralSecrets.size >= 128) {
      const oldest = this.ephemeralSecrets.values().next().value;
      if (oldest !== undefined) this.ephemeralSecrets.delete(oldest);
    }
    this.ephemeralSecrets.add(trimmed);
  }

  /**
   * Deterministic value-level string redaction (RT-01 / V-P0-1 / V-P0-2 / RT-SYNC-03).
   * Always operates on decoded strings, never slicing serialized JSON.
   */
  redactString(input: string, opts?: { preserveSafeIds?: boolean }): string {
    if (!input) return input;
    let s = stripUnsafeDisplayChars(input);

    // Scrub exact live ephemeral runtime secrets first
    for (const secret of this.ephemeralSecrets) {
      if (s.includes(secret)) {
        s = s.split(secret).join('<redacted-secret>');
      }
    }

    // Normalize stray leading slash before drive letters first so profile matching works
    if (s.includes(':')) {
      s = s.replace(/(^|[\s("'`])\/([A-Za-z]:[\\/])/g, '$1$2');
    }

    // Replace local Windows user home path (case-insensitive, both slash directions)
    if (this.userProfileBackRegex && this.userProfileFwdRegex) {
      if (s.includes('\\')) {
        s = s.replace(this.userProfileBackRegex, '%USERPROFILE%');
      }
      if (s.includes('/')) {
        s = s.replace(this.userProfileFwdRegex, '%USERPROFILE%');
      }
    }

    // RT-V1010-07: Also scrub any generic Windows user profile path (`C:\Users\<name>\...` or `C:/Users/<name>/...`)
    // while strictly preserving `%USERPROFILE%` tokens.
    if (s.includes(':\\') || s.includes(':/')) {
      s = s.replace(
        /\b[A-Za-z]:([\\/])Users\1[^\\/:*?"<>|\r\n\s]+(?: [^\\/:*?"<>|\r\n\s]+)?(?=\1)/gi,
        '%USERPROFILE%'
      );
      s = s.replace(
        /\b[A-Za-z]:([\\/])Users\1[^\\/:*?"<>|\r\n\s"'`),;]+/gi,
        '%USERPROFILE%'
      );
    }

    s = redactPemPrivateKeys(s);
    if (s.includes('://')) {
      s = s.replace(AG2_SETUP_URI_REGEX, '<redacted-setup-uri>');
      s = s.replace(ARL_LOC_URI_REGEX, '[REDACTED_LOCATOR_URI]');
    }
    const hasKvSep = s.includes(':') || s.includes('=');
    if (hasKvSep) {
      s = s.replace(AG_DISCOVERY_BUNDLE_REGEX, '$1$2<redacted-discovery-bundle>');
      s = s.replace(AUTH_V3_JSON_FIELD_REGEX, '"$1":"<redacted-secret>"');
      s = s.replace(AUTH_V3_KV_FIELD_REGEX, '$1$2<redacted-secret>');
    }
    if (s.toLowerCase().includes('.trycloudflare.com')) {
      s = s.replace(TRYCLOUDFLARE_URL_REGEX, '<redacted-tunnel-url>');
    }
    if (s.toLowerCase().includes('gist')) {
      s = s.replace(GIST_URL_REGEX, '<redacted-gist-url>');
    }
    if (s.includes('_')) {
      s = s.replace(HUB_PORT_FILE_REGEX, 'hub_<redacted-port>.json');
    }
    if (s.includes('eyJ')) {
      s = s.replace(JWT_REGEX, '<redacted-jwt>');
      s = s.replace(CLOUDFLARE_TUNNEL_TOKEN_REGEX, '<redacted-token>');
    }
    if (s.includes(' ') || s.includes('\t')) {
      s = s.replace(BEARER_REGEX, '$1<redacted-token>');
    }
    if (s.includes(':')) {
      s = s.replace(ADMIN_OR_CSRF_HEADER_REGEX, '$1: <redacted-secret>');
    }
    if (s.includes('-')) {
      s = s.replace(CLI_SECRET_FLAG_REGEX, '$1 <redacted-secret>');
    }
    s = s.replace(KNOWN_TOKEN_REGEX, '<redacted-token>');
    if (hasKvSep) {
      s = s.replace(KV_SECRET_REGEX, '$1$2<redacted-secret>');
    }
    if (s.includes('@')) {
      s = s.replace(EMAIL_REGEX, '<redacted-email>');
    }
    // RT-P1-03 + RT-SYNC-03 + FRT-01: Fast `:` pre-check + bounded regex prevents O(N^2) ReDoS
    // while still scrubbing ALL 4-5 digit ports BEFORE replacing IPv4/IPv6 literals.
    if (s.includes(':')) {
      s = s.replace(SUSPICIOUS_PORT_REGEX, (full, host: string, port: string) => {
        const portNum = Number(port);
        if (portNum >= 1000 && portNum <= 65535) {
          return `${host}:<redacted-port>`;
        }
        return full;
      });
    }
    if (s.includes('.')) {
      s = s.replace(IPV4_REGEX, '<redacted-ip>');
    }
    if (s.includes(':')) {
      s = s.replace(IPV6_REGEX, '<redacted-ip>');
      s = s.replace(IPV6_COMPRESSED_REGEX, '<redacted-ip>');
      // Defense-in-depth: also scrub any `<redacted-ip>:port` or `[<redacted-ip>]:port` literal
      s = s.replace(REDACTED_IP_PORT_REGEX, (full, host: string, port: string) => {
        const portNum = Number(port);
        if (portNum >= 1000 && portNum <= 65535) {
          return `${host}:<redacted-port>`;
        }
        return full;
      });
    }
    if (s.includes('p') || s.includes('P')) {
      s = s.replace(PORT_FLAG_REGEX, (_full, lead: string, flag: string, sep: string, port: string) => {
        const portNum = Number(port);
        if (portNum >= 1000 && portNum <= 65535) {
          return `${lead}${flag}${sep}<redacted-port>`;
        }
        return _full;
      });
    }

    if (!opts?.preserveSafeIds && s.includes('-')) {
      s = s.replace(UUID_REGEX, '<redacted-uuid>');
    }

    for (const rx of this.customPatterns) {
      s = s.replace(rx, '<redacted-custom>');
    }

    return s;
  }

  /**
   * Value-level recursive redaction across arbitrary JSON-compatible values (V-P0-2).
   * Guarantees JSON.stringify(redactValue(obj)) is always 100% valid JSON.
   */
  redactValue<T>(value: T): T {
    if (value === null || value === undefined) return value;
    if (typeof value === 'string') {
      return this.redactString(value) as T;
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactValue(item)) as T;
    }
    if (typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = this.redactValue(v);
      }
      return out as T;
    }
    return value;
  }
}

function escapeRegex(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * RT-R1-02: O(N) linear scanner replacing catastrophic-backtracking `PEM_BLOCK_REGEX`.
 * Redacts both complete `-----BEGIN ... PRIVATE KEY----- ... -----END ... PRIVATE KEY-----`
 * blocks and unterminated `-----BEGIN ... PRIVATE KEY-----` tails in a single forward pass.
 */
function redactPemPrivateKeys(input: string): string {
  if (!input.includes('-----BEGIN ')) return input;
  const BEGIN_PREFIX = '-----BEGIN ';
  const END_PREFIX = '-----END ';
  const DASHES = '-----';
  const MAX_LABEL_LEN = 64;

  let out = '';
  let cursor = 0;

  while (cursor < input.length) {
    const start = input.indexOf(BEGIN_PREFIX, cursor);
    if (start === -1) {
      out += input.slice(cursor);
      return out;
    }

    const labelStart = start + BEGIN_PREFIX.length;
    const headerClose = input.indexOf(DASHES, labelStart);
    if (headerClose === -1 || headerClose - labelStart > MAX_LABEL_LEN) {
      out += input.slice(cursor, labelStart);
      cursor = labelStart;
      continue;
    }

    const label = input.slice(labelStart, headerClose);
    if (!PEM_PRIVATE_KEY_LABEL_REGEX.test(label)) {
      out += input.slice(cursor, labelStart);
      cursor = labelStart;
      continue;
    }

    // Found a private key BEGIN marker -> redact either up to matching END or to EOF (unterminated)
    out += input.slice(cursor, start) + '<redacted-private-key>';
    let searchPos = headerClose + DASHES.length;
    let foundEnd = false;

    while (searchPos < input.length) {
      const endStart = input.indexOf(END_PREFIX, searchPos);
      if (endStart === -1) {
        break;
      }
      const endLabelStart = endStart + END_PREFIX.length;
      const endClose = input.indexOf(DASHES, endLabelStart);
      if (endClose !== -1 && endClose - endLabelStart <= MAX_LABEL_LEN) {
        const endLabel = input.slice(endLabelStart, endClose);
        if (PEM_PRIVATE_KEY_LABEL_REGEX.test(endLabel)) {
          cursor = endClose + DASHES.length;
          foundEnd = true;
          break;
        }
      }
      searchPos = endLabelStart;
    }

    if (!foundEnd) {
      // Unterminated private key header -> everything through EOF is already redacted
      return out;
    }
  }

  return out;
}
