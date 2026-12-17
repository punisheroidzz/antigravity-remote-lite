import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import QRCode from 'qrcode';
import { WebSocket, WebSocketServer } from 'ws';
import {
  AcpManager,
  PromptRevertError,
  RemotePolicyLockedError,
  type AcpManagerInterface,
  type AntigravityStatusDto,
} from './acp-manager.js';
import {
  ARTIFACT_ID_REGEX,
  ArtifactPreviewError,
  ArtifactPreviewStore,
} from './artifact-preview.js';
import {
  ATTACHMENT_ID_REGEX,
  AttachmentError,
  AttachmentStore,
  MAX_ATTACHMENT_BYTES,
  MAX_PROMPT_ATTACHMENTS,
  readMultipartFileUpload,
} from './attachments.js';
import {
  BRIDGE_VERSION,
  buildAllowedHostSet,
  detectAllPrivateLanIpv4s,
  detectPrimaryLanIpv4,
  isLoopbackHost,
} from './config.js';
import { DesktopAppRefresher } from './desktop-reload.js';
import { DEFAULT_DISCOVERY_RELAYS, GistDiscoveryPublisher } from './discovery.js';
import {
  BridgeIdentityStore,
  buildArl2CanonicalString,
  buildLocatorUriV3,
  buildSetupUri,
  EMPTY_SHA256_HEX,
  parseArl2AuthorizationHeader,
  serverCompleteWsE2eeHandshake,
  verifyArl2Signature,
  WS_E2EE_MAX_INNER_BYTES,
  WS_E2EE_MAX_OUTER_BYTES,
  ZERO_GIST_ID,
  type WsE2eeChannel,
} from './e2ee.js';
import {
  RelayDiscoveryPublisher,
  type RelayPublisherStatus,
} from './nostr-relay.js';
import {
  computeFileSha256,
  downloadVerifiedReleaseAssetToFile,
  fetchLatestPublicRelease,
  getLoopbackTestReleaseConfig,
  isSymlinkOrReparsePointSync,
  MAX_RELEASE_APK_BYTES,
  resolveBridgeInstallPaths,
  type ParsedGitHubReleaseInfo,
} from './github-release-updater.js';
import {
  LAN_RENDEZVOUS_UDP_PORT,
  LanRendezvousResponder,
  type LanRendezvousEndpoint,
} from './lan-rendezvous.js';
import { PathJail, PathJailError, resolveQuickChatDirectory } from './path-jail.js';
import {
  PcAutoUpdater,
  resolveLoopbackTestTimingOverrides,
  sanitizeClientVersionHeader,
  type PcAutoUpdaterOptions,
} from './pc-auto-updater.js';
import { Redactor } from './redactor.js';
import {
  Arl2ReplayCache,
  constantTimeEqualString,
  DownloadRateLimiter,
  EnrollmentManager,
  ensureLanTlsCert,
  extractBearerToken,
  hasDisallowedOriginHeader,
  hashBearerToken,
  isAllowedHostHeader,
  isAutomatedTestEnvironment,
  PairingManager,
  PasswordLoginManager,
  UnauthenticatedRateLimiter,
} from './security.js';
import { SleepInhibitor } from './sleep-inhibitor.js';
import { BridgeStorage, EventJournal } from './storage.js';
import { SwarmWatcher } from './swarm-watcher.js';
import { TUNNEL_PROBE_HEADER } from './tunnel.js';
import type {
  BridgeCapabilitiesDto,
  BridgeConfig,
  ClientFrame,
  HelloPayloadDto,
  PairedDeviceRecord,
  PolicyPreset,
  ServerEnvelope,
  SwarmStateWireDto,
} from './types.js';

const WS_PING_INTERVAL_MS = 25_000;
const WS_E2EE_HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_JSON_BODY_BYTES = 32 * 1024;
const MAX_PROMPT_TEXT_CHARS = 64 * 1024;
const ARL2_CLOCK_TOLERANCE_MS = 120_000;
const MAX_CONCURRENT_APK_STREAMS = 4;
const DEFAULT_APK_STREAM_INACTIVITY_TIMEOUT_MS = 60_000;
const HTTP_CLOSE_FORCE_GRACE_MS = 1_500;
export const REJECTED_HOST_LAN_REFRESH_COOLDOWN_MS = 5_000;

export interface QrPairingPayload {
  v: 1;
  lan: string | null;
  remote: string | null;
  pairCode: string;
  lanSpkiSha256: string | null;
  serverName: string;
}

export interface BridgeServerOptions {
  config: BridgeConfig;
  acpManager?: AcpManagerInterface;
  skipStartupSandboxProbe?: boolean;
  skipAcl?: boolean;
  skipDpapi?: boolean;
  allowHiddenTestSubtree?: boolean;
  disableAdminControl?: boolean;
  testGistId?: string;
  wrongPasswordDelayMs?: number;
  releaseApkPath?: string;
  detectLanIpv4s?: () => string[];
  nowMs?: () => number;
  publicReleaseFetcher?: () => Promise<ParsedGitHubReleaseInfo | null>;
  fetchImpl?: typeof fetch;
  pcUpdateInstallRootDir?: string;
  allowPcAutoUpdateInTest?: boolean;
  maxConcurrentApkStreams?: number;
  apkStreamInactivityTimeoutMs?: number;
  pcAutoUpdaterOptions?: Partial<
    Pick<
      PcAutoUpdaterOptions,
      | 'applyZipFileFn'
      | 'startupDelayMs'
      | 'pollIntervalMs'
      | 'updateInfoGraceMs'
      | 'clientAlreadyUpdatedGraceMs'
      | 'afterApkStreamDelayMs'
      | 'idleBackgroundSettleMs'
      | 'busyRetryMs'
      | 'clientVersionCheckCooldownMs'
    >
  >;
}

interface ConnectedClient {
  ws: WebSocket;
  deviceId: string;
  authScheme: 'bearer_v1' | 'ecdsa_p256_v2';
  devicePubKey: string | null;
  upgradeNonce: string | null;
  viaLan: boolean;
  e2eeRequired: boolean;
  e2eeChannel: WsE2eeChannel | null;
  e2eeHandshakeTimer: NodeJS.Timeout | null;
  synced: boolean;
  sentUpToSeq: number;
  queued: ServerEnvelope[];
  missedPongs: number;
  fallbackTimer: NodeJS.Timeout | null;
}

interface PendingAdminSas {
  deviceName: string;
  sasCode: string;
  resolve: (approved: boolean) => void;
}

type AuthOutcome =
  | {
      ok: true;
      device: PairedDeviceRecord;
      scheme: 'bearer_v1' | 'ecdsa_p256_v2';
      upgradeNonce: string | null;
      expectedContentSha256: string | null;
    }
  | {
      ok: false;
      status: 401 | 403 | 429;
      code: string;
      authErrorHeader: 'revoked' | 'epoch_reset' | 'timestamp_skew' | 'nonce_replay' | null;
      includeDateHeader: boolean;
      message: string;
    };

export class BridgeServer {
  private readonly config: BridgeConfig;
  private readonly storage: BridgeStorage;
  private readonly identity: BridgeIdentityStore;
  private readonly redactor: Redactor;
  private readonly pathJail: PathJail;
  private readonly watchJail: PathJail | null;
  private readonly attachments: AttachmentStore;
  private readonly artifactPreviews: ArtifactPreviewStore;
  private readonly swarmWatcher: SwarmWatcher;
  private readonly acpManager: AcpManagerInterface;
  private readonly journal = new EventJournal();
  private readonly rateLimiter = new UnauthenticatedRateLimiter();
  private readonly downloadRateLimiter = new DownloadRateLimiter();
  private readonly arl2ReplayCache = new Arl2ReplayCache();
  private readonly enrollmentManager: EnrollmentManager;
  private readonly passwordLoginManager: PasswordLoginManager;
  private readonly pairingManager: PairingManager;
  private cachedApkSha256: { filePath: string; mtimeMs: number; size: number; sha256: string } | null = null;
  private readonly sleepInhibitor: SleepInhibitor;
  private readonly desktopRefresher: DesktopAppRefresher;
  private readonly discoveryPublisher: GistDiscoveryPublisher | null;
  private readonly relayPublisher: RelayDiscoveryPublisher;
  private readonly allowedHosts: Set<string>;
  private readonly clients = new Set<ConnectedClient>();

  private httpServer: http.Server | https.Server | null = null;
  private lanHttpServer: https.Server | null = null;
  private lanRendezvous: LanRendezvousResponder | null = null;
  private wss: WebSocketServer | null = null;
  private pingTimer: NodeJS.Timeout | null = null;
  private lanRefreshTimer: NodeJS.Timeout | null = null;
  private readonly registeredLanHosts = new Set<string>();
  private readonly detectLanIpv4s: () => string[];
  private readonly nowMs: () => number;
  private lastKnownLanIp: string | null = null;
  private lastRejectedHostLanRefreshMs = 0;

  private adminServer: http.Server | null = null;
  private adminPort = 0;
  private adminSecret = '';
  private adminFilePath = '';
  private pendingAdminSas: PendingAdminSas | null = null;
  private lastAdminPairCompleted = false;
  private apkDownloadToken: { token: string; filePath: string; expiresAt: number } | null = null;
  private cachedRemoteRelease: { fetchedAt: number; info: ParsedGitHubReleaseInfo | null } | null = null;
  private inFlightRemoteReleaseFetch: Promise<ParsedGitHubReleaseInfo | null> | null = null;
  private readonly inFlightRemoteApkDownloads = new Map<string, Promise<string>>();
  private activeApkStreams = 0;
  private requestGracefulRestartHook: ((reason: string) => Promise<void>) | null = null;
  private requestGracefulShutdownHook: ((reason: string) => Promise<void>) | null = null;
  private readonly pcAutoUpdater: PcAutoUpdater;

  private bridgeStartedAtMs = Date.now();
  // RT-01 / CB-11 / RT-V1010-05 (v1.0.10): Per-deviceId ARL2 verify buckets + per-(deviceId, lockedClientKey) probe sub-buckets + isolated unknown-device bucket
  private readonly knownArl2Buckets = new Map<string, { tokens: number; lastMs: number }>();
  private readonly lockedKnownArl2Buckets = new Map<string, { tokens: number; lastMs: number }>();
  private unknownArl2Bucket = { tokens: 15, lastMs: Date.now() };
  private loopbackTestLegacyOverride = false;
  private boundPort = 0;
  private lanBoundPort = 0;
  private protocol: 'http' | 'https' = 'http';
  private lanSpkiSha256: string | null = null;
  private remoteTunnelUrl: string | null = null;
  private remoteTunnelHostname: string | null = null;
  private discoveryUrl: string | null = null;
  private ensureTunnelHealthyHook: ((opts?: { force?: boolean }) => Promise<void>) | null = null;
  private onLanIpChangedHook: (() => void) | null = null;
  private readonly tunnelProbeToken = crypto.randomBytes(32).toString('base64url');
  private readonly options: BridgeServerOptions;

  constructor(options: BridgeServerOptions) {
    this.options = options;
    this.config = options.config;
    this.detectLanIpv4s = options.detectLanIpv4s ?? detectAllPrivateLanIpv4s;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.storage = new BridgeStorage(this.config.dataDir, { skipAcl: options.skipAcl });
    this.identity = new BridgeIdentityStore(this.config.dataDir, {
      skipDpapi: options.skipDpapi ?? Boolean(options.disableAdminControl),
    });
    this.redactor = new Redactor({
      customPatternsFile: this.config.customRedactionPatternsFile,
    });
    this.redactor.registerEphemeralSecret(this.tunnelProbeToken);
    this.pathJail = new PathJail(this.config.workspaceRoots, {
      allowHiddenTestSubtree: options.allowHiddenTestSubtree,
      extraDeniedSegments: this.config.extraDeniedSegments,
    });

    const watchRoots = (this.config.watchAllowlist ?? []).map((p, idx) => ({
      id: `watch_${idx + 1}`,
      label: `Watch ${idx + 1}`,
      path: p,
    }));
    this.watchJail =
      watchRoots.length > 0
        ? new PathJail(watchRoots, {
            allowHiddenTestSubtree: options.allowHiddenTestSubtree,
            extraDeniedSegments: this.config.extraDeniedSegments,
          })
        : null;

    this.attachments = new AttachmentStore(this.config.dataDir);
    const artifactHmacKey = this.identity.deriveArtifactIdKey();
    try {
      this.artifactPreviews = new ArtifactPreviewStore({
        config: this.config,
        storage: this.storage,
        redactor: this.redactor,
        hmacKey: artifactHmacKey,
        forbiddenDirs: [this.config.dataDir],
      });
    } finally {
      artifactHmacKey.fill(0);
    }
    this.swarmWatcher = new SwarmWatcher(this.redactor, this.watchJail, {
      brainRoots: this.config.brainRoots,
    });
    this.acpManager =
      options.acpManager ??
      new AcpManager(
        this.config,
        this.storage,
        this.redactor,
        this.attachments,
        this.swarmWatcher,
        { artifactPreviews: this.artifactPreviews }
      );

    const enableToast = !options.disableAdminControl && !isAutomatedTestEnvironment();
    this.enrollmentManager = new EnrollmentManager(
      this.storage,
      this.identity,
      this.config.serverName,
      {
        maxPairedDevices: this.config.maxPairedDevices ?? 3,
        autoLockAfterPair: this.config.autoLockEnrollmentAfterPair !== false,
        keepAlwaysOpen: this.config.keepEnrollmentAlwaysOpen === true,
        allowLegacyBearerV1: this.config.allowLegacyBearerV1 === true,
        enableToast,
      }
    );
    this.passwordLoginManager = new PasswordLoginManager(
      this.storage,
      this.identity,
      this.config.serverName,
      {
        maxPairedDevices: this.config.maxPairedDevices ?? 3,
        allowLegacyBearerV1: this.config.allowLegacyBearerV1 === true,
        enableToast,
        wrongPasswordDelayMs: options.wrongPasswordDelayMs,
      }
    );
    this.pairingManager = new PairingManager(this.storage, this.config.serverName);
    this.sleepInhibitor = new SleepInhibitor(this.config.keepAwakeWhileActive);
    this.desktopRefresher = new DesktopAppRefresher({
      enabled: this.config.autoReloadDesktopApp === true && !options.disableAdminControl,
      desktopBrainRoot: this.config.desktopBrainRoot,
      hasRunningBridgeTurns: () => this.acpManager.hasRunningTurns(),
      hasLiveSwarm: () => this.swarmWatcher.hasLiveSwarm(),
    });
    this.discoveryPublisher =
      this.config.enableGistDiscovery && !options.disableAdminControl
        ? new GistDiscoveryPublisher(this.config.dataDir)
        : null;
    const effectiveRelays =
      this.config.discoveryRelays !== undefined
        ? this.config.discoveryRelays
        : isAutomatedTestEnvironment()
          ? []
          : [...DEFAULT_DISCOVERY_RELAYS];
    this.relayPublisher = new RelayDiscoveryPublisher({
      relayUrls: effectiveRelays,
      nextCreatedAt: () => this.storage.nextRelayCreatedAt(),
    });
    this.discoveryUrl = this.discoveryPublisher?.getDiscoveryUrl() ?? null;
    this.allowedHosts = buildAllowedHostSet(this.config);
    if (this.config.tunnelHostname) {
      this.remoteTunnelUrl = this.config.tunnelHostname.startsWith('http')
        ? this.config.tunnelHostname
        : `https://${this.config.tunnelHostname}`;
      this.redactor.registerEphemeralSecret(this.config.tunnelHostname);
    }
    if (this.config.tunnelToken) {
      // RT-R1-06: Always register named Cloudflare TUNNEL_TOKEN in redactor even for non-standard formats
      this.redactor.registerEphemeralSecret(this.config.tunnelToken);
    }

    const loopbackTiming = resolveLoopbackTestTimingOverrides();
    this.pcAutoUpdater = new PcAutoUpdater({
      dataDir: this.config.dataDir,
      installRootDir:
        options.pcUpdateInstallRootDir ?? resolveBridgeInstallPaths(import.meta.url).installRootDir,
      releaseApkPath: options.releaseApkPath,
      allowInTest: options.allowPcAutoUpdateInTest,
      getLatestRelease: (forceRefresh) => this.getCachedPublicRelease(forceRefresh),
      getActiveApkStreams: () => this.activeApkStreams,
      hasRunningTurns: () => this.acpManager.hasRunningTurns(),
      hasLiveSwarm: () => this.swarmWatcher.hasLiveSwarm(),
      hasGistDiscovery: () =>
        Boolean(
          this.discoveryPublisher?.getGistId() ||
            this.options.testGistId ||
            this.relayPublisher.getStatus().acceptedRelays > 0
        ),
      hasPinnedTunnelHost: () => Boolean(this.config.tunnelHostname?.trim()),
      hasRemoteTunnel: () => Boolean(this.remoteTunnelUrl),
      hasConnectedLanClient: () =>
        [...this.clients].some((c) => c.viaLan && c.ws.readyState === WebSocket.OPEN),
      requestGracefulRestart: async (reason) => {
        if (this.requestGracefulRestartHook) {
          await this.requestGracefulRestartHook(reason);
        }
      },
      fetchImpl: options.fetchImpl,
      nowMs: this.nowMs,
      ...loopbackTiming,
      ...(options.pcAutoUpdaterOptions ?? {}),
    });

    this.bindDomainEvents();
  }

  private bindDomainEvents(): void {
    this.acpManager.on('windowUpdated', (win) => {
      this.broadcast(this.journal.append('window.updated', { window: win }, win.windowId));
    });
    this.acpManager.on('windowClosed', (windowId: string) => {
      this.broadcast(this.journal.append('window.closed', { windowId }, windowId));
    });
    this.acpManager.on('chatMessage', (windowId: string, message) => {
      const safeMsg = this.fitChatMessagePayloadUnderFrameCap(windowId, message);
      this.broadcast(this.journal.append('chat.message', { windowId, message: safeMsg }, windowId));
    });
    this.acpManager.on('chatDelta', (windowId: string, messageId: string, role: string, delta: string) => {
      const safeDelta = this.fitChatDeltaUnderFrameCap(delta);
      this.broadcast(
        this.journal.append('chat.delta', { windowId, messageId, role, delta: safeDelta }, windowId)
      );
    });
    this.acpManager.on('chatTurnEnd', (windowId: string, stopReason: string, error: string | null) => {
      this.broadcast(
        this.journal.append('chat.turn_end', { windowId, stopReason, error }, windowId)
      );
    });
    this.acpManager.on('chatReverted', (payload) => {
      this.broadcast(this.journal.append('chat.reverted', payload, payload.windowId));
    });
    this.acpManager.on('permRequest', (permission) => {
      this.broadcast(
        this.journal.append('perm.request', { permission }, permission.windowId)
      );
    });
    this.acpManager.on('permResolved', (permId: string, optionId: string) => {
      this.broadcast(this.journal.append('perm.resolved', { permId, optionId }, null));
    });
    this.acpManager.on('error', (code: string, message: string, windowId: string | null) => {
      this.broadcast(this.journal.append('error', { code, message, windowId }, windowId));
    });
    this.acpManager.on('activityChanged', () => {
      this.refreshSleepInhibitor();
    });
    this.acpManager.on('desktopSessionTurnCompleted', (acpSessionId: string) => {
      this.desktopRefresher.scheduleAfterPhoneTurn(acpSessionId);
    });

    this.swarmWatcher.on('state', (dto: SwarmStateWireDto, convId?: string) => {
      const boundWindowId = convId ? this.acpManager.getWindowIdForSession(convId) : null;
      if (!boundWindowId) {
        // RT-V1-04: Never broadcast unbound/closed conversation swarm.state over WebSocket
        // unless standalone watchAllowlist is explicitly configured.
        const hasStandaloneWatchAllowlist =
          Array.isArray(this.config.watchAllowlist) && this.config.watchAllowlist.length > 0;
        if (!hasStandaloneWatchAllowlist) {
          this.refreshSleepInhibitor();
          return;
        }
      }
      const wireDto: SwarmStateWireDto = this.fitSwarmStatePayloadUnderFrameCap(
        {
          ...dto,
          windowId: boundWindowId,
        },
        boundWindowId
      );
      this.broadcast(this.journal.append('swarm.state', wireDto, boundWindowId ?? dto.swarm.aliasId));
      if (convId && boundWindowId) {
        this.acpManager.notifySwarmChangedForSession(convId);
      }
      this.refreshSleepInhibitor();
    });
  }

  private refreshSleepInhibitor(): void {
    const active = this.acpManager.hasRunningTurns() || this.swarmWatcher.hasLiveSwarm();
    this.sleepInhibitor.setActive(active);
    if (!active) {
      this.pcAutoUpdater.notifyActivityEnded();
    }
  }

  private isLegacyBearerAllowed(): boolean {
    return this.config.allowLegacyBearerV1 === true || this.loopbackTestLegacyOverride;
  }

  private purgeStaleQrArtifacts(): void {
    // RT-AUTH-05: Purge stale plaintext QR HTML files on startup (NEVER touch apk-release.jks / .pass!)
    for (const staleName of ['pair-qr.html', 'apk-update-qr.html']) {
      try {
        const target = path.join(this.config.dataDir, staleName);
        if (fs.existsSync(target)) fs.unlinkSync(target);
      } catch {}
    }
  }

  getStorage(): BridgeStorage {
    return this.storage;
  }

  getIdentityStore(): BridgeIdentityStore {
    return this.identity;
  }

  getEnrollmentManager(): EnrollmentManager {
    return this.enrollmentManager;
  }

  getPasswordLoginManager(): PasswordLoginManager {
    return this.passwordLoginManager;
  }

  getEffectiveGistId(): string {
    return (
      this.discoveryPublisher?.getGistId() ??
      this.options.testGistId?.trim().toLowerCase() ??
      '00000000000000000000000000000000'
    );
  }

  getSwarmWatcher(): SwarmWatcher {
    return this.swarmWatcher;
  }

  getArtifactPreviewStore(): ArtifactPreviewStore {
    return this.artifactPreviews;
  }

  getJournal(): EventJournal {
    return this.journal;
  }

  getCapabilities(): BridgeCapabilitiesDto {
    return this.acpManager.getCapabilities();
  }

  getAllowedHosts(): ReadonlySet<string> {
    return this.allowedHosts;
  }

  getPort(): number {
    return this.boundPort;
  }

  getLanPort(): number {
    if (this.lanBoundPort > 0) return this.lanBoundPort;
    if (this.protocol === 'https' && !isLoopbackHost(this.config.host)) return this.boundPort;
    return 0;
  }

  getLanRendezvousPort(): number {
    return this.lanRendezvous?.getBoundPort() ?? 0;
  }

  getLanSpkiSha256(): string | null {
    return this.lanSpkiSha256;
  }

  getBridgeStartedAtMs(): number {
    return this.bridgeStartedAtMs;
  }

  setEnsureTunnelHealthyHook(hook: ((opts?: { force?: boolean }) => Promise<void>) | null): void {
    this.ensureTunnelHealthyHook = hook;
  }

  setOnLanIpChangedHook(hook: (() => void) | null): void {
    this.onLanIpChangedHook = hook;
  }

  setRequestGracefulRestartHook(hook: ((reason: string) => Promise<void>) | null): void {
    this.requestGracefulRestartHook = hook;
  }

  setRequestGracefulShutdownHook(hook: ((reason: string) => Promise<void>) | null): void {
    this.requestGracefulShutdownHook = hook;
  }

  getPcAutoUpdater(): PcAutoUpdater {
    return this.pcAutoUpdater;
  }

  getActiveApkStreams(): number {
    return this.activeApkStreams;
  }

  getTunnelProbeToken(): string {
    return this.tunnelProbeToken;
  }

  registerTunnelEndpoint(url: string, hostname: string, options?: { skipSync?: boolean }): void {
    const cleanHost = hostname.trim().toLowerCase();
    if (!cleanHost) return;
    if (this.remoteTunnelHostname && this.remoteTunnelHostname !== cleanHost) {
      this.allowedHosts.delete(this.remoteTunnelHostname);
    }
    this.remoteTunnelHostname = cleanHost;
    this.allowedHosts.add(cleanHost);
    this.remoteTunnelUrl = url.replace(/\/+$/, '');
    this.redactor.registerEphemeralSecret(cleanHost);
    if (!options?.skipSync) {
      void this.syncDiscoveryGist();
    }
  }

  async syncDiscoveryGist(): Promise<string | null> {
    const remoteUrl = this.remoteTunnelUrl;
    // Gist v2 requires a non-null remoteUrl; Nostr dev/boot slots can publish LAN-only under ISP Cloudflare DPI (CB-03)!
    const canAttemptGist = Boolean(
      remoteUrl && this.discoveryPublisher && this.discoveryPublisher.canAttemptPublish()
    );
    const relayEnabled = this.relayPublisher.isEnabled();
    if (!canAttemptGist && !relayEnabled) {
      return this.discoveryUrl;
    }
    const lanUrl = this.buildLanUrl();
    const lanSpkiSha256 = this.lanSpkiSha256;
    const hasLanEndpoints = Boolean(lanUrl && lanSpkiSha256);
    const canAttemptRelay = Boolean(relayEnabled && (remoteUrl || hasLanEndpoints));
    if (!canAttemptGist && !canAttemptRelay) {
      return this.discoveryUrl;
    }

    const activeV2Devices: Array<{ deviceId: string; deviceDiscKey: Buffer }> = [];
    for (const dev of this.storage.listDevices()) {
      if (dev.revokedAt !== null || dev.authScheme !== 'ecdsa_p256_v2') continue;
      const keyBuf = this.identity.unprotectDeviceDiscKey(dev.deviceId, dev.discKeyDpapi);
      if (keyBuf) {
        activeV2Devices.push({ deviceId: dev.deviceId, deviceDiscKey: keyBuf });
      }
    }

    // FRT-10: Only increment discovery_seq when at least one discovery channel can actually publish
    const seq = this.storage.nextDiscoverySeq();
    const mk = this.identity.getMasterKey();
    const kLoc = this.identity.getLocatorKey();

    try {
      const gistTask =
        canAttemptGist && remoteUrl
          ? this.discoveryPublisher!.publishV2({
              remoteUrl,
              lanUrl,
              lanSpkiSha256,
              serverName: this.config.serverName,
              seq,
              masterKey: mk,
              locatorKey: kLoc,
              activeV2Devices,
            }).catch(() => null)
          : Promise.resolve(null);

      const relayTask = canAttemptRelay
        ? this.relayPublisher
            .publishEndpoints({
              remoteUrl,
              lanUrl,
              lanSpkiSha256,
              seq,
              serverIdPriv: this.identity.getServerIdPriv(),
              serverIdPubSpkiB64: this.identity.getServerIdPubSpkiB64(),
              activeV2Devices,
              maxDevices: this.config.maxPairedDevices ?? 3,
              locatorKey: kLoc,
              // RT-V3-01 / RT-R1-07: Keep `loc` slot strictly WAN-only
              includeLocatorSlot: Boolean(remoteUrl) && this.identity.hasAccessPassword(),
              masterKey: mk,
              keyId: this.identity.getKeyId(),
              includeBootstrapSlot: this.enrollmentManager.isEnrollmentOpen(),
            })
            .catch(() => ({ attemptedRelays: 0, acceptedRelays: 0, eventCount: 0 }))
        : Promise.resolve({ attemptedRelays: 0, acceptedRelays: 0, eventCount: 0 });

      const [gistUrl] = await Promise.all([gistTask, relayTask]);
      if (gistUrl) {
        this.discoveryUrl = gistUrl;
      }
      return this.discoveryUrl;
    } finally {
      mk.fill(0);
      kLoc.fill(0);
      for (const d of activeV2Devices) d.deviceDiscKey.fill(0);
    }
  }

  getRelayDiscoveryStatus(): RelayPublisherStatus {
    return this.relayPublisher.getStatus();
  }

  getDiscoveryUrl(): string | null {
    return this.discoveryUrl;
  }

  getSetupUri(): string | null {
    const gistId = this.discoveryPublisher?.getGistId();
    const mk = this.identity.getMasterKey();
    try {
      if (gistId) {
        return buildSetupUri(gistId, mk, {
          remoteUrl: this.remoteTunnelUrl,
          lanUrl: this.buildLanUrl(),
          lanSpkiSha256: this.lanSpkiSha256,
          pinnedCustomHost: this.config.tunnelHostname ?? null,
        });
      }
      // Fallback when Gist discovery is disabled (e.g. offline LAN or unit tests): synthetic zero gistId + direct hint
      return buildSetupUri('00000000000000000000000000000000', mk, {
        remoteUrl: this.remoteTunnelUrl,
        lanUrl: this.buildLanUrl(),
        lanSpkiSha256: this.lanSpkiSha256,
        pinnedCustomHost: this.config.tunnelHostname ?? null,
      });
    } finally {
      mk.fill(0);
    }
  }

  private refreshLanAllowedHosts(): string | null {
    const lanPort = this.getLanPort();
    const ips = this.detectLanIpv4s();
    const primary = ips[0] ?? null;

    if (lanPort > 0) {
      const nextEntries = new Set<string>([
        `127.0.0.1:${lanPort}`,
        `localhost:${lanPort}`,
        `[::1]:${lanPort}`,
      ]);
      for (const ip of ips) {
        nextEntries.add(ip);
        nextEntries.add(`${ip}:${lanPort}`);
      }
      for (const oldEntry of [...this.registeredLanHosts]) {
        if (!nextEntries.has(oldEntry)) {
          this.allowedHosts.delete(oldEntry);
          this.registeredLanHosts.delete(oldEntry);
        }
      }
      for (const entry of nextEntries) {
        this.allowedHosts.add(entry);
        this.registeredLanHosts.add(entry);
      }

      if (this.lastKnownLanIp !== null && primary !== this.lastKnownLanIp) {
        this.lastKnownLanIp = primary;
        void this.syncDiscoveryGist().catch(() => {});
        try {
          this.onLanIpChangedHook?.();
        } catch {}
      } else if (this.lastKnownLanIp === null) {
        this.lastKnownLanIp = primary;
      }
    }
    return primary;
  }

  private checkOrRefreshHostHeader(req: http.IncomingMessage): boolean {
    if (isAllowedHostHeader(req, this.allowedHosts)) return true;
    if (this.getLanPort() > 0) {
      // RT-V4-01: Rate-limit LAN NIC enumeration on rejected Host headers to once per 5,000 ms
      const now = this.nowMs();
      if (
        this.lastRejectedHostLanRefreshMs === 0 ||
        now - this.lastRejectedHostLanRefreshMs >= REJECTED_HOST_LAN_REFRESH_COOLDOWN_MS
      ) {
        this.lastRejectedHostLanRefreshMs = now;
        this.refreshLanAllowedHosts();
        return isAllowedHostHeader(req, this.allowedHosts);
      }
    }
    return false;
  }

  private resolveLanEndpointForPeer(peerAddress: string): LanRendezvousEndpoint | null {
    const lanPort = this.getLanPort();
    const spki = this.lanSpkiSha256;
    if (lanPort <= 0 || !spki) return null;

    const primary = this.refreshLanAllowedHosts();
    const peer = peerAddress.trim();
    if (peer === '127.0.0.1') {
      return { ip: '127.0.0.1', port: lanPort, spki };
    }
    const ips = this.detectLanIpv4s();
    const peerPrefix = peer.split('.').slice(0, 3).join('.');
    const sameSubnet = peerPrefix ? ips.find((ip) => ip.startsWith(`${peerPrefix}.`)) : undefined;
    const chosenIp = sameSubnet ?? primary;
    if (!chosenIp) return null;
    return { ip: chosenIp, port: lanPort, spki };
  }

  private buildLanUrl(): string | null {
    // v0.4.0 Dual-Listener: when secondary LAN HTTPS listener is running alongside loopback+Tunnel, advertise it!
    if (this.lanBoundPort > 0 && this.lanSpkiSha256) {
      const hostIp = this.refreshLanAllowedHosts();
      return hostIp ? `https://${hostIp}:${this.lanBoundPort}` : null;
    }

    const port = this.boundPort || this.config.port;
    if (isLoopbackHost(this.config.host)) {
      if (this.remoteTunnelUrl) return null;
      return `${this.protocol}://127.0.0.1:${port}`;
    }
    if (this.protocol !== 'https') return null;
    const hostIp =
      this.config.host === '0.0.0.0' || this.config.host === '::'
        ? this.refreshLanAllowedHosts()
        : this.config.host;
    if (!hostIp) return null;
    return `https://${hostIp}:${port}`;
  }

  /**
   * Immediately terminates active WebSocket connections AND purges queued mid-turn prompts
   * for a revoked device (or all/legacy revoked devices) using close code 4001 ("Device revoked") (RT-CODE-1 / RT-P1-01).
   */
  revokeConnectedClients(deviceId?: string, onlyLegacyV1 = false): number {
    this.acpManager.purgePendingFollowUpsForDevice?.(deviceId);
    let closed = 0;
    for (const client of [...this.clients]) {
      if (onlyLegacyV1 && client.authScheme !== 'bearer_v1') continue;
      if (!deviceId || client.deviceId === deviceId) {
        this.cleanupClient(client);
        try {
          client.ws.close(4001, 'Device revoked');
        } catch {}
        closed += 1;
      }
    }
    return closed;
  }

  openPairingWindow(options?: {
    ttlMs?: number;
    autoConfirmLoopbackOnly?: boolean;
    confirmCallback?: (info: { deviceName: string; sasCode: string }) => Promise<boolean>;
  }): { pairCode: string; expiresAt: number; qrPayload: QrPairingPayload } {
    if (
      options?.autoConfirmLoopbackOnly === true &&
      this.options.disableAdminControl === true &&
      isLoopbackHost(this.config.host)
    ) {
      this.loopbackTestLegacyOverride = true;
    }
    const { pairCode, expiresAt } = this.pairingManager.startPairingWindow(options);
    const qrPayload: QrPairingPayload = {
      v: 1,
      lan: this.buildLanUrl(),
      remote: this.remoteTunnelUrl,
      pairCode,
      lanSpkiSha256: this.lanSpkiSha256,
      serverName: this.config.serverName,
    };
    return { pairCode, expiresAt, qrPayload };
  }

  cancelPairingWindow(): void {
    this.pairingManager.cancelPairingWindow();
    if (this.pendingAdminSas) {
      const p = this.pendingAdminSas;
      this.pendingAdminSas = null;
      p.resolve(false);
    }
  }

  async start(): Promise<{
    port: number;
    host: string;
    protocol: 'http' | 'https';
    lanUrl: string | null;
    lanSpkiSha256: string | null;
    lanPort: number;
    lanRendezvousPort: number;
  }> {
    this.bridgeStartedAtMs = Date.now();
    this.purgeStaleQrArtifacts();

    let probeCwd = process.cwd();
    const firstRoot = this.pathJail.listRootsForClient()[0];
    if (firstRoot) {
      try {
        probeCwd = this.pathJail.resolveAllowedDirectory(firstRoot.path);
      } catch {
        probeCwd = process.cwd();
      }
    }
    await this.acpManager.runStartupChecks({
      skipSandboxProbe: this.options.skipStartupSandboxProbe,
      probeCwd,
    });

    const useTls = this.config.enableTls || !isLoopbackHost(this.config.host);
    let tlsBundle: { keyPem: string; certPem: string; lanSpkiSha256: string } | null = null;
    if (useTls) {
      const lanIp = detectPrimaryLanIpv4() ?? undefined;
      tlsBundle = ensureLanTlsCert(this.config.dataDir, lanIp);
      this.lanSpkiSha256 = tlsBundle.lanSpkiSha256;
      this.protocol = 'https';
      this.httpServer = https.createServer(
        { key: tlsBundle.keyPem, cert: tlsBundle.certPem },
        (req, res) => void this.handleHttpRequest(req, res)
      );
    } else {
      this.protocol = 'http';
      this.httpServer = http.createServer((req, res) => void this.handleHttpRequest(req, res));
    }

    this.wss = new WebSocketServer({
      noServer: true,
      maxPayload: WS_E2EE_MAX_OUTER_BYTES,
    });

    this.httpServer.on('upgrade', (req, socket, head) => {
      this.handleWsUpgrade(req, socket, head);
    });

    await new Promise<void>((resolve, reject) => {
      this.httpServer!.once('error', reject);
      this.httpServer!.listen(this.config.port, this.config.host, () => {
        this.httpServer!.off('error', reject);
        resolve();
      });
    });

    const addr = this.httpServer.address() as AddressInfo;
    this.boundPort = addr.port;
    this.allowedHosts.add(`127.0.0.1:${this.boundPort}`);
    this.allowedHosts.add(`localhost:${this.boundPort}`);
    this.allowedHosts.add(`[::1]:${this.boundPort}`);
    if (this.config.host !== '0.0.0.0' && this.config.host !== '::') {
      this.allowedHosts.add(`${this.config.host.toLowerCase()}:${this.boundPort}`);
    }
    const lanIp = detectPrimaryLanIpv4();
    if (lanIp && (this.config.host === '0.0.0.0' || this.config.host === '::' || this.config.enableTls)) {
      this.allowedHosts.add(lanIp);
      this.allowedHosts.add(`${lanIp}:${this.boundPort}`);
    }

    // v0.4.0 Dual-Listener: spin up secondary LAN HTTPS TLS listener on 0.0.0.0 alongside loopback+Tunnel (non-fatal)
    if (isLoopbackHost(this.config.host) && this.config.enableLanListener === true) {
      await this.startSecondaryLanHttpsListener(tlsBundle);
    }

    if (this.getLanPort() > 0) {
      this.refreshLanAllowedHosts();
      this.lanRefreshTimer = setInterval(() => {
        this.refreshLanAllowedHosts();
      }, 30_000);
      this.lanRefreshTimer.unref();

      // v0.4.0 RustDesk-inspired keyed UDP LAN Rendezvous responder (non-fatal bind on 0.0.0.0)
      if (this.config.enableLanRendezvous === true && this.lanSpkiSha256) {
        this.lanRendezvous = new LanRendezvousResponder({
          port: this.config.lanRendezvousPort ?? LAN_RENDEZVOUS_UDP_PORT,
          resolveDeviceDiscKey: (deviceId) => {
            const dev = this.storage.findActiveDeviceById(deviceId);
            if (!dev || dev.authScheme !== 'ecdsa_p256_v2') return null;
            return this.identity.unprotectDeviceDiscKey(dev.deviceId, dev.discKeyDpapi);
          },
          getServerIdPriv: () => this.identity.getServerIdPriv(),
          resolveLanEndpointForPeer: (peerAddress) => this.resolveLanEndpointForPeer(peerAddress),
        });
        await this.lanRendezvous.start();
      }
    }

    this.pingTimer = setInterval(() => this.pingConnectedClients(), WS_PING_INTERVAL_MS);
    this.pingTimer.unref();

    this.swarmWatcher.start();

    if (!this.options.disableAdminControl) {
      await this.startAdminControlServer();
    }

    this.pcAutoUpdater.start();

    return {
      port: this.boundPort,
      host: this.config.host,
      protocol: this.protocol,
      lanUrl: this.buildLanUrl(),
      lanSpkiSha256: this.lanSpkiSha256,
      lanPort: this.getLanPort(),
      lanRendezvousPort: this.getLanRendezvousPort(),
    };
  }

  private async startSecondaryLanHttpsListener(
    existingTlsBundle: { keyPem: string; certPem: string; lanSpkiSha256: string } | null
  ): Promise<void> {
    const desiredPort =
      typeof this.config.lanPort === 'number' &&
      Number.isInteger(this.config.lanPort) &&
      this.config.lanPort >= 0 &&
      this.config.lanPort <= 65535
        ? this.config.lanPort
        : 8443;

    const tryListen = async (port: number, keyPem: string, certPem: string): Promise<https.Server> => {
      const srv = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
        void this.handleHttpRequest(req, res);
      });
      srv.on('upgrade', (req, socket, head) => {
        this.handleWsUpgrade(req, socket, head);
      });
      await new Promise<void>((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, '0.0.0.0', () => {
          srv.off('error', reject);
          resolve();
        });
      });
      return srv;
    };

    try {
      const lanIp = detectPrimaryLanIpv4() ?? undefined;
      const bundle = existingTlsBundle ?? ensureLanTlsCert(this.config.dataDir, lanIp);
      this.lanSpkiSha256 = bundle.lanSpkiSha256;

      try {
        this.lanHttpServer = await tryListen(desiredPort, bundle.keyPem, bundle.certPem);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === 'EADDRINUSE' && desiredPort !== 0) {
          this.lanHttpServer = await tryListen(0, bundle.keyPem, bundle.certPem);
        } else {
          throw err;
        }
      }
      const lanAddr = this.lanHttpServer.address() as AddressInfo;
      this.lanBoundPort = lanAddr.port;
    } catch {
      // Non-fatal: Bridge keeps running over loopback + Cloudflare Tunnel if LAN bind is blocked
      this.lanHttpServer = null;
      this.lanBoundPort = 0;
    }
  }

  async stop(): Promise<void> {
    this.cancelPairingWindow();
    this.enrollmentManager.clearPendingChallenges();
    this.passwordLoginManager.clearPendingChallenges();

    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }

    if (this.lanRefreshTimer) {
      clearInterval(this.lanRefreshTimer);
      this.lanRefreshTimer = null;
    }

    if (this.lanRendezvous) {
      await this.lanRendezvous.stop();
      this.lanRendezvous = null;
    }

    this.swarmWatcher.stop();
    this.desktopRefresher.stop();
    this.pcAutoUpdater.stop();
    this.sleepInhibitor.stop();
    this.artifactPreviews.destroy();

    for (const client of [...this.clients]) {
      this.cleanupClient(client);
      try {
        client.ws.close(1001, 'Bridge shutting down');
      } catch {}
    }
    this.clients.clear();

    await this.stopAdminControlServer();

    if (this.wss) {
      await new Promise<void>((resolve) => this.wss!.close(() => resolve()));
      this.wss = null;
    }

    const closeHttpServerWithGrace = async (srv: http.Server | https.Server): Promise<void> => {
      await new Promise<void>((resolve) => {
        let settled = false;
        const done = () => {
          if (settled) return;
          settled = true;
          clearTimeout(forceTimer);
          resolve();
        };
        const forceTimer = setTimeout(() => {
          try {
            srv.closeIdleConnections?.();
            srv.closeAllConnections?.();
          } catch {}
        }, HTTP_CLOSE_FORCE_GRACE_MS);
        forceTimer.unref();
        srv.close(() => done());
      });
    };

    if (this.lanHttpServer) {
      await closeHttpServerWithGrace(this.lanHttpServer);
      this.lanHttpServer = null;
      this.lanBoundPort = 0;
    }

    if (this.httpServer) {
      await closeHttpServerWithGrace(this.httpServer);
      this.httpServer = null;
    }

    await this.acpManager.shutdown();
    this.identity.evictDeviceDiscKeyCache();
    this.storage.close();
  }

  private cleanupClient(client: ConnectedClient): void {
    if (client.fallbackTimer) {
      clearTimeout(client.fallbackTimer);
      client.fallbackTimer = null;
    }
    if (client.e2eeHandshakeTimer) {
      clearTimeout(client.e2eeHandshakeTimer);
      client.e2eeHandshakeTimer = null;
    }
    if (client.e2eeChannel) {
      client.e2eeChannel.destroy();
      client.e2eeChannel = null;
    }
    this.clients.delete(client);
  }

  private resolveReleaseApkInfo(): {
    available: boolean;
    filePath: string;
    versionName: string;
    versionCode: number;
    sizeBytes: number;
    sha256: string;
    updatedAt: number;
  } {
    const repoRootDir =
      this.options.pcUpdateInstallRootDir ??
      resolveBridgeInstallPaths(import.meta.url).installRootDir;
    const apkPath =
      this.options.releaseApkPath?.trim() ||
      path.resolve(
        repoRootDir,
        'dist-apk',
        'antigravity-remote-lite-apk',
        'antigravity-remote-lite-release.apk'
      );

    let versionName = BRIDGE_VERSION;
    let versionCode = 10;

    // Optional sibling release-meta.json takes priority, else read android/app/build.gradle.kts if present
    const metaCandidates = [
      path.join(path.dirname(apkPath), 'release-meta.json'),
      path.join(repoRootDir, 'android', 'app', 'build.gradle.kts'),
    ];
    for (const metaPath of metaCandidates) {
      try {
        if (!fs.existsSync(metaPath)) continue;
        const content = fs.readFileSync(metaPath, 'utf8');
        if (metaPath.endsWith('.json')) {
          const parsed = JSON.parse(content) as { versionName?: unknown; versionCode?: unknown };
          if (typeof parsed.versionName === 'string' && parsed.versionName.trim()) {
            versionName = parsed.versionName.trim();
          }
          if (typeof parsed.versionCode === 'number' && Number.isInteger(parsed.versionCode) && parsed.versionCode > 0) {
            versionCode = parsed.versionCode;
          }
          break;
        } else {
          const codeMatch = content.match(/\bversionCode\s*=\s*(\d+)/);
          const nameMatch = content.match(/\bversionName\s*=\s*"([^"]+)"/);
          if (nameMatch?.[1]) versionName = nameMatch[1].trim();
          if (codeMatch?.[1]) versionCode = Number(codeMatch[1]);
          break;
        }
      } catch {}
    }

    if (!fs.existsSync(apkPath)) {
      return {
        available: false,
        filePath: apkPath,
        versionName,
        versionCode,
        sizeBytes: 0,
        sha256: '',
        updatedAt: 0,
      };
    }

    const stat = fs.statSync(apkPath);
    let sha256 = '';
    if (
      this.cachedApkSha256 &&
      this.cachedApkSha256.filePath === apkPath &&
      this.cachedApkSha256.mtimeMs === stat.mtimeMs &&
      this.cachedApkSha256.size === stat.size
    ) {
      sha256 = this.cachedApkSha256.sha256;
    } else {
      const hash = crypto.createHash('sha256');
      hash.update(fs.readFileSync(apkPath));
      sha256 = hash.digest('hex');
      this.cachedApkSha256 = {
        filePath: apkPath,
        mtimeMs: stat.mtimeMs,
        size: stat.size,
        sha256,
      };
    }

    return {
      available: true,
      filePath: apkPath,
      versionName,
      versionCode,
      sizeBytes: stat.size,
      sha256,
      updatedAt: Math.floor(stat.mtimeMs),
    };
  }

  private async getCachedPublicRelease(forceRefresh = false): Promise<ParsedGitHubReleaseInfo | null> {
    const customFetcher = this.options.publicReleaseFetcher;
    const hasLoopbackTest = getLoopbackTestReleaseConfig() !== null;
    if (!customFetcher) {
      if (this.options.releaseApkPath) return null;
      if (isAutomatedTestEnvironment() && !hasLoopbackTest) return null;
    }

    const now = this.nowMs();
    if (
      !forceRefresh &&
      this.cachedRemoteRelease &&
      now - this.cachedRemoteRelease.fetchedAt <= 60_000
    ) {
      return this.cachedRemoteRelease.info;
    }

    if (this.inFlightRemoteReleaseFetch) {
      return this.inFlightRemoteReleaseFetch;
    }

    const promise = (async () => {
      try {
        const info = customFetcher
          ? await customFetcher()
          : await fetchLatestPublicRelease(this.options.fetchImpl ?? fetch);
        this.cachedRemoteRelease = { fetchedAt: this.nowMs(), info };
        return info;
      } catch {
        this.cachedRemoteRelease = { fetchedAt: this.nowMs(), info: null };
        return null;
      }
    })().finally(() => {
      if (this.inFlightRemoteReleaseFetch === promise) {
        this.inFlightRemoteReleaseFetch = null;
      }
    });

    this.inFlightRemoteReleaseFetch = promise;
    return promise;
  }

  private async resolveRemoteGitHubApkFallback(): Promise<{
    versionName: string;
    versionCode: number;
    sizeBytes: number;
    sha256: string;
    updatedAt: number;
    downloadUrl: string;
    name: string;
  } | null> {
    const rel = await this.getCachedPublicRelease(false);
    if (!rel || !rel.apkAsset) return null;
    return {
      versionName: rel.versionName,
      versionCode: rel.versionCode,
      sizeBytes: rel.apkAsset.sizeBytes,
      sha256: rel.apkAsset.sha256,
      updatedAt: rel.updatedAt,
      downloadUrl: rel.apkAsset.downloadUrl,
      name: rel.apkAsset.name,
    };
  }

  private getMaxConcurrentApkStreams(): number {
    const configured = this.options.maxConcurrentApkStreams;
    if (typeof configured === 'number' && Number.isInteger(configured) && configured >= 1) {
      return configured;
    }
    return MAX_CONCURRENT_APK_STREAMS;
  }

  private getApkStreamInactivityTimeoutMs(): number {
    const configured = this.options.apkStreamInactivityTimeoutMs;
    if (typeof configured === 'number' && Number.isFinite(configured) && configured >= 50) {
      return configured;
    }
    return DEFAULT_APK_STREAM_INACTIVITY_TIMEOUT_MS;
  }

  private async ensureCachedRemoteApkFile(remote: {
    name: string;
    sizeBytes: number;
    sha256: string;
    downloadUrl: string;
  }): Promise<string> {
    const sha = remote.sha256.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sha)) {
      throw new Error('Invalid APK SHA-256 digest.');
    }

    const cacheDir = path.join(this.config.dataDir, 'cache-public-apk');
    if (isSymlinkOrReparsePointSync(cacheDir)) {
      throw new Error('Refusing symlinked APK cache directory.');
    }
    fs.mkdirSync(cacheDir, { recursive: true });
    const target = path.join(cacheDir, `${sha}.apk`);
    if (isSymlinkOrReparsePointSync(target)) {
      throw new Error('Refusing symlinked cached APK file.');
    }

    if (fs.existsSync(target)) {
      try {
        const actualSha = await computeFileSha256(target);
        if (actualSha === sha) {
          return target;
        }
      } catch {}
      try {
        fs.unlinkSync(target);
      } catch {}
    }

    const existingInFlight = this.inFlightRemoteApkDownloads.get(sha);
    if (existingInFlight) {
      return existingInFlight;
    }

    const dlPromise = (async () => {
      await downloadVerifiedReleaseAssetToFile(
        {
          name: remote.name,
          sizeBytes: remote.sizeBytes,
          sha256: sha,
          downloadUrl: remote.downloadUrl,
        },
        target,
        MAX_RELEASE_APK_BYTES,
        this.options.fetchImpl ?? fetch
      );

      // Prune older cached APKs and orphaned .tmp-* files
      try {
        for (const name of fs.readdirSync(cacheDir)) {
          if (name === `${sha}.apk`) continue;
          if (name.endsWith('.apk') || name.includes('.tmp-')) {
            try {
              fs.unlinkSync(path.join(cacheDir, name));
            } catch {}
          }
        }
      } catch {}

      return target;
    })().finally(() => {
      if (this.inFlightRemoteApkDownloads.get(sha) === dlPromise) {
        this.inFlightRemoteApkDownloads.delete(sha);
      }
    });

    this.inFlightRemoteApkDownloads.set(sha, dlPromise);
    return dlPromise;
  }

  private isRequestOverRemoteTunnel(req: http.IncomingMessage): boolean {
    const hasProxyHeader =
      req.headers['cf-connecting-ip'] !== undefined ||
      req.headers['cf-ray'] !== undefined ||
      req.headers['x-forwarded-for'] !== undefined ||
      req.headers['forwarded'] !== undefined;
    if (hasProxyHeader) return true;
    const host = (req.headers.host || '').trim().toLowerCase().replace(/:\d+$/, '');
    if (!host) return false;
    if (host.endsWith('.trycloudflare.com')) return true;
    if (this.remoteTunnelHostname && host === this.remoteTunnelHostname) return true;
    if (this.config.tunnelHostname) {
      const pinned = this.config.tunnelHostname
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '')
        .replace(/:\d+$/, '');
      if (pinned && host === pinned) return true;
    }
    return false;
  }

  private beginApkStreamGuard(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    options?: {
      viaLan?: boolean;
      notifyCompletedOnFinish?: boolean;
    }
  ): {
    isReleased: () => boolean;
    release: (finishedCleanly: boolean) => void;
    attachToStream: (stream: fs.ReadStream) => boolean;
  } {
    this.activeApkStreams += 1;
    let released = false;
    let aborted = false;
    let attachedStream: fs.ReadStream | null = null;
    let inactivityTimer: NodeJS.Timeout | null = null;
    const inactivityTimeoutMs = this.getApkStreamInactivityTimeoutMs();

    const clearInactivityTimer = () => {
      if (inactivityTimer) {
        clearTimeout(inactivityTimer);
        inactivityTimer = null;
      }
    };

    const armInactivityTimer = () => {
      if (released) return;
      clearInactivityTimer();
      inactivityTimer = setTimeout(() => {
        inactivityTimer = null;
        if (released) return;
        aborted = true;
        if (attachedStream) {
          try {
            attachedStream.destroy();
          } catch {}
        }
        if (!res.destroyed) {
          try {
            res.destroy();
          } catch {}
        }
        release(false);
      }, inactivityTimeoutMs);
      inactivityTimer.unref();
    };

    const onAborted = () => {
      aborted = true;
      if (attachedStream) {
        try {
          attachedStream.destroy();
        } catch {}
      }
      release(false);
    };

    const onResFinish = () => {
      release(!aborted);
    };

    const onResClose = () => {
      const finishedCleanly = res.writableFinished && !aborted;
      if (!finishedCleanly && attachedStream) {
        try {
          attachedStream.destroy();
        } catch {}
      }
      release(finishedCleanly);
    };

    const onResError = () => {
      aborted = true;
      if (attachedStream) {
        try {
          attachedStream.destroy();
        } catch {}
      }
      release(false);
    };

    const onResDrain = () => {
      armInactivityTimer();
    };

    const release = (finishedCleanly: boolean) => {
      if (released) return;
      released = true;
      clearInactivityTimer();
      req.off('aborted', onAborted);
      res.off('finish', onResFinish);
      res.off('close', onResClose);
      res.off('error', onResError);
      res.off('drain', onResDrain);
      this.activeApkStreams = Math.max(0, this.activeApkStreams - 1);
      if (finishedCleanly && options?.notifyCompletedOnFinish) {
        this.pcAutoUpdater.notifyApkStreamCompleted({ viaLan: Boolean(options.viaLan) });
      } else {
        this.pcAutoUpdater.notifyActivityEnded();
      }
    };

    // Bind disconnect listeners synchronously BEFORE any async upstream fetch (RT-UPD-02)
    req.once('aborted', onAborted);
    res.once('finish', onResFinish);
    res.once('close', onResClose);
    res.once('error', onResError);

    if (res.destroyed || res.writableEnded || req.destroyed) {
      aborted = true;
      release(false);
    }

    const attachToStream = (stream: fs.ReadStream): boolean => {
      if (released || aborted || res.destroyed || res.writableEnded || req.destroyed) {
        try {
          stream.destroy();
        } catch {}
        release(false);
        return false;
      }
      attachedStream = stream;
      res.on('drain', onResDrain);
      stream.on('data', () => armInactivityTimer());
      stream.once('error', () => {
        aborted = true;
        if (!res.writableEnded && !res.destroyed) {
          try {
            res.destroy();
          } catch {}
        }
        release(false);
      });
      armInactivityTimer();
      return true;
    };

    return {
      isReleased: () => released || aborted,
      release,
      attachToStream,
    };
  }

  private sendBareNotFound(res: http.ServerResponse): void {
    res.writeHead(404, {
      'Content-Length': 0,
      'Cache-Control': 'no-store',
    });
    res.end();
  }

  // =========================================================================
  // Security Guards: ARL2 ECDSA PoP (RT-AUTH-04b) + Legacy Bearer Opt-In
  // =========================================================================

  private consumeKnownArl2VerifyBudget(deviceId: string, now = Date.now()): boolean {
    let bucket = this.knownArl2Buckets.get(deviceId);
    if (!bucket) {
      if (this.knownArl2Buckets.size >= 64) {
        const oldestKey = this.knownArl2Buckets.keys().next().value;
        if (oldestKey !== undefined) this.knownArl2Buckets.delete(oldestKey);
      }
      bucket = { tokens: 50, lastMs: now };
      this.knownArl2Buckets.set(deviceId, bucket);
    }
    const elapsedSec = (now - bucket.lastMs) / 1000;
    if (elapsedSec > 0) {
      bucket.tokens = Math.min(50, bucket.tokens + elapsedSec * 50);
      bucket.lastMs = now;
    }
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }

  private consumeLockedKnownArl2ProbeBudget(
    deviceId: string,
    clientKey: string,
    now = Date.now()
  ): boolean {
    const key = `${deviceId}|${clientKey}`;
    let bucket = this.lockedKnownArl2Buckets.get(key);
    if (!bucket) {
      if (this.lockedKnownArl2Buckets.size >= 2_048) {
        const oldestKey = this.lockedKnownArl2Buckets.keys().next().value;
        if (oldestKey !== undefined) this.lockedKnownArl2Buckets.delete(oldestKey);
      }
      bucket = { tokens: 4, lastMs: now };
      this.lockedKnownArl2Buckets.set(key, bucket);
    }
    const elapsedSec = (now - bucket.lastMs) / 1000;
    if (elapsedSec > 0) {
      bucket.tokens = Math.min(4, bucket.tokens + elapsedSec * 2);
      bucket.lastMs = now;
    }
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }

  private consumeUnknownArl2VerifyBudget(now = Date.now()): boolean {
    const elapsedSec = (now - this.unknownArl2Bucket.lastMs) / 1000;
    if (elapsedSec > 0) {
      this.unknownArl2Bucket.tokens = Math.min(15, this.unknownArl2Bucket.tokens + elapsedSec * 15);
      this.unknownArl2Bucket.lastMs = now;
    }
    if (this.unknownArl2Bucket.tokens < 1) return false;
    this.unknownArl2Bucket.tokens -= 1;
    return true;
  }

  private rejectInvalidArl2(req: http.IncomingMessage, message: string): AuthOutcome {
    const clientKey = this.rateLimiter.getClientKey(req, this.isTrustingCfIp());
    if (this.rateLimiter.isLocked(clientKey)) {
      return {
        ok: false,
        status: 429,
        code: 'RATE_LIMITED',
        authErrorHeader: null,
        includeDateHeader: false,
        message: 'Too many failed authentication attempts.',
      };
    }
    this.rateLimiter.recordFailure(clientKey);
    return {
      ok: false,
      status: 403,
      code: 'REVOKED',
      authErrorHeader: 'revoked',
      includeDateHeader: false,
      message,
    };
  }

  private authenticateRequest(
    req: http.IncomingMessage,
    method: string,
    pathname: string,
    rawQuery: string,
    requireContentHashHeader: boolean
  ): AuthOutcome {
    const authHeader = req.headers.authorization;
    const host = (req.headers.host || '').trim().toLowerCase();

    // 1. Preferred v2 ARL2 ECDSA P-256 Proof-of-Possession
    if (typeof authHeader === 'string' && authHeader.startsWith('ARL2 ')) {
      const parsed = parseArl2AuthorizationHeader(authHeader);
      if (!parsed) {
        return this.rejectInvalidArl2(req, 'Invalid ARL2 authorization header.');
      }

      const rawContentSha =
        typeof req.headers['x-content-sha256'] === 'string'
          ? req.headers['x-content-sha256'].trim().toLowerCase()
          : '';
      if (requireContentHashHeader) {
        if (!/^[0-9a-f]{64}$/.test(rawContentSha)) {
          return this.rejectInvalidArl2(req, 'Missing or invalid X-Content-SHA256 header.');
        }
      } else if (rawContentSha && !/^[0-9a-f]{64}$/.test(rawContentSha)) {
        return this.rejectInvalidArl2(req, 'Invalid X-Content-SHA256 header.');
      }

      // RT-01 / RT-P2-03 / CB-11 / RT-V1010-05: O(1) in-memory active v2 device + KeyObject cache (zero SQLite
      // before cryptographic proof). Locked attacker IPs use a tiny per-(deviceId, clientKey) probe sub-bucket so
      // a known-deviceId spoof flood NEVER starves the victim's shared knownArl2Buckets.get(deviceId)!
      const clientKey = this.rateLimiter.getClientKey(req, this.isTrustingCfIp());
      const cachedV2 = this.storage.getActiveV2DeviceCacheEntry(parsed.deviceId);
      if (!cachedV2) {
        if (this.rateLimiter.isLocked(clientKey)) {
          return {
            ok: false,
            status: 429,
            code: 'RATE_LIMITED',
            authErrorHeader: null,
            includeDateHeader: false,
            message: 'Too many failed authentication attempts.',
          };
        }
        if (!this.consumeUnknownArl2VerifyBudget()) {
          return {
            ok: false,
            status: 429,
            code: 'RATE_LIMITED',
            authErrorHeader: null,
            includeDateHeader: false,
            message: 'Too many authentication requests.',
          };
        }
        return this.rejectInvalidArl2(req, 'Device is unknown or revoked.');
      }

      const clientIsLocked = this.rateLimiter.isLocked(clientKey);
      if (clientIsLocked) {
        if (!this.consumeLockedKnownArl2ProbeBudget(parsed.deviceId, clientKey)) {
          return {
            ok: false,
            status: 429,
            code: 'RATE_LIMITED',
            authErrorHeader: null,
            includeDateHeader: false,
            message: 'Too many failed authentication attempts.',
          };
        }
      } else if (!this.consumeKnownArl2VerifyBudget(parsed.deviceId)) {
        return {
          ok: false,
          status: 429,
          code: 'RATE_LIMITED',
          authErrorHeader: null,
          includeDateHeader: false,
          message: 'Too many authentication requests.',
        };
      }

      const contentSha256 = rawContentSha || EMPTY_SHA256_HEX;
      const device = cachedV2.record;
      const pubKeyOrB64 = cachedV2.pubKeyObj ?? device.devicePubKey;
      if (device.authScheme !== 'ecdsa_p256_v2' || !pubKeyOrB64) {
        return this.rejectInvalidArl2(req, 'Device is unknown or revoked.');
      }

      // RT-AUTH-04b: Verify ECDSA signature FIRST before emitting any 401 skew/epoch hint!
      const canonical = buildArl2CanonicalString({
        method,
        pathname,
        rawQuery,
        host,
        tsMs: parsed.tsMs,
        nonce: parsed.nonce,
        contentSha256,
      });
      if (!verifyArl2Signature(pubKeyOrB64, canonical, parsed.sigDer)) {
        return this.rejectInvalidArl2(req, 'Invalid device signature.');
      }

      // Signature is cryptographically valid for an active v2 device -> immune to scanner IP lockout!
      this.rateLimiter.clear(clientKey);
      if (clientIsLocked) {
        this.lockedKnownArl2Buckets.delete(`${parsed.deviceId}|${clientKey}`);
      }

      // Check epoch/skew/replay ONLY after cryptographic proof of valid active device
      const now = Date.now();
      if (parsed.tsMs < this.bridgeStartedAtMs) {
        return {
          ok: false,
          status: 401,
          code: 'AUTH_REPLAY_EPOCH',
          authErrorHeader: 'epoch_reset',
          includeDateHeader: true,
          message: 'Bridge restarted; re-sign request with current timestamp.',
        };
      }
      if (Math.abs(now - parsed.tsMs) > ARL2_CLOCK_TOLERANCE_MS) {
        return {
          ok: false,
          status: 401,
          code: 'TIMESTAMP_SKEW',
          authErrorHeader: 'timestamp_skew',
          includeDateHeader: true,
          message: 'Request timestamp skew exceeds 120 seconds.',
        };
      }
      if (!this.arl2ReplayCache.checkAndRemember(device.deviceId, parsed.nonce, now)) {
        return {
          ok: false,
          status: 401,
          code: 'NONCE_REPLAY',
          authErrorHeader: 'nonce_replay',
          includeDateHeader: true,
          message: 'Request nonce already used.',
        };
      }

      return {
        ok: true,
        device,
        scheme: 'ecdsa_p256_v2',
        upgradeNonce: parsed.nonce,
        expectedContentSha256: contentSha256,
      };
    }

    // 2. Legacy Bearer v1 (explicitly opt-in ONLY; disabled by default in v0.2.0)
    const token = extractBearerToken(req);
    if (token && this.isLegacyBearerAllowed()) {
      const device = this.storage.findActiveDeviceByTokenHash(hashBearerToken(token));
      if (device) {
        return {
          ok: true,
          device,
          scheme: 'bearer_v1',
          upgradeNonce: null,
          expectedContentSha256: null,
        };
      }
    }

    // Unauthenticated or rejected legacy Bearer -> subject to split unauth rate limiter
    const clientKey = this.rateLimiter.getClientKey(req, this.isTrustingCfIp());
    if (this.rateLimiter.isLocked(clientKey)) {
      return {
        ok: false,
        status: 429,
        code: 'RATE_LIMITED',
        authErrorHeader: null,
        includeDateHeader: false,
        message: 'Too many failed authentication attempts.',
      };
    }
    this.rateLimiter.recordFailure(clientKey);
    if (token && !this.isLegacyBearerAllowed()) {
      return {
        ok: false,
        status: 403,
        code: 'LEGACY_BEARER_DISABLED',
        authErrorHeader: 'revoked',
        includeDateHeader: false,
        message: 'Legacy Bearer authentication is disabled. Re-pair with v0.2.0 Setup Card.',
      };
    }
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHORIZED',
      authErrorHeader: null,
      includeDateHeader: false,
      message: 'Valid ARL2 authorization is required.',
    };
  }

  private isTrustingCfIp(): boolean {
    return Boolean(this.remoteTunnelUrl || this.config.tunnelHostname);
  }

  // =========================================================================
  // HTTP API Routing (v0.2.0 Hardened Protocol)
  // =========================================================================

  private async handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> {
    try {
      // 1. Strict CSWSH / Browser-Origin Rejection -> 403
      if (hasDisallowedOriginHeader(req)) {
        this.sendJson(res, 403, { code: 'ORIGIN_FORBIDDEN', message: 'Browser Origin header is forbidden.' });
        return;
      }

      // 2. Strict Host Allowlist (DNS Rebinding Protection, dynamically refreshed on LAN IP change) -> 421
      if (!this.checkOrRefreshHostHeader(req)) {
        this.sendJson(res, 421, { code: 'HOST_NOT_ALLOWED', message: 'Host header is not in allowlist.' });
        return;
      }

      let pathname: string;
      let rawQuery: string;
      try {
        const urlObj = new URL(req.url || '/', 'http://bridge.local');
        pathname = urlObj.pathname;
        rawQuery = urlObj.search.startsWith('?') ? urlObj.search.slice(1) : '';
      } catch {
        this.sendJson(res, 400, { code: 'INVALID_URL', message: 'Malformed request URL.' });
        return;
      }
      const method = (req.method || 'GET').toUpperCase();

      // 2b. Time-limited 128-bit token APK download route (`/dl/<token>/antigravity-remote-lite.apk`)
      //     Protected by dedicated DownloadRateLimiter (RT-AUTH-05)
      if ((method === 'GET' || method === 'HEAD') && pathname.startsWith('/dl/')) {
        const clientKey = this.rateLimiter.getClientKey(req, this.isTrustingCfIp());
        if (!this.downloadRateLimiter.checkAllowed(clientKey)) {
          this.sendJson(res, 429, { code: 'RATE_LIMITED', message: 'Too many download requests.' });
          return;
        }
        const activeDl = this.apkDownloadToken;
        if (!activeDl || Date.now() > activeDl.expiresAt || !fs.existsSync(activeDl.filePath)) {
          this.downloadRateLimiter.recordBadToken(clientKey);
          this.sendJson(res, 404, { code: 'APK_LINK_EXPIRED', message: 'APK download link is inactive or expired.' });
          return;
        }
        const parts = pathname.split('/').filter(Boolean);
        const providedToken = parts[1] || '';
        if (!providedToken || !constantTimeEqualString(providedToken, activeDl.token)) {
          this.downloadRateLimiter.recordBadToken(clientKey);
          this.sendJson(res, 404, { code: 'NOT_FOUND', message: 'Route not found.' });
          return;
        }
        if (method !== 'HEAD' && this.activeApkStreams >= this.getMaxConcurrentApkStreams()) {
          this.sendJson(res, 429, {
            code: 'RATE_LIMITED',
            message: 'Too many concurrent APK downloads in progress.',
          });
          return;
        }
        const stat = fs.statSync(activeDl.filePath);
        res.writeHead(200, {
          'Content-Type': 'application/vnd.android.package-archive',
          'Content-Length': stat.size,
          'Content-Disposition': `attachment; filename="antigravity-remote-lite-v${BRIDGE_VERSION}.apk"`,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        if (method === 'HEAD') {
          res.end();
        } else {
          const guard = this.beginApkStreamGuard(req, res, {
            viaLan: !this.isRequestOverRemoteTunnel(req),
            notifyCompletedOnFinish: false,
          });
          if (guard.isReleased()) return;
          const stream = fs.createReadStream(activeDl.filePath);
          if (guard.attachToStream(stream)) {
            stream.pipe(res);
          }
        }
        return;
      }

      // 3a-0. v0.3.0 Zero-QR Autonomous Password Login (`auth_v3`, RT-V3-01..06, QA-V3-01..05)
      if (pathname === '/api/auth/login/init' && method === 'POST') {
        let body: Record<string, unknown>;
        try {
          body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
        } catch {
          // RT-V3-06: Malformed body must return bare 404 (no auth_v3 JSON fingerprint)
          this.sendBareNotFound(res);
          return;
        }
        const result = this.passwordLoginManager.handleLoginInit(body, this.getEffectiveGistId());
        if (!result.ok) {
          if (result.bareNotFound) {
            this.sendBareNotFound(res);
            return;
          }
          const extraHeaders: Record<string, string> = {};
          if (result.authErrorHeader) extraHeaders['X-ARL-Auth-Error'] = result.authErrorHeader;
          if (result.includeDateHeader) extraHeaders.Date = new Date().toUTCString();
          if (result.status === 429 && typeof result.retryAfterSec === 'number') {
            extraHeaders['Retry-After'] = String(result.retryAfterSec);
          }
          const errPayload: Record<string, unknown> = {
            code: result.code,
            message: result.message,
          };
          if (typeof result.retryAfterSec === 'number') errPayload.retryAfterSec = result.retryAfterSec;
          if (typeof result.unlockAt === 'number') errPayload.unlockAt = result.unlockAt;
          this.sendJson(res, result.status, errPayload, extraHeaders);
          return;
        }
        this.sendJson(res, 200, result.data);
        return;
      }

      if (pathname === '/api/auth/login/finish' && method === 'POST') {
        let body: Record<string, unknown>;
        try {
          body = (await readJsonBody(req, 8192)) as Record<string, unknown>;
        } catch {
          // RT-V3-P4-03: Malformed JSON returns bare 404 (matches login/init stealth)
          this.sendBareNotFound(res);
          return;
        }
        const result = await this.passwordLoginManager.handleLoginFinish(body, {
          lanUrl: this.buildLanUrl(),
          lanSpkiSha256: this.lanSpkiSha256,
          syncDiscovery: async () => {
            const discoveryUrl = await this.syncDiscoveryGist();
            return {
              discoveryUrl,
              discoverySeq: this.storage.getCurrentDiscoverySeq(),
            };
          },
          onDeviceEvicted: (evictedId) => {
            this.revokeConnectedClients(evictedId);
          },
          onLegacyRevoked: () => {
            this.revokeConnectedClients(undefined, true);
          },
        });
        if (!result.ok) {
          if (result.bareNotFound) {
            this.sendBareNotFound(res);
            return;
          }
          const extraHeaders: Record<string, string> = {};
          if (result.status === 429 && typeof result.retryAfterSec === 'number') {
            extraHeaders['Retry-After'] = String(result.retryAfterSec);
          }
          const errPayload: Record<string, unknown> = {
            code: result.code,
            message: result.message,
          };
          if (typeof result.retryAfterSec === 'number') errPayload.retryAfterSec = result.retryAfterSec;
          if (typeof result.unlockAt === 'number') errPayload.unlockAt = result.unlockAt;
          if (typeof result.attemptsRemaining === 'number') errPayload.attemptsRemaining = result.attemptsRemaining;
          if (typeof result.maxDevices === 'number') errPayload.maxDevices = result.maxDevices;
          if (typeof result.oldestDeviceId === 'string') errPayload.oldestDeviceId = result.oldestDeviceId;
          if (typeof result.oldestDeviceName === 'string') errPayload.oldestDeviceName = result.oldestDeviceName;
          this.sendJson(res, result.status, errPayload, extraHeaders);
          return;
        }
        this.sendJson(res, 200, { iv: result.data.iv, ct: result.data.ct });
        return;
      }

      // 3a. Option A+ v2 2-RTT Zero-Exposure Enrollment (Decoupled from /api/* scanner limiter!)
      if (pathname === '/api/auth/enroll/init' && method === 'POST') {
        const clientKey = this.rateLimiter.getClientKey(req, this.isTrustingCfIp());
        let body: Record<string, unknown>;
        try {
          body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
        } catch (err) {
          this.sendJson(res, 400, { code: 'INVALID_JSON', message: (err as Error).message });
          return;
        }
        const result = this.enrollmentManager.handleEnrollInit(
          body,
          clientKey,
          this.bridgeStartedAtMs
        );
        if (!result.ok) {
          const extraHeaders: Record<string, string> = {};
          if (result.code === 'EPOCH_RESET' || result.code === 'TIMESTAMP_SKEW') {
            extraHeaders.Date = new Date().toUTCString();
          }
          this.sendJson(res, result.status, { code: result.code, message: result.message }, extraHeaders);
          return;
        }
        this.sendJson(res, 200, result.data);
        return;
      }

      if (pathname === '/api/auth/enroll/finish' && method === 'POST') {
        let body: Record<string, unknown>;
        try {
          body = (await readJsonBody(req, 8192)) as Record<string, unknown>;
        } catch (err) {
          this.sendJson(res, 400, { code: 'INVALID_JSON', message: (err as Error).message });
          return;
        }
        const result = await this.enrollmentManager.handleEnrollFinish(body, {
          lanUrl: this.buildLanUrl(),
          lanSpkiSha256: this.lanSpkiSha256,
          syncDiscovery: async () => {
            const discoveryUrl = await this.syncDiscoveryGist();
            return {
              discoveryUrl,
              discoverySeq: this.storage.getCurrentDiscoverySeq(),
            };
          },
          onDeviceEvicted: (evictedId) => {
            this.revokeConnectedClients(evictedId);
          },
          onLegacyRevoked: () => {
            this.revokeConnectedClients(undefined, true);
          },
        });
        if (!result.ok) {
          this.sendJson(res, result.status, { code: result.code, message: result.message });
          return;
        }
        this.sendJson(res, 200, { iv: result.data.iv, ct: result.data.ct });
        return;
      }

      // 3b. Legacy POST /api/pair (disabled by default in v0.2.0; opt-in only)
      if (pathname === '/api/pair' && method === 'POST') {
        if (!this.isLegacyBearerAllowed()) {
          this.sendJson(res, 404, {
            code: 'LEGACY_PAIR_DISABLED',
            message: 'Legacy 90s pairing is disabled. Use the v0.2.0 Setup Card enrollment flow.',
          });
          return;
        }
        const clientKey = this.rateLimiter.getClientKey(req, this.isTrustingCfIp());
        if (this.rateLimiter.isLocked(clientKey)) {
          this.sendJson(res, 429, { code: 'RATE_LIMITED', message: 'Too many failed attempts. Try again later.' });
          return;
        }

        if (!this.pairingManager.isPairingActive()) {
          this.sendJson(res, 404, { code: 'PAIRING_INACTIVE', message: 'Pairing mode is not active.' });
          return;
        }

        let body: { pairCode?: unknown; deviceName?: unknown };
        try {
          body = (await readJsonBody(req, 8 * 1024)) as { pairCode?: unknown; deviceName?: unknown };
        } catch (err) {
          this.sendJson(res, 400, { code: 'INVALID_JSON', message: (err as Error).message });
          return;
        }

        const remote = req.socket.remoteAddress || '';
        const socketIsLoopback =
          remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
        const hasProxyHeader =
          req.headers['cf-connecting-ip'] !== undefined ||
          req.headers['x-forwarded-for'] !== undefined ||
          req.headers['forwarded'] !== undefined;
        const isLoopbackRemote = socketIsLoopback && !hasProxyHeader;

        const result = await this.pairingManager.handlePairRequest(
          typeof body.pairCode === 'string' ? body.pairCode : '',
          typeof body.deviceName === 'string' ? body.deviceName : 'Android Device',
          isLoopbackRemote
        );

        if (!result.ok) {
          if (result.status === 401) {
            this.rateLimiter.recordFailure(clientKey);
          }
          this.sendJson(res, result.status, { code: result.code, message: result.message });
          return;
        }

        this.rateLimiter.clear(clientKey);
        this.lastAdminPairCompleted = true;
        const syncedDiscUrl = await this.syncDiscoveryGist();
        this.sendJson(res, 200, {
          ...result.data,
          discoveryUrl: syncedDiscUrl,
        });
        return;
      }

      // 3c. RT-P1-07: Ephemeral per-process Quick Tunnel watchdog health probe (returns 204 without touching UnauthenticatedRateLimiter!)
      if (pathname === '/api/health' && method === 'GET') {
        const probeHdr = req.headers[TUNNEL_PROBE_HEADER];
        if (typeof probeHdr === 'string' && constantTimeEqualString(probeHdr, this.tunnelProbeToken)) {
          res.writeHead(204, { 'Cache-Control': 'no-store' });
          res.end();
          return;
        }
      }

      // 4. All other /api/* endpoints require valid ARL2 PoP auth BEFORE reading byte 0 of request body!
      const isMutatingBodyMethod = method === 'POST' || method === 'PUT' || method === 'PATCH';
      const auth = this.authenticateRequest(req, method, pathname, rawQuery, isMutatingBodyMethod);
      if (!auth.ok) {
        const extraHeaders: Record<string, string> = {};
        if (auth.authErrorHeader) extraHeaders['X-ARL-Auth-Error'] = auth.authErrorHeader;
        if (auth.includeDateHeader) extraHeaders.Date = new Date().toUTCString();
        this.sendJson(res, auth.status, { code: auth.code, message: auth.message }, extraHeaders);
        return;
      }
      const { device, expectedContentSha256 } = auth;

      // GET /api/health
      if (pathname === '/api/health' && method === 'GET') {
        const caps = this.acpManager.getCapabilities();
        this.sendJson(res, 200, {
          ok: true,
          version: BRIDGE_VERSION,
          sandboxHealthy: caps.sandboxHealthy,
          allowRemoteAuto: caps.allowRemoteAuto,
          allowRemoteTurbo: caps.allowRemoteTurbo,
        });
        return;
      }

      // POST /api/auth/unlock-password-login (RT-V3-01: valid ARL2 device immediately unlocks 24h password lock!)
      if (pathname === '/api/auth/unlock-password-login' && method === 'POST') {
        try {
          await readRawBodyAndVerifySha256(req, 4096, expectedContentSha256);
        } catch (err) {
          const e = err as Error & { code?: string };
          this.sendJson(res, 400, { code: e.code || 'INVALID_BODY', message: e.message });
          return;
        }
        this.passwordLoginManager.resetLockout(`device:${device.deviceId}`);
        this.sendJson(res, 200, { ok: true });
        return;
      }

      // GET /api/app/update-info (ARL2-authenticated in-app self-update check, zero QR!)
      if (pathname === '/api/app/update-info' && method === 'GET') {
        const apkInfo = this.resolveReleaseApkInfo();
        if (apkInfo.available) {
          this.sendJson(res, 200, {
            available: true,
            versionName: apkInfo.versionName,
            versionCode: apkInfo.versionCode,
            sizeBytes: apkInfo.sizeBytes,
            sha256: apkInfo.sha256,
            updatedAt: apkInfo.updatedAt,
            downloadPath: '/api/app/update-apk',
            pcUpdateScheduled: false,
          });
          return;
        }
        const remoteFallback = await this.resolveRemoteGitHubApkFallback();
        const viaLan = !this.isRequestOverRemoteTunnel(req);
        const clientVer = sanitizeClientVersionHeader(req.headers['x-client-version']);
        const pcUpdateScheduled = this.pcAutoUpdater.notifyUpdateInfoRequested({
          release: this.cachedRemoteRelease?.info ?? null,
          clientVersion: clientVer,
          viaLan,
        });
        if (remoteFallback) {
          this.sendJson(res, 200, {
            available: true,
            versionName: remoteFallback.versionName,
            versionCode: remoteFallback.versionCode,
            sizeBytes: remoteFallback.sizeBytes,
            sha256: remoteFallback.sha256,
            updatedAt: remoteFallback.updatedAt,
            downloadPath: '/api/app/update-apk',
            pcUpdateScheduled,
          });
          return;
        }
        this.sendJson(res, 200, {
          available: false,
          versionName: apkInfo.versionName,
          versionCode: apkInfo.versionCode,
          sizeBytes: 0,
          sha256: '',
          updatedAt: 0,
          downloadPath: '/api/app/update-apk',
          pcUpdateScheduled,
        });
        return;
      }

      // GET / HEAD /api/app/update-apk (ARL2-authenticated APK stream for paired phones!)
      if (pathname === '/api/app/update-apk' && (method === 'GET' || method === 'HEAD')) {
        if (method !== 'HEAD' && this.activeApkStreams >= this.getMaxConcurrentApkStreams()) {
          this.sendJson(res, 429, {
            code: 'RATE_LIMITED',
            message: 'Too many concurrent APK downloads in progress.',
          });
          return;
        }
        const apkInfo = this.resolveReleaseApkInfo();
        if (apkInfo.available) {
          res.writeHead(200, {
            'Content-Type': 'application/vnd.android.package-archive',
            'Content-Length': apkInfo.sizeBytes,
            'X-APK-SHA256': apkInfo.sha256,
            'Content-Disposition': `attachment; filename="antigravity-remote-lite-v${apkInfo.versionName}.apk"`,
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
          });
          if (method === 'HEAD') {
            res.end();
          } else {
            const guard = this.beginApkStreamGuard(req, res, {
              viaLan: !this.isRequestOverRemoteTunnel(req),
              notifyCompletedOnFinish: false,
            });
            if (guard.isReleased()) return;
            const stream = fs.createReadStream(apkInfo.filePath);
            if (guard.attachToStream(stream)) {
              stream.pipe(res);
            }
          }
          return;
        }

        const remoteFallback = await this.resolveRemoteGitHubApkFallback();
        if (!remoteFallback) {
          this.sendJson(res, 404, {
            code: 'APK_NOT_FOUND',
            message: 'Release APK not found on laptop.',
          });
          return;
        }

        if (method === 'HEAD') {
          res.writeHead(200, {
            'Content-Type': 'application/vnd.android.package-archive',
            'Content-Length': remoteFallback.sizeBytes,
            'X-APK-SHA256': remoteFallback.sha256,
            'Content-Disposition': `attachment; filename="antigravity-remote-lite-v${remoteFallback.versionName}.apk"`,
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
          });
          res.end();
          return;
        }

        if (this.activeApkStreams >= this.getMaxConcurrentApkStreams()) {
          this.sendJson(res, 429, {
            code: 'RATE_LIMITED',
            message: 'Too many concurrent APK downloads in progress.',
          });
          return;
        }

        const viaLan = !this.isRequestOverRemoteTunnel(req);
        const guard = this.beginApkStreamGuard(req, res, { viaLan, notifyCompletedOnFinish: true });
        if (guard.isReleased()) return;
        this.pcAutoUpdater.notifyApkStreamStarted({
          release: this.cachedRemoteRelease?.info ?? null,
          viaLan,
        });
        try {
          const cachedPath = await this.ensureCachedRemoteApkFile(remoteFallback);
          if (guard.isReleased() || res.destroyed || res.writableEnded || req.destroyed) {
            guard.release(false);
            return;
          }
          const stat = fs.statSync(cachedPath);
          res.writeHead(200, {
            'Content-Type': 'application/vnd.android.package-archive',
            'Content-Length': stat.size,
            'X-APK-SHA256': remoteFallback.sha256,
            'Content-Disposition': `attachment; filename="antigravity-remote-lite-v${remoteFallback.versionName}.apk"`,
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
          });
          const stream = fs.createReadStream(cachedPath);
          if (guard.attachToStream(stream)) {
            stream.pipe(res);
          }
        } catch {
          guard.release(false);
          if (!res.headersSent && !res.destroyed && !res.writableEnded) {
            this.sendJson(res, 502, {
              code: 'APK_FETCH_FAILED',
              message: 'Failed to download verified release APK.',
            });
          }
        }
        return;
      }

      // GET /api/workspaces
      if (pathname === '/api/workspaces' && method === 'GET') {
        await this.acpManager.refreshDesktopProjects?.().catch(() => []);
        this.sendJson(res, 200, {
          roots: this.pathJail.listRootsForClient(),
          projects: this.acpManager.listProjects?.() ?? [],
          windows: this.acpManager.listWindows(),
          capabilities: this.acpManager.getCapabilities(),
        });
        return;
      }

      // POST /api/windows (1-tap Quick Chat resolves to PathJail-safe Documents\Antigravity-QuickChat — RT-UX-01!)
      if (pathname === '/api/windows' && method === 'POST') {
        let body: { cwd?: unknown; title?: unknown; projectKey?: unknown };
        try {
          const rawBuf = await readRawBodyAndVerifySha256(req, 16 * 1024, expectedContentSha256);
          const text = rawBuf.toString('utf8').trim();
          body = (text ? JSON.parse(text) : {}) as {
            cwd?: unknown;
            title?: unknown;
            projectKey?: unknown;
          };
        } catch (err) {
          const e = err as Error & { code?: string };
          this.sendJson(res, 400, { code: e.code || 'INVALID_JSON', message: e.message });
          return;
        }

        const rawProjectKey =
          typeof body.projectKey === 'string' ? body.projectKey.trim().toLowerCase() : '';
        const rawCwd = typeof body.cwd === 'string' ? body.cwd.trim() : '';
        let customTitle =
          typeof body.title === 'string' && body.title.trim() ? body.title.trim() : undefined;

        if (rawProjectKey) {
          if (!/^proj_[0-9a-f]{12}$/.test(rawProjectKey)) {
            this.sendJson(res, 400, {
              code: 'INVALID_PROJECT_KEY',
              message: 'Invalid project key.',
            });
            return;
          }
          let matchedProj = this.acpManager.resolveDesktopProjectByKey?.(rawProjectKey) ?? null;
          if (!matchedProj && this.acpManager.refreshDesktopProjects) {
            await this.acpManager.refreshDesktopProjects().catch(() => []);
            matchedProj = this.acpManager.resolveDesktopProjectByKey?.(rawProjectKey) ?? null;
          }
          if (!matchedProj) {
            this.sendJson(res, 404, {
              code: 'PROJECT_NOT_FOUND',
              message: 'Antigravity project not found.',
            });
            return;
          }

          let resolvedProjectCwd: string;
          let hasProjectFolder = false;
          if (matchedProj.safeLocalDir) {
            resolvedProjectCwd = matchedProj.safeLocalDir;
            hasProjectFolder = true;
          } else {
            try {
              const { bridgeDir: bridgeInstallDir, installRootDir: repoRootDir } =
                resolveBridgeInstallPaths(import.meta.url);
              resolvedProjectCwd = resolveQuickChatDirectory(this.config.quickChatDir, {
                extraDeniedSegments: this.config.extraDeniedSegments,
                forbiddenDirs: [this.config.dataDir, bridgeInstallDir, repoRootDir],
              });
            } catch (err) {
              if (err instanceof PathJailError) {
                this.sendJson(res, 403, { code: err.code, message: err.message });
                return;
              }
              this.sendJson(res, 403, {
                code: 'PATH_DENIED',
                message: 'Quick Chat directory is not allowed.',
              });
              return;
            }
          }

          try {
            const win = await this.acpManager.createWindow(
              resolvedProjectCwd,
              customTitle || 'Новый чат',
              matchedProj.name,
              {
                workspaceFree: !hasProjectFolder,
                desktopProjectId: matchedProj.projectId,
                projectKey: matchedProj.projectKey,
                projectName: matchedProj.name,
                projectFolderUris: matchedProj.folderUris,
              }
            );
            this.sendJson(res, 200, { window: win });
          } catch (err) {
            if (err instanceof RemotePolicyLockedError) {
              this.sendJson(res, 409, {
                code: err.code,
                message: err.message,
                messageRu: err.messageRu,
              });
              return;
            }
            const msg = this.redactor.redactString((err as Error).message);
            this.sendJson(res, 500, { code: 'WINDOW_CREATE_FAILED', message: msg });
          }
          return;
        }

        const workspaceFree = !rawCwd;
        let resolvedCwd: string;
        let customCwdDisplay: string | undefined;

        if (workspaceFree) {
          try {
            const { bridgeDir: bridgeInstallDir, installRootDir: repoRootDir } =
              resolveBridgeInstallPaths(import.meta.url);
            // Safe jail fallback strictly for local PathJail / offline CLI fallback — NEVER passed as workspaceUris to Desktop LS!
            resolvedCwd = resolveQuickChatDirectory(this.config.quickChatDir, {
              extraDeniedSegments: this.config.extraDeniedSegments,
              forbiddenDirs: [this.config.dataDir, bridgeInstallDir, repoRootDir],
            });
          } catch (err) {
            if (err instanceof PathJailError) {
              this.sendJson(res, 403, { code: err.code, message: err.message });
              return;
            }
            this.sendJson(res, 403, { code: 'PATH_DENIED', message: 'Quick Chat directory is not allowed.' });
            return;
          }
          if (!customTitle) customTitle = 'Новый чат';
          customCwdDisplay = 'Общий диалог';
        } else {
          try {
            resolvedCwd = this.pathJail.resolveAllowedDirectory(rawCwd);
          } catch (err) {
            if (err instanceof PathJailError) {
              this.sendJson(res, 403, { code: err.code, message: err.message });
              return;
            }
            this.sendJson(res, 403, { code: 'PATH_DENIED', message: 'Requested workspace path is not allowed.' });
            return;
          }
        }

        try {
          const win = await this.acpManager.createWindow(resolvedCwd, customTitle, customCwdDisplay, {
            workspaceFree,
          });
          this.sendJson(res, 200, { window: win });
        } catch (err) {
          if (err instanceof RemotePolicyLockedError) {
            this.sendJson(res, 409, {
              code: err.code,
              message: err.message,
              messageRu: err.messageRu,
            });
            return;
          }
          const msg = this.redactor.redactString((err as Error).message);
          this.sendJson(res, 500, { code: 'WINDOW_CREATE_FAILED', message: msg });
        }
        return;
      }

      // POST /api/windows/:windowId/revert/preview (v1.0.10 WS3 — 1:1 Desktop Prompt Revert preview)
      const revertPreviewMatch =
        method === 'POST' ? pathname.match(/^\/api\/windows\/([A-Za-z0-9_-]{3,80})\/revert\/preview$/) : null;
      if (revertPreviewMatch) {
        const windowId = revertPreviewMatch[1];
        let body: { messageId?: unknown };
        try {
          const rawBuf = await readRawBodyAndVerifySha256(req, 8 * 1024, expectedContentSha256);
          const text = rawBuf.toString('utf8').trim();
          body = (text ? JSON.parse(text) : {}) as { messageId?: unknown };
        } catch (err) {
          const e = err as Error & { code?: string };
          this.sendJson(res, 400, { code: e.code || 'INVALID_JSON', message: e.message });
          return;
        }
        if (typeof body.messageId !== 'string' || !body.messageId.trim()) {
          this.sendJson(res, 400, { code: 'INVALID_REQUEST', message: 'messageId is required.' });
          return;
        }
        if (!this.acpManager.getRevertPreview) {
          this.sendJson(res, 409, {
            code: 'REVERT_UNSUPPORTED_MODE',
            message: 'Prompt revert is not supported by this bridge instance.',
          });
          return;
        }
        try {
          const preview = await this.acpManager.getRevertPreview(windowId, body.messageId.trim());
          this.sendJson(res, 200, preview);
        } catch (err) {
          if (err instanceof PromptRevertError) {
            this.sendJson(res, err.statusCode, {
              code: err.code,
              message: err.message,
              ...(err.messageRu ? { messageRu: err.messageRu } : {}),
            });
            return;
          }
          if (err instanceof RemotePolicyLockedError) {
            this.sendJson(res, 409, {
              code: err.code,
              message: err.message,
              messageRu: err.messageRu,
            });
            return;
          }
          const msg = this.redactor.redactString((err as Error).message);
          this.sendJson(res, 409, { code: 'REVERT_PREVIEW_FAILED', message: msg });
        }
        return;
      }

      // POST /api/windows/:windowId/revert (v1.0.10 WS3 — 1:1 Desktop Prompt Revert execution)
      const revertExecMatch =
        method === 'POST' ? pathname.match(/^\/api\/windows\/([A-Za-z0-9_-]{3,80})\/revert$/) : null;
      if (revertExecMatch) {
        const windowId = revertExecMatch[1];
        let body: { messageId?: unknown; conversationOnly?: unknown };
        try {
          const rawBuf = await readRawBodyAndVerifySha256(req, 8 * 1024, expectedContentSha256);
          const text = rawBuf.toString('utf8').trim();
          body = (text ? JSON.parse(text) : {}) as {
            messageId?: unknown;
            conversationOnly?: unknown;
          };
        } catch (err) {
          const e = err as Error & { code?: string };
          this.sendJson(res, 400, { code: e.code || 'INVALID_JSON', message: e.message });
          return;
        }
        if (typeof body.messageId !== 'string' || !body.messageId.trim()) {
          this.sendJson(res, 400, { code: 'INVALID_REQUEST', message: 'messageId is required.' });
          return;
        }
        if (!this.acpManager.revertPrompt) {
          this.sendJson(res, 409, {
            code: 'REVERT_UNSUPPORTED_MODE',
            message: 'Prompt revert is not supported by this bridge instance.',
          });
          return;
        }
        try {
          const result = await this.acpManager.revertPrompt(
            windowId,
            body.messageId.trim(),
            Boolean(body.conversationOnly),
            device.deviceId
          );
          this.sendJson(res, 200, result);
        } catch (err) {
          if (err instanceof PromptRevertError) {
            this.sendJson(res, err.statusCode, {
              code: err.code,
              message: err.message,
              ...(err.messageRu ? { messageRu: err.messageRu } : {}),
            });
            return;
          }
          if (err instanceof RemotePolicyLockedError) {
            this.sendJson(res, 409, {
              code: err.code,
              message: err.message,
              messageRu: err.messageRu,
            });
            return;
          }
          const msg = this.redactor.redactString((err as Error).message);
          this.sendJson(res, 409, { code: 'REVERT_FAILED', message: msg });
        }
        return;
      }

      // POST /api/desktop/reload
      if (pathname === '/api/desktop/reload' && method === 'POST') {
        try {
          await readRawBodyAndVerifySha256(req, 4096, expectedContentSha256);
        } catch (err) {
          const e = err as Error & { code?: string };
          this.sendJson(res, 400, { code: e.code || 'INVALID_BODY', message: e.message });
          return;
        }
        const result = await this.desktopRefresher.triggerManualReload();
        this.sendJson(res, 200, result);
        return;
      }

      // GET /api/artifacts/:id (ARL2-authenticated read-only artifact preview JSON — Feature 6)
      if (method === 'GET' && pathname.startsWith('/api/artifacts/')) {
        const rawId = pathname.slice('/api/artifacts/'.length);
        if (!ARTIFACT_ID_REGEX.test(rawId)) {
          this.sendJson(res, 400, { code: 'INVALID_ARTIFACT_ID', message: 'Invalid artifact ID.' });
          return;
        }
        try {
          const preview = this.artifactPreviews.readArtifactById(rawId);
          this.sendJson(res, 200, preview, {
            'Cache-Control': 'private, no-store',
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': "default-src 'none'; sandbox",
          });
        } catch (err) {
          if (err instanceof ArtifactPreviewError) {
            this.sendJson(res, err.statusCode, { code: err.code, message: err.message });
            return;
          }
          this.sendJson(res, 404, { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' });
        }
        return;
      }

      // GET /api/attachments/:id (ARL2-authenticated raw chat image retrieval)
      if (method === 'GET' && pathname.startsWith('/api/attachments/')) {
        const rawId = pathname.slice('/api/attachments/'.length);
        if (!ATTACHMENT_ID_REGEX.test(rawId)) {
          this.sendJson(res, 400, { code: 'INVALID_ATTACHMENT_ID', message: 'Invalid attachment ID.' });
          return;
        }
        const found = this.attachments.readRaw(rawId);
        if (!found) {
          this.sendJson(res, 404, { code: 'ATTACHMENT_NOT_FOUND', message: 'Attachment not found or expired.' });
          return;
        }
        res.writeHead(200, {
          'Content-Type': found.mimeType,
          'Content-Length': found.data.length,
          'Cache-Control': 'private, max-age=86400',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; sandbox",
        });
        res.end(found.data);
        return;
      }

      // POST /api/attachments (ARL2 verified at 0 bytes read, then raw body SHA-256 verified against X-Content-SHA256!)
      if (pathname === '/api/attachments' && method === 'POST') {
        try {
          let fileBytes: Buffer;
          if (expectedContentSha256) {
            const rawBody = await readRawBodyAndVerifySha256(
              req,
              MAX_ATTACHMENT_BYTES + 64 * 1024,
              expectedContentSha256
            );
            const syntheticReq = Readable.from([rawBody]) as unknown as http.IncomingMessage;
            syntheticReq.headers = req.headers;
            fileBytes = await readMultipartFileUpload(syntheticReq);
          } else {
            fileBytes = await readMultipartFileUpload(req);
          }
          const saved = this.attachments.saveBuffer(device.deviceId, fileBytes);
          this.sendJson(res, 200, {
            attachmentId: saved.attachmentId,
            mimeType: saved.mimeType,
            sizeBytes: saved.sizeBytes,
          });
        } catch (err) {
          if (err instanceof AttachmentError) {
            this.sendJson(res, err.statusCode, { code: err.code, message: err.message });
            return;
          }
          const e = err as Error & { code?: string; statusCode?: number };
          this.sendJson(res, e.statusCode ?? 400, {
            code: e.code || 'UPLOAD_FAILED',
            message: this.redactor.redactString(e.message),
          });
        }
        return;
      }

      this.sendJson(res, 404, { code: 'NOT_FOUND', message: 'Route not found.' });
    } catch {
      if (!res.headersSent && !res.writableEnded) {
        this.sendJson(res, 500, { code: 'INTERNAL_ERROR', message: 'Unexpected server error.' });
      }
    }
  }

  private sendJson(
    res: http.ServerResponse,
    status: number,
    body: unknown,
    extraHeaders?: Record<string, string>
  ): void {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Length': Buffer.byteLength(payload, 'utf8'),
      ...extraHeaders,
    });
    res.end(payload);
  }

  // =========================================================================
  // WebSocket GET /ws Upgrade & Mandatory Phase-1 E2EE (`e2ee_v2`)
  // =========================================================================

  private handleWsUpgrade(
    req: http.IncomingMessage,
    socket: import('node:stream').Duplex,
    head: Buffer
  ): void {
    const rejectUpgrade = (status: number, reason: string, extraHeaders?: Record<string, string>) => {
      try {
        const lines = [`HTTP/1.1 ${status} ${reason}`, 'Connection: close'];
        if (extraHeaders) {
          for (const [k, v] of Object.entries(extraHeaders)) {
            lines.push(`${k}: ${v}`);
          }
        }
        socket.write(`${lines.join('\r\n')}\r\n\r\n`);
      } catch {}
      try {
        socket.destroy();
      } catch {}
    };

    try {
      if (hasDisallowedOriginHeader(req)) {
        rejectUpgrade(403, 'Forbidden');
        return;
      }

      if (!this.checkOrRefreshHostHeader(req)) {
        rejectUpgrade(421, 'Misdirected Request');
        return;
      }

      let pathname: string;
      let rawQuery: string;
      try {
        const parsedUrl = new URL(req.url || '/', 'http://bridge.local');
        pathname = parsedUrl.pathname;
        rawQuery = parsedUrl.search.startsWith('?') ? parsedUrl.search.slice(1) : '';
      } catch {
        rejectUpgrade(400, 'Bad Request');
        return;
      }
      if (pathname !== '/ws') {
        rejectUpgrade(404, 'Not Found');
        return;
      }

      const auth = this.authenticateRequest(req, 'GET', pathname, rawQuery, false);
      if (!auth.ok) {
        const extraHeaders: Record<string, string> = {};
        if (auth.authErrorHeader) extraHeaders['X-ARL-Auth-Error'] = auth.authErrorHeader;
        if (auth.includeDateHeader) extraHeaders.Date = new Date().toUTCString();
        const reason =
          auth.status === 429
            ? 'Too Many Requests'
            : auth.status === 403
              ? 'Forbidden'
              : 'Unauthorized';
        rejectUpgrade(auth.status, reason, extraHeaders);
        return;
      }

      const viaLan = !this.isRequestOverRemoteTunnel(req);
      const clientVer = sanitizeClientVersionHeader(req.headers['x-client-version']);
      this.wss!.handleUpgrade(req, socket, head, (ws) => {
        this.onWsConnected(ws, auth.device, auth.scheme, auth.upgradeNonce, viaLan, clientVer);
      });
    } catch {
      rejectUpgrade(400, 'Bad Request');
    }
  }

  private onWsConnected(
    ws: WebSocket,
    device: PairedDeviceRecord,
    scheme: 'bearer_v1' | 'ecdsa_p256_v2',
    upgradeNonce: string | null,
    viaLan: boolean,
    clientVersion: string | null
  ): void {
    const e2eeRequired = scheme === 'ecdsa_p256_v2';
    const client: ConnectedClient = {
      ws,
      deviceId: device.deviceId,
      authScheme: scheme,
      devicePubKey: device.devicePubKey ?? null,
      upgradeNonce,
      viaLan,
      e2eeRequired,
      e2eeChannel: null,
      e2eeHandshakeTimer: null,
      synced: false,
      sentUpToSeq: 0,
      queued: [],
      missedPongs: 0,
      fallbackTimer: null,
    };
    this.clients.add(client);
    if (clientVersion) {
      this.pcAutoUpdater.notifyClientVersionObserved(clientVersion, viaLan);
    }
    if (viaLan) {
      this.pcAutoUpdater.notifyLanClientConnected();
    }

    if (e2eeRequired) {
      // RT-AUTH-01: NEVER send cleartext `hello` / `chat.snapshot` before E2EE handshake completes!
      client.e2eeHandshakeTimer = setTimeout(() => {
        client.e2eeHandshakeTimer = null;
        if (!client.e2eeChannel && client.ws.readyState === WebSocket.OPEN) {
          this.cleanupClient(client);
          try {
            ws.close(4002, 'E2EE handshake timeout');
          } catch {}
        }
      }, WS_E2EE_HANDSHAKE_TIMEOUT_MS);
      client.e2eeHandshakeTimer.unref();
    } else {
      // Legacy bearer_v1 test path only
      client.fallbackTimer = setTimeout(() => {
        client.fallbackTimer = null;
        if (!client.synced && client.ws.readyState === WebSocket.OPEN) {
          this.syncClientFresh(client);
        }
      }, 80);
      client.fallbackTimer.unref();
    }

    ws.on('pong', () => {
      client.missedPongs = 0;
    });

    ws.on('message', (data) => {
      const raw = typeof data === 'string' ? data : data.toString('utf8');
      const maxOuter = client.e2eeRequired ? WS_E2EE_MAX_OUTER_BYTES : WS_E2EE_MAX_INNER_BYTES;
      if (Buffer.byteLength(raw, 'utf8') > maxOuter) {
        this.cleanupClient(client);
        try {
          ws.close(1009, 'Message too big');
        } catch {}
        return;
      }

      if (client.e2eeRequired) {
        if (!client.e2eeChannel) {
          // Expect strictly `e2ee.client_hello`
          if (!client.devicePubKey || !client.upgradeNonce) {
            this.cleanupClient(client);
            try {
              ws.close(4003, 'E2EE metadata missing');
            } catch {}
            return;
          }
          try {
            const { serverHello, channel } = serverCompleteWsE2eeHandshake(raw, {
              deviceId: client.deviceId,
              devicePubKeySpkiB64: client.devicePubKey,
              upgradeNonce: client.upgradeNonce,
              serverIdPriv: this.identity.getServerIdPriv(),
            });
            if (client.e2eeHandshakeTimer) {
              clearTimeout(client.e2eeHandshakeTimer);
              client.e2eeHandshakeTimer = null;
            }
            client.e2eeChannel = channel;
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify(serverHello));
            }
            // Start short fallback timer ONLY AFTER E2EE is established (sends encrypted hello if client doesn't send resume)
            client.fallbackTimer = setTimeout(() => {
              client.fallbackTimer = null;
              if (!client.synced && client.ws.readyState === WebSocket.OPEN && client.e2eeChannel) {
                this.syncClientFresh(client);
              }
            }, 120);
            client.fallbackTimer.unref();
          } catch {
            this.cleanupClient(client);
            try {
              ws.close(4003, 'E2EE handshake failed');
            } catch {}
          }
          return;
        }

        // E2EE established -> ONLY valid `e2ee.frame` with strict monotonic counter is accepted!
        let plaintext: string;
        try {
          plaintext = client.e2eeChannel.decryptFrame(raw);
        } catch (err) {
          const isTooBig = (err as Error).message.includes('exceeds');
          this.cleanupClient(client);
          try {
            ws.close(isTooBig ? 1009 : 4003, isTooBig ? 'Message too big' : 'E2EE integrity error');
          } catch {}
          return;
        }
        void this.handleClientFrame(client, plaintext);
        return;
      }

      void this.handleClientFrame(client, raw);
    });

    ws.on('close', () => {
      this.cleanupClient(client);
    });

    ws.on('error', () => {
      this.cleanupClient(client);
    });
  }

  private pingConnectedClients(): void {
    for (const client of [...this.clients]) {
      if (client.ws.readyState !== WebSocket.OPEN) continue;
      if (!this.storage.isDeviceActive(client.deviceId)) {
        this.acpManager.purgePendingFollowUpsForDevice?.(client.deviceId);
        this.cleanupClient(client);
        try {
          client.ws.close(4001, 'Device revoked');
        } catch {}
        continue;
      }
      if (client.missedPongs >= 2) {
        this.cleanupClient(client);
        try {
          client.ws.terminate();
        } catch {}
        continue;
      }
      client.missedPongs += 1;
      try {
        client.ws.ping();
      } catch {}
    }
  }

  private static readonly MAX_WS_BUFFERED_BYTES = 4 * 1024 * 1024;

  private sendEnvelope(client: ConnectedClient, envelope: ServerEnvelope): void {
    if (client.ws.readyState !== WebSocket.OPEN) return;
    if (client.ws.bufferedAmount > BridgeServer.MAX_WS_BUFFERED_BYTES) {
      // BRG-18: Protect daemon RAM against stalled/slow mobile links by forcing clean reconnect & resume
      this.cleanupClient(client);
      try {
        client.ws.close(1008, 'Client buffer overflow');
      } catch {}
      return;
    }

    let wireEnvelope = envelope;
    let rawJson = JSON.stringify(wireEnvelope);
    // FRT-04 / BRG-18: Never pass an oversized (>256 KiB) envelope into encryptFrame(),
    // which would misclassify oversize as `1000 Rekey required` and cause an infinite resume poison loop!
    if (Buffer.byteLength(rawJson, 'utf8') > WS_E2EE_MAX_INNER_BYTES) {
      console.warn(
        `[ws] Capped oversized envelope type=${envelope.type} seq=${envelope.seq} bytes=${Buffer.byteLength(rawJson, 'utf8')}`
      );
      wireEnvelope = {
        v: 1,
        seq: envelope.seq,
        ts: envelope.ts,
        sessionId: envelope.sessionId,
        type: 'error',
        payload: {
          code: 'FRAME_TRUNCATED',
          message: 'Event payload exceeded maximum frame size and was truncated.',
          windowId: envelope.sessionId,
        },
      };
      rawJson = JSON.stringify(wireEnvelope);
    }

    if (client.e2eeRequired) {
      if (!client.e2eeChannel) return; // Never transmit cleartext before E2EE established!
      try {
        const encrypted = client.e2eeChannel.encryptFrame(rawJson);
        client.ws.send(encrypted);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err ?? '');
        if (/exceeds/i.test(msg)) {
          console.warn(`[ws] Dropped oversized E2EE frame seq=${envelope.seq}: ${msg}`);
          return;
        }
        this.cleanupClient(client);
        try {
          client.ws.close(1000, 'Rekey required');
        } catch {}
      }
      return;
    }
    client.ws.send(rawJson);
  }

  private broadcast(envelope: ServerEnvelope): void {
    for (const client of this.clients) {
      if (client.ws.readyState !== WebSocket.OPEN) continue;
      if (client.e2eeRequired && !client.e2eeChannel) continue;
      if (!client.synced) {
        if (client.queued.length < 500) {
          client.queued.push(envelope);
        }
        continue;
      }
      if (envelope.seq > client.sentUpToSeq) {
        client.sentUpToSeq = envelope.seq;
        this.sendEnvelope(client, envelope);
      }
    }
  }

  private static readonly MAX_WS_ENVELOPE_UTF8_BYTES = 220 * 1024;

  private jsonStringUtf8Bytes(text: string): number {
    return Buffer.byteLength(JSON.stringify(text), 'utf8');
  }

  private safeSliceNoLoneSurrogate(text: string, end: number): string {
    if (end <= 0) return '';
    if (end >= text.length) return text;
    let safeEnd = end;
    const lastCode = text.charCodeAt(safeEnd - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      safeEnd -= 1;
    }
    return text.slice(0, safeEnd);
  }

  /**
   * RT-R1-04 / RT-R1-05: Truncates `text` so `JSON.stringify(result)` fits strictly within
   * `maxBytes` UTF-8 bytes (accounting for 2x..6x JSON escaping of `\`, `"`, `\n`, control chars,
   * and 4-byte UTF-8 characters) while NEVER splitting UTF-16 surrogate pairs.
   */
  private truncateUtf8ToBytes(text: string, maxBytes: number, suffix: string): string {
    if (this.jsonStringUtf8Bytes(text) <= maxBytes) return text;
    if (maxBytes <= 2) return '';
    if (this.jsonStringUtf8Bytes(suffix) > maxBytes) return '';

    let lo = 0;
    let hi = Math.min(text.length, maxBytes);
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      const candidate = this.safeSliceNoLoneSurrogate(text, mid) + suffix;
      if (this.jsonStringUtf8Bytes(candidate) <= maxBytes) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    return this.safeSliceNoLoneSurrogate(text, lo) + suffix;
  }

  private fitChatDeltaUnderFrameCap(delta: string): string {
    const maxDeltaBytes = BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES - 8 * 1024;
    return this.truncateUtf8ToBytes(delta, maxDeltaBytes, '\n… [truncated]');
  }

  private fitChatMessagePayloadUnderFrameCap(
    windowId: string,
    message: import('./types.js').ChatMessageDto
  ): import('./types.js').ChatMessageDto {
    const cap = BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES - 4 * 1024;
    if (Buffer.byteLength(JSON.stringify({ windowId, message }), 'utf8') <= cap) {
      return message;
    }

    let next: import('./types.js').ChatMessageDto = { ...message };
    // 1. Cap large diff text first
    if (next.diff) {
      next = {
        ...next,
        diff: {
          ...next.diff,
          oldText: this.truncateUtf8ToBytes(next.diff.oldText, 16 * 1024, '\n… [diff truncated]'),
          newText: this.truncateUtf8ToBytes(next.diff.newText, 16 * 1024, '\n… [diff truncated]'),
        },
      };
    }
    if (Buffer.byteLength(JSON.stringify({ windowId, message: next }), 'utf8') <= cap) {
      return next;
    }

    // 2. Cap thought steps & thought summary if oversized
    if (Array.isArray(next.thoughtSteps) && next.thoughtSteps.length > 0) {
      next = {
        ...next,
        thoughtSteps: next.thoughtSteps
          .slice(-24)
          .map((s) => this.truncateUtf8ToBytes(s, 512, '…')),
      };
    }
    if (
      typeof next.thoughtSummary === 'string' &&
      this.jsonStringUtf8Bytes(next.thoughtSummary) > 2048
    ) {
      next = {
        ...next,
        thoughtSummary: this.truncateUtf8ToBytes(next.thoughtSummary, 2048, '…'),
      };
    }
    if (Buffer.byteLength(JSON.stringify({ windowId, message: next }), 'utf8') <= cap) {
      return next;
    }

    // 3. Truncate message text to guarantee total JSON-serialized payload fits strictly under cap
    const overhead = Buffer.byteLength(
      JSON.stringify({ windowId, message: { ...next, text: '' } }),
      'utf8'
    );
    const textBudget = Math.max(256, cap - overhead - 512);
    next = {
      ...next,
      text: this.truncateUtf8ToBytes(next.text, textBudget, '\n… [truncated to fit frame limit]'),
    };
    if (Buffer.byteLength(JSON.stringify({ windowId, message: next }), 'utf8') > cap) {
      next = {
        ...next,
        diff: null,
        thoughtSteps: [],
        thoughtSummary: undefined,
      };
      const minOverhead = Buffer.byteLength(
        JSON.stringify({ windowId, message: { ...next, text: '' } }),
        'utf8'
      );
      next = {
        ...next,
        text: this.truncateUtf8ToBytes(
          next.text,
          Math.max(256, cap - minOverhead - 256),
          '\n… [truncated to fit frame limit]'
        ),
      };
    }
    return next;
  }

  private fitSwarmStatePayloadUnderFrameCap(
    dto: SwarmStateWireDto,
    windowId: string | null
  ): SwarmStateWireDto {
    const cap = BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES - 4 * 1024;
    let deltas = dto.boardDelta;
    let candidate: SwarmStateWireDto = { ...dto, boardDelta: deltas, windowId };
    while (
      deltas.length > 0 &&
      Buffer.byteLength(JSON.stringify(candidate), 'utf8') > cap
    ) {
      deltas = deltas.slice(Math.max(1, Math.ceil(deltas.length / 4)));
      candidate = { ...dto, boardDelta: deltas, windowId };
    }
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') > cap) {
      candidate = {
        ...candidate,
        boardDelta: [],
        swarm: {
          ...candidate.swarm,
          goalLine: this.truncateUtf8ToBytes(candidate.swarm.goalLine, 512, '…'),
          liveStatusBanner: this.truncateUtf8ToBytes(candidate.swarm.liveStatusBanner, 512, '…'),
          agents: candidate.swarm.agents.map((a) => ({
            ...a,
            assignedTask: this.truncateUtf8ToBytes(a.assignedTask, 512, '…'),
            liveMicroAction: this.truncateUtf8ToBytes(a.liveMicroAction, 256, '…'),
          })),
          hexCells: candidate.swarm.hexCells.map((h) => ({
            ...h,
            goal: this.truncateUtf8ToBytes(h.goal, 256, '…'),
          })),
        },
      };
    }
    return candidate;
  }

  private fitSwarmStateUnderFrameCap(dto: SwarmStateWireDto, windowId: string): ServerEnvelope {
    const fitted = this.fitSwarmStatePayloadUnderFrameCap(dto, windowId);
    return this.journal.makeControlEnvelope('swarm.state', fitted, windowId);
  }

  private makeHelloEnvelope(fullSwarms?: Record<string, SwarmStateWireDto>): ServerEnvelope {
    const headSeq = this.journal.getHeadSeq();
    const rawSwarms = fullSwarms ?? this.acpManager.getSwarmsByWindow();
    // Strip bulky boardDelta transcripts from `hello` (sent immediately after in per-window `swarm.state` frames)
    // so multi-swarm histories never push `hello` past Android's 256 KiB WS E2EE frame ceiling!
    const compactSwarms: Record<string, SwarmStateWireDto> = {};
    for (const [winId, dto] of Object.entries(rawSwarms)) {
      compactSwarms[winId] = {
        ...dto,
        boardDelta: [],
        windowId: winId,
      };
    }
    const payload: HelloPayloadDto = {
      headSeq,
      windows: this.acpManager.listWindows(),
      projects: this.acpManager.listProjects?.() ?? [],
      pendingPermissions: this.acpManager.getPendingPermissions(),
      activeSwarm: null,
      swarmsByWindow: compactSwarms,
      capabilities: this.acpManager.getCapabilities(),
      discoveryUrl: this.discoveryUrl,
      lanUrl: this.buildLanUrl(),
      lanSpkiSha256: this.lanSpkiSha256,
      remoteUrl: this.remoteTunnelUrl,
    };
    let env = this.journal.makeControlEnvelope('hello', payload);
    if (Buffer.byteLength(JSON.stringify(env), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES) {
      env = this.journal.makeControlEnvelope('hello', { ...payload, swarmsByWindow: {} });
    }
    if (Buffer.byteLength(JSON.stringify(env), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES) {
      let slimWindows = payload.windows.map((w, idx) =>
        idx === 0 ? w : { ...w, availableModels: [], availableThoughtLevels: [] }
      );
      env = this.journal.makeControlEnvelope('hello', {
        ...payload,
        windows: slimWindows,
        swarmsByWindow: {},
      });
      while (
        slimWindows.length > 1 &&
        Buffer.byteLength(JSON.stringify(env), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES
      ) {
        slimWindows = slimWindows.slice(0, Math.max(1, Math.floor(slimWindows.length * 0.85)));
        env = this.journal.makeControlEnvelope('hello', {
          ...payload,
          windows: slimWindows,
          swarmsByWindow: {},
        });
      }
    }
    return env;
  }

  private sendHelloWithBoundSwarms(client: ConnectedClient): void {
    const fullSwarms = this.acpManager.getSwarmsByWindow();
    this.sendEnvelope(client, this.makeHelloEnvelope(fullSwarms));
    for (const [winId, dto] of Object.entries(fullSwarms)) {
      if (dto.boardDelta.length > 0) {
        this.sendEnvelope(client, this.fitSwarmStateUnderFrameCap(dto, winId));
      }
    }
  }

  private sendWindowSnapshotToClient(
    client: ConnectedClient,
    windowId: string,
    skipIfEmpty = false
  ): void {
    const persisted = this.storage.getRecentMessages(windowId, 80);
    const inProgress = this.acpManager.getInProgressMessages(windowId);
    const seenIds = new Set(persisted.map((m) => m.messageId));
    const messages = [...persisted];
    for (const activeMsg of inProgress) {
      if (!seenIds.has(activeMsg.messageId)) {
        messages.push(activeMsg);
      }
    }
    if (skipIfEmpty && messages.length === 0) {
      return;
    }
    let snapEnv = this.journal.makeControlEnvelope(
      'chat.snapshot',
      {
        windowId,
        messages,
      },
      windowId
    );
    while (
      messages.length > 1 &&
      Buffer.byteLength(JSON.stringify(snapEnv), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES
    ) {
      messages.splice(0, Math.max(1, Math.ceil(messages.length / 4)));
      snapEnv = this.journal.makeControlEnvelope(
        'chat.snapshot',
        {
          windowId,
          messages,
        },
        windowId
      );
    }
    if (
      messages.length === 1 &&
      Buffer.byteLength(JSON.stringify(snapEnv), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES
    ) {
      const orig = messages[0];
      let text = orig.text;
      let thoughtSummary = orig.thoughtSummary;
      let thoughtSteps = orig.thoughtSteps;
      let diff = orig.diff;
      const suffix = '\n…[truncated]';
      const rebuildSingle = () =>
        this.journal.makeControlEnvelope(
          'chat.snapshot',
          {
            windowId,
            messages: [
              {
                ...orig,
                text,
                ...(thoughtSummary !== undefined ? { thoughtSummary } : {}),
                ...(thoughtSteps !== undefined ? { thoughtSteps } : {}),
                ...(diff !== undefined ? { diff } : {}),
              },
            ],
          },
          windowId
        );
      if (diff && Buffer.byteLength(JSON.stringify(snapEnv), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES) {
        diff = null;
        snapEnv = rebuildSingle();
      }
      if (
        thoughtSteps &&
        thoughtSteps.length > 0 &&
        Buffer.byteLength(JSON.stringify(snapEnv), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES
      ) {
        thoughtSteps = [];
        snapEnv = rebuildSingle();
      }
      if (
        thoughtSummary &&
        this.jsonStringUtf8Bytes(thoughtSummary) > 256 &&
        Buffer.byteLength(JSON.stringify(snapEnv), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES
      ) {
        // RT-R1-05: Surrogate-safe JSON-byte truncation prevents splitting UTF-16 emoji pairs
        thoughtSummary = this.truncateUtf8ToBytes(thoughtSummary, 256, '…');
        snapEnv = rebuildSingle();
      }
      if (Buffer.byteLength(JSON.stringify(snapEnv), 'utf8') > BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES) {
        const emptyEnvBytes = Buffer.byteLength(
          JSON.stringify(
            this.journal.makeControlEnvelope(
              'chat.snapshot',
              {
                windowId,
                messages: [
                  {
                    ...orig,
                    text: '',
                    ...(thoughtSummary !== undefined ? { thoughtSummary } : {}),
                    ...(thoughtSteps !== undefined ? { thoughtSteps } : {}),
                    ...(diff !== undefined ? { diff } : {}),
                  },
                ],
              },
              windowId
            )
          ),
          'utf8'
        );
        const textBudget = Math.max(
          256,
          BridgeServer.MAX_WS_ENVELOPE_UTF8_BYTES - emptyEnvBytes - 256
        );
        text = this.truncateUtf8ToBytes(text, textBudget, suffix);
        snapEnv = rebuildSingle();
      }
    }
    this.sendEnvelope(client, snapEnv);
  }

  private syncClientFresh(client: ConnectedClient): void {
    const headSeq = this.journal.getHeadSeq();
    this.sendHelloWithBoundSwarms(client);

    const allWindows = this.acpManager.listWindows();
    if (allWindows[0]) {
      this.acpManager.activateWindow?.(allWindows[0].windowId);
    }
    for (let idx = 0; idx < allWindows.length; idx++) {
      const win = allWindows[idx];
      if (idx < 40 || win.runState === 'running') {
        this.sendWindowSnapshotToClient(client, win.windowId, false);
      }
    }

    client.sentUpToSeq = headSeq;
    client.synced = true;
    this.flushQueued(client);
  }

  private flushQueued(client: ConnectedClient): void {
    const pending = client.queued.splice(0);
    for (const env of pending) {
      if (env.seq > client.sentUpToSeq) {
        client.sentUpToSeq = env.seq;
        this.sendEnvelope(client, env);
      }
    }
  }

  private sendClientError(
    client: ConnectedClient,
    code: string,
    message: string,
    windowId: string | null = null,
    messageRu?: string
  ): void {
    this.sendEnvelope(
      client,
      this.journal.makeControlEnvelope(
        'error',
        { code, message, windowId, ...(messageRu ? { messageRu } : {}) },
        windowId
      )
    );
  }

  private async handleClientFrame(client: ConnectedClient, rawText: string): Promise<void> {
    if (!this.storage.isDeviceActive(client.deviceId)) {
      this.cleanupClient(client);
      try {
        client.ws.close(4001, 'Device revoked');
      } catch {}
      return;
    }

    let frame: ClientFrame;
    try {
      frame = JSON.parse(rawText) as ClientFrame;
    } catch {
      this.sendClientError(client, 'INVALID_FRAME', 'WebSocket message must be valid JSON.');
      return;
    }

    if (!frame || typeof frame !== 'object' || typeof frame.type !== 'string') {
      this.sendClientError(client, 'INVALID_FRAME', 'Missing frame "type".');
      return;
    }

    switch (frame.type) {
      case 'hb': {
        this.sendEnvelope(client, this.journal.makeControlEnvelope('hb.ack', { ts: Date.now() }));
        return;
      }

      case 'client.resume': {
        if (client.fallbackTimer) {
          clearTimeout(client.fallbackTimer);
          client.fallbackTimer = null;
        }
        const lastSeq =
          typeof frame.lastSeq === 'number' && Number.isFinite(frame.lastSeq)
            ? Math.floor(frame.lastSeq)
            : 0;

        if (lastSeq > 0) {
          const replayed = this.journal.replaySince(lastSeq);
          if (replayed !== null) {
            if (replayed.length === 0) {
              this.sendHelloWithBoundSwarms(client);
              client.sentUpToSeq = this.journal.getHeadSeq();
            } else {
              client.sentUpToSeq = lastSeq;
              for (const env of replayed) {
                if (env.seq > client.sentUpToSeq) {
                  client.sentUpToSeq = env.seq;
                  this.sendEnvelope(client, env);
                }
              }
            }
            client.synced = true;
            this.flushQueued(client);
            return;
          }
        }

        this.syncClientFresh(client);
        return;
      }

      case 'chat.prompt': {
        if (typeof frame.windowId !== 'string' || !frame.windowId) {
          this.sendClientError(client, 'INVALID_WINDOW', 'windowId is required.');
          return;
        }
        const text = typeof frame.text === 'string' ? frame.text.slice(0, MAX_PROMPT_TEXT_CHARS) : '';
        const attachmentIds = Array.isArray(frame.attachmentIds)
          ? frame.attachmentIds
              .filter((x): x is string => typeof x === 'string')
              .slice(0, MAX_PROMPT_ATTACHMENTS)
          : [];
        try {
          await this.acpManager.sendPrompt(
            frame.windowId,
            text,
            attachmentIds,
            client.deviceId,
            Boolean(frame.sendImmediate)
          );
        } catch (err) {
          if (err instanceof RemotePolicyLockedError || err instanceof PromptRevertError) {
            this.sendClientError(
              client,
              err.code,
              this.redactor.redactString(err.message),
              frame.windowId,
              err.messageRu ? this.redactor.redactString(err.messageRu) : undefined
            );
          } else {
            this.sendClientError(
              client,
              'PROMPT_FAILED',
              this.redactor.redactString((err as Error).message),
              frame.windowId
            );
          }
        }
        return;
      }

      case 'chat.cancel': {
        if (typeof frame.windowId !== 'string' || !frame.windowId) {
          this.sendClientError(client, 'INVALID_WINDOW', 'windowId is required.');
          return;
        }
        try {
          await this.acpManager.cancelTurn(frame.windowId);
        } catch (err) {
          this.sendClientError(
            client,
            'CANCEL_FAILED',
            this.redactor.redactString((err as Error).message),
            frame.windowId
          );
        }
        return;
      }

      case 'chat.set_config': {
        if (
          typeof frame.windowId !== 'string' ||
          (frame.configId !== 'model' && frame.configId !== 'thought_level') ||
          typeof frame.value !== 'string' ||
          !frame.value.trim()
        ) {
          this.sendClientError(client, 'INVALID_CONFIG', 'Valid windowId, configId, and value are required.');
          return;
        }
        try {
          await this.acpManager.setConfig(frame.windowId, frame.configId, frame.value.trim());
        } catch (err) {
          this.sendClientError(
            client,
            'CONFIG_FAILED',
            this.redactor.redactString((err as Error).message),
            frame.windowId
          );
        }
        return;
      }

      case 'chat.set_policy': {
        const validPolicies: PolicyPreset[] = ['review', 'default', 'auto', 'turbo'];
        if (typeof frame.windowId !== 'string' || !validPolicies.includes(frame.policy)) {
          this.sendClientError(client, 'INVALID_POLICY', 'Valid windowId and policy are required.');
          return;
        }
        try {
          await this.acpManager.setPolicy(frame.windowId, frame.policy);
        } catch (err) {
          const errWithCode = err as Error & { code?: string };
          this.sendClientError(
            client,
            errWithCode.code || 'POLICY_FAILED',
            this.redactor.redactString(errWithCode.message),
            frame.windowId
          );
        }
        return;
      }

      case 'perm.respond': {
        if (typeof frame.permId !== 'string' || typeof frame.optionId !== 'string') {
          this.sendClientError(client, 'INVALID_PERMISSION', 'permId and optionId are required.');
          return;
        }
        const ok = await this.acpManager.respondPermission(
          frame.permId,
          frame.optionId,
          `device:${client.deviceId}`
        );
        if (!ok) {
          this.sendClientError(client, 'PERM_NOT_FOUND', 'Permission request already resolved or expired.');
        }
        return;
      }

      case 'window.close': {
        if (typeof frame.windowId !== 'string' || !frame.windowId) {
          this.sendClientError(client, 'INVALID_WINDOW', 'windowId is required.');
          return;
        }
        try {
          await this.acpManager.closeWindow(frame.windowId);
        } catch (err) {
          this.sendClientError(
            client,
            'CLOSE_FAILED',
            this.redactor.redactString((err as Error).message),
            frame.windowId
          );
        }
        return;
      }

      case 'window.select': {
        if (typeof frame.windowId !== 'string' || !frame.windowId || frame.windowId.length > 64) {
          return;
        }
        if (!this.acpManager.getWindow(frame.windowId)) {
          return;
        }
        this.acpManager.activateWindow?.(frame.windowId);
        this.sendWindowSnapshotToClient(client, frame.windowId, false);
        return;
      }

      default:
        this.sendClientError(client, 'UNKNOWN_FRAME', 'Unsupported client frame type.');
    }
  }

  // =========================================================================
  // Local Loopback-Only Admin Control (Hardened Host/Origin + Native WinForms Setup Card API)
  // =========================================================================

  private async startAdminControlServer(): Promise<void> {
    this.adminSecret = crypto.randomBytes(32).toString('hex');
    this.redactor.registerEphemeralSecret(this.adminSecret);
    this.adminFilePath = path.join(this.config.dataDir, 'admin.json');

    this.adminServer = http.createServer((req, res) => {
      void this.handleAdminRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.adminServer!.once('error', reject);
      this.adminServer!.listen(0, '127.0.0.1', () => {
        this.adminServer!.off('error', reject);
        resolve();
      });
    });

    this.adminPort = (this.adminServer.address() as AddressInfo).port;
    fs.writeFileSync(
      this.adminFilePath,
      JSON.stringify({ port: this.adminPort, secret: this.adminSecret, pid: process.pid }),
      { mode: 0o600 }
    );
  }

  private async stopAdminControlServer(): Promise<void> {
    if (this.adminFilePath && fs.existsSync(this.adminFilePath)) {
      try {
        fs.unlinkSync(this.adminFilePath);
      } catch {}
    }
    if (this.adminServer) {
      await new Promise<void>((resolve) => this.adminServer!.close(() => resolve()));
      this.adminServer = null;
    }
  }

  private async buildSetupCardDataPayload(): Promise<{
    setupUri: string;
    qrPngBase64: string;
    keyId: string;
    serverName: string;
    enrollmentOpen: boolean;
    keepEnrollmentAlwaysOpen: boolean;
    enrollmentWindowExpiresAt: number;
    maxPairedDevices: number;
    activeV2Count: number;
    hasPassword: boolean;
    lanReady: boolean;
    lanPort: number;
    lanRendezvousPort: number;
    tunnelReady: boolean;
    locatorUri: string | null;
    discoveryStatus: string;
    relayStatus: RelayPublisherStatus;
    antigravityStatus: AntigravityStatusDto;
    allowRemoteAuto: boolean;
    allowRemoteTurbo: boolean;
    devices: Array<{
      deviceId: string;
      deviceName: string;
      authScheme: string;
      createdAt: number;
      revokedAt: number | null;
    }>;
  }> {
    const setupUri = this.getSetupUri() ?? '';
    const pngDataUrl = await QRCode.toDataURL(setupUri, {
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 280,
    });
    const qrPngBase64 = pngDataUrl.replace(/^data:image\/png;base64,/, '');
    const devices = this.storage.listDevices().map((d) => ({
      deviceId: d.deviceId,
      deviceName: d.deviceName,
      authScheme: d.authScheme ?? 'bearer_v1',
      createdAt: d.createdAt,
      revokedAt: d.revokedAt,
    }));

    let locatorUri: string | null = null;
    const rawGistId =
      this.discoveryPublisher?.getGistId() ??
      (this.options.testGistId && /^[0-9a-f]{16,64}$/i.test(this.options.testGistId.trim())
        ? this.options.testGistId.trim().toLowerCase()
        : null);
    const hasRealGist = Boolean(rawGistId && !/^0+$/.test(rawGistId));
    if (hasRealGist) {
      const gistOwner =
        this.discoveryPublisher?.getGistOwner() ??
        (this.discoveryPublisher
          ? await this.discoveryPublisher.resolveGistOwner().catch(() => null)
          : null);
      try {
        locatorUri = buildLocatorUriV3({
          gistId: rawGistId!,
          gistOwner: gistOwner ?? '',
          kLoc: this.identity.getLocatorKeyB64Url(),
          serverIdPub: this.identity.getServerIdPubSpkiB64(),
        });
      } catch {
        locatorUri = null;
      }
    } else if (this.relayPublisher.isEnabled() || this.remoteTunnelUrl) {
      // v1.0.8: Zero-config eternal relay discovery allows arl-loc:// password login WITHOUT gh CLI!
      try {
        locatorUri = buildLocatorUriV3({
          gistId: ZERO_GIST_ID,
          gistOwner: '',
          kLoc: this.identity.getLocatorKeyB64Url(),
          serverIdPub: this.identity.getServerIdPubSpkiB64(),
          remoteUrl: this.remoteTunnelUrl,
        });
      } catch {
        locatorUri = null;
      }
    }

    const relayStatus = this.relayPublisher.getStatus();
    const discoveryStatus = this.config.tunnelHostname
      ? 'static_tunnel'
      : hasRealGist
        ? 'gist_ready'
        : relayStatus.enabled
          ? 'relay_ready'
          : (this.discoveryPublisher?.getHealthState() ?? 'disabled');
    const antigravityStatus: AntigravityStatusDto = this.acpManager.getAntigravityStatus
      ? this.acpManager.getAntigravityStatus()
      : { desktopConnected: false, desktopLsVersion: null, agyAvailable: false, mode: 'not_detected' };
    const caps = this.acpManager.getCapabilities();

    return {
      setupUri,
      qrPngBase64,
      keyId: this.identity.getKeyId(),
      serverName: this.config.serverName,
      enrollmentOpen: this.enrollmentManager.isEnrollmentOpen(),
      keepEnrollmentAlwaysOpen: this.enrollmentManager.isKeepAlwaysOpen(),
      enrollmentWindowExpiresAt: this.enrollmentManager.getEnrollmentWindowExpiresAt(),
      maxPairedDevices: this.enrollmentManager.getMaxPairedDevices(),
      activeV2Count: this.storage.countActiveV2Devices(),
      hasPassword: this.identity.hasAccessPassword(),
      lanReady: Boolean(this.buildLanUrl()),
      lanPort: this.getLanPort() || (this.config.lanPort ?? 8443),
      lanRendezvousPort:
        this.getLanRendezvousPort() ||
        (this.config.enableLanRendezvous === false
          ? 0
          : (this.config.lanRendezvousPort ?? LAN_RENDEZVOUS_UDP_PORT)),
      tunnelReady: Boolean(this.remoteTunnelUrl),
      locatorUri,
      discoveryStatus,
      relayStatus,
      antigravityStatus,
      allowRemoteAuto: caps.allowRemoteAuto,
      allowRemoteTurbo: caps.allowRemoteTurbo,
      devices,
    };
  }

  private async handleAdminRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> {
    try {
      // RT-AUTH-02: Unconditionally enforce Origin 403 + strict Host 421 on adminServer!
      if (hasDisallowedOriginHeader(req)) {
        this.sendJson(res, 403, { code: 'ORIGIN_FORBIDDEN', error: 'Browser Origin header is forbidden.' });
        return;
      }

      const rawHost = (req.headers.host || '').trim().toLowerCase();
      if (rawHost !== `127.0.0.1:${this.adminPort}`) {
        this.sendJson(res, 421, { code: 'HOST_NOT_ALLOWED', error: 'Admin Host header must be 127.0.0.1:<port>.' });
        return;
      }

      const provided = req.headers['x-bridge-admin'];
      if (typeof provided !== 'string' || !constantTimeEqualString(provided, this.adminSecret)) {
        this.sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }

      const method = (req.method || 'GET').toUpperCase();
      let pathname: string;
      try {
        pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
      } catch {
        this.sendJson(res, 400, { error: 'Malformed admin URL' });
        return;
      }

      // v0.3.0 Auth Reload / Status / Loopback Admin Password Control (no secrets returned!)
      if (pathname === '/admin/auth/reload' && method === 'POST') {
        let body: { resetLockout?: boolean } = {};
        try {
          body = (await readJsonBody(req, 4096)) as { resetLockout?: boolean };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        try {
          const reloaded = this.identity.reloadFromDisk();
          this.passwordLoginManager.clearPendingChallenges();
          this.enrollmentManager.clearPendingChallenges();
          if (body.resetLockout === true) {
            this.passwordLoginManager.resetLockout('admin-cli');
          }
          void this.syncDiscoveryGist().catch(() => {});
          this.sendJson(res, 200, {
            ok: true,
            hasPassword: reloaded.hasPassword,
            keyId: reloaded.keyId,
          });
        } catch (err) {
          this.sendJson(res, 500, { error: (err as Error).message });
        }
        return;
      }

      if (pathname === '/admin/auth/set-password' && method === 'POST') {
        let body: { password?: unknown; rotateLocatorKey?: unknown };
        try {
          body = (await readJsonBody(req, 4096)) as { password?: unknown; rotateLocatorKey?: unknown };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        if (typeof body.password !== 'string') {
          this.sendJson(res, 400, { code: 'INVALID_REQUEST', error: 'password string required' });
          return;
        }
        try {
          // v1.0.9 (Opus L1): Rotating kLoc when changing an existing password invalidates any previously
          // leaked arl-loc:// relay slot while preserving initial setup kLoc on first-time password creation.
          const hadPassword = this.identity.hasAccessPassword();
          const shouldRotateLocator =
            typeof body.rotateLocatorKey === 'boolean' ? body.rotateLocatorKey : hadPassword;
          const resSet = this.identity.setAccessPassword(body.password, {
            rotateLocatorKey: shouldRotateLocator,
          });
          this.passwordLoginManager.clearPendingChallenges();
          this.passwordLoginManager.resetLockout('admin-api');
          this.storage.appendAudit(
            'auth.v3_password_updated',
            'operator',
            `kdfIter=${resSet.kdfIter} locatorRotated=${resSet.locatorRotated}`
          );
          void this.syncDiscoveryGist().catch(() => {});
          this.sendJson(res, 200, {
            ok: true,
            hasPassword: true,
            kdfIter: resSet.kdfIter,
            updatedAt: resSet.updatedAt,
            locatorRotated: resSet.locatorRotated,
          });
        } catch (err) {
          const e = err as Error & { code?: string; messageRu?: string };
          this.sendJson(res, 400, {
            code: e.code || 'WEAK_PASSWORD',
            error: e.message,
            messageRu: e.messageRu || e.message,
          });
        }
        return;
      }

      if (pathname === '/admin/auth/clear-password' && method === 'POST') {
        const cleared = this.identity.clearAccessPassword();
        this.passwordLoginManager.clearPendingChallenges();
        this.passwordLoginManager.resetLockout('admin-api');
        this.storage.appendAudit(
          'auth.v3_password_cleared',
          'operator',
          `Access password cleared locatorRotated=${cleared.locatorRotated}`
        );
        void this.syncDiscoveryGist().catch(() => {});
        this.sendJson(res, 200, {
          ok: true,
          hasPassword: false,
          locatorRotated: cleared.locatorRotated,
        });
        return;
      }

      if (pathname === '/admin/remote-policy' && method === 'GET') {
        const caps = this.acpManager.getCapabilities();
        this.sendJson(res, 200, {
          ok: true,
          allowRemoteAuto: caps.allowRemoteAuto,
          allowRemoteTurbo: caps.allowRemoteTurbo,
        });
        return;
      }

      if (pathname === '/admin/remote-policy' && method === 'POST') {
        let body: { allowRemoteAuto?: unknown; allowRemoteTurbo?: unknown; enabled?: unknown };
        try {
          body = (await readJsonBody(req, 4096)) as {
            allowRemoteAuto?: unknown;
            allowRemoteTurbo?: unknown;
            enabled?: unknown;
          };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        const caps = this.acpManager.getCapabilities();
        const nextAuto =
          typeof body.allowRemoteAuto === 'boolean'
            ? body.allowRemoteAuto
            : typeof body.enabled === 'boolean'
              ? body.enabled
              : caps.allowRemoteAuto;
        const nextTurbo =
          typeof body.allowRemoteTurbo === 'boolean'
            ? body.allowRemoteTurbo
            : typeof body.enabled === 'boolean'
              ? body.enabled
              : caps.allowRemoteTurbo;
        if (!this.acpManager.setRemotePolicyFlags) {
          this.sendJson(res, 501, { error: 'Runtime remote policy toggle is unavailable.' });
          return;
        }
        try {
          const updated = await this.acpManager.setRemotePolicyFlags(nextAuto, nextTurbo);
          this.sendJson(res, 200, {
            ok: true,
            allowRemoteAuto: updated.allowRemoteAuto,
            allowRemoteTurbo: updated.allowRemoteTurbo,
            persisted: updated.persisted,
            baselineCreated: updated.baselineCreated,
          });
        } catch (err) {
          this.sendJson(res, 400, {
            ok: false,
            error: this.redactor.redactString((err as Error).message),
          });
        }
        return;
      }

      if (pathname === '/admin/auth/status' && method === 'GET') {
        this.sendJson(res, 200, {
          ok: true,
          version: BRIDGE_VERSION,
          pid: process.pid,
          bridgeDir: resolveBridgeInstallPaths(import.meta.url).bridgeDir,
          hasPassword: this.identity.hasAccessPassword(),
          gistId: this.discoveryPublisher?.getGistId() ?? null,
          gistOwner: this.discoveryPublisher?.getGistOwner() ?? null,
          lockState: this.storage.getPasswordLoginLockState(),
          pcAutoUpdate: this.pcAutoUpdater.getStatus(),
        });
        return;
      }

      if (pathname === '/admin/shutdown' && method === 'POST') {
        const hook = this.requestGracefulShutdownHook;
        this.sendJson(res, 200, { ok: true });
        const flushTimer = setTimeout(() => {
          if (hook) {
            void hook('admin-shutdown').catch(() => {});
          } else {
            process.emit('SIGTERM');
          }
        }, 150);
        flushTimer.unref();
        return;
      }

      if (pathname === '/admin/pc-update/restart' && method === 'POST') {
        let reason = 'admin-cli-update';
        try {
          const body = (await readJsonBody(req, 1024)) as { reason?: unknown };
          if (typeof body?.reason === 'string') {
            const sanitized = body.reason
              .replace(/[\u0000-\u001F\u007F]+/g, ' ')
              .replace(/\s+/g, ' ')
              .trim()
              .slice(0, 80);
            if (sanitized) {
              reason = sanitized;
            }
          }
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        const hook = this.requestGracefulRestartHook;
        if (!hook) {
          this.sendJson(res, 200, { ok: true, scheduled: false });
          return;
        }
        this.sendJson(res, 200, { ok: true, scheduled: true });
        const flushTimer = setTimeout(() => {
          void hook(reason).catch(() => {});
        }, 150);
        flushTimer.unref();
        return;
      }

      // Native WinForms Setup Card JSON API (zero browser DOM, zero HTML on disk!)
      if (pathname === '/admin/setup-card/data' && method === 'GET') {
        const searchParams = new URL(req.url || '/', 'http://127.0.0.1').searchParams;
        const forceRefresh = searchParams.get('refresh') === '1';
        const isPoll = searchParams.get('poll') === '1' && !forceRefresh;
        const needsInitialGist =
          Boolean(this.discoveryPublisher) &&
          !this.discoveryPublisher?.getGistId() &&
          this.discoveryPublisher!.canAttemptPublish() &&
          Boolean(this.remoteTunnelUrl);

        if (forceRefresh) {
          this.discoveryPublisher?.resetBackoff();
          if (this.ensureTunnelHealthyHook) {
            await this.ensureTunnelHealthyHook({ force: true }).catch(() => {});
          }
          await this.syncDiscoveryGist().catch(() => {});
        } else if (isPoll) {
          // v1.0.8 (FRT-10): Background 2.5s TUI poll MUST NOT probe cloudflared or spawn gh.exe during cooldown!
          if (needsInitialGist) {
            void this.syncDiscoveryGist().catch(() => {});
          }
        } else if (needsInitialGist) {
          if (this.ensureTunnelHealthyHook) {
            await this.ensureTunnelHealthyHook().catch(() => {});
          }
          await this.syncDiscoveryGist().catch(() => {});
        } else {
          // Respond in <30ms so the native Windows Setup Card appears instantaneously,
          // while verifying tunnel health (throttled) & refreshing discovery in the background!
          void (async () => {
            if (this.ensureTunnelHealthyHook) {
              await this.ensureTunnelHealthyHook().catch(() => {});
            }
            await this.syncDiscoveryGist().catch(() => {});
          })();
        }

        if (isPoll) {
          // Silently extend an already-open wizard window (<10m remaining -> 15m) with 0 audit rows,
          // while strictly preserving explicit auto-lock (enrollmentWindowExpiresAt === 0, RT-AUTH-02).
          this.enrollmentManager.keepAliveEnrollmentWindow(15 * 60 * 1000, 10 * 60 * 1000);
        } else {
          // Opening/refreshing the Setup Card opens a generous 15-min non-panicky enrollment window
          this.enrollmentManager.openEnrollmentWindow(15 * 60 * 1000);
        }
        const payload = await this.buildSetupCardDataPayload();
        this.sendJson(res, 200, payload);
        return;
      }

      if (pathname === '/admin/enrollment/state' && method === 'POST') {
        let body: { open?: boolean; keepAlwaysOpen?: boolean; windowMs?: number };
        try {
          body = (await readJsonBody(req, 4096)) as {
            open?: boolean;
            keepAlwaysOpen?: boolean;
            windowMs?: number;
          };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        if (typeof body.keepAlwaysOpen === 'boolean') {
          this.enrollmentManager.setKeepAlwaysOpen(body.keepAlwaysOpen);
        }
        if (body.open === true) {
          this.enrollmentManager.openEnrollmentWindow(
            typeof body.windowMs === 'number' ? body.windowMs : 15 * 60 * 1000
          );
          void this.syncDiscoveryGist().catch(() => {});
        } else if (body.open === false) {
          this.enrollmentManager.lockEnrollmentWindow();
        }
        this.sendJson(res, 200, {
          ok: true,
          enrollmentOpen: this.enrollmentManager.isEnrollmentOpen(),
          keepEnrollmentAlwaysOpen: this.enrollmentManager.isKeepAlwaysOpen(),
          enrollmentWindowExpiresAt: this.enrollmentManager.getEnrollmentWindowExpiresAt(),
        });
        return;
      }

      if (pathname === '/admin/setup-key/rotate' && method === 'POST') {
        this.identity.rotateMasterKey();
        this.enrollmentManager.clearPendingChallenges();
        this.storage.appendAudit('setup_key.rotated', 'operator', `keyId=${this.identity.getKeyId()}`);
        await this.syncDiscoveryGist().catch(() => {});
        const payload = await this.buildSetupCardDataPayload();
        this.sendJson(res, 200, payload);
        return;
      }

      // Legacy pairing admin routes (only when allowLegacyBearerV1=true)
      if (pathname === '/admin/pair/start' && method === 'POST') {
        if (!this.isLegacyBearerAllowed()) {
          this.sendJson(res, 404, { error: 'Legacy 90s pairing is disabled. Use Setup Card (/admin/setup-card/data).' });
          return;
        }
        if (this.ensureTunnelHealthyHook) {
          await this.ensureTunnelHealthyHook().catch(() => {});
        }
        this.lastAdminPairCompleted = false;
        const started = this.openPairingWindow({
          confirmCallback: (info) =>
            new Promise<boolean>((resolve) => {
              this.pendingAdminSas = {
                deviceName: info.deviceName,
                sasCode: info.sasCode,
                resolve,
              };
            }),
        });
        this.sendJson(res, 200, started);
        return;
      }

      if (pathname === '/admin/pair/status' && method === 'GET') {
        this.sendJson(res, 200, {
          active: this.pairingManager.isPairingActive(),
          pendingSas: this.pendingAdminSas
            ? {
                deviceName: this.pendingAdminSas.deviceName,
                sasCode: this.pendingAdminSas.sasCode,
              }
            : null,
          completed: this.lastAdminPairCompleted,
        });
        return;
      }

      if (pathname === '/admin/pair/confirm' && method === 'POST') {
        let body: { approved?: boolean };
        try {
          body = (await readJsonBody(req, 4096)) as { approved?: boolean };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        if (!this.pendingAdminSas) {
          this.sendJson(res, 404, { error: 'No pending SAS confirmation.' });
          return;
        }
        const p = this.pendingAdminSas;
        this.pendingAdminSas = null;
        p.resolve(Boolean(body.approved));
        this.sendJson(res, 200, { ok: true });
        return;
      }

      if (pathname === '/admin/pair/cancel' && method === 'POST') {
        this.cancelPairingWindow();
        this.sendJson(res, 200, { ok: true });
        return;
      }

      if (pathname === '/admin/apk/start' && method === 'POST') {
        if (this.ensureTunnelHealthyHook) {
          await this.ensureTunnelHealthyHook().catch(() => {});
        }
        let body: { filePath?: string };
        try {
          body = (await readJsonBody(req, 4096)) as { filePath?: string };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        const candidate =
          typeof body.filePath === 'string' && body.filePath.trim()
            ? body.filePath.trim()
            : path.resolve(
                process.cwd(),
                '..',
                'dist-apk',
                'antigravity-remote-lite-apk',
                'antigravity-remote-lite-release.apk'
              );
        if (!fs.existsSync(candidate)) {
          this.sendJson(res, 404, { error: `APK file not found at ${candidate}` });
          return;
        }
        const token = crypto.randomBytes(16).toString('base64url');
        const expiresAt = Date.now() + 15 * 60 * 1000;
        this.apkDownloadToken = { token, filePath: candidate, expiresAt };
        const base = this.remoteTunnelUrl || this.buildLanUrl() || `http://127.0.0.1:${this.boundPort}`;
        this.sendJson(res, 200, {
          downloadUrl: `${base.replace(/\/+$/, '')}/dl/${token}/antigravity-remote-lite.apk`,
          expiresAt,
        });
        return;
      }

      if (pathname === '/admin/tunnel' && method === 'POST') {
        let body: { url?: string; hostname?: string };
        try {
          body = (await readJsonBody(req, 4096)) as { url?: string; hostname?: string };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        if (typeof body.url === 'string' && typeof body.hostname === 'string') {
          this.registerTunnelEndpoint(body.url, body.hostname);
          this.sendJson(res, 200, { ok: true });
          return;
        }
        this.sendJson(res, 400, { error: 'url and hostname required' });
        return;
      }

      if (pathname === '/admin/devices/revoke' && method === 'POST') {
        let body: { deviceId?: string; all?: boolean; legacyOnly?: boolean };
        try {
          body = (await readJsonBody(req, 4096)) as {
            deviceId?: string;
            all?: boolean;
            legacyOnly?: boolean;
          };
        } catch {
          this.sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        if (body.legacyOnly) {
          const revokedCount = this.storage.revokeLegacyBearerDevices();
          const disconnectedSockets = this.revokeConnectedClients(undefined, true);
          void this.syncDiscoveryGist();
          this.sendJson(res, 200, { ok: true, revokedCount, disconnectedSockets });
          return;
        }
        if (body.all) {
          const revokedCount = this.storage.revokeAllDevices();
          this.knownArl2Buckets.clear();
          this.identity.evictDeviceDiscKeyCache();
          const disconnectedSockets = this.revokeConnectedClients();
          this.storage.appendAudit(
            'devices.revoked_all',
            'operator',
            `revokedCount=${revokedCount} disconnectedSockets=${disconnectedSockets}`
          );
          void this.syncDiscoveryGist();
          this.sendJson(res, 200, { ok: true, revokedCount, disconnectedSockets });
          return;
        }
        if (typeof body.deviceId === 'string' && body.deviceId.trim()) {
          const id = body.deviceId.trim();
          const revoked = this.storage.revokeDevice(id);
          this.knownArl2Buckets.delete(id);
          this.identity.evictDeviceDiscKeyCache(id);
          const disconnectedSockets = this.revokeConnectedClients(id);
          void this.syncDiscoveryGist();
          this.sendJson(res, 200, {
            ok: true,
            revokedCount: revoked ? 1 : 0,
            disconnectedSockets,
          });
          return;
        }
        this.sendJson(res, 400, { error: 'Provide deviceId, all: true, or legacyOnly: true' });
        return;
      }

      this.sendJson(res, 404, { error: 'Unknown admin route' });
    } catch {
      if (!res.headersSent && !res.writableEnded) {
        this.sendJson(res, 500, { error: 'Internal admin error' });
      }
    }
  }
}

async function readRawBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;

  await new Promise<void>((resolve, reject) => {
    let aborted = false;
    req.on('data', (chunk: Buffer) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        const err = new Error(`Request body exceeds ${maxBytes} bytes.`) as Error & {
          code?: string;
          statusCode?: number;
        };
        err.code = 'PAYLOAD_TOO_LARGE';
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!aborted) resolve();
    });
    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });

  return Buffer.concat(chunks);
}

async function readRawBodyAndVerifySha256(
  req: http.IncomingMessage,
  maxBytes: number,
  expectedSha256Hex: string | null
): Promise<Buffer> {
  const rawBuf = await readRawBody(req, maxBytes);
  if (expectedSha256Hex) {
    const actualHex = crypto.createHash('sha256').update(rawBuf).digest('hex');
    if (!constantTimeEqualString(actualHex, expectedSha256Hex)) {
      const err = new Error('Request body digest does not match signed X-Content-SHA256.') as Error & {
        code?: string;
        statusCode?: number;
      };
      err.code = 'CONTENT_HASH_MISMATCH';
      err.statusCode = 400;
      throw err;
    }
  }
  return rawBuf;
}

async function readJsonBody(
  req: http.IncomingMessage,
  maxBytes = MAX_JSON_BODY_BYTES
): Promise<unknown> {
  const buf = await readRawBody(req, maxBytes);
  const text = buf.toString('utf8').trim();
  if (!text) return {};
  return JSON.parse(text);
}
