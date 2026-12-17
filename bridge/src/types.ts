export type PolicyPreset = 'review' | 'default' | 'auto' | 'turbo';
export type WindowRunState = 'idle' | 'running';
export type ChatRole = 'user' | 'agent' | 'thought' | 'tool' | 'system';

export type BeeArchetype = 'queen' | 'worker' | 'qa' | 'redteam' | 'validator' | 'monitor';
export type BeeState = 'working' | 'waiting' | 'done' | 'stopped' | 'killed';
export type SwarmStatus = 'live' | 'completed' | 'stalled';

export interface NamedOptionDto {
  id: string;
  name: string;
}

export interface DiffDto {
  path: string;
  oldText: string;
  newText: string;
}

export interface SlashCommandDto {
  command: string;
  title: string;
  description: string;
  source?: 'builtin' | 'skill';
}

export interface ProjectSummaryDto {
  projectKey: string;
  name: string;
  chatCount: number;
}

export interface WindowSummaryDto {
  windowId: string;
  title: string;
  cwdDisplay: string;
  projectKey?: string | null;
  projectName?: string | null;
  model: string;
  availableModels: NamedOptionDto[];
  thoughtLevel: string;
  availableThoughtLevels: NamedOptionDto[];
  policy: PolicyPreset;
  runState: WindowRunState;
  unreadCount: number;
  updatedAt: number;
  lastActivityAt?: number;
  needsDesktopReload?: boolean;
  syncMode?: 'live_desktop' | 'isolated_cli';
  queuedCount?: number;
  hasSwarm?: boolean;
  swarmWorkingCount?: number;
  swarmTotalCount?: number;
  canRevertPrompt?: boolean;
}

export interface ChatMessageDto {
  messageId: string;
  role: ChatRole;
  text: string;
  isStreaming: boolean;
  toolName?: string | null;
  toolStatus?: string | null;
  diff?: DiffDto | null;
  hasImage?: boolean;
  attachmentIds?: string[];
  queued?: boolean;
  thoughtSummary?: string | null;
  thoughtStepCount?: number;
  thoughtSteps?: string[];
  lsStepIndex?: number;
  revertDisabledReason?: string | null;
  createdAt: number;
  updatedAt?: number;
}

export type RevertFileAction = 'modify' | 'create' | 'delete';

export interface RevertFilePreviewDto {
  basename: string;
  relativePath: string;
  action: RevertFileAction;
  addedLines?: number | null;
  removedLines?: number | null;
  unifiedDiffPreview?: string | null;
}

export interface RevertPreviewResponseDto {
  files: RevertFilePreviewDto[];
  filesTruncated: boolean;
  error?: string | null;
  errorRu?: string | null;
}

export interface RevertExecuteResponseDto {
  ok: boolean;
  revertedFromMessageId: string;
  restoredPromptText: string;
  conversationOnly: boolean;
  revertedFilesCount: number;
}

export interface ChatRevertedPayloadDto {
  windowId: string;
  revertedFromMessageId: string;
  restoredPromptText: string;
  conversationOnly: boolean;
  revertedFilesCount: number;
}

export interface PermissionOptionDto {
  optionId: string;
  name: string;
  kind: string;
}

export interface PermissionRequestDto {
  permId: string;
  windowId: string;
  workerName: string | null;
  toolName: string;
  kind: string;
  title: string;
  commandOrPath: string;
  diff?: DiffDto | null;
  cwdDisplay: string;
  options: PermissionOptionDto[];
  createdAt: number;
}

export interface AgentDto {
  id: string;
  displayName: string;
  role: string;
  beeArchetype: BeeArchetype;
  model: string;
  state: BeeState;
  hexId: string;
  assignedTask: string;
  liveMicroAction: string;
  lastPostSeq: number | null;
}

export interface HexCellDto {
  id: string;
  label: string;
  goal: string;
  assignees: string[];
  primaryBeeId: string;
  angleDegrees: number | null;
  progressPct: number;
  status: BeeState;
}

export interface BoardDeltaDto {
  seq: number;
  from: string;
  mentions: string[];
  isDone: boolean;
  kind: string;
  time: string;
  preview: string;
  hasMore: boolean;
}

export interface SwarmDto {
  aliasId: string;
  title: string;
  goalTitle: string;
  goalLine: string;
  stageBadge: string;
  liveStatusBanner: string;
  status: SwarmStatus;
  isApproved: boolean;
  boardHeadSeq: number;
  agents: AgentDto[];
  hexCells: HexCellDto[];
}

export interface SwarmStateWireDto {
  windowId?: string | null;
  swarm: SwarmDto;
  boardDelta: BoardDeltaDto[];
}

export interface BridgeCapabilitiesDto {
  allowRemoteAuto: boolean;
  allowRemoteTurbo: boolean;
  sandboxHealthy: boolean;
  slashCommands?: SlashCommandDto[];
}

export interface HelloPayloadDto {
  headSeq: number;
  windows: WindowSummaryDto[];
  projects?: ProjectSummaryDto[];
  pendingPermissions: PermissionRequestDto[];
  activeSwarm?: SwarmStateWireDto | null;
  swarmsByWindow?: Record<string, SwarmStateWireDto>;
  capabilities: BridgeCapabilitiesDto;
  discoveryUrl: string | null;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
  remoteUrl?: string | null;
}

export interface ServerEnvelope<T = unknown> {
  v: 1;
  seq: number;
  ts: number;
  sessionId: string | null;
  type: string;
  payload: T;
}

export interface WorkspaceRootDto {
  id: string;
  label: string;
  path: string;
}

export type ClientFrame =
  | { type: 'client.resume'; lastSeq: number }
  | { type: 'chat.prompt'; windowId: string; text: string; attachmentIds?: string[]; sendImmediate?: boolean }
  | { type: 'chat.cancel'; windowId: string }
  | { type: 'chat.set_config'; windowId: string; configId: 'model' | 'thought_level'; value: string }
  | { type: 'chat.set_policy'; windowId: string; policy: PolicyPreset }
  | { type: 'perm.respond'; permId: string; optionId: 'allow' | 'deny' }
  | { type: 'window.close'; windowId: string }
  | { type: 'window.select'; windowId: string }
  | { type: 'hb' };

export interface BridgeConfig {
  host: string;
  port: number;
  serverName: string;
  dataDir: string;
  agyBinaryPath?: string;
  workspaceRoots: { id: string; label: string; path: string }[];
  extraDeniedSegments?: string[];
  watchAllowlist: string[];
  allowedHosts: string[];
  tunnelHostname?: string;
  tunnelToken?: string;
  configFilePath?: string;
  discoveryRelays?: string[];
  antigravityInstallDir?: string;
  allowRemoteAuto: boolean;
  allowRemoteTurbo: boolean;
  turboTtlMs: number;
  maxActiveWorkers: number;
  workerIdleEvictMs: number;
  enableTls: boolean;
  keepAwakeWhileActive: boolean;
  customRedactionPatternsFile?: string;
  brainRoots?: string[];
  previewRoots?: string[];
  cliSettingsPath?: string;
  syncDesktopWindows?: boolean;
  syncDesktopWindowsLimit?: number;
  acpAppDataDir?: string;
  desktopBrainRoot?: string;
  autoReloadDesktopApp?: boolean;
  enableGistDiscovery?: boolean;
  quickChatDir?: string;
  maxPairedDevices?: number;
  autoLockEnrollmentAfterPair?: boolean;
  keepEnrollmentAlwaysOpen?: boolean;
  allowLegacyBearerV1?: boolean;
  enableLanListener?: boolean;
  lanPort?: number;
  enableLanRendezvous?: boolean;
  lanRendezvousPort?: number;
}

export type DeviceAuthScheme = 'bearer_v1' | 'ecdsa_p256_v2';

export interface PairedDeviceRecord {
  deviceId: string;
  deviceName: string;
  tokenHash: string;
  authScheme?: DeviceAuthScheme;
  devicePubKey?: string | null;
  discKeyDpapi?: string | null;
  createdAt: number;
  revokedAt: number | null;
}

export interface AttachmentRecord {
  attachmentId: string;
  filePath: string;
  mimeType: 'image/jpeg' | 'image/png' | 'image/webp';
  sizeBytes: number;
  width: number;
  height: number;
  createdAt: number;
  deviceId: string;
}

export type ArtifactPreviewKind = 'html' | 'markdown' | 'image';

export interface ArtifactPreviewDto {
  artifactId: string;
  kind: ArtifactPreviewKind;
  title: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  textContent: string | null;
  base64Data: string | null;
}

export interface StoredArtifactPreviewRow {
  artifactId: string;
  realPath: string;
  fileName: string;
  title: string;
  kind: ArtifactPreviewKind;
  mimeType: string;
  createdAt: number;
  lastAccessedAt: number;
}
