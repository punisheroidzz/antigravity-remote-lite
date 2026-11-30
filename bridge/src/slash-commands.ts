import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Redactor } from './redactor.js';
import type { SlashCommandDto } from './types.js';

export const BUILTIN_SLASH_COMMANDS: readonly SlashCommandDto[] = [
  { command: '/swarm', title: 'Рой агентов', description: 'Запустить автономный рой с QA и Red Team', source: 'builtin' },
  { command: '/plan', title: 'План задачи', description: 'Составить пошаговый план перед правками', source: 'builtin' },
  { command: '/goal', title: 'Автономная цель', description: 'Вести задачу до полного достижения цели', source: 'builtin' },
  { command: '/compact', title: 'Сжать контекст', description: 'Сократить историю чата и освободить память', source: 'builtin' },
  { command: '/boost', title: 'Усиленный режим', description: 'Глубокий анализ и тщательная проверка ответа', source: 'builtin' },
  { command: '/grill-me', title: 'Интервью по плану', description: 'Уточнить требования через короткие вопросы', source: 'builtin' },
  { command: '/schedule', title: 'Расписание', description: 'Поставить таймер или регулярную задачу', source: 'builtin' },
  { command: '/browser', title: 'Браузер-агент', description: 'Открыть и проверить сайт через браузер', source: 'builtin' },
  { command: '/teamwork', title: 'Командная работа', description: 'Разделить сложную задачу между ролями', source: 'builtin' },
  { command: '/learn', title: 'Запомнить правило', description: 'Сохранить решение или правило на будущее', source: 'builtin' },
  { command: '/automation', title: 'Автоматизация', description: 'Настроить фоновую автоматическую задачу', source: 'builtin' },
  { command: '/plugin', title: 'Плагины', description: 'Управление плагинами и навыками Antigravity', source: 'builtin' },
];

/**
 * Clean Russian titles and descriptions for the 7 user-facing builtin Antigravity skills
 * (QA #15 Note #4), keeping custom user skills' own redacted descriptions untouched.
 */
const BUILTIN_DEV_SKILL_RU_COPY: Readonly<Record<string, { title: string; description: string }>> = {
  agy_customizations: {
    title: 'Настройки Antigravity',
    description: 'Справка по навыкам, правилам, хукам и плагинам',
  },
  antigravity_guide: {
    title: 'Справка Antigravity',
    description: 'Полное руководство по CLI, IDE и возможностям',
  },
  generative_ui: {
    title: 'Интерактивный UI',
    description: 'Показать интерактивную схему, график или виджет',
  },
  mcp_app_development: {
    title: 'MCP-приложения',
    description: 'Сборка, оформление и отладка MCP-виджетов',
  },
  migrate_agent_settings: {
    title: 'Импорт настроек',
    description: 'Перенести навыки и MCP из других ИИ-агентов',
  },
  migrate_workflows: {
    title: 'Миграция сценариев',
    description: 'Перевести старые workflows в формат навыков',
  },
  run_workflow: {
    title: 'Сценарий агентов',
    description: 'Запустить конвейер из нескольких задач на Python',
  },
};

const SLASH_CMD_SLUG_REGEX = /^[a-z0-9][a-z0-9_-]{0,31}$/;

/**
 * Canonical normalized (hyphen -> underscore) internal-only skill denylist (RT-P1-08).
 */
export const INTERNAL_SKILL_NAMES: ReadonlySet<string> = new Set([
  'swarm_monitor',
  'swarm_narrator',
  'swarm_pane',
  'ui_plugin_navigation',
  'permissioned_github',
]);

export function isInternalSkillName(rawName: string): boolean {
  const normalized = rawName.trim().toLowerCase().replace(/[\s-]+/g, '_');
  return INTERNAL_SKILL_NAMES.has(normalized);
}

const MAX_SKILL_READ_BYTES = 8 * 1024;
const MAX_SLASH_COMMANDS = 24;
const MAX_TITLE_CHARS = 40;
const MAX_DESCRIPTION_CHARS = 100;

interface ParsedSkillFrontmatter {
  name?: string;
  description?: string;
  disableSlashCommand?: boolean;
  userInvocable?: boolean;
}

function unquoteYamlScalar(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

/**
 * Lightweight, bounded YAML frontmatter parser for `SKILL.md` headers.
 * Supports single-line `key: value` and folded/literal multiline block scalars (`>-`, `>`, `|-`, `|`).
 */
export function parseSkillFrontmatter(rawText: string): ParsedSkillFrontmatter | null {
  const normalized = rawText.replace(/^\uFEFF/, '');
  const lines = normalized.split(/\r?\n/);
  if (lines.length < 3 || lines[0].trim() !== '---') {
    return null;
  }

  let endIdx = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim() === '---') {
      endIdx = i;
      break;
    }
  }
  if (endIdx === -1) return null;

  const fields = new Map<string, string>();
  let i = 1;
  while (i < endIdx) {
    const line = lines[i];
    const match = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!match) {
      i += 1;
      continue;
    }
    const key = match[1].toLowerCase();
    const rest = match[2].trim();
    if (rest === '>' || rest === '>-' || rest === '|' || rest === '|-') {
      const blockLines: string[] = [];
      i += 1;
      while (i < endIdx) {
        const nextLine = lines[i];
        if (/^[ \t]+/.test(nextLine) || nextLine.trim() === '') {
          blockLines.push(nextLine.trim());
          i += 1;
        } else {
          break;
        }
      }
      fields.set(key, blockLines.filter(Boolean).join(' ').trim());
      continue;
    }
    fields.set(key, unquoteYamlScalar(rest));
    i += 1;
  }

  const rawDisable = fields.get('disable-slash-command') ?? fields.get('disable_slash_command');
  const rawInvocable = fields.get('user-invocable') ?? fields.get('user_invocable');

  return {
    name: fields.get('name'),
    description: fields.get('description'),
    disableSlashCommand: rawDisable ? rawDisable.toLowerCase() === 'true' : false,
    userInvocable: rawInvocable ? rawInvocable.toLowerCase() !== 'false' : true,
  };
}

function normalizePathForContainment(p: string): string {
  return p.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
}

/**
 * Safely reads up to `maxBytes` of a `SKILL.md` file strictly contained inside `realRootNorm`.
 * RT-P1-06: Rejects symlinks, junctions, NTFS hardlinks (`nlink !== 1`), non-regular files,
 * and path escapes via `fd`-based `fstatSync` + `realpathSync.native` containment verification.
 */
function readPrefixUtf8Safe(filePath: string, realRootNorm: string, maxBytes: number): string | null {
  let fd: number | null = null;
  try {
    const lstat = fs.lstatSync(filePath);
    if (lstat.isSymbolicLink() || !lstat.isFile() || lstat.nlink !== 1) return null;

    const realFile = fs.realpathSync.native(filePath);
    const normFile = normalizePathForContainment(realFile);
    if (!normFile.startsWith(`${realRootNorm}/`)) return null;

    fd = fs.openSync(filePath, 'r');
    const fst = fs.fstatSync(fd);
    if (fst.isSymbolicLink() || !fst.isFile() || fst.nlink !== 1) return null;

    // Post-open realpath verification eliminates lstat->open symlink swap TOCTOU
    const postReal = normalizePathForContainment(fs.realpathSync.native(filePath));
    if (postReal !== normFile || !postReal.startsWith(`${realRootNorm}/`)) return null;

    const len = Math.min(fst.size, maxBytes);
    if (len <= 0) return '';
    const buf = Buffer.allocUnsafe(len);
    const bytesRead = fs.readSync(fd, buf, 0, len, 0);
    return buf.subarray(0, bytesRead).toString('utf8');
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
}

export interface DiscoverSlashCommandsOptions {
  userProfile?: string;
  customSkillRoots?: string[];
  builtinSkillRoots?: string[];
}

/**
 * Discovers built-in IDE slash commands + safe, user-facing Antigravity skills.
 * Strictly excludes symlinks, NTFS hardlinks (`nlink !== 1`), internal-only skills
 * (`swarm_monitor`, `swarm_narrator`, `swarm_pane`, `ui-plugin-navigation`, `permissioned-github`
 * and all hyphen/underscore variants), skills declaring `disable-slash-command: true` or
 * `user-invocable: false`, and passes all titles and descriptions through `Redactor`.
 */
export function discoverSlashCommands(
  redactor: Redactor,
  options?: DiscoverSlashCommandsOptions
): SlashCommandDto[] {
  const result = new Map<string, SlashCommandDto>();
  for (const builtin of BUILTIN_SLASH_COMMANDS) {
    result.set(builtin.command, { ...builtin });
  }

  const userProfile = options?.userProfile ?? process.env.USERPROFILE ?? os.homedir();
  const rootSpecs: Array<{ root: string; isBuiltinRoot: boolean }> = [
    ...(options?.customSkillRoots ?? [path.join(userProfile, '.gemini', 'config', 'skills')]).map(
      (root) => ({ root, isBuiltinRoot: false })
    ),
    ...(options?.builtinSkillRoots ?? [
      path.join(userProfile, '.gemini', 'antigravity', 'builtin', 'skills'),
    ]).map((root) => ({ root, isBuiltinRoot: true })),
  ];

  for (const { root, isBuiltinRoot } of rootSpecs) {
    if (result.size >= MAX_SLASH_COMMANDS) break;
    if (!root) continue;
    let realRootNorm: string;
    try {
      const rootStat = fs.lstatSync(root);
      if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) continue;
      realRootNorm = normalizePathForContainment(fs.realpathSync.native(root));
    } catch {
      continue;
    }

    let entries: string[];
    try {
      entries = fs.readdirSync(root).sort((a, b) => a.localeCompare(b));
    } catch {
      continue;
    }

    for (const dirName of entries) {
      if (result.size >= MAX_SLASH_COMMANDS) break;
      const lowerDir = dirName.trim().toLowerCase();
      if (!lowerDir || lowerDir.startsWith('.') || isInternalSkillName(lowerDir)) {
        continue;
      }

      const skillDir = path.join(root, dirName);
      try {
        const dirStat = fs.lstatSync(skillDir);
        if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) continue;
        const realSkillDirNorm = normalizePathForContainment(fs.realpathSync.native(skillDir));
        if (!realSkillDirNorm.startsWith(`${realRootNorm}/`)) continue;
      } catch {
        continue;
      }

      const skillFile = path.join(skillDir, 'SKILL.md');
      const head = readPrefixUtf8Safe(skillFile, realRootNorm, MAX_SKILL_READ_BYTES);
      if (!head) continue;

      const meta = parseSkillFrontmatter(head);
      if (!meta) continue;
      if (meta.disableSlashCommand || meta.userInvocable === false) continue;

      const rawName = (meta.name || dirName).trim().toLowerCase().replace(/\s+/g, '-');
      if (!SLASH_CMD_SLUG_REGEX.test(rawName) || isInternalSkillName(rawName)) {
        continue;
      }

      const rawDesc = (meta.description || '').replace(/\s+/g, ' ').trim();
      if (/^only\s+for\b/i.test(rawDesc)) {
        continue;
      }

      const command = `/${rawName}`;
      if (result.has(command)) {
        continue;
      }

      const ruBuiltin = isBuiltinRoot
        ? BUILTIN_DEV_SKILL_RU_COPY[rawName.replace(/-/g, '_')]
        : undefined;

      const title = redactor
        .redactString(ruBuiltin?.title ?? rawName)
        .replace(/[\r\n]+/g, ' ')
        .trim()
        .slice(0, MAX_TITLE_CHARS);
      const description = redactor
        .redactString(ruBuiltin?.description ?? rawDesc)
        .replace(/[\r\n]+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, MAX_DESCRIPTION_CHARS);

      if (!title) continue;
      result.set(command, {
        command,
        title,
        description,
        source: 'skill',
      });
    }
  }

  return [...result.values()].slice(0, MAX_SLASH_COMMANDS);
}
