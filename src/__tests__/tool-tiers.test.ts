import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ALL_TIERS,
  DEFAULT_TIERS,
  narrowTiers,
  parseToolTiers,
  type ToolTier,
} from '../config.js';
import { ALL_TOOL_DEFS, buildToolset } from '../tools/index.js';
import { TOOL_COUNT } from './helpers.js';

const tiersPath = join(dirname(fileURLToPath(import.meta.url)), '../../tool-tiers.json');

interface TierFile {
  status: string;
  model: string;
  classifiedAt: string;
  tools: Array<{ name: string; tier: string; confidence?: number }>;
}

describe('Jev tool tiers', () => {
  const file = JSON.parse(readFileSync(tiersPath, 'utf8')) as TierFile;

  it('tool-tiers.json is classified-jev with jev-latest and 2026-12-16', () => {
    expect(file.status).toBe('classified-jev');
    expect(file.model).toBe('jev-latest');
    expect(file.classifiedAt).toBe('2026-12-16');
    expect(file.tools).toHaveLength(TOOL_COUNT);
  });

  it('runtime ToolDef.tier matches tool-tiers.json exactly', () => {
    const byName = new Map(ALL_TOOL_DEFS.map((d) => [d.tool.name, d.tier]));
    expect(byName.size).toBe(TOOL_COUNT);
    for (const row of file.tools) {
      expect(byName.get(row.name), row.name).toBe(row.tier);
      expect(['read', 'admin']).toContain(row.tier);
    }
  });

  it('records admin ratings including list_organizations (Conduit parity)', () => {
    const listUsers = file.tools.find((t) => t.name === 'comet_backup_list_users');
    const getUser = file.tools.find((t) => t.name === 'comet_backup_get_user');
    const getLog = file.tools.find((t) => t.name === 'comet_backup_get_job_log');
    const listOrgs = file.tools.find((t) => t.name === 'comet_backup_list_organizations');
    expect(listUsers).toMatchObject({ tier: 'admin', confidence: 0.35 });
    expect(getUser).toMatchObject({ tier: 'admin', confidence: 0.3 });
    expect(getLog?.tier).toBe('admin');
    expect(listOrgs?.tier).toBe('admin');
    const byTier = file.tools.reduce(
      (acc, t) => {
        acc[t.tier] = (acc[t.tier] ?? 0) + 1;
        return acc;
      },
      {} as Record<string, number>,
    );
    expect(byTier).toEqual({ read: 10, admin: 4 });
  });

  it('exposes read and admin tiers; defaults enable both', () => {
    expect([...ALL_TIERS]).toEqual(['read', 'admin']);
    expect([...DEFAULT_TIERS]).toEqual(['read', 'admin']);
    expect([...parseToolTiers(undefined)].sort()).toEqual(['admin', 'read']);
    expect(buildToolset(parseToolTiers(undefined)).tools).toHaveLength(TOOL_COUNT);
  });

  it('read-only process config hides admin tools', () => {
    const readOnly = new Set(['read'] as ToolTier[]);
    const tools = buildToolset(readOnly).tools.map((t) => t.name);
    expect(tools).not.toContain('comet_backup_list_users');
    expect(tools).not.toContain('comet_backup_get_user');
    expect(tools).not.toContain('comet_backup_get_job_log');
    expect(tools).not.toContain('comet_backup_list_organizations');
    expect(tools).toContain('comet_backup_server_info');
    expect(tools).toHaveLength(10);
  });

  it('header can only narrow', () => {
    const configured = new Set(['read', 'admin'] as ToolTier[]);
    expect([...narrowTiers(configured, 'read')]).toEqual(['read']);
    expect([...narrowTiers(configured, '')]).toEqual([]);
    expect([...narrowTiers(configured, 'write')]).toEqual([]);
  });
});
