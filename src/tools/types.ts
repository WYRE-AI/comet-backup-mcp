import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ToolTier } from '../config.js';
import type { CometCredentials } from '../types.js';

export type { CallToolResult };

export type ToolArgs = Record<string, unknown>;

export interface ToolDef {
  tier: ToolTier;
  tool: Tool;
  handler: (args: ToolArgs, creds: CometCredentials) => Promise<unknown>;
}
