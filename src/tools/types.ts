import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ToolTier } from '../config.js';
import type { CometCredentials } from '../types.js';

export type { CallToolResult };

/** Declared tool arguments after MCP schema filtering. */
export type ToolArgs = Record<string, unknown>;

/** A read-only Comet tool exposed through the MCP toolset. */
export interface ToolDef {
  tier: ToolTier;
  tool: Tool;
  handler: (args: ToolArgs, creds: CometCredentials) => Promise<unknown>;
}
