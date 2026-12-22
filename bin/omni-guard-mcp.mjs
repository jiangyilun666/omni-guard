#!/usr/bin/env node
// omni-guard MCP stdio server: guard_evaluate + guard_verify.
// Usage: omni-guard-mcp --config <guard-config.json>
import { parseMcpConfig, startMcpServer } from '../src/mcp.ts';

const args = process.argv.slice(2);
let configPath;
for (let i = 0; i < args.length; i += 1) {
  const a = args[i];
  if (a === '--config') { configPath = args[++i]; continue; }
  if (a.startsWith('--config=')) { configPath = a.slice('--config='.length); continue; }
  if (a === '--help' || a === '-h') {
    process.stderr.write('Usage: omni-guard-mcp --config <guard-config.json>\n');
    process.exit(0);
  }
  process.stderr.write(`omni-guard-mcp: unknown argument ${a}\nUsage: omni-guard-mcp --config <guard-config.json>\n`);
  process.exit(2);
}
if (!configPath) {
  process.stderr.write('omni-guard-mcp: --config <guard-config.json> is required\n');
  process.exit(2);
}
try {
  await startMcpServer(parseMcpConfig(configPath));
} catch (error) {
  process.stderr.write(`omni-guard-mcp: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
