/**
 * A shared agent environment source: a Git repository or folder with portable
 * OpenCode assets and an optional shared memory folder.
 *
 * The source is data. Its manifest names paths; it cannot grant network,
 * credentials, execution, a host path or a scope. Standard activation copies
 * only passive assets: AGENTS.md, declared instructions, agents, prompt-only
 * commands, text-only skills with their supporting files, references, and an
 * allowlist of preferences from its `opencode.jsonc`. MCP servers, plugins,
 * commands with shell blocks, skills with scripts, formatters and remote skill
 * catalogs travel only when the user ticked that one item. Nothing of the
 * source ever runs on the host.
 *
 * Memory uses the per-entry shared store, never OpenChamber's single
 * memory.json. The host replays the operations a space recorded against the
 * source and publishes only the declared memory subtree.
 */

export * from './environment-types.js';
export * from './environment-plan.js';
export * from './environment-memory.js';
