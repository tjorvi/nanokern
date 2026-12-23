# Workload interfaces for logs, metrics and agent history

A workload could expose several interfaces. A consumer might have permission
to call a tool over MCP, read a metric, or do both. Each permission would
be granted separately.

## Should logs and metrics be first-class interfaces?

Like MCP, logs and metrics could be named interfaces that any workload
can export and a consumer can request independently. A build runner
could expose its compiler log and build duration. A coding agent could
expose token usage as a metric. A team could report total tokens used
for a review while keeping each worker's logs and prompts private.

Where does [chat history](#agent-configuration-chat-history-and-token-usage)
fit? A structured log of messages and tool calls might be enough to
reconstruct a conversation. If consumers need to list conversations,
follow branches or retrieve a particular turn, a separate history
interface might make sense. This remains open. Either way, reading
token counts should require no access to conversation content.

## Agent configuration, chat history and token usage

An agent definition could describe how to answer three questions for
Codex or Claude Code.

- Which settings were in effect for this run, and where did they come from?
- Which conversations belong to this session, and how can the host read
  their turns from the session's saved files?
- How many tokens did each turn and conversation use? Distinguish input,
  output and cached tokens where the CLI reports them. Treat missing
  counts as unknown.

The definition would identify the relevant files and events. A trusted
adapter would interpret each CLI's formats so callers could ask the same
questions of Codex and Claude Code. The host would decide which answers
to share. A caller could see usage totals without access to chat contents
or secrets in configuration files.
