# Agentwall — AI Skill, Prompt Injection & MCP Security Scanner

Powered by [`agentwall-cli`](https://github.com/kim40404/agentwall). Scans public `SKILL.md` URLs, inline prompts/scripts, and shell/MCP tool commands for:
- Hidden Bidirectional Unicode smuggling (`U+202E`)
- Covert prompt-override & user-concealment instructions
- Credential exfiltration (`.env`, `~/.ssh`, `~/.aws`, cloud tokens)
- Context-aware Markdown prose (`REVIEW`) vs. executable code-fence (`DANGEROUS`) risks
