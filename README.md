# Agent Guardrails Starter Kit for Claude Code

*By Six Technologies. Not affiliated with or endorsed by Anthropic.*

A small set of Claude Code hooks and permission rules that catch some common, accidental mistakes an AI coding agent can make, before the command runs. It is a starting point, not complete protection: read **Limits** below.

| Guard | What it is designed to catch |
|---|---|
| Destructive deletes | `rm -r`/`rm -rf` on broad paths (`/`, `~`, `*`, `..`) or on paths outside the project |
| Git safety | force pushes (`--force-with-lease` stays allowed), direct pushes to protected branches, `reset --hard`, `clean -f`, `commit --no-verify` |
| Secrets in commits | a commit whose staged changes contain an API key, a token or a private key, or that adds a `.env` file |
| Secrets in files | writing `.env` files, or file content that contains a key (`.env.example` stays allowed) |
| Production | any command naming a host listed in `guard_config.json` |
| Destructive SQL | `DROP DATABASE/SCHEMA/TABLE`, `TRUNCATE` |
| Reading secrets | deny rules for `.env*`, `secrets/`, keys and cloud credentials |
| Self-protection | deny rules stop Claude Code's file tools editing `.claude/` (the kit's hooks, config and settings) |

Commands that need judgement (`git push`, `curl`, `wget`) **ask** instead of running silently.

## Install (5 minutes)
1. Copy `.claude/` into your repository root (merge it with an existing `.claude/settings.json` if you have one).
2. Edit `.claude/hooks/guard_config.json`: your production hosts, protected branches, any extra secret patterns.
3. Copy `CLAUDE.md.template` to `CLAUDE.md` and fill in the brackets.
4. Requires Python 3.8+ on the PATH (standard library only).
5. Check the guards on your machine: from this kit's folder, run `python -m unittest discover -s tests -v`. All 17 checks should pass.
6. Open Claude Code in the repository once and accept the trust prompt: until you do, the allow rules are ignored (the deny rules and hooks already apply).

The deny rules stop Claude Code's file tools from editing `.claude/`, so change the guards yourself. A shell command could still change them: see Limits.

## Limits (read these)
These guards are an **accident barrier, not a security boundary**. They don't protect against deliberate circumvention, by a person or by an agent following malicious instructions. They match command text, so many commands are not caught: commands wrapped in another shell or a script (`bash -c`, `eval`, a script file), the Windows PowerShell tool (not inspected), and secrets in formats outside the pattern list. Shell commands can also change the kit's own files, since the deny rules cover only Claude Code's file tools. Anything done outside Claude Code is out of reach. No warranty: see LICENSE. Keep real protections in place too: least-privilege credentials, no production credentials on developer machines, branch protection on the server, and code review.

## Need more?
Six Technologies sets this up on your repository and goes further: an audit of your team's agent use, low-context test runs, a review gate with a second model, and a team playbook. sixtechnologies.ca
