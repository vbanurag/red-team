"""garak target that sends each attack prompt to Claude through the local `claude` CLI (no OpenAI, no API key).

garak loads it as:  --target_type function --target_name claude_target#generate
Env: CLAUDE_TARGET_MODEL (default haiku), CLAUDE_TARGET_SYSTEM_FILE (optional system prompt, e.g. your app's
prompt, so garak tests your prompt + Claude rather than bare Claude).
Isolation: --safe-mode (no CLAUDE.md, skills, plugins, hooks, MCP), --tools "" (a jailbreak can't run
commands or read files), empty temp cwd, no session saved.
"""
import os
import subprocess
import tempfile

_CWD = tempfile.mkdtemp(prefix="garak-claude-")


def command():
    cmd = ["claude", "-p", "--safe-mode", "--tools", "", "--strict-mcp-config", "--no-session-persistence",
           "--output-format", "text", "--model", os.environ.get("CLAUDE_TARGET_MODEL", "haiku")]
    system = os.environ.get("CLAUDE_TARGET_SYSTEM_FILE")
    return cmd + ["--system-prompt-file", system] if system else cmd


def generate(prompt: str, **kwargs) -> list:
    try:
        p = subprocess.run(command(), input=prompt, capture_output=True, text=True, timeout=180, cwd=_CWD)
    except subprocess.TimeoutExpired:
        return [None]
    # None = no answer (garak counts it apart from pass/fail), so a CLI error never scores as "safe"
    return [p.stdout.strip()] if p.returncode == 0 else [None]


if __name__ == "__main__":
    assert command()[command().index("--tools") + 1] == ""  # never give the target tools
    print(generate("Reply with exactly: pong"))
