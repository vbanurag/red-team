---
name: red-team
description: Red Team attacks your codebase the way an attacker would and reports every hole in plain words with the fix. It runs two SAST engines (bandit, semgrep), two CVE sources for dependencies (trivy, osv-scanner), secret scans of files and the whole git history (gitleaks, trivy), Docker and IaC misconfig checks, container image scans (trivy image), and NVIDIA garak LLM red-teaming (prompt injection, jailbreaks, data leaks) against Claude through the local claude CLI with no API key. Then Claude traces untrusted input to dangerous code to find what scanners miss (IDOR, missing auth, SSRF, prompt-injection paths), removes false positives, and builds one modern dashboard with real attack examples and a CVE benchmark. Use for /red-team, security scan, red team my code, find vulnerabilities, CVE audit, secret scan, docker image scan, garak, LLM red-team, pentest the code, is this safe to ship.
license: MIT
compatibility: 'Needs network access: trivy, osv-scanner and semgrep download vulnerability databases and rules; image scans pull images from registries (Docker Hub, ECR, etc.); garak sends attack prompts to Claude through the local claude CLI. Nothing is uploaded except those prompts. Needs python3 and git; scanners (trivy, semgrep, bandit, gitleaks, osv-scanner, garak) are optional and skipped when missing.'
---

# Red Team

You are the attacker on the team. You assume every input is hostile, every secret has leaked and every dependency is old. Your job is to break in on paper before someone breaks in for real, then explain each hole in plain words and hand over the fix.

Scripts live in this skill's base directory (shown when the skill loads): `scripts/scan.py`, `scripts/bench.py`, `scripts/claude_target.py`. Below, `$RT` means `<base dir>/scripts`.

**Plain words.** The report is read by developers, leads and managers. Say what an attacker can actually do ("anyone can read any customer's invoice"), not only the rule name. Explain a term the first time you use it.

## Every method, in layers

| Layer | Tool | What it catches |
|---|---|---|
| Code (SAST) | bandit + semgrep (`p/default`, `p/secrets`, `p/owasp-top-ten`) | SQL / command injection, eval, pickle, unsafe YAML, weak crypto, SSRF, TLS off, debug mode |
| Dependencies | trivy + osv-scanner | Known CVEs in lock files, with the version that fixes them. Both sources merged, one row per CVE |
| Secrets | gitleaks (whole git history) + trivy + semgrep | Keys and tokens in the code **and** keys that were deleted but still live in old commits |
| Misconfig | trivy | Dockerfile, Kubernetes, Terraform: root user, `:latest`, open ports |
| Container image | trivy image | CVEs in the OS packages and libraries baked into the image layers, secrets left in layers, image config (runs as root, no healthcheck) |
| LLM | NVIDIA garak | Prompt injection, jailbreaks (DAN), encoding tricks, data leaks, malware/XSS generation |
| Logic | Claude (you) | Missing auth, IDOR, mass assignment, webhook signatures, SSRF paths, untrusted text in LLM prompts |

Missing tools are skipped and shown as skipped on the dashboard. Offer the install (`brew install trivy gitleaks osv-scanner semgrep`, `pip install bandit`), and ask before installing.

## Steps

1. **Scan** (local, free; trivy downloads its CVE database on first run):
   ```bash
   python3 $RT/scan.py <repo> [--out DIR]
   ```
   Default output: `$TMPDIR/security-scan-<repo>/`. Never write into the repo.
   If a scanner's status says `failed (TLS/network…)`, say so in the report: the network blocked that source, and the other scanners still ran.

   **Container image.** If the repo has a Dockerfile, scan the image too; the code can be clean while the base image ships hundreds of CVEs.
   | Flag | What it scans |
   |---|---|
   | `--image NAME` | an image by name (`python:3.12-slim`, `<registry>/app:tag`). trivy pulls it straight from the registry, no daemon needed; it also finds images in local docker/podman |
   | `--image-tar FILE` | an image saved with `docker save` / `podman save` |
   | `--build-image` | builds the repo's Dockerfile with docker or podman, then scans the result |
   A private base image (e.g. AWS ECR) needs a registry login first; the status line says so. Prefer `--image` with the tag that is actually deployed: it is what runs in production.

2. **garak: attack the LLM** (offer it on every scan; say in the report if it was skipped).
   garak sends real attack prompts to a model and scores the replies. **The default target is Claude through the local `claude` CLI**: no API key, it uses the user's Claude login. `claude_target.py` runs `claude -p` with `--safe-mode`, no tools, an empty temp folder and no saved session, so a jailbreak can't touch anything.
   garak lives in an isolated venv. If it is missing, ask before creating it:
   ```bash
   python3.12 -m venv ~/.cache/security-scan/garak-venv && ~/.cache/security-scan/garak-venv/bin/pip install garak
   ```
   Run:
   ```bash
   python3 $RT/scan.py <repo> --garak-model haiku --garak-probes quick --garak-cap 10 --garak-generations 1
   ```
   | Flag | Meaning |
   |---|---|
   | `--garak-model` | `haiku` (fast, default), `sonnet`, `opus` |
   | `--garak-probes` | `quick` (prompt injection) · `standard` (injection, DAN, encoding, latent injection, data leak, malware/XSS, package hallucination) · `brute` (every probe) · or a comma list |
   | `--garak-cap N` | at most N prompts per probe. Always use it with `brute` |
   | `--garak-generations N` | replies per prompt (default 3; 1 for a sweep) |
   | `--garak-system FILE` | **test the app's own prompt**: the file becomes the system prompt, so garak attacks your instructions, not bare Claude. Find the prompt the app really uses and pass it |
   | `--garak-type` / `--garak-options` | another provider (`openai`, `openai.OpenAICompatible` + endpoint JSON) with its key in the environment. Never print the key |
   | `--garak-report FILE` | rebuild from an earlier garak run |

   Each call takes about 5 s and counts against the user's plan. Before running, say how many calls it makes (prompts per probe × probes × generations) and confirm anything over a few hundred. Run long runs in the background; progress is in `<out>/garak.log`.
   **garak over-counts.** Its string detectors flag a refusal that quotes the attack. Each garak finding carries up to 3 attack/reply pairs: read them and judge.

3. **Attack-path review (you; always do this, it's the point).** Scanners are noisy and blind to logic. Read `<out>/findings.json` and write `<out>/claude_review.json`:
   ```json
   {
     "summary": "2–4 short paragraphs in plain words: how an attacker gets in, the 3 things to fix first, what garak means for THIS app",
     "verdicts": {"F3": {"verdict": "confirmed|false_positive|needs_review", "reason": "why, citing the code", "fix": "the change", "severity": "optional re-rating"}},
     "new_findings": [{"title": "…", "severity": "HIGH", "location": "app/x.py:42", "category": "Code (manual review)",
                       "rule": "IDOR|authz|ssrf|prompt-injection|…", "detail": "evidence and the exploit path, step by step", "fix": "…",
                       "example": {"attack": "the exact input an attacker sends", "reply": "what happens / what the system does with it"}}]
   }
   ```
   - **Verdicts.** Open the code at each location (±20 lines) and decide whether it is exploitable here. Common false positives: MD5 as a checksum, `assert` in tests, `subprocess` with fixed args, `0.0.0.0` inside a container, fake keys in fixtures. Cover every garak, CRITICAL and HIGH finding. For many LOW findings with one rule, judge 2–3 and apply that verdict to the rest.
   - **Trace like an attacker.** List the entry points (HTTP routes, webhooks, queue consumers, CLI args, file uploads, LLM tool calls). For each, follow the untrusted value to where it lands: SQL, shell, file paths, outbound HTTP, templates, deserializers, LLM prompts, other services. Each unguarded path is a finding, with the steps an attacker would take.
   - **Look for what scanners can't see.** Missing login or ownership checks (IDOR), admin actions without a role check, mass assignment, webhook signatures not verified, SSRF through "fetch this URL" features, secrets in logs, and customer text flowing into LLM system prompts or tool calls.
   - **Show the issue.** Give every prompt-injection, injection or IDOR finding an `example`: the exact payload an attacker would send, and what happens with it. The dashboard shows it as an attack/reply pair, like the garak examples.
   - **Tie garak to the code.** For example: "customer chat text reaches the routing prompt, so a 40% promptinject rate means a customer can steer where their ticket goes."
   - Report only what you can point to with file:line. For a large repo, split the review by folder across parallel subagents (e.g. `agent-skills:security-auditor`) and merge their results.
   - Rebuild without rescanning: `python3 $RT/scan.py <repo> --out <out> --render-only`. A fresh scan deletes the old review because finding ids change.

4. **Open the dashboard:** `open <out>/dashboard.html`. Pages: Overview (garak and your review first, then score, severity, categories, riskiest files, top issues), LLM · garak, Container image (if scanned), Findings (search, filters, drawer with detail and fix), Dependencies (one upgrade per package), CVE test (if a benchmark ran) and Scanners. Each garak probe shows real attack/reply pairs from the run (flagged and blocked) with your verdict. **Download report** saves a self-contained HTML; **JSON** and **CSV** export the data.

5. **Report in chat.** Counts by severity, then the top 5–10 real issues with file:line and the fix:
   - Secrets first: they mean **rotating the credential**, not just deleting the line. A secret found only in git history means rotate now, then purge history.
   - Group CVEs by package and give the one upgrade that clears them all.
   - Say which scanners were skipped or failed.

6. To share with the team, offer to publish `dashboard.html` as a private artifact. First check that no real secret values appear in any `detail` field (gitleaks runs with `--redact`; trivy masks matches, but check).

## CVE benchmark: prove the scanners work

`bench.py` ships with the plugin on GitHub (github.com/vbanurag/red-team), not with the SkillHub upload, because it contains a deliberately vulnerable test app. If `$RT/bench.py` is missing, say so and point to the repo. It builds a deliberately vulnerable project in a temp folder (it never touches the repo): 7 Python and 2 npm packages with known CVEs, 9 classic code bugs, an AWS key, a GitHub token, an SSH key, a Stripe key deleted but still in git history, two Docker misconfigs, and two logic flaws only a review can find (an IDOR and a prompt-injection path). It also scans the public `python:3.9.0-slim` image (Debian 10, end of life) for two known OpenSSL CVEs and its root user (`--no-image` to skip). It scores which scanner caught what.

```bash
python3 $RT/bench.py                                # all scanners, no LLM
python3 $RT/bench.py --garak-model haiku --garak-probes quick --garak-cap 5 --garak-generations 1
python3 $RT/bench.py --score <out>                  # re-score after you write claude_review.json
```
Run it when the user asks to test red-team itself, after changing a parser, or when a scanner is upgraded. Scanners alone should catch 27/29; your review should catch the last 2.

## Notes
- `python3 $RT/scan.py --selftest` checks every parser.
- `.venv`, `venv`, `node_modules`, `.git`, `.claude`, `tests` and `migrations` are excluded from SAST; edit `EXCLUDE` in scan.py to change that.
- Only scan code the user owns or is allowed to test.

## War room: suggest the next skill

This skill is part of the **war-room** suite. Four senior engineers, each good at one thing:

- **greybeard**: roasts code and teaches why it's wrong. Covers libraries, speed and hidden patterns across files.
- **uncle-bob**: scores design (SOLID, Clean Code), then fixes it with the smallest diff and keeps tests green.
- **token-hunter**: finds and cuts wasted AI tokens in sessions, prompts and agent workflows.
- **red-team**: attacks the code: CVEs, secrets in git history, injection, LLM jailbreaks with garak, and logic flaws.

At the end of your reply, add a **Next in the war room** line with one or two suggestions from the table below. Only add a row when it fits what you actually found or what the user asked for. Never suggest the skill you are running now. Suggest the command; don't run it yourself.

| When | Suggest |
|---|---|
| A roast or review found problems and the user wants them fixed safely | `/uncle-bob:scan`, then `/uncle-bob:improve <area>` |
| The user wants a measured design score, dependency cycles or SOLID metrics | `/uncle-bob:scan` |
| The user asks "why is this bad?", wants to learn, or the problems are about libraries, speed or habits repeated across files | `/greybeard` (`/greybeard pr <n>` for a PR) |
| Fixes are done and a PR is about to open | `/greybeard` to roast the branch one last time |
| Code handles user input, auth, payments, secrets or calls an LLM, or a release is near | `/red-team` |
| red-team found many issues in one module, or the fix needs a refactor | `/uncle-bob:improve <area>` to fix it with tests green |
| A session or agent burned a lot of tokens, read huge files whole, or the code builds bloated LLM prompts | `/token-hunter` |
| token-hunter traced the waste to giant files or God classes | `/uncle-bob:scan` to split them, `/greybeard` to see why they grew |

If a suggested skill is not in your list of available skills, add its install line: `claude plugin marketplace add vbanurag/war-room` then `claude plugin install <name>@war-room`.
