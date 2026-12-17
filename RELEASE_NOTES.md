# Red Team v0.2.x: break in on paper before someone breaks in for real

## The problem

Security scanners are loud and blind at the same time.

Run one on a real service and you get 2,000 alerts. Most are noise: `assert` in a test, MD5 used as a checksum, an order ID that happens to look like an API key. So people stop reading. Meanwhile the holes that actually get you breached never show up at all:

- a route that returns any customer's order to anyone who asks
- a test endpoint that was never switched off in production
- a key that was deleted from the code in 2023 but still lives in git history
- customer text pasted straight into an LLM prompt

No scanner finds those. A person who thinks like an attacker does.

## The answer

Every good team has one engineer who reads a pull request and asks "what if I send *this* instead?" Red Team is that engineer, plus every scanner worth running.

It attacks your code in layers, then checks each finding by hand before it reaches you:

| Layer | Tools | What it catches |
|---|---|---|
| Code | bandit, semgrep | SQL and command injection, `eval`, unsafe YAML and pickle, weak crypto, SSRF, debug mode |
| Dependencies | trivy, osv-scanner | Known CVEs, merged into one row per CVE, with the one upgrade that fixes them |
| Secrets | gitleaks, trivy, semgrep | Keys in the code, **and** keys deleted long ago that still live in git history |
| Config | trivy | Dockerfile, Kubernetes and Terraform mistakes: root user, `:latest`, open ports |
| Container image | trivy image | CVEs in the OS and packages of the image you actually ship |
| LLM | NVIDIA garak | Prompt injection, jailbreaks, encoding tricks, data leaks, against your app's own prompt |
| Logic | Claude | Missing login, IDOR, mass assignment, unsigned webhooks, untrusted text in LLM prompts |

## It filters out the noise

Scanners raise alerts. Red Team decides what's real.

Claude opens the code at every critical and high finding and gives a verdict: **confirmed**, **false positive** or **needs review**, with the reason and the fix. Then it traces every way into the app (routes, webhooks, queue consumers, uploads) to where the input lands, and reports each unguarded path as a new finding.

On a real 1,000-file service, 2,450 scanner alerts came down to about 20 confirmed issues, plus 6 access-control holes that no scanner saw.

## It shows you the attack

Every finding is written so a developer, a lead or a manager can understand it: "anyone can read any customer's order history", not "CWE-639".

Logic flaws and LLM issues come with the actual attack:

> **Attack:** `GET /v1/orders/logs?order_id=<someone else's order>`
> **Reply:** `200 OK` with that customer's full order timeline.

For garak, you see the real prompt it sent and what the model replied, next to Claude's verdict. That matters, because garak over-counts: a model that refuses while quoting the attack still gets flagged. You can see for yourself which ones actually broke through.

## It proves the scanners work

A scanner that silently finds nothing looks exactly like a clean codebase. So Red Team ships its own target.

`bench.py` builds a deliberately vulnerable app in a temp folder: 9 packages with known CVEs, 9 classic code bugs, live-looking keys (one deleted but still in git history), Docker misconfigs, an old Debian base image, and two logic flaws only a reviewer can find. Then it scores which tool caught what.

**Score: 29 / 29.** The scanners catch 27, and Claude's review catches the last 2.

## The dashboard

One self-contained HTML page, dark or light:

- **Overview:** Claude's summary first, then the score, severity split, riskiest files and top issues
- **LLM · garak:** every probe with real attack and reply pairs
- **Findings:** search, filter, and a side panel with the detail, the verdict and the fix
- **Dependencies:** one upgrade per package that clears all its CVEs
- **Container image:** CVEs and misconfigs in the image
- **CVE test:** which scanner caught which planted issue
- **Scanners:** what ran, what was skipped, and what failed (with the reason)

Export it as HTML, JSON or CSV. Secret values are masked everywhere, so the report is safe to share.

## New in v0.2.x

**v0.2.0**
- **Container image scans.** `--image NAME` pulls an image from a registry, `--image-tar FILE` scans a saved tarball, and `--build-image` builds the repo's Dockerfile with Docker or Podman, then scans it.
- **Attack examples.** LLM findings show the real attack and reply pairs; logic findings carry an example exploit.
- The CVE benchmark now includes an image test (29 items, up from 26).
- Clearer status when something can't run, for example "start Podman with `podman machine start`" or "log in to your private registry".

**v0.2.1**
- Fixed the SKILL.md header so strict YAML parsers (and skill hubs) can read it.

**v0.2.2**
- **garak gets only the environment it needs.** Before, it saw every variable in your shell, tokens included. Now it gets system basics, proxy settings and Claude's own login. Pass a provider key with `--garak-env NAME`.
- Network use is declared up front: which tools go online and that only garak's attack prompts leave your machine.
- The skill-hub zip leaves out the deliberately vulnerable benchmark app. It stays in this repo.

**Earlier fixes in 0.1.x**
- bandit printed full secret values into the report; they are now masked.
- osv-scanner reported "ok" while it had silently failed; failures now show as failed.
- Secrets found by semgrep were filed under "Code"; they are now under "Secrets".

## Install

```
claude plugin marketplace add vbanurag/red-team
claude plugin install red-team@red-team
```

Restart Claude Code, then run `/red-team` in any repo you own.

**Needs:** Python 3, and as many scanners as you have: `brew install trivy gitleaks osv-scanner semgrep` and `pip install bandit`. Missing tools are skipped and marked on the dashboard. garak runs in its own venv; Red Team offers to set it up the first time.

**Only scan code you own or are allowed to test.**

---

*Somebody is going to try your endpoints with someone else's ID. Better that it's Red Team, today.*
