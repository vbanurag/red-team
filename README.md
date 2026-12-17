<p align="center"><img src=".claude-plugin/icon.png" width="96" alt="Red Team"></p>
<h1 align="center">Red Team</h1>
<p align="center"><b>Attack your own code before someone else does.</b></p>

Claude Code plugin, part of [War Room](https://github.com/vbanurag/war-room). `/red-team` throws every method it has at a codebase, checks each hit in context, throws out the false alarms, and explains every real hole in plain words with the fix.

![Overview](docs/screenshots/overview.png)

## Every method, in layers

| Layer | Tools | Catches |
|---|---|---|
| Code | bandit, semgrep (default, secrets, OWASP Top 10 rules) | SQL and shell injection, eval, pickle, unsafe YAML, weak crypto, SSRF, TLS off, debug mode |
| Dependencies | trivy + osv-scanner | Known CVEs, merged across both sources, with the one upgrade that fixes each package |
| Secrets | gitleaks over **the whole git history**, trivy, semgrep | Live keys, and keys you deleted that still sit in old commits |
| Config | trivy | Docker, Kubernetes and Terraform mistakes |
| Container image | trivy image | CVEs in the OS packages and libraries inside the image, secrets left in layers, image config. Pulls by name with no Docker daemon, reads a saved tarball, or builds your Dockerfile with docker or podman |
| LLM | [NVIDIA garak](https://github.com/NVIDIA/garak) | Prompt injection, jailbreaks, encoding tricks, data leaks. Runs against Claude through your local `claude` login, no API key, and can wrap your app's real system prompt |
| Logic | Claude | Traces untrusted input from every entry point to SQL, shell, files, HTTP and LLM prompts. Finds missing auth, IDOR, SSRF paths and prompt-injection paths that no scanner sees |

## Proven against real CVEs

`bench.py` builds a deliberately vulnerable app in a temp folder and scans it:

- 9 known CVEs: PyYAML, Jinja2, requests, urllib3, Django, Flask, Pillow, lodash and minimist
- 9 classic code bugs
- 4 secrets, one of them deleted but still in git history
- 2 Docker mistakes
- 2 logic flaws (an IDOR and a prompt-injection path)

It also scans the public `python:3.9.0-slim` image for two known OpenSSL CVEs and its root user. The scanners catch 27/29; Claude's review catches the last 2.

![CVE test](docs/screenshots/bench.png)

## Dashboard

| LLM red-team: real attack and reply for every probe | Container image: CVEs per package, with the upgrade |
|---|---|
| ![garak](docs/screenshots/llm.png) | ![Container image](docs/screenshots/image.png) |
| **Findings**: search, filters, detail drawer with example exploits | **Dependencies**: one upgrade per package clears its CVEs |
| ![Findings](docs/screenshots/findings.png) | ![Dependencies](docs/screenshots/deps.png) |

Sample screenshots come from the built-in benchmark app (`bench.py`), not from a real codebase.

## Usage

```
/red-team                      # scan this repo, review every finding, open the dashboard
/red-team with garak           # also attack the app's LLM prompt with NVIDIA garak
/red-team benchmark            # prove the scanners work on the planted-CVE app
```

Under the hood:

```bash
python3 skills/red-team/scripts/scan.py <repo> [--image my-app:1.4 | --image-tar app.tar | --build-image] [--garak-model haiku --garak-probes quick|standard|brute --garak-cap 10 --garak-system app_prompt.txt]
python3 skills/red-team/scripts/bench.py [--garak-model haiku --garak-probes quick --garak-cap 5]
```

The dashboard has these pages: Overview, LLM · garak (every probe shows real attack/reply pairs, flagged and blocked), Findings (search, filters, a detail drawer with example exploits), Dependencies, Container image, CVE test and Scanners. It has dark and light themes and exports to a self-contained HTML report, JSON or CSV.

## Install

```
claude plugin marketplace add vbanurag/war-room
claude plugin install red-team@war-room
```

Scanners (each is optional; a missing one is shown as skipped):

```
brew install trivy gitleaks osv-scanner semgrep && pip install bandit
python3.12 -m venv ~/.cache/security-scan/garak-venv && ~/.cache/security-scan/garak-venv/bin/pip install garak
```

garak calls count against your Claude plan. Red Team says how many calls a run makes before it starts. Only scan code you own or are allowed to test.

## License

MIT
