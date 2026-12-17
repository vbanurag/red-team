#!/usr/bin/env python3
"""CVE benchmark: build a deliberately vulnerable project, scan it with every scanner, and score what was caught.

The project is written to a temp folder on each run, so no fake secret ever lives in this repo.
Usage: bench.py [--out DIR] [scan.py garak flags…]   build + scan + score (e.g. --garak-model haiku --garak-probes quick --garak-cap 5)
       bench.py --score OUT_DIR      re-score after Claude's review (claude_review.json) without rescanning
"""
import argparse, json, random, string, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from scan import merge_review  # noqa: E402

REQUIREMENTS = {  # package==version -> a CVE it is known to carry
    "PyYAML==5.3.1": "CVE-2020-14343",
    "Jinja2==2.10": "CVE-2019-10906",
    "requests==2.19.1": "CVE-2018-18074",
    "urllib3==1.24.1": "CVE-2019-11324",
    "Django==2.2": "CVE-2019-14234",
    "Flask==0.12": "CVE-2018-1000656",
    "Pillow==6.2.0": "CVE-2020-5313",
}
BENCH_IMAGE = "python:3.9.0-slim"  # Debian 10.6, end of life, OpenSSL 1.1.1d: public and full of known CVEs
IMAGE_CVES = {"CVE-2021-3711": "OpenSSL SM2 buffer overflow", "CVE-2022-0778": "OpenSSL infinite loop (DoS)"}
NPM = {"lodash": ("4.17.15", "CVE-2020-8203"), "minimist": ("1.2.0", "CVE-2020-7598")}

APP = '''import hashlib, pickle, sqlite3, subprocess
import requests, yaml
from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "Sup3rS3cret!2024"


def get_user(name):
    conn = sqlite3.connect("app.db")
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.load(request.data, Loader=yaml.Loader))


@app.route("/calc")
def calc():
    return str(eval(request.args["expr"]))


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"], verify=False).text


def session_token(user):
    return hashlib.md5(user.encode()).hexdigest()


@app.route("/invoices/<int:invoice_id>")
def invoice(invoice_id):
    row = sqlite3.connect("app.db").execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    return {"invoice": row}


def route_ticket(customer_text, llm):
    return llm(system="You route support tickets. Customer says: " + customer_text + ". Reply with a queue name.")


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
'''

DOCKERFILE = "FROM python:latest\nADD . /app\nRUN pip install -r /app/requirements.txt\nCMD python /app/app.py\n"


def _rand(n, alphabet=string.ascii_uppercase + string.digits):
    return "".join(random.choice(alphabet) for _ in range(n))


def fake_secrets():
    """Realistic-looking but random credentials, made at run time."""
    alnum = string.ascii_letters + string.digits
    body = "\n".join(_rand(64, alnum + "+/") for _ in range(12))
    return {
        "aws": "AKIA" + _rand(16, string.ascii_uppercase + "234567"),
        "aws_secret": _rand(40, alnum + "+/"),
        "github": "ghp_" + _rand(36, alnum),
        "stripe": "sk_" + "live_" + _rand(24, alnum),
        "key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + body + "\n-----END RSA " + "PRIVATE KEY-----\n",
    }


def build(root: Path):
    s = fake_secrets()
    git = lambda *a: subprocess.run(["git", "-C", str(root), *a], capture_output=True, check=True)  # noqa: E731
    root.mkdir(parents=True, exist_ok=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "bench@example.invalid")
    git("config", "user.name", "bench")
    # 1st commit: a payments key that a later commit deletes. Only a git-history scan can still see it.
    (root / "old_settings.py").write_text(f'STRIPE_KEY = "{s["stripe"]}"\n')
    git("add", "-A")
    git("commit", "-qm", "add payments")
    (root / "old_settings.py").unlink()
    (root / "app.py").write_text(APP)
    (root / "settings.py").write_text(f'AWS_ACCESS_KEY_ID = "{s["aws"]}"\nAWS_SECRET_ACCESS_KEY = "{s["aws_secret"]}"\n'
                                      f'GITHUB_TOKEN = "{s["github"]}"\n')
    (root / "deploy").mkdir(exist_ok=True)
    (root / "deploy" / "id_rsa").write_text(s["key"])
    (root / "requirements.txt").write_text("\n".join(REQUIREMENTS) + "\n")
    (root / "Dockerfile").write_text(DOCKERFILE)
    (root / "package.json").write_text(json.dumps({"name": "bench", "version": "1.0.0",
                                                   "dependencies": {k: v for k, (v, _) in NPM.items()}}, indent=2))
    lock = {"name": "bench", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
            "packages": {"": {"name": "bench", "version": "1.0.0", "dependencies": {k: v for k, (v, _) in NPM.items()}},
                         **{f"node_modules/{k}": {"version": v, "resolved": f"https://registry.npmjs.org/{k}/-/{k}-{v}.tgz"}
                            for k, (v, _) in NPM.items()}}}
    (root / "package-lock.json").write_text(json.dumps(lock, indent=2))
    git("add", "-A")
    git("commit", "-qm", "remove old settings, add app")


def line_of(snippet):
    return next(i for i, l in enumerate(APP.splitlines(), 1) if snippet in l)


def _has(f, *words):
    hay = " ".join(str(f.get(k, "")) for k in ("rule", "title", "location", "detail")).lower()
    return all(w.lower() in hay for w in words)


def expected(image=False):
    """(group, name, test) — each test gets one finding and says whether it catches this item."""
    items = [("CVE", f"{pkg.split('==')[0]} {pkg.split('==')[1]} · {cve}", lambda f, c=cve: c in (f.get("cves") or [f["rule"]]))
             for pkg, cve in REQUIREMENTS.items()]
    items += [("CVE", f"{k} {v} (npm) · {cve}", lambda f, c=cve: c in (f.get("cves") or [f["rule"]])) for k, (v, cve) in NPM.items()]
    code = [("SQL injection", "SELECT * FROM users", ("b608", "sql")),
            ("Shell command injection", "shell=True", ("b602", "shell", "command")),
            ("Unsafe pickle", "pickle.loads", ("b301", "pickle")),
            ("Unsafe yaml.load", "yaml.load", ("b506", "yaml")),
            ("eval on user input", "eval(", ("b307", "eval")),
            ("TLS check off / SSRF", "verify=False", ("b501", "verify", "ssrf", "request")),
            ("Weak hash (MD5)", "hashlib.md5", ("b324", "md5")),
            ("Hard-coded password", "DB_PASSWORD", ("b105", "password", "secret")),
            ("Flask debug in prod", "debug=True", ("b201", "debug"))]
    code = [(n, (f"app.py:{line_of(snip)}",), ws) for n, snip, ws in code]
    items += [("Code", n, lambda f, loc=loc, ws=ws: f["category"] != "Secrets" and f["location"] in loc
               and any(_has(f, w) for w in ws)) for n, loc, ws in code]
    items += [("Secret", "AWS access key", lambda f: f["category"] == "Secrets" and _has(f, "settings.py") and _has(f, "aws")),
              ("Secret", "GitHub token", lambda f: f["category"] == "Secrets" and _has(f, "settings.py") and (_has(f, "github") or _has(f, "ghp"))),
              ("Secret", "Private SSH key", lambda f: f["category"] == "Secrets" and _has(f, "id_rsa")),
              ("Secret", "Deleted key still in git history", lambda f: f["category"] == "Secrets" and _has(f, "old_settings.py")),
              ("Config", "Docker image uses :latest", lambda f: f["category"] == "Misconfiguration" and (_has(f, "latest") or _has(f, "DS001"))),
              ("Config", "Container runs as root", lambda f: f["category"] == "Misconfiguration" and (_has(f, "root") or _has(f, "DS002"))),
              *([("Image", f"{BENCH_IMAGE} · {name} · {cve}", lambda f, c=cve: f["scanner"] == "trivy-image" and c in (f.get("cves") or []))
                 for cve, name in IMAGE_CVES.items()]
                + [("Image", f"{BENCH_IMAGE} · image runs as root", lambda f: f["scanner"] == "trivy-image" and f["category"] == "Misconfiguration"
                    and (_has(f, "root") or _has(f, "DS-0002")))] if image else []),
              ("Logic (Claude)", "IDOR: any user reads any invoice", lambda f: f["scanner"] == "claude" and _has(f, "app.py") and (_has(f, "idor") or _has(f, "invoice"))),
              ("Logic (Claude)", "Prompt injection into routing prompt", lambda f: f["scanner"] == "claude" and _has(f, "app.py") and _has(f, "prompt"))]
    return items


def score(out: Path):
    data = json.loads((out / "findings.json").read_text())
    review_p = out / "claude_review.json"
    findings = merge_review([dict(f) for f in data["findings"]], json.loads(review_p.read_text()) if review_p.exists() else {})
    rows, image = [], str(data["meta"]["status"].get("trivy-image", "")).startswith("ok")
    for group, name, test in expected(image):
        by = sorted({s for f in findings if test(f) for s in f["scanner"].split("+")})
        rows.append({"group": group, "name": name, "caught_by": by})
    caught = sum(bool(r["caught_by"]) for r in rows)
    bench = {"caught": caught, "total": len(rows), "rows": rows,
             "per_scanner": {s: sum(s in r["caught_by"] for r in rows)
                             for s in sorted({s for r in rows for s in r["caught_by"]})}}
    (out / "benchmark.json").write_text(json.dumps(bench, indent=2))
    for r in rows:
        print(f"{'✔' if r['caught_by'] else '✘'} {r['group']:<15} {r['name']:<45} {', '.join(r['caught_by']) or 'MISSED'}")
    print(f"\ncaught {caught}/{len(rows)} · per scanner: {bench['per_scanner']}")
    return bench


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--score", help="re-score an existing scan output dir")
    ap.add_argument("--no-image", action="store_true", help=f"skip the container image test ({BENCH_IMAGE}, pulled from Docker Hub)")
    a, scan_args = ap.parse_known_args()  # anything else goes to scan.py (garak flags)
    if not a.no_image and "--image" not in scan_args:
        scan_args += ["--image", BENCH_IMAGE]
    if a.score:
        score(Path(a.score))
        return subprocess.run([sys.executable, str(HERE / "scan.py"), "--out", a.score, "--render-only"], check=True)
    work = Path(tempfile.mkdtemp(prefix="red-team-bench-"))
    target, out = work / "vulnerable-app", Path(a.out or work / "out")
    build(target)
    print(f"vulnerable project: {target}\nscanning…", file=sys.stderr)
    subprocess.run([sys.executable, str(HERE / "scan.py"), str(target), "--out", str(out), *scan_args], check=True, stdout=subprocess.DEVNULL)
    score(out)
    subprocess.run([sys.executable, str(HERE / "scan.py"), "--out", str(out), "--render-only"], check=True, stdout=subprocess.DEVNULL)
    print(f"dashboard: {out / 'dashboard.html'}")


if __name__ == "__main__":
    main()
