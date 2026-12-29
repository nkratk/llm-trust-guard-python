import json, os, re, sys

m = json.load(open("published-claims.json"))
readme = open("README.md", encoding="utf-8").read()
lines = readme.split("\n")
out, checked = [], 0

for c in m.get("claims", []):
    checked += 1
    if c["pattern"] not in readme:
        out.append(f"ERR|claim no longer present in README.md: {c['pattern'][:90]!r}")
        continue
    if c.get("kind") == "prose":
        if not c.get("reason"):
            out.append(f"ERR|kind=prose needs a reason: {c['pattern'][:60]}")
        continue
    ref = c.get("enforcedBy")
    if not ref:
        out.append(f"ERR|kind=enforced with no enforcedBy: {c['pattern'][:60]}")
        continue
    if not os.path.exists(ref):
        out.append(f"ERR|claims enforcement by a file that does not exist: {ref}")
        continue
    # CI runs: pytest tests/ --ignore=tests/adversarial. Anything under
    # tests/adversarial is ungated except the one file verify.sh runs as G5.
    ungated = ref.startswith("tests/adversarial/") and not ref.endswith("test_adversarial_benchmark.py")
    if c.get("gated") is True and ungated:
        out.append(f"ERR|gated=true but {ref} is under tests/adversarial, which CI --ignore's")

# Word-boundary matched, not substring: a substring scan flags `print("Blocked:")`
# in a code sample because "locked" is inside "Blocked", and a gate that fires on
# code samples gets bypassed within a week.
vocab = m.get("vocabulary", [])
for i, line in enumerate(lines, 1):
    if not any(re.search(r"\b" + re.escape(v) + r"\b", line, re.I) for v in vocab):
        continue
    if any(c["pattern"] in line or line.strip() in c["pattern"] for c in m.get("claims", [])):
        continue
    out.append(f"ERR|README.md:{i} makes an enforcement-vocabulary claim with no manifest entry: {line.strip()[:70]}")

out.append(f"COUNT|{checked}")
print("\n".join(out))
