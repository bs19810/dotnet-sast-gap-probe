#!/usr/bin/env python3
"""Score a SAST scan (findings as a tab-separated file) against the @expect markers in this repo.

Every sink line in the C# sources carries a marker:
    // @expect <rule-id> <TP|SAFE> <case-id> <engine|rule>:<topic>
TP   = the line is vulnerable; the rule MUST report it      -> hit = TP,  miss = FN
SAFE = the line is not vulnerable; the rule MUST NOT report -> hit = FP,  miss = TN
A finding of a probed rule on a line with no matching marker is reported as UNLABELED
(usually a duplicate / mis-anchored report, sometimes a real FP).

usage: scorecard.py <repo-root> <findings.tsv> [--md out.md]
findings.tsv columns: ruleId, severity, cwe, title, path, line, col, endLine, endCol, nodeId, message
"""
import collections
import os
import re
import sys

MARK = re.compile(r'//\s*@expect\s+(\S+)\s+(TP|SAFE)\s+(\S+)\s+(\S+)')
SKIP_DIRS = {"bin", "obj", ".git", "tools", ".vs"}


def load_markers(root):
    marks = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            if not f.endswith(".cs"):
                continue
            path = os.path.join(d, f)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                for no, text in enumerate(fh, 1):
                    m = MARK.search(text)
                    if m:
                        kind, topic = m.group(4).split(":", 1) if ":" in m.group(4) else ("?", m.group(4))
                        marks.append(dict(file=rel, line=no, rule=m.group(1), expect=m.group(2),
                                          id=m.group(3), layer=kind, topic=topic))
    return marks


def load_findings(tsv):
    out = []
    with open(tsv, encoding="utf-8") as fh:
        for raw in fh:
            c = raw.rstrip("\n").split("\t")
            if len(c) < 6:
                continue
            out.append(dict(rule=c[0], file=c[4].replace("\\", "/"), line=int(c[5]),
                            msg=c[10] if len(c) > 10 else ""))
    return out


def same_file(finding_path, marker_rel):
    return finding_path == marker_rel or finding_path.endswith("/" + marker_rel)


def main():
    args = sys.argv[1:]
    md_out = None
    if "--md" in args:
        i = args.index("--md")
        md_out = args[i + 1]
        del args[i:i + 2]
    if len(args) != 2:
        sys.exit(__doc__)
    root, tsv = args
    marks = load_markers(root)
    finds = load_findings(tsv)
    probed = {m["rule"] for m in marks}

    used = set()
    rows = []
    for m in marks:
        hits = [i for i, f in enumerate(finds)
                if f["rule"] == m["rule"] and f["line"] == m["line"] and same_file(f["file"], m["file"])]
        used.update(hits)
        if m["expect"] == "TP":
            status = "TP" if hits else "FN"
        else:
            status = "FP" if hits else "TN"
        rows.append(dict(m, status=status))

    unlabeled = [f for i, f in enumerate(finds) if i not in used and f["rule"] in probed]
    other_rules = [f for f in finds if f["rule"] not in probed]

    out = []
    p = out.append
    p("# Gap-probe scorecard\n")
    tot = collections.Counter(r["status"] for r in rows)
    p(f"Cases: {len(rows)}  |  TP {tot['TP']}  FN {tot['FN']}  FP {tot['FP']}  TN {tot['TN']}  "
      f"|  unlabeled findings {len(unlabeled)}\n")

    p("## Per rule\n")
    p("| rule | TP | FN | FP | TN | recall | FP-rate |")
    p("|---|---|---|---|---|---|---|")
    for rule in sorted(probed):
        c = collections.Counter(r["status"] for r in rows if r["rule"] == rule)
        pos, neg = c["TP"] + c["FN"], c["FP"] + c["TN"]
        rec = f"{c['TP'] / pos:.0%}" if pos else "-"
        fpr = f"{c['FP'] / neg:.0%}" if neg else "-"
        p(f"| {rule} | {c['TP']} | {c['FN']} | {c['FP']} | {c['TN']} | {rec} | {fpr} |")

    p("\n## Per layer (engine = data-flow, rule = sinks/sources/barriers)\n")
    p("| layer | TP | FN | FP | TN |")
    p("|---|---|---|---|---|")
    for layer in sorted({r["layer"] for r in rows}):
        c = collections.Counter(r["status"] for r in rows if r["layer"] == layer)
        p(f"| {layer} | {c['TP']} | {c['FN']} | {c['FP']} | {c['TN']} |")

    gaps = [r for r in rows if r["status"] in ("FN", "FP")]
    p(f"\n## Gaps ({len(gaps)})\n")
    p("| status | case | rule | layer:topic | location |")
    p("|---|---|---|---|---|")
    for r in sorted(gaps, key=lambda r: (r["status"], r["layer"], r["rule"], r["id"])):
        p(f"| **{r['status']}** | {r['id']} | {r['rule']} | {r['layer']}:{r['topic']} | {r['file']}:{r['line']} |")

    if unlabeled:
        p(f"\n## Unlabeled findings of probed rules ({len(unlabeled)})\n")
        p("| rule | location | message |")
        p("|---|---|---|")
        for f in sorted(unlabeled, key=lambda f: (f["rule"], f["file"], f["line"])):
            p(f"| {f['rule']} | {f['file']}:{f['line']} | {f['msg']} |")

    if other_rules:
        p(f"\n## Findings of other (unprobed) rules ({len(other_rules)})\n")
        for f in sorted(other_rules, key=lambda f: (f["rule"], f["file"], f["line"])):
            p(f"- {f['rule']} @ {f['file']}:{f['line']}")

    p("\n## All cases\n")
    p("| status | case | rule | expect | layer:topic | location |")
    p("|---|---|---|---|---|---|")
    for r in sorted(rows, key=lambda r: (r["rule"], r["id"])):
        p(f"| {r['status']} | {r['id']} | {r['rule']} | {r['expect']} | {r['layer']}:{r['topic']} | {r['file']}:{r['line']} |")

    text = "\n".join(out) + "\n"
    print(text)
    if md_out:
        with open(md_out, "w", encoding="utf-8") as fh:
            fh.write(text)


if __name__ == "__main__":
    main()
