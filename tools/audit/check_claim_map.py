#!/usr/bin/env python3
"""The review packet's claim map, checked against the tree (V4-14b).

docs/review/CLAIMS.md maps every security requirement -- spec-v2 §4 (P1-P13)
and the deployment spec's §5 (D1-D14) -- to the evidence that pins it. A map
that names a test check, a mutation or a proof that no longer exists tells a
reviewer something false, and nothing else in the tree would notice. This
does, in both directions:

  - every requirement in both specs has exactly one entry, whose heading
    carries the requirement's own bold title (so a renumbered or retitled
    requirement breaks the map instead of silently mis-pointing it);
  - every entry cites at least one piece of evidence and says what it does
    NOT establish;
  - every cited piece of evidence exists:
      check `T` "text"    T is a registered CTest and "text" appears verbatim
                          in T's source file
      mutation `vNN ID`   tools/mutations/spec_vNN.txt has a line for ID
      proverif "query"    formal/run.sh expects that exact result string
      fuzz `name`         tests/fuzz/fuzz_<name>.c exists
      tool `path`         the file exists
      ci `job`            some workflow names that job
  - and (V4-38) the packet's front page states the audit register's size
    and range, and the deployment spec's errata count, as those documents
    hold them;
  - and (V4-44) the documents state the constant-time and secure-memory
    site counts their gates' lists hold.

Usage: check_claim_map.py <repo>
"""
import glob
import os
import re
import sys

ok = True


def report(name, good, detail=""):
    global ok
    print("  %-5s %-44s %s" % ("ok" if good else "FAIL", name, detail))
    if not good:
        ok = False


def spec_titles(path, heading, count_stop):
    """The bold titles of a numbered requirement list under `heading`."""
    text = open(path, encoding="utf-8").read()
    i = text.find(heading)
    if i < 0:
        return None
    j = text.find(count_stop, i + len(heading))
    body = text[i:j if j > 0 else len(text)]
    titles = {}
    # A bold title can wrap onto the next line (D4 does), so the match spans
    # newlines and the whitespace is collapsed.
    for m in re.finditer(r'^(\d+)\. \*\*(.+?)\*\*', body, re.M | re.S):
        titles[int(m.group(1))] = re.sub(r'\s+', ' ', m.group(2)).rstrip('.').strip()
    return titles


def norm(s):
    """Titles compare without Markdown backticks and trailing punctuation."""
    return re.sub(r'\s+', ' ', s.replace('`', '')).strip().rstrip('.:,')


def packet_counts():
    """The packet's front page states how many findings the register holds and
    how many errata the deployment spec lists. Both drifted once (audit F110),
    were fixed by hand, and drifted again: V4-38 found "117 findings
    (F1-F119)" against a register of 119 (F0-F119, no F16 was ever assigned)
    and "46 errata" against 48. A count no gate reads is a count that rots, so
    both are now read from the documents they describe. Each sentence must be
    FOUND, so rewording it fails here rather than retiring the check."""
    audit = open("docs/v4/audit.md", encoding="utf-8").read()
    ids = sorted(int(n) for n in re.findall(r'^\| \*{0,2}F(\d+)\b', audit, re.M))
    spec = open("docs/mldsa-authd-spec.md", encoding="utf-8").read()
    i = spec.find("\n## 20. Errata")
    errata = re.findall(r'^\| (\d+) \|', spec[i:] if i >= 0 else "", re.M)
    page = open("docs/review/README.md", encoding="utf-8").read()
    m = re.search(r'(\d+) findings \(F(\d+)\u2013F(\d+)\)', page)
    report("the register's stated size and range", bool(ids) and bool(m) and
           (int(m.group(1)), int(m.group(2)), int(m.group(3))) == (len(ids), ids[0], ids[-1]),
           "page says %s; the register holds %d (F%d-F%d)" % (
               m.group(0) if m else "nothing matching /N findings (Fa\u2013Fb)/",
               len(ids), ids[0] if ids else -1, ids[-1] if ids else -1))
    m = re.search(r"deployment spec's \u00a720 lists (\d+) errata", page)
    report("the spec's stated errata count", bool(errata) and bool(m) and
           int(m.group(1)) == len(errata) and len(set(errata)) == len(errata),
           "page says %s; \u00a720 holds %d row(s)" % (m.group(1) if m else "nothing", len(errata)))


def open_findings():
    """The packet's front page says "The open ones are listed below". From
    V4-82 to V4-266 the list was not touched while six findings were recorded
    open, two of them Medium (audit F414): a reader of the page was told of
    none. Every row the register marks OPEN must have a row of its own in
    one of the page's tables. The sentence must be FOUND, so rewording it
    fails here rather than retiring the check. At least one open row must
    exist too: a pattern that stopped matching the register would otherwise
    find nothing to check and pass."""
    audit = open("docs/v4/audit.md", encoding="utf-8").read()
    page = open("docs/review/README.md", encoding="utf-8").read()
    still = []
    bad_rows = []
    def split_row(row):
        parts, cur, esc = [], [], False
        for ch in row:
            if esc:
                cur.append(ch)
                esc = False
            elif ch == "\\":
                cur.append(ch)
                esc = True
            elif ch == "|":
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        parts.append("".join(cur).strip())
        return parts

    legacy_open_prose = {
        "F5": "only the unmeasured wasm build keeps F5 open",
        "F15": "stays open, recorded",
        "F17": "so F17 stays open",
        "F91": "open (the bump)",
    }
    legacy_bad = []
    for line in audit.splitlines():
        if not re.match(r'^\|\s*\*{0,2}F\d+\b', line):
            continue
        cells = split_row(line)
        if len(cells) != 9:
            bad_rows.append("%s (%d cells, expected 9)" % (cells[1].strip("*"), len(cells)))
            continue
        fid = cells[1].strip("*")
        if re.search(r'(?:^|\.\s+)\*\*OPEN\b', cells[6]):
            still.append(fid)
        elif fid in legacy_open_prose:
            row_tail = cells[6] + " " + cells[7]
            if (legacy_open_prose[fid] not in row_tail
                    or re.search(r'\*\*(FIXED|CLOSED)\b', cells[6])):
                legacy_bad.append(fid)
    # ARH-01: scope lookup to the Open section ("Still open:" through the next
    # closing paragraph), not every table anywhere in README.md.
    sec_i = page.find("Still open:")
    sec_j = page.find("\nThe other four were closed", sec_i) if sec_i >= 0 else -1
    open_sec = page[sec_i:sec_j] if (sec_i >= 0 and sec_j > sec_i) else ""
    listed = set(re.findall(r'^\| (F\d+) \|', open_sec, re.M))
    missing = [f for f in still if f not in listed]
    stale = sorted((listed - set(still)) - set(legacy_open_prose), key=lambda s: int(s[1:]))
    said = "The open ones are listed below" in page
    ok = bool(still) and bool(open_sec) and not bad_rows and not legacy_bad and said and not missing and not stale
    report("every open finding is listed on the packet's front page",
           ok,
           ("malformed audit.md rows (expected 8 unescaped pipes): " + ", ".join(bad_rows) if bad_rows else
            "legacy open finding(s) changed status while still listed in docs/review/README.md: " + ", ".join(legacy_bad) if legacy_bad else
            "the register marks no row OPEN: the pattern no longer matches it" if not still else
            "docs/review/README.md Open section markers moved" if not open_sec else
            "the page no longer says its open findings are listed below" if not said else
            "open in the register and missing from docs/review/README.md Open tables: " + ", ".join(missing) if missing else
            "listed in docs/review/README.md Open tables but no longer OPEN in register: " + ", ".join(stale))
           if not ok
           else "%d open in the register (%s), each with a row" % (len(still), ", ".join(still)))


def inventory_counts():
    """Two gates pin a list of sites, and the documents say how many: the
    constant-time comparisons (tests/constant_time_sites.txt) and the
    secure-memory allocations (tests/secure_mem_sites.txt). A list grows when
    the code does (the 24 comparisons of V4-15b were 25 by V4-20), and the
    prose has to follow; until V4-44 nothing compared them. Each sentence must
    be found, so rewording one fails here rather than retiring its check."""
    def entries(path):
        return sum(1 for l in open(path, encoding="utf-8") if l.strip() and not l.lstrip().startswith("#"))
    ct, sm = entries("tests/constant_time_sites.txt"), entries("tests/secure_mem_sites.txt")
    stated = [
        ("docs/review/CLAIMS.md", r"the gate pins WHICH function compares, at (\d+) sites", ct, "constant-time sites"),
        ("docs/review/CLAIMS.md", r"`secure_mem_alloc` site in `src/` and `apps/` -- (\d+) of them", sm, "secure-memory sites"),
        ("docs/review/README.md", r"every heap secret's allocation site, (\d+) of them", sm, "secure-memory sites"),
        ("README.md", r"the (\d+) `secure_mem_alloc` sites checked both ways", sm, "secure-memory sites"),
    ]
    bad = []
    for doc, pat, want, what in stated:
        m = re.search(pat, open(doc, encoding="utf-8").read())
        if not m:
            bad.append("%s: no sentence matching /%s/" % (doc, pat))
        elif int(m.group(1)) != want:
            bad.append("%s says %s %s; the list holds %d" % (doc, m.group(1), what, want))
    report("the stated inventory counts", not bad,
           "; ".join(bad) or "%d constant-time and %d secure-memory sites, as the lists hold" % (ct, sm))


def main(repo):
    os.chdir(repo)
    print("check_claim_map: docs/review/CLAIMS.md")
    claims_path = "docs/review/CLAIMS.md"
    if not os.path.exists(claims_path):
        report("the claim map exists", False, claims_path)
        return 1
    claims = open(claims_path, encoding="utf-8").read()

    want = {}
    p = spec_titles("docs/ml-dsa-auth-protocol-spec-v2.md", "## 4. Security Requirements", "\n## 5.")
    d = spec_titles("docs/mldsa-authd-spec.md", "## 5. Security requirements", "\n## 6.")
    report("spec-v2 §4 requirements found", bool(p), "%d" % len(p or {}))
    report("deployment §5 requirements found", bool(d), "%d" % len(d or {}))
    if not p or not d:
        return 1
    for n, t in p.items():
        want["P%d" % n] = t
    for n, t in d.items():
        want["D%d" % n] = t

    # Split the map into entries by their "### Xn — title" headings.
    entries = {}
    heads = list(re.finditer(r'^### ([PD]\d+) — (.+)$', claims, re.M))
    for k, m in enumerate(heads):
        end = heads[k + 1].start() if k + 1 < len(heads) else len(claims)
        if m.group(1) in entries:
            report("each requirement has ONE entry", False, "%s twice" % m.group(1))
        entries[m.group(1)] = (m.group(2).strip(), claims[m.end():end])

    missing = sorted(set(want) - set(entries), key=lambda x: (x[0], int(x[1:])))
    extra = sorted(set(entries) - set(want))
    report("every requirement has an entry", not missing, " ".join(missing) or "%d entries" % len(entries))
    report("no entry for a requirement that does not exist", not extra, " ".join(extra))

    bad_titles = [k for k in entries if k in want and norm(entries[k][0]) != norm(want[k])]
    report("each heading carries its requirement's title", not bad_titles,
           "; ".join("%s: map says '%s', spec says '%s'" % (k, entries[k][0], want[k]) for k in bad_titles))

    # What exists, for the evidence checks.
    cmake = open("tests/CMakeLists.txt", encoding="utf-8").read()
    ctests = set(re.findall(r'add_test\(\s*NAME\s+([A-Za-z0-9_]+)', cmake))
    run_sh = open("formal/run.sh", encoding="utf-8").read()
    workflows = "".join(open(w, encoding="utf-8").read() for w in glob.glob(".github/workflows/*.yml"))

    def test_source(name):
        for ext in (".c", ".sh", ".mjs"):
            for base in ("tests/%s%s" % (name, ext), "tests/fuzz/%s%s" % (name, ext)):
                if os.path.exists(base):
                    return base
        return None

    counts = {"check": 0, "mutation": 0, "proverif": 0, "fuzz": 0, "tool": 0, "ci": 0}
    bad = []
    thin = []
    for key, (title, body) in sorted(entries.items()):
        n_evidence = 0
        for line in body.splitlines():
            m = re.match(r'^- (check|mutation|proverif|fuzz|tool|ci)\b(.*)$', line)
            if not m:
                continue
            kind, rest = m.group(1), m.group(2)
            counts[kind] += 1
            n_evidence += 1
            if kind == "check":
                mm = re.match(r'\s*`([A-Za-z0-9_]+)`\s+"(.+)"', rest)
                if not mm:
                    bad.append("%s: unparseable check line" % key); continue
                t, text = mm.group(1), mm.group(2)
                src = test_source(t)
                if t not in ctests:
                    bad.append("%s: `%s` is not a registered CTest" % (key, t))
                elif src is None or text not in open(src, encoding="utf-8").read():
                    bad.append("%s: \"%s\" is not in %s" % (key, text, src or t))
            elif kind == "mutation":
                mm = re.match(r'\s*`(v\d+[a-z]?)\s+([A-Z]+\d+b?)`', rest)
                if not mm:
                    bad.append("%s: unparseable mutation line" % key); continue
                spec = "tools/mutations/spec_%s.txt" % mm.group(1)
                if not os.path.exists(spec) or not re.search(r'^%s\|' % re.escape(mm.group(2)),
                                                             open(spec).read(), re.M):
                    bad.append("%s: mutation %s %s is not in %s" % (key, mm.group(1), mm.group(2), spec))
            elif kind == "proverif":
                mm = re.match(r'\s*"(.+)"', rest)
                if not mm or mm.group(1) not in run_sh:
                    bad.append("%s: proverif query not expected by formal/run.sh" % key)
            elif kind == "fuzz":
                mm = re.match(r'\s*`([a-z0-9_]+)`', rest)
                if not mm or not os.path.exists("tests/fuzz/fuzz_%s.c" % mm.group(1)):
                    bad.append("%s: no fuzz target %s" % (key, mm.group(1) if mm else rest.strip()))
            elif kind == "tool":
                mm = re.match(r'\s*`([^`]+)`', rest)
                if not mm or not os.path.exists(mm.group(1)):
                    bad.append("%s: no such tool %s" % (key, mm.group(1) if mm else rest.strip()))
            elif kind == "ci":
                mm = re.match(r'\s*`([^`]+)`', rest)
                if not mm or mm.group(1) not in workflows:
                    bad.append("%s: no workflow names job %s" % (key, mm.group(1) if mm else rest.strip()))
        if n_evidence == 0 or "**Not established:**" not in body:
            thin.append(key)

    report("every entry cites evidence and a limit", not thin, " ".join(thin))
    report("every cited piece of evidence exists", not bad, "%d citation(s)" % sum(counts.values()))
    for b in bad:
        print("          " + b)
    print("  ---   " + ", ".join("%d %s" % (v, k) for k, v in counts.items()))

    packet_counts()
    open_findings()
    inventory_counts()
    if ok:
        print("OK: every requirement is mapped, and everything the map cites exists")
        return 0
    print("FAIL: the claim map and the tree disagree")
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_claim_map.py <repo>")
    sys.exit(main(sys.argv[1]))
