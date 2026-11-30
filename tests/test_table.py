#!/usr/bin/env python3
"""README.md's Plugins table, held to plugins/: one row per entry, with the entry's name, tier and source (the link's
target), and no row for a plugin not entered.  A pull request that enters a plugin adds its row (README.md "Plugins"),
and this is what tells it so when it did not."""
import glob, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
failed = False


def check(cond, what):
    global failed
    print(("ok   " if cond else "FAIL ") + what)
    failed |= not cond


def rows(readme):
    """the Plugins table's rows, as (name, what, tier, source)"""
    text = open(readme, encoding="utf-8").read()
    m = re.search(r"^## Plugins\n(.*?)^## ", text, re.S | re.M)
    if not m:
        return None
    out = []
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else None
        if not cells or cells[0] in ("Plugin", "") or set(cells[0]) <= set("-:"):
            continue
        link = re.fullmatch(r"\[[^\]]*\]\(([^)]*)\)", cells[3]) if len(cells) == 4 else None
        out.append((cells[0], cells[1], cells[2], link.group(1) if link else None) if len(cells) == 4 else tuple(cells))
    return out


def main():
    table = rows(os.path.join(ROOT, "README.md"))
    check(table is not None, "README.md has a \"## Plugins\" section followed by another section")
    if table is None:
        return
    for r in table:
        check(len(r) == 4 and r[3] is not None, f"row {r[0]}: four cells, the last a [name](source) link")
    entries = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "plugins", "*.json"))):
        e = json.load(open(path, encoding="utf-8"))
        entries[e["source"]] = e
        mine = [r for r in table if len(r) == 4 and r[3] == e["source"]]
        check(len(mine) == 1, f"plugins/{os.path.basename(path)}: one row in README.md's Plugins table links {e['source']} "
              f"(a pull request that enters a plugin adds its row there)")
        if len(mine) == 1:
            name, what, tier, _ = mine[0]
            check(name == e["name"], f"plugins/{os.path.basename(path)}: its row's name is the entry's, {e['name']!r}" + ("" if name == e["name"] else f" (not {name!r})"))
            check(tier == e["tier"], f"plugins/{os.path.basename(path)}: its row's tier is the entry's, {e['tier']}" + ("" if tier == e["tier"] else f" (not {tier})"))
            check(bool(what), f"plugins/{os.path.basename(path)}: its row says what it is")
    for r in table:
        if len(r) == 4 and r[3] is not None:
            check(r[3] in entries, f"row {r[0]}: a plugin entered in plugins/ ({r[3]} the source of an entry)")


if __name__ == "__main__":
    main()
    print("table: " + ("FAILED" if failed else "all passed"))
    sys.exit(1 if failed else 0)
