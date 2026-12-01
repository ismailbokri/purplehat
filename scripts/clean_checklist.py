# -*- coding: utf-8 -*-
"""Remove checklist tests that hold no real content.

Why this exists
---------------
Older databases were seeded from a spreadsheet export in which some tests were
formulas pointing at other rows. The export kept the formula text instead of its
value, so the checklist shows tests named "=C15" with the command "=E15" and the
expected vulnerability "=I15". The tests those formulas pointed at are already
in the checklist, so removing the rows loses nothing.

A row is removed ONLY when its description is empty or is nothing but a cell
reference (=C15, =$C$15, =Sheet1!C15). Anything a person could read is kept.
Fresh installs are not affected: palnner/checklist.json has no such rows.

Every row is backed up to scripts/backups/ before anything is deleted.

Usage
-----
    python scripts/clean_checklist.py --dry-run  # list what would be removed
    python scripts/clean_checklist.py            # back up, then remove

Idempotent: a second run removes nothing.
"""
import argparse
import datetime as _dt
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BACKUP_DIR = ROOT / "scripts" / "backups"

# A lone spreadsheet cell reference, optionally absolute or on another sheet.
_CELL_REFERENCE = re.compile(r"^=\s*(?:(?:'[^']+'|\w+)!)?\$?[A-Z]{1,3}\$?\d+$", re.I)


def is_junk(description) -> bool:
    text = (description or "").strip()
    return not text or bool(_CELL_REFERENCE.match(text))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true",
                    help="list what would be removed without writing")
    args = ap.parse_args()

    from db.connection import get_dict_cursor  # deferred so --help works without DB env

    with get_dict_cursor() as cur:
        cur.execute("SELECT * FROM checklist_tests ORDER BY id")
        rows = [dict(r) for r in cur.fetchall()]
        junk = [r for r in rows if is_junk(r["tests"])]

        for r in junk:
            print(f"  #{r['test_id']} [{r['category']}] {r['tests']!r}")
        if not junk:
            print(f"Nothing to remove. {len(rows)} test(s) in the checklist.")
            return
        if args.dry_run:
            print(f"would remove {len(junk)} of {len(rows)} test(s).")
            return

        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = BACKUP_DIR / f"checklist_tests_backup_{stamp}.json"
        backup.write_text(
            json.dumps(rows, ensure_ascii=False, indent=1, default=str),
            encoding="utf-8",
        )
        print(f"Backed up {len(rows)} row(s) to {backup}")

        cur.execute(
            "DELETE FROM checklist_tests WHERE id = ANY(%s)",
            ([r["id"] for r in junk],),
        )
        print(f"removed {cur.rowcount} test(s); {len(rows) - cur.rowcount} remain.")


if __name__ == "__main__":
    main()
