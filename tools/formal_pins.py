#!/usr/bin/env python3
"""Formal source-pin freshness: the cheap half of tools/formal.py, for CI.

  formal_pins.py check [--base REV] [--root DIR]
  formal_pins.py review AREA --note TEXT [--root DIR]

A proof in formal/<area>/ is evidence only for the sources it was reviewed
against. Each area's source-map.json pins those sources by SHA-256. `check`
runs no proof. It fails closed, naming the area and the file, if:
  - an area has no source-map.json, or one that is unreadable or empty;
  - a pinned file is missing, or its SHA-256 differs from its pin (stale);
  - the harness includes, directly or through other repository files, a file
    the area does not pin (an unpinned source or header the proof is built from);
  - the pins differ from those of the area's last review entry: pins changed
    without a recorded reconciliation;
  - a review entry has no note, or does not name a file whose pin it changes;
  - with --base REV (CI, pull requests): an entry REV had was changed or
    removed (entries are append-only).
Headers count: a harness is built from every repository file it includes,
quoted or <angled>, vendored ones too. System headers are outside the pins.
The shared libc models (formal/models/, included by a quoted relative path)
are pinned in every area whose harness includes them.

`review` is the only supported way to change pins, one area at a time. It
re-pins the area's files, adds any .c file the harness now includes, and
records a review entry with the date, the new pins and a note. The note must
name every file whose pin changes (its path or base name). It does not check
that the reconciliation happened: that is the reviewer's job, and the entry
is the reviewable record that they did it. Nothing refreshes pins
automatically.

Standard library only; no CBMC.

SPDX-License-Identifier: AGPL-3.0-or-later
"""
import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

# Include roots, relative to the source tree (as in tools/formal.py).
INCLUDES = ['runner/src', 'runner/third_party/hull/include', 'runner/vendor/keel/include',
            'guest/init', 'guest/build']
INCLUDE_RE = re.compile(r'^\s*#\s*include\s+([<"])([^>"]+)[>"]', re.M)


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def areas(root):
    formal = root / 'formal'
    return sorted(p.name for p in formal.iterdir() if (p / 'checks.json').is_file())


def resolve(root, including, name, quoted):
    """An include, as the compiler would find it: a quoted one beside the
    including file first, then each include root. None if not in the
    repository (a system header: outside the pins, see formal/README.md)."""
    dirs = ([including.parent] if quoted else []) + [root / i for i in INCLUDES]
    for d in dirs:
        p = (d / name).resolve()
        if p.is_file():
            try:
                p.relative_to(root)
            except ValueError:
                return None
            return p
    return None


def included_sources(root, harness):
    """Every repository file (sources and headers, vendored ones included)
    the harness is built from, transitively."""
    seen, todo, out = set(), [harness.resolve()], set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        for kind, name in INCLUDE_RE.findall(f.read_text(errors='replace')):
            p = resolve(root, f, name, kind == '"')
            if p is None:
                continue
            out.add(p.relative_to(root).as_posix())
            todo.append(p)
    return out


def unnamed_in(note, files):
    """The files a note does not name: by path, base name, or a directory
    path ending in '/' that contains them (for a vendored tree)."""
    note = note if isinstance(note, str) else ''
    dirs = [w for w in re.findall(r'[\w./-]+/', note)]
    return [f for f in files
            if f not in note and Path(f).name not in note and not any(f.startswith(d) for d in dirs)]


def load_map(root, area):
    path = root / 'formal' / area / 'source-map.json'
    if not path.is_file():
        return None, '%s: no source-map.json' % area
    try:
        sm = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        return None, '%s: source-map.json is unreadable: %s' % (area, e)
    if not isinstance(sm, dict) or not isinstance(sm.get('files'), dict) or not sm['files']:
        return None, '%s: source-map.json pins no files' % area
    return sm, None


def harness_of(root, area):
    try:
        cfg = json.loads((root / 'formal' / area / 'checks.json').read_text())
        return root / 'formal' / area / cfg['cbmc']['harness']
    except (OSError, ValueError, KeyError, TypeError):
        return None


def check_area(root, area):
    """The problems with one area's pins, each naming the area and the file."""
    root = Path(root).resolve()
    sm, err = load_map(root, area)
    if err:
        return [err]
    problems = []
    for f, pin in sorted(sm['files'].items()):
        p = root / f
        if not p.is_file():
            problems.append('%s: pinned file missing: %s' % (area, f))
        elif sha256(p) != pin:
            problems.append('%s: stale pin: %s (pinned %s, now %s)' % (area, f, str(pin)[:12], sha256(p)[:12]))
    harness = harness_of(root, area)
    if harness is None or not harness.is_file():
        problems.append('%s: no harness named in checks.json' % area)
    else:
        for f in sorted(included_sources(root, harness) - set(sm['files'])):
            problems.append('%s: the harness is built from %s, which is not pinned' % (area, f))
    reviews = sm.get('reviews')
    if not isinstance(reviews, list) or not reviews:
        problems.append('%s: no review entry (pins are accepted only through formal_pins.py review)' % area)
    else:
        prev = {}
        for n, r in enumerate(reviews):
            files = r.get('files') if isinstance(r, dict) and isinstance(r.get('files'), dict) else None
            if files is None or not str(r.get('note', '')).strip():
                problems.append('%s: review entry %d has no pins or no note' % (area, n + 1))
                break
            changed = sorted(f for f in set(files) | set(prev) if files.get(f) != prev.get(f))
            if n > 0:
                for f in unnamed_in(r['note'], changed):
                    problems.append('%s: review entry %d changes %s without naming it' % (area, n + 1, f))
            prev = files
        last = reviews[-1]
        reviewed = last.get('files') if isinstance(last, dict) and isinstance(last.get('files'), dict) else {}
        if reviewed != sm['files']:
            changed = sorted(f for f in set(sm['files']) | set(reviewed) if sm['files'].get(f) != reviewed.get(f))
            problems.append('%s: pins changed without a review entry: %s' % (area, ', '.join(changed)))
    return problems


def base_problems(root, area, base):
    """Against the base revision: review entries are append-only, so a past
    reconciliation cannot be rewritten to cover a new pin."""
    r = subprocess.run(['git', '-C', str(root), 'show', '%s:formal/%s/source-map.json' % (base, area)],
                       capture_output=True, text=True)
    if r.returncode:
        return []                          # a new area: its own entries are checked above
    try:
        old = json.loads(r.stdout).get('reviews') or []
        new = json.loads((root / 'formal' / area / 'source-map.json').read_text()).get('reviews') or []
    except (OSError, ValueError, AttributeError):
        return ['%s: cannot compare its review entries with %s' % (area, base)]
    if new[:len(old)] != old:
        return ['%s: review entries before %s were changed or removed (entries are append-only)' % (area, base)]
    return []


def check(root, base=None):
    root = Path(root).resolve()
    problems = []
    for area in areas(root):
        problems += check_area(root, area)
        if base:
            problems += base_problems(root, area, base)
    for p in problems:
        print('FAIL: ' + p)
    if problems:
        print('formal pins: %d problem(s). Reconcile each area against its changed sources, then '
              'tools/formal_pins.py review AREA --note "..."; tools/formal.py runs the proofs.' % len(problems))
        return 1
    print('formal pins: %d areas, every pin fresh and reviewed' % len(areas(root)))
    return 0


def review(root, area, note):
    root = Path(root).resolve()
    if area not in areas(root):
        print('FAIL: no area %s' % area)
        return 1
    note = (note or '').strip()
    if not note:
        print('FAIL: %s: a review needs a note saying what was reconciled' % area)
        return 1
    path = root / 'formal' / area / 'source-map.json'
    sm, err = load_map(root, area)
    if err and 'no files' not in err:
        print('FAIL: ' + err)
        return 1
    if sm is None:
        sm = {'scope': '', 'files': {}}
    harness = harness_of(root, area)
    names = set(sm['files'])
    if harness is not None and harness.is_file():
        names |= included_sources(root, harness)
    missing = sorted(f for f in names if not (root / f).is_file())
    if missing:
        print('FAIL: %s: cannot pin missing files: %s' % (area, ', '.join(missing)))
        return 1
    new = {f: sha256(root / f) for f in sorted(names)}
    changed = sorted(f for f in new if sm['files'].get(f) != new[f])
    unnamed = unnamed_in(note, changed)
    if unnamed:
        print('FAIL: %s: the note must name each file whose pin changes: %s' % (area, ', '.join(unnamed)))
        return 1
    sm['files'] = new
    reviews = sm.get('reviews') if isinstance(sm.get('reviews'), list) else []
    reviews.append({'date': datetime.date.today().isoformat(), 'files': new, 'note': note})
    sm['reviews'] = reviews
    path.write_text(json.dumps(sm, indent=2) + '\n')
    print('%s: re-pinned %s' % (area, ', '.join(changed) if changed else 'nothing (pins unchanged)'))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('command', choices=['check', 'review'])
    ap.add_argument('area', nargs='?')
    ap.add_argument('--note')
    ap.add_argument('--base', help='check: also against this git revision (review entries append-only)')
    ap.add_argument('--root', default=str(Path(__file__).resolve().parents[1]))
    a = ap.parse_args()
    root = Path(a.root).resolve()
    if a.command == 'check':
        return check(root, a.base)
    if not a.area:
        print('FAIL: review needs an AREA')
        return 1
    return review(root, a.area, a.note)


if __name__ == '__main__':
    sys.exit(main())
