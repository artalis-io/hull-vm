#!/usr/bin/env python3
"""Tests for tools/formal_pins.py: each failure mode on a throwaway tree.

  python3 tools/tests/test_formal_pins.py

SPDX-License-Identifier: AGPL-3.0-or-later
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import formal_pins  # noqa: E402


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class Tree:
    """formal/area/ with a harness including runner/src/a.c, which includes
    b.c; both pinned and reviewed."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp())
        write(self.root / 'runner/src/hv.h', '/* header */\n')
        write(self.root / 'runner/src/a.c', '#include "hv.h"\n#include "b.c"\nint a(void) { return 1; }\n')
        write(self.root / 'runner/src/b.c', 'int b(void) { return 2; }\n')
        write(self.root / 'runner/src/other.c', 'int other(void) { return 3; }\n')
        write(self.root / 'formal/area/checks.json', json.dumps({'cbmc': {'harness': 'harness.c'}}))
        write(self.root / 'formal/area/harness.c', '#include "a.c"\nvoid check(void) {}\n')
        write(self.root / 'formal/area/source-map.json', json.dumps({'scope': 'test', 'files': {}}))
        self.quiet(formal_pins.review, self.root, 'area', 'first review of a.c and b.c')

    def quiet(self, fn, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = fn(*args)
        self.out = out.getvalue()
        return rc

    def check(self):
        return self.quiet(formal_pins.check, self.root)

    def map(self):
        return json.loads((self.root / 'formal/area/source-map.json').read_text())

    def set_map(self, sm):
        (self.root / 'formal/area/source-map.json').write_text(json.dumps(sm))

    def close(self):
        shutil.rmtree(self.root)


class PinTests(unittest.TestCase):
    def setUp(self):
        self.t = Tree()

    def tearDown(self):
        self.t.close()

    def assertFails(self, *fragments):
        self.assertEqual(self.t.check(), 1, self.t.out)
        for f in fragments:
            self.assertIn(f, self.t.out)

    def test_fresh_tree_passes(self):
        self.assertEqual(self.t.check(), 0, self.t.out)
        self.assertEqual(sorted(self.t.map()['files']), ['runner/src/a.c', 'runner/src/b.c'])

    def test_stale_pin_names_area_and_file(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        self.assertFails('area: stale pin: runner/src/b.c')

    def test_missing_pinned_file(self):
        (self.t.root / 'runner/src/b.c').unlink()
        self.assertFails('area: pinned file missing: runner/src/b.c')

    def test_missing_source_map(self):
        (self.t.root / 'formal/area/source-map.json').unlink()
        self.assertFails('area: no source-map.json')

    def test_unreadable_source_map(self):
        (self.t.root / 'formal/area/source-map.json').write_text('{not json')
        self.assertFails('area: source-map.json is unreadable')

    def test_empty_pins(self):
        sm = self.t.map()
        sm['files'] = {}
        self.t.set_map(sm)
        self.assertFails('area: source-map.json pins no files')

    def test_missing_pin_for_included_source(self):
        sm = self.t.map()
        del sm['files']['runner/src/b.c']
        sm['reviews'][-1]['files'] = dict(sm['files'])
        self.t.set_map(sm)
        self.assertFails('area: the harness is built from runner/src/b.c, which is not pinned')

    def test_new_include_must_be_pinned(self):
        write(self.t.root / 'runner/src/b.c', '#include "other.c"\nint b(void) { return 2; }\n')
        self.assertFails('area: stale pin: runner/src/b.c',
                         'area: the harness is built from runner/src/other.c, which is not pinned')

    def test_hand_edited_pin_without_review(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        sm = self.t.map()
        sm['files']['runner/src/b.c'] = formal_pins.sha256(self.t.root / 'runner/src/b.c')
        self.t.set_map(sm)
        self.assertFails('area: pins changed without a review entry: runner/src/b.c')

    def test_no_review_entry(self):
        sm = self.t.map()
        del sm['reviews']
        self.t.set_map(sm)
        self.assertFails('area: no review entry')

    def test_review_needs_a_note(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        self.assertEqual(self.t.quiet(formal_pins.review, self.t.root, 'area', '  '), 1)
        self.assertIn('needs a note', self.t.out)
        self.assertFails('area: stale pin: runner/src/b.c')

    def test_review_note_must_name_changed_files(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        self.assertEqual(self.t.quiet(formal_pins.review, self.t.root, 'area', 'looked at things'), 1)
        self.assertIn('must name each file whose pin changes: runner/src/b.c', self.t.out)
        self.assertFails('area: stale pin: runner/src/b.c')

    def test_review_accepts_and_records(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        self.assertEqual(self.t.quiet(formal_pins.review, self.t.root, 'area', 'b.c: return value only'), 0)
        self.assertEqual(self.t.check(), 0, self.t.out)
        reviews = self.t.map()['reviews']
        self.assertEqual(len(reviews), 2)
        self.assertEqual(reviews[-1]['note'], 'b.c: return value only')

    def test_review_unknown_area(self):
        self.assertEqual(self.t.quiet(formal_pins.review, self.t.root, 'nope', 'x'), 1)
        self.assertIn('no area nope', self.t.out)

    def test_check_does_not_write(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        before = (self.t.root / 'formal/area/source-map.json').read_bytes()
        self.t.check()
        self.assertEqual((self.t.root / 'formal/area/source-map.json').read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
