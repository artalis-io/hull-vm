#!/usr/bin/env python3
"""Tests for tools/formal_pins.py: each failure mode on a throwaway tree.

  python3 tools/tests/test_formal_pins.py

SPDX-License-Identifier: AGPL-3.0-or-later
"""
import contextlib
import io
import json
import shutil
import subprocess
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
        write(self.root / 'runner/vendor/keel/include/keel/k.h', '/* vendored */\n')
        write(self.root / 'runner/src/a.c', '#include "hv.h"\n#include <keel/k.h>\n#include <stdio.h>\n#include "b.c"\nint a(void) { return 1; }\n')
        write(self.root / 'runner/src/b.c', 'int b(void) { return 2; }\n')
        write(self.root / 'runner/src/other.c', 'int other(void) { return 3; }\n')
        write(self.root / 'formal/area/checks.json', json.dumps({'cbmc': {'harness': 'harness.c'}}))
        write(self.root / 'formal/area/harness.c', '#include "a.c"\nvoid check(void) {}\n')
        write(self.root / 'formal/area/source-map.json', json.dumps({'scope': 'test', 'files': {}}))
        self.quiet(formal_pins.review, self.root, 'area', 'first review of a.c, b.c, hv.h and runner/vendor/keel/include/')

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
        self.assertEqual(sorted(self.t.map()['files']),
                         ['runner/src/a.c', 'runner/src/b.c', 'runner/src/hv.h', 'runner/vendor/keel/include/keel/k.h'])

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

    def test_stale_header(self):
        write(self.t.root / 'runner/src/hv.h', '/* header, changed */\n')
        self.assertFails('area: stale pin: runner/src/hv.h')

    def test_unpinned_vendored_header(self):
        write(self.t.root / 'runner/vendor/keel/include/keel/k.h', '#include "k2.h"\n')
        write(self.t.root / 'runner/vendor/keel/include/keel/k2.h', '/* new */\n')
        self.assertFails('area: the harness is built from runner/vendor/keel/include/keel/k2.h, which is not pinned')

    def test_forged_review_entry_must_name_files(self):
        write(self.t.root / 'runner/src/b.c', 'int b(void) { return 4; }\n')
        sm = self.t.map()
        sm['files']['runner/src/b.c'] = formal_pins.sha256(self.t.root / 'runner/src/b.c')
        sm['reviews'].append({'date': 'x', 'files': dict(sm['files']), 'note': 'looked'})
        self.t.set_map(sm)
        self.assertFails('area: review entry 2 changes runner/src/b.c without naming it')

    def test_review_entry_without_note(self):
        sm = self.t.map()
        sm['reviews'].append({'date': 'x', 'files': dict(sm['files']), 'note': ''})
        self.t.set_map(sm)
        self.assertFails('area: review entry 2 has no pins or no note')

    def add_shared_models(self):
        """formal/models/m.c (including m.h), included by the harness the way
        formal/guest-args and formal/drive-label include libc_models.c."""
        write(self.t.root / 'formal/models/m.h', '/* models */\n')
        write(self.t.root / 'formal/models/m.c', '#include "m.h"\n#include <stdarg.h>\nint strtok_model;\n')
        write(self.t.root / 'formal/area/harness.c', '#include "a.c"\n#include "../models/m.c"\nvoid check(void) {}\n')

    def test_shared_models_must_be_pinned(self):
        self.add_shared_models()
        self.assertFails('area: the harness is built from formal/models/m.c, which is not pinned',
                         'area: the harness is built from formal/models/m.h, which is not pinned')

    def test_shared_models_review_and_stale(self):
        self.add_shared_models()
        self.assertEqual(self.t.quiet(formal_pins.review, self.t.root, 'area', 'models: m.c and m.h'), 0, self.t.out)
        self.assertEqual(self.t.check(), 0, self.t.out)
        self.assertIn('formal/models/m.c', self.t.map()['files'])
        self.assertIn('formal/models/m.h', self.t.map()['files'])
        write(self.t.root / 'formal/models/m.h', '/* models, changed */\n')
        self.assertFails('area: stale pin: formal/models/m.h')

    def test_base_entries_are_append_only(self):
        git = ['git', '-C', str(self.t.root)]
        subprocess.run(git + ['init', '-q'], check=True)
        subprocess.run(git + ['-c', 'user.name=t', '-c', 'user.email=t@t', 'add', '-A'], check=True)
        subprocess.run(git + ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false',
                              'commit', '-qm', 'base'], check=True)
        self.assertEqual(self.t.quiet(formal_pins.check, self.t.root, 'HEAD'), 0, self.t.out)
        sm = self.t.map()
        sm['reviews'][0]['note'] = 'rewritten history naming a.c b.c hv.h runner/vendor/keel/include/'
        self.t.set_map(sm)
        self.assertEqual(self.t.quiet(formal_pins.check, self.t.root, 'HEAD'), 1, self.t.out)
        self.assertIn('area: review entries before HEAD were changed or removed', self.t.out)


if __name__ == '__main__':
    unittest.main()
