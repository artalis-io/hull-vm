#!/usr/bin/env python3
"""Formal checks (make -C runner formal-check), per area of formal/.

  formal.py --output DIR [--area NAME ...]
  (pins: tools/formal_pins.py check | review AREA --note TEXT)
  formal.py --fetch DIR                    fetch the pinned CBMC into DIR

Adapted from xlm-rose's tools/formal.py (the CBMC part), which follows the
Inkleberry Finn layout: one directory per area, with checks.json (the expected
outcome of every check) and source-map.json (the reviewed SHA-256 of the C
files the area stands for). Lean and TLC areas will use the same runner when
an area needs them (formal/tools.json pins only CBMC today).

For each area:
1. Every C file in its source-map.json still has the reviewed SHA-256: a code
   change needs a review of the harness before the check passes again.
2. CBMC ("cbmc" in checks.json) checks each entry of the area's harness, which
   includes the production C file unchanged: every property must hold and
   every loop be fully unwound (--unwinding-assertions).
3. Each CBMC mutant edits one line of a copy of the sources (the production
   tree and the area's own directory), and must make its named check fail:
   the check depends on that line.
4. A check with "expect": "reachable" is a witness: CBMC must refute exactly
   its one witness assertion (and nothing else), showing that the scenario it
   describes is reached within the bound.
A JSON report with tool, input and source hashes is written to the output
directory. CBMC comes from HV_CBMC (default: cbmc on PATH), with goto-cc and
goto-instrument beside it; its version must match formal/tools.json.

SPDX-License-Identifier: AGPL-3.0-or-later
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import formal_pins  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FORMAL = ROOT / 'formal'
# Include roots, relative to a source tree (the repository, or a mutant's copy).
INCLUDES = ['runner/src', 'runner/third_party/hull/include', 'runner/vendor/keel/include',
            'guest/init', 'guest/build']


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def run(command, timeout=1800, **kwargs):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True,
                          timeout=timeout, **kwargs)


def fail(message, log=''):
    print('FAIL: ' + message)
    if log:
        print('\n'.join(log.splitlines()[-40:]))
    sys.exit(1)


def pins():
    return json.loads((FORMAL / 'tools.json').read_text())


def fetch(directory):
    """The pinned CBMC .deb, unpacked (no root, no dpkg install)."""
    p = pins()['cbmc']['linux']
    d = Path(directory).resolve()
    d.mkdir(parents=True, exist_ok=True)
    deb = d / 'cbmc.deb'
    urllib.request.urlretrieve(p['url'], deb)
    if sha256(deb) != p['sha256']:
        deb.unlink()
        fail('the CBMC download does not match formal/tools.json')
    out = d / 'cbmc'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    r = run(['dpkg-deb', '-x', deb, out])
    if r.returncode:
        fail('dpkg-deb failed', r.stdout + r.stderr)
    print('HV_CBMC=%s' % (out / 'usr/bin/cbmc'))


def areas():
    return sorted(p.name for p in FORMAL.iterdir() if (p / 'checks.json').is_file())


def source_check(area):
    """The area's pins (tools/formal_pins.py): fresh, covering every .c the
    harness is built from, and accepted through a review entry."""
    problems = formal_pins.check_area(ROOT, area)
    if problems:
        fail('; '.join(problems) + ' (reconcile, then tools/formal_pins.py review AREA --note ...)')


def cbmc_tools():
    cbmc = Path(os.environ.get('HV_CBMC') or shutil.which('cbmc') or
                fail('set HV_CBMC (tools/formal.py --fetch DIR, or install CBMC)'))
    return cbmc, cbmc.parent / 'goto-cc', cbmc.parent / 'goto-instrument'


def cbmc_build(area, cfg, src_root, output, record, tag, length):
    """The harness (which includes the production file) and any extra sources,
    from the tree at src_root, as one goto program; strings of `length` bytes."""
    _, goto_cc, _ = cbmc_tools()
    c = cfg['cbmc']
    includes = ['-D_GNU_SOURCE', '-D_FORTIFY_SOURCE=0']
    for i in INCLUDES:
        includes += ['-I', src_root / i]
    tag = '%s-%d' % (tag, length)
    # The area's own files come from the same tree: a mutant may edit a model
    # kept beside the harness (formal/ledger/model.c).
    units = [(src_root / 'formal' / area / c['harness'], ['-DHV_CBMC_LEN=%d' % length])]
    units += [(src_root / f, flags) for f, flags in c.get('sources', {}).items()]
    objects = []
    for i, (source, flags) in enumerate(units):
        obj = output / ('%s-%d.o' % (tag, i))
        result = record('cbmc-%s-cc-%d' % (tag, i), [goto_cc] + includes + flags + ['-c', source, '-o', obj])
        if result.returncode:
            fail('%s: goto-cc failed on %s' % (area, source), result.stdout + result.stderr)
        objects.append(obj)
    program = output / (tag + '.gb')
    result = record('cbmc-%s-link' % tag, [goto_cc] + objects + ['-o', program])
    if result.returncode:
        fail('%s: goto-cc link failed' % area, result.stdout + result.stderr)
    return program


def cbmc_run(area, cfg, program, check, record, tag):
    cbmc, _, _ = cbmc_tools()
    c = cfg['cbmc']
    # Every loop runs at most length + 2 times unless the check says otherwise;
    # --unwinding-assertions proves that the bound is enough.
    unwind = check.get('unwind', check['length'] + 2)
    unwindset = check.get('unwindset', c.get('unwindset', ''))
    extra = ['--unwindset', unwindset] if unwindset else []
    result = record('cbmc-%s-%s' % (tag, check['function']),
                    [cbmc, program, '--function', check['function']] + c['flags'] +
                    check.get('flags', []) + ['--unwind', str(unwind)] + extra, timeout=3600)
    log = result.stdout + result.stderr
    counts = re.search(r'\*\* (\d+) of (\d+) failed', log)
    return result.returncode, log, (int(counts.group(2)) if counts else None)


def check_cbmc(area, cfg, output, record):
    cbmc, _, _ = cbmc_tools()
    want = pins()['cbmc']['version']
    version = run([cbmc, '--version'])
    if version.returncode or not version.stdout.startswith(want + ' '):
        fail('CBMC is not version ' + want, version.stdout + version.stderr)
    c = cfg['cbmc']
    programs = {}
    results = {'version': version.stdout.strip(), 'checks': [], 'mutants': []}
    for check in c['checks']:
        n = check['length']
        if n not in programs:
            programs[n] = cbmc_build(area, cfg, ROOT, output, record, 'tree', n)
        start = time.monotonic()
        code, log, total = cbmc_run(area, cfg, programs[n], check, record, 'tree-%d' % n)
        if check.get('expect') == 'reachable':
            failed = [l for l in log.splitlines() if l.endswith(': FAILURE')]
            if ('VERIFICATION FAILED' not in log or len(failed) != 1
                    or ('[%s.assertion.' % check['function']) not in failed[0]):
                fail('%s: witness %s: expected exactly its own assertion refuted' % (area, check['function']), log)
            results['checks'].append({'function': check['function'], 'expect': 'reachable',
                                      'seconds': round(time.monotonic() - start, 1)})
            print('  CBMC %s: reachable (witness found)' % check['function'])
            continue
        if code or 'VERIFICATION SUCCESSFUL' not in log:
            fail('%s: CBMC check %s failed' % (area, check['function']), log)
        results['checks'].append({'function': check['function'], 'length': n, 'properties': total,
                                  'seconds': round(time.monotonic() - start, 1)})
        print('  CBMC %s (length %d): %s properties hold' % (check['function'], n, total))
    for m in c.get('mutants', []):
        d = output / ('cbmc-mutant-' + m['name'])
        for i in INCLUDES:
            shutil.copytree(ROOT / i, d / i)
        shutil.copytree(FORMAL / area, d / 'formal' / area)
        target = d / m['file']
        source = target.read_text(encoding='utf-8')
        if source.count(m['from']) != 1:
            fail('%s: CBMC mutant %s does not apply exactly once to %s' % (area, m['name'], m['file']))
        target.write_text(source.replace(m['from'], m['to']), encoding='utf-8', newline='\n')
        check = next(x for x in c['checks'] if x['function'] == m['check'])
        mutant = cbmc_build(area, cfg, d, d, record, 'mutant-' + m['name'], check['length'])
        code, log, _ = cbmc_run(area, cfg, mutant, check, record, 'mutant-' + m['name'])
        if 'VERIFICATION FAILED' not in log:
            fail('%s: CBMC did not reject mutant %s in %s' % (area, m['name'], m['check']), log)
        refuted = [l.split(']')[0].lstrip('[') + ' (line ' + l.split(' line ')[1].split(' ')[0] + ')'
                   if ' line ' in l else l.split(']')[0].lstrip('[')
                   for l in log.splitlines() if l.endswith(': FAILURE')]
        print('  CBMC mutant %s: rejected by %s: %s' % (m['name'], m['check'], ', '.join(refuted[:4])))
        results['mutants'].append({'name': m['name'], 'file': m['file'], 'check': m['check'],
                                   'refuted': refuted})
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output')
    ap.add_argument('--area', action='append')
    ap.add_argument('--fetch')
    a = ap.parse_args()
    if a.fetch:
        return fetch(a.fetch)
    if not a.output:
        fail('--output DIR is required')
    output = Path(a.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    report = {'tools': pins(), 'areas': {}}
    for area in a.area or areas():
        print('== ' + area)
        source_check(area)
        cfg = json.loads((FORMAL / area / 'checks.json').read_text())
        out = output / area
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        commands = []

        def record(name, command, **kwargs):
            r = run(command, **kwargs)
            (out / (name + '.log')).write_text(r.stdout + r.stderr)
            commands.append({'name': name, 'rc': r.returncode})
            return r

        entry = {'sources': json.loads((FORMAL / area / 'source-map.json').read_text())['files'],
                 'harness_sha256': sha256(FORMAL / area / cfg['cbmc']['harness'])}
        if 'cbmc' in cfg:
            entry['cbmc'] = check_cbmc(area, cfg, out, record)
        report['areas'][area] = entry
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('== formal checks passed: %s' % ', '.join(report['areas']))


if __name__ == '__main__':
    main()
