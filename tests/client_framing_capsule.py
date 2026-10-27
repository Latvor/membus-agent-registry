"""Compile the exact inert client exchange source with its co-located tests.

This source capsule deliberately excludes connect, native Pipe, reconcile_hint,
and the registry/SDK crate graph. It does not qualify those excluded paths.
Run with Python and a target directory inside the worktree's existing target.
No production exchange code is rewritten. The test constructor follows the
selected production connect initializer, permitting identical test cases on
an older source revision with different private fields.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def between(source, start, end):
    assert source.count(start) == 1, start
    tail = source.split(start, 1)[1]
    assert end in tail, end
    return start + tail.split(end, 1)[0]


def capsule(client, tests, library, codec):
    trait = between(client, 'trait Connection:', '\n#[cfg(test)]') if '\n#[cfg(test)]' in client.split('impl Connection for TcpStream')[0] else between(client, 'trait Connection:', '\nimpl Connection for TcpStream')
    state = between(client, 'struct Bounded {', '\nimpl Client {')
    exchange = client[client.index('    pub fn exchange(&mut self,'):]
    # The exchange implementation is the last production item in this file.
    assert exchange.rstrip().endswith('}')
    test_module = between(tests, '#[cfg(test)]\nmod framing_tests {', '\nimpl Connection for TcpStream')
    initializer = between(client, '        let mut client = Self {', '\n        client.exchange_before')
    initializer = initializer.replace('let mut client = Self', 'let client = Client', 1)
    old_initializer = between(test_module, '        let client = Client {', '\n        (client, sent)')
    test_module = test_module.replace(old_initializer, initializer, 1)
    frame = between(library, 'pub const MAX_FRAME:', '\npub const MAX_TAGS:')
    frame += '\n' + between(library, 'pub fn frame(', '\npub fn reply(')
    parts = dict(codec=codec, frame=frame, connection=trait, state=state,
                 exchange=exchange, tests=test_module)
    source = ('#![allow(dead_code)]\nmod json {\n' + codec + '\n}\n' + frame +
              '\nmod client {\nuse crate::{frame, MAX_FRAME, json::{obj, st, J}};\n'
              'use std::{io::{self, Read, Write}, time::{Duration, Instant}};\n' +
              trait + '\n' + state + '\nimpl Client {\n' + exchange + '\n' +
              test_module + '\n}\n')
    return source, {name: hashlib.sha256(text.encode()).hexdigest() for name, text in parts.items()}


def main():
    root = Path(__file__).resolve().parents[1]
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target', type=Path, required=True)
    p.add_argument('--client-source', type=Path, default=root/'src/client.rs')
    p.add_argument('--tests-source', type=Path, default=root/'src/client.rs')
    p.add_argument('--library-source', type=Path, default=root/'src/lib.rs')
    p.add_argument('--codec-source', type=Path, default=root/'src/json.rs')
    args = p.parse_args()
    target = args.target.resolve()
    assert target.is_relative_to((root/'target').resolve()), 'reuse the worktree target'
    target.mkdir(parents=True, exist_ok=True)
    paths = [args.client_source, args.tests_source, args.library_source, args.codec_source]
    texts = [path.read_text(encoding='utf8') for path in paths]
    source, parts = capsule(*texts)
    selected = target/'client_framing.rs'
    selected.write_text(source, encoding='utf8')
    identity = dict(inputs={str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}, parts=parts)
    (target/'source-identity.json').write_text(json.dumps(identity, indent=2)+'\n', encoding='utf8')
    print(json.dumps(identity, indent=2), flush=True)
    executable = target/'client_framing.exe'
    command = ['rustc', '--edition=2021', '--test', '-C', 'debuginfo=line-tables-only', str(selected), '-o', str(executable)]
    print('compile', command, flush=True)
    result = subprocess.run(command, creationflags=0x08000000, capture_output=True, text=True)
    print(result.stdout, flush=True)
    print(result.stderr, flush=True)
    if result.returncode:
        return result.returncode
    result = subprocess.run([str(executable), '--nocapture', '--test-threads=1'], creationflags=0x08000000, capture_output=True, text=True)
    print(result.stdout, flush=True)
    print(result.stderr, flush=True)
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
