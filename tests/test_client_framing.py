"""Inert scripted bytes at the production Python exchange boundary."""
import importlib.util
import pathlib
import struct
import unittest


def load_client(path):
    spec = importlib.util.spec_from_file_location('registry_framing_subject', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


registry = load_client(pathlib.Path(__file__).resolve().parents[1] / 'python/registry.py')


def reply(op=2, rid=1, code=0, body=b'{"result":"A"}'):
    content = struct.pack('<HHBQH', 1, 0, op | 128, rid, code) + body
    return struct.pack('<I', len(content)) + content


class ScriptedIO:
    def __init__(self, events, write_error=None):
        self.events = list(events)
        self.sent = bytearray()
        self.write_error = write_error

    def settimeout(self, value):
        pass

    def sendall(self, value):
        if self.write_error:
            self.sent.extend(value[:3])
            raise self.write_error
        self.sent.extend(value)

    def recv(self, n):
        if not self.events:
            return b''
        event = self.events[0]
        if isinstance(event, BaseException):
            self.events.pop(0)
            raise event
        part = event[:n]
        self.events[0] = event[n:]
        if not self.events[0]:
            self.events.pop(0)
        return part

    def io(self, value, n, deadline, writing):
        if writing:
            self.sendall(value[:n])
            return min(n, len(value))
        return self.recv(n)


def client(events, pipe=False, write_error=None):
    # Bypass connection/HELLO and native identity lookup, retain actual exchange/read.
    peer = registry.Client.__new__(registry.Client)
    peer.rid = 0
    peer.timeout = 5
    peer.pipe = pipe
    peer.channel = ScriptedIO(events, write_error)
    peer._unusable = False
    return peer


class FramingTests(unittest.TestCase):
    def assert_no_followup(self, peer):
        before = bytes(peer.channel.sent)
        with self.assertRaisesRegex(ConnectionError, 'unusable'):
            peer.exchange(3, {'op': 'unregister', 'op_id': 'B'})
        self.assertEqual(bytes(peer.channel.sent), before, 'B wrote bytes')
        self.assertEqual(peer.rid, 1, 'B allocated a request ID')

    def test_partial_header_timeout_prevents_b(self):
        for pipe in (False, True):
            with self.subTest(pipe=pipe):
                error = TimeoutError('A header timeout')
                peer = client([reply()[:2], error, reply()[2:]], pipe)
                with self.assertRaises(TimeoutError) as caught:
                    peer.exchange(2, {'op': 'register', 'op_id': 'A'})
                self.assertIs(caught.exception, error)
                self.assert_no_followup(peer)

    def test_partial_body_timeout_prevents_b(self):
        for pipe in (False, True):
            with self.subTest(pipe=pipe):
                error = TimeoutError('A body timeout')
                wire = reply()
                peer = client([wire[:9], error, wire[9:]], pipe)
                with self.assertRaises(TimeoutError) as caught:
                    peer.exchange(2, {'op': 'register', 'op_id': 'A'})
                self.assertIs(caught.exception, error)
                self.assert_no_followup(peer)

    def test_partial_eof_prevents_b(self):
        peer = client([reply()[:9], b''])
        with self.assertRaisesRegex(ConnectionError, 'partial registry reply'):
            peer.exchange(2, {'op': 'register', 'op_id': 'A'})
        self.assert_no_followup(peer)

    def test_indeterminate_write_preserves_error_prevents_b(self):
        for pipe in (False, True):
            with self.subTest(pipe=pipe):
                error = OSError('A write failed after prefix')
                peer = client([], pipe, error)
                with self.assertRaises(OSError) as caught:
                    peer.exchange(2, {'op': 'register', 'op_id': 'A'})
                self.assertIs(caught.exception, error)
                self.assertEqual(len(peer.channel.sent), 3)
                self.assert_no_followup(peer)

    def test_complete_refusal_then_matching_positive(self):
        result = 'B \u00e9 \U0001f680'
        for pipe in (False, True):
            with self.subTest(pipe=pipe):
                peer = client([reply(code=12, body=b'{"error":"conflict"}'),
                               reply(op=5, rid=2, body=registry.payload({'result': result}))], pipe)
                with self.assertRaises(registry.Refusal) as caught:
                    peer.exchange(2, {'op': 'register', 'op_id': 'A'})
                self.assertEqual(caught.exception.code, 12)
                self.assertEqual(caught.exception.detail, {'error': 'conflict'})
                self.assertEqual(peer.exchange(5, {'op': 'get'}), {'result': result})
                self.assertEqual(peer.rid, 2)

    def test_association_guard_prevents_b(self):
        peer = client([reply(rid=9)])
        with self.assertRaisesRegex(ValueError, 'reply association'):
            peer.exchange(2, {'op': 'register', 'op_id': 'A'})
        self.assert_no_followup(peer)

    def test_bad_bound_prevents_b(self):
        peer = client([struct.pack('<I', registry.MAX_FRAME + 1)])
        with self.assertRaisesRegex(ValueError, 'reply frame bound'):
            peer.exchange(2, {'op': 'register', 'op_id': 'A'})
        self.assert_no_followup(peer)

    def test_invalid_json_prevents_b(self):
        peer = client([reply(body=b'{')])
        with self.assertRaises(ValueError):
            peer.exchange(2, {'op': 'register', 'op_id': 'A'})
        self.assert_no_followup(peer)

    def test_nonconforming_reply_encoding_prevents_b(self):
        conflict = '{"error":"conflict"}'
        bodies = {
            encoding: conflict.encode(encoding)
            for encoding in ('utf-8-sig', 'utf-16', 'utf-16-le', 'utf-16-be',
                             'utf-32', 'utf-32-le', 'utf-32-be')
        }
        bodies['invalid byte'] = b'{"error":"\xff"}'
        bodies['encoded surrogate'] = b'{"error":"\xed\xa0\x80"}'

        for pipe in (False, True):
            for encoding, body in bodies.items():
                with self.subTest(pipe=pipe, encoding=encoding):
                    peer = client([reply(code=12, body=body), reply(op=3, rid=2)], pipe)
                    with self.assertRaises(ValueError):
                        peer.exchange(2, {'op': 'register', 'op_id': 'A'})
                    self.assert_no_followup(peer)

    def test_local_frame_refusal_does_not_poison(self):
        peer = client([reply(op=5, rid=2, body=b'{"result":"B"}')])
        with self.assertRaises(registry.Refusal) as caught:
            peer.exchange(2, {'oversize': 'x' * registry.MAX_FRAME})
        self.assertEqual(caught.exception.code, 4)
        self.assertEqual(peer.channel.sent, b'')
        self.assertEqual(peer.exchange(5, {'op': 'get'}), {'result': 'B'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
