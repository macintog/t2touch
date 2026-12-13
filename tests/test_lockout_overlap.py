# SPDX-License-Identifier: GPL-2.0-only
"""Hardware-free tests of the native positive match write and callback drain."""
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from types import SimpleNamespace
import socket
import threading
import unittest
from unittest.mock import Mock, call, patch

from tests.test_native_match import BRIDGE_PROBE as probe


class LockoutOverlap(unittest.TestCase):
    def test_only_terminal_native_positive(self):
        positive = dict(event_kind="match_result", host_accepted_result=True,
                        result_valid=True, matched=True)
        args = dict(native_authority_linux_uid=1000, native_addition_journal=None,
                    save_biolockout_after_match_output=None,
                    resolve_any_finger_name=True, stop_on_match_result=True,
                    stop_on_match_success=False)
        self.assertTrue(probe.can_overlap_commit(positive, SimpleNamespace(**args)))
        for key, value in (("matched", False), ("matched", 1), ("result_valid", False),
                           ("event_kind", "status"), ("host_accepted_result", False)):
            self.assertFalse(probe.can_overlap_commit({**positive, key: value},
                                                      SimpleNamespace(**args)))
        for key, value in (("resolve_any_finger_name", False), ("stop_on_match_result", False),
                           ("native_authority_linux_uid", None), ("native_addition_journal", "test"),
                           ("save_biolockout_after_match_output", "test")):
            self.assertFalse(probe.can_overlap_commit(positive, SimpleNamespace(**{**args, key: value})))

    def test_failed_or_cancelled_write_keeps_full_wait_and_late_callback(self):
        for cancelled in (False, True):
            pending = Future()
            if cancelled:
                pending.cancel()
            else:
                pending.set_exception(OSError("disk full"))
            sock = Mock()
            sock.gettimeout.return_value = 60
            events = []
            with (patch.object(probe, "receive_envelope", side_effect=[
                    [1, False, "ID", "late"], TimeoutError()]),
                  patch.object(probe, "send_message") as send):
                n = probe.drain_post_cancel_service_events(
                    sock, events, pending_commit=pending)
            self.assertEqual(n, 1)
            self.assertEqual(events, ["late"])
            send.assert_called_once_with(sock, [1, True, "ID", [0]])
            self.assertEqual(sock.settimeout.call_args_list, [call(.5), call(60)])
            with self.assertRaises(CancelledError if cancelled else OSError):
                pending.result()

    def test_slow_disk_keeps_drain_open(self):
        pending = Future()
        sock = Mock()
        sock.gettimeout.return_value = 60
        def finish_after_timeout():
            yield TimeoutError()
            pending.set_result(1)
            yield TimeoutError()

        with patch.object(probe, "receive_envelope", side_effect=finish_after_timeout()):
            self.assertEqual(probe.drain_post_cancel_service_events(
                sock, [], pending_commit=pending), 0)
        self.assertEqual(pending.result(timeout=0), 1)
        self.assertEqual(sock.settimeout.call_args_list, [call(.5), call(60)])

    def test_write_success_does_not_hide_protocol_failure(self):
        pending = Future()
        pending.set_result(1)
        for error in (ValueError("malformed"), ConnectionError("truncated")):
            sock = Mock()
            sock.gettimeout.return_value = 60
            with patch.object(probe, "receive_envelope", side_effect=error):
                with self.assertRaises(type(error)):
                    probe.drain_post_cancel_service_events(
                        sock, [], pending_commit=pending)
            sock.settimeout.assert_called_with(60)

    def test_no_successful_commit_without_sequence(self):
        store = Mock()
        for bad in (None, False, 0, -1):
            store.commit.return_value.sequence = bad
            with self.assertRaises(RuntimeError):
                probe.commit_lockout(store, b"fixture")
        store.commit.side_effect = OSError("disk full")
        with self.assertRaises(OSError):
            probe.commit_lockout(store, b"fixture")

    def test_real_socket_acknowledged_while_disk_is_busy(self):
        entered = threading.Event()
        done = threading.Event()
        def commit(payload):
            entered.set()
            self.assertTrue(done.wait(2))
            return SimpleNamespace(sequence=1)
        client, peer = socket.socketpair()
        with client, peer, ThreadPoolExecutor(max_workers=2) as pool:
            client.settimeout(3)
            peer.settimeout(1)
            def sender():
                probe.send_message(peer, [1, False, "ID", ["late"]])
                self.assertEqual(probe.receive_envelope(peer), [1, True, "ID", [0]])
                done.set()
            writer = pool.submit(probe.commit_lockout, SimpleNamespace(commit=commit), b"fixture")
            self.assertTrue(entered.wait(1))
            self.assertFalse(writer.done())
            callback = pool.submit(sender)
            events = []
            self.assertEqual(probe.drain_post_cancel_service_events(
                client, events, pending_commit=writer), 1)
            callback.result()
            self.assertEqual(writer.result(), 1)
            self.assertEqual(events, [["late"]])
            self.assertEqual(client.gettimeout(), 3)
