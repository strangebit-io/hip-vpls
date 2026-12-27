"""Offline HIP/ESP checks. Run python3 -B ci/test_threads_rekey.py."""
from dataclasses import replace
import hmac
import logging
import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "router1"))
logging.getLogger("hipls.perf").addHandler(logging.NullHandler())

from hiplib.hlib import HIPLib, RSASHA256Signature  # noqa: E402
from hiplib.packets.Ethernet import EthernetFrame  # noqa: E402
from hiplib.packets.HIP import AckParameter, HIPPacket  # noqa: E402


def router(number, mode="threads"):
    cwd = os.getcwd()
    try:
        os.chdir(ROOT / f"router{number}")
        config = runpy.run_path("hiplib/config/config.py")["config"]
        config["switch"]["dataplane_mode"] = mode
        config["security"]["puzzle_difficulty"] = 4
        config["general"]["rekey_after_packets"] = 3
        return HIPLib(config)
    finally:
        os.chdir(cwd)


def transmit(src, dst):
    frame = EthernetFrame(bytearray(range(60)))
    return src.process_l2_frame(frame, src.own_hit, dst.own_hit, src.config["switch"]["source_ip"])


def send(src, dst):
    return transmit(src, dst)[0][1]


def receive(node, packet):
    return node.process_hip_packet(bytearray(packet))


def state(node):
    return next(iter(node.state_variables.storage.values()))


def records(node):
    return node._esp_records(state(node))


def exchange(a, b):
    packet = send(a, b)
    for peer in (b, a, b):
        packet = receive(peer, packet)[0][0]
    return receive(a, packet)


class ESPKeyOrder(unittest.TestCase):
    def test_initial_esp_key_order(self):
        # RFC 7402 section 7 assigns the first ESP key pair to the larger HIT.
        for mode in ("threads", "processes"):
            with self.subTest(mode=mode):
                a, b = router(1, mode), router(2, mode)
                self.assertEqual(exchange(a, b), [])
                material, = a.keymat_storage.storage.values()
                i2 = HIPPacket(state(a).i2_packet.get_payload())
                offset = i2.get_parameters()[0].get_keymat_index()
                for sender in sorted((a, b), key=lambda node: node.own_hit, reverse=True):
                    tx, _ = records(sender)
                    for key in (tx.aes_key, tx.hmac_key):
                        self.assertTrue(key == material[offset:offset + len(key)])
                        offset += len(key)

    @patch.object(logging.getLogger("hipvpls"), "disabled", True)
    def test_kernel_esp_key_order(self):
        high, low = sorted((router(1, "kernel"), router(2, "kernel")),
                           key=lambda node: node.own_hit, reverse=True)
        material = bytes(range(256))
        for suite, key_len in ((7, 0), (8, 16), (9, 32), (12, 16)):
            with self.subTest(suite=suite), patch("hiplib.hlib.xfrm.install_state") as install:
                for node in (high, low):
                    node.config["security"]["supported_esp_transform_suits"] = [suite]
                    node.install_kernel_dataplane_sa(low.own_hit, high.own_hit, material, 128, suite)
                self.assertEqual(install.call_count, 4)
                key, extra, extra_len = ("key", "salt", 4) if suite == 12 else ("enc", "auth", 32)
                for call in install.call_args_list:
                    src, _, _, transform, keys = call.args
                    self.assertEqual(transform, suite)
                    offset = 128 if src == high.config["switch"]["source_ip"] else 128 + key_len + extra_len
                    self.assertEqual(keys[key], material[offset:offset + key_len])
                    self.assertEqual(keys[extra], material[offset + key_len:offset + key_len + extra_len])


class ThreadsRekey(unittest.TestCase):
    def setUp(self):
        a, b = self.a, self.b = router(1), router(2)
        self.assertEqual(exchange(a, b), [])
        self.check_data(a, b)

    def check_data(self, src, dst):
        packet = send(src, dst)
        self.assertEqual(dst.process_ip_sec_packet(packet)[0], bytearray(range(60)))

    def test_clear_state_removes_both_esp_records(self):
        a, b = self.a, self.b
        late_packet = send(a, b)
        for node in (a, b):
            sv = state(node)
            sv.previous_rx = (records(node)[1], float("inf"))
            node._clear_state(sv)
            node._clear_state(sv)  # Cleanup is safe to repeat.
            self.assertEqual(node.ip_sec_sa.db, {})
            self.assertIsNone(sv.previous_rx)
        self.assertEqual(b.process_ip_sec_packet(late_packet), (None, None, None))

    def test_rekey(self):
        a, b = self.a, self.b
        before = records(a)
        state(a).update_seq = state(b).update_seq = 255
        self.check_data(a, b)
        self.assertEqual(a.maintenance(), [])
        in_flight = send(a, b)
        request = a.maintenance()[0][0]
        self.assertEqual(a.maintenance(), [])
        with patch.object(RSASHA256Signature, "verify", return_value=False):
            with self.assertLogs(level="CRITICAL"):
                self.assertEqual(receive(b, request), [])
        self.assertIsNone(state(b).rekey)
        reply = receive(b, request)[0][0]
        self.assertEqual(receive(b, request)[0][0], reply)
        wrong_ack = a._make_update(state(a), ack=1)[0]
        self.assertEqual(receive(b, wrong_ack), [])
        self.assertIsNotNone(state(b).rekey)
        self.assertEqual(records(a), before)
        ack = receive(a, reply)[0][0]
        self.check_data(b, a)  # Old inbound SPI still works until the switchover.
        state(b).rekey.retry_at = 0
        retry = b.maintenance()[0][0]
        self.assertEqual(retry, reply)
        self.assertEqual(receive(a, retry)[0][0], ack)
        self.assertEqual(receive(b, ack), [])
        self.assertEqual(b.process_ip_sec_packet(in_flight)[0], bytearray(range(60)))
        self.assertIsNone(b.process_ip_sec_packet(in_flight)[0])
        for old, new, peer in zip(before, records(a), reversed(records(b))):
            for attr in ("spi", "aes_key", "hmac_key"):
                self.assertTrue(getattr(old, attr) != getattr(new, attr))
                self.assertTrue(getattr(new, attr) == getattr(peer, attr))
            self.assertEqual(new.get_sequence(), 1)
        self.check_data(a, b)
        self.check_data(b, a)
        self.assertIsNone(b.process_ip_sec_packet(in_flight)[0])
        receive(a, reply)
        receive(b, ack)
        self.assertEqual(records(a)[0].get_sequence(), 2)
        self.assertEqual(records(b)[0].get_sequence(), 2)

    def test_simultaneous_and_wrap(self):
        a, b = sorted((self.a, self.b), key=lambda node: node.own_hit)
        for _ in range(2):
            for src, dst in ((a, b), (b, a)):
                records(src)[0].sequnce = (1 << 64) - 1
                records(dst)[1].rx_highest = (1 << 64) - 2
                self.check_data(src, dst)
                self.assertEqual(transmit(src, dst), [])
            first = a.maintenance()[0][0]
            second = b.maintenance()[0][0]
            self.assertEqual(receive(a, second), [])
            reply = receive(b, first)[0][0]
            ack = receive(a, reply)[0][0]
            self.assertEqual(receive(b, ack), [])
            self.check_data(a, b)
            self.check_data(b, a)

    def test_esn_icv_and_wrap(self):
        tx, rx = records(self.a)[0], records(self.b)[1]
        tx.sequnce = 0xffffffff
        rx.rx_highest = 0xfffffffe
        before, after = send(self.a, self.b), send(self.a, self.b)
        for high, packet in enumerate((before, after)):
            esp = bytes(packet[(packet[0] & 15) * 4:])
            self.assertEqual(int.from_bytes(esp[4:8], "big"), 0 if high else 0xffffffff)
            signed = esp[:-16] + high.to_bytes(4, "big")
            self.assertEqual(esp[-16:], hmac.digest(tx.hmac_key, signed, "sha256")[:16])
        for packet in (after, before):
            self.assertEqual(self.b.process_ip_sec_packet(packet)[0], bytearray(range(60)))
            self.assertIsNone(self.b.process_ip_sec_packet(packet)[0])
        self.assertEqual(rx.rx_highest, 1 << 32)

    def test_receive_window_only_advances_after_authentication(self):
        a, b = self.a, self.b
        old, edge = send(a, b), send(a, b)
        records(a)[0].sequnce = 66
        newest = send(a, b)
        damaged = bytearray(newest)
        damaged[-1] ^= 1
        self.assertIsNone(b.process_ip_sec_packet(damaged)[0])
        self.assertEqual(records(b)[1].rx_highest, 1)
        self.assertIsNotNone(b.process_ip_sec_packet(newest)[0])
        self.assertIsNone(b.process_ip_sec_packet(old)[0])
        self.assertIsNotNone(b.process_ip_sec_packet(edge)[0])
        self.assertIsNone(b.process_ip_sec_packet(edge)[0])

    def test_replacement_waits_for_verified_i2(self):
        a, b = self.a, self.b
        original = records(a)
        restarting = router(2)
        r1 = receive(a, send(restarting, a))[0][0]
        self.assertFalse(state(a).is_responder)
        i2 = receive(restarting, r1)[0][0]
        with patch.object(RSASHA256Signature, "verify", return_value=False):
            with self.assertLogs(level="CRITICAL"):
                self.assertEqual(receive(a, i2), [])
        self.assertEqual(records(a), original)
        self.assertFalse(state(a).is_responder)
        state(a).update_timeout = 0
        pong = receive(b, a.maintenance()[0][0])[0][0]
        self.assertEqual(receive(a, pong), [])
        self.check_data(a, b)
        r2 = receive(a, i2)[0][0]
        self.assertTrue(state(a).is_responder)
        self.assertEqual(receive(restarting, r2), [])
        self.check_data(restarting, a)
        self.check_data(a, restarting)

    def test_close_ack_and_retry(self):
        a, b = self.a, self.b
        sv = state(a)
        sv.data_timeout = 0
        request = a.maintenance()
        reply = receive(b, request[0][0])[0][0]
        self.assertEqual(a.maintenance(), [])
        self.assertIs(state(a), sv)
        with patch.object(sv, "close_echo", b"different"):
            self.assertEqual(receive(a, reply), [])
            self.assertIs(state(a), sv)
        with patch("time.monotonic", return_value=sv.close_retry_at):
            self.assertEqual(a.maintenance(), request)
        self.assertEqual(receive(a, reply), [])
        self.assertEqual(a.ip_sec_sa.db, {})
        self.assertEqual(a.exit_handler(), [])

    def test_close_expiry(self):
        a, b = self.a, self.b
        state(a).data_timeout = 0
        a.maintenance()
        with patch("time.monotonic", return_value=state(a).closing_timeout):
            self.assertEqual(a.maintenance(), [])
        self.assertEqual(a.ip_sec_sa.db, {})

    def test_simultaneous_close(self):
        a, b = self.a, self.b
        state(a).data_timeout = state(b).data_timeout = 0
        left, right = a.maintenance()[0][0], b.maintenance()[0][0]
        ack_left, ack_right = receive(b, left)[0][0], receive(a, right)[0][0]
        for node, ack in ((a, ack_left), (b, ack_right)):
            self.assertEqual(receive(node, ack), [])
            self.assertEqual(node.ip_sec_sa.db, {})

    def test_keepalive_and_timeout(self):
        a, b = self.a, self.b
        before = records(a)
        state(a).update_timeout = 0
        pong = receive(b, a.maintenance()[0][0])[0][0]
        self.assertEqual(receive(a, pong), [])
        self.assertEqual(records(a), before)
        self.check_data(a, b)
        self.check_data(a, b)
        request = a.maintenance()
        for _ in range(3):
            state(a).rekey.retry_at = 0
            self.assertEqual(a.maintenance(), request)
        state(a).rekey.retry_at = 0
        with self.assertLogs(level="WARNING"):
            self.assertNotEqual(a.maintenance(), request)
        self.assertIsNone(state(a).rekey)
        self.assertEqual(records(a), before)


class ThreadsHandshake(unittest.TestCase):
    def test_multiple_r1_generations(self):
        a, b = router(1), router(2)
        i1 = send(a, b)
        first = receive(b, i1)[0][0]
        receive(b, i1)
        self.assertEqual(len(state(b).r1_challenges), 2)
        i2 = receive(a, first)[0][0]
        r2 = receive(b, i2)[0][0]
        self.assertEqual(state(b).r1_challenges, {})
        self.assertEqual(receive(a, r2), [])

    def test_puzzle_binding_and_i2_retry(self):
        a, b = router(1), router(2)
        r1 = receive(b, send(a, b))[0][0]
        i2 = receive(a, r1)[0][0]
        sv = state(b)
        challenge = sv.r1_challenges[sv.r1_counter]
        for change in (dict(random_i=b""), dict(difficulty=0), dict(opaque=b""), dict(expires=0)):
            with self.subTest(field=next(iter(change))):
                sv.r1_challenges[sv.r1_counter] = replace(challenge, **change)
                self.assertEqual(receive(b, i2), [])
                self.assertEqual(b.ip_sec_sa.db, {})
        sv.r1_challenges[sv.r1_counter] = challenge
        reply = receive(b, i2)
        installed = records(b)
        self.assertEqual(receive(b, i2), reply)
        self.assertEqual(records(b), installed)
        self.assertEqual(receive(a, reply[0][0]), [])
        frame = send(a, b)
        self.assertIsNotNone(b.process_ip_sec_packet(frame)[0])
        self.assertEqual(receive(b, i2), [])
        self.assertIsNone(b.process_ip_sec_packet(frame)[0])


class UpdateAck(unittest.TestCase):
    def test_full_width(self):
        param = AckParameter()
        param.set_ids([0x01020304])
        self.assertEqual(param.get_byte_buffer()[4:8], bytes([1, 2, 3, 4]))
        self.assertEqual(param.get_ids(), [0x01020304])


if __name__ == "__main__":
    unittest.main()
