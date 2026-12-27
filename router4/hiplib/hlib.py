#!/usr/bin/python3

# Copyright (C) 2019 strangebit

# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.

# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.

# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

__author__ = "Dmitriy Kuptsov"
__copyright__ = "Copyright 2020, strangebit"
__license__ = "GPL"
__version__ = "0.0.1b"
__maintainer__ = "Dmitriy Kuptsov"
__email__ = "dmitriy.kuptsov@gmail.com"
__status__ = "development"

from binascii import hexlify
from dataclasses import dataclass
from secrets import compare_digest, randbits
# Import the needed libraries
# Stacktrace
import traceback
# Sockets
import socket
# Threading
import threading
# Logging
import logging
# Timing
import time
from time import perf_counter
# Data-plane performance counters
from hiplib.utils import perfstats
# Math functions
from math import ceil, floor
# System
import sys
# Exit handler
import atexit
# HIP related packets
from hiplib.packets import HIP
# IPSec packets
from hiplib.packets import IPSec
# IPv6 packets
from hiplib.packets import IPv6
# IPv4 packets 
from hiplib.packets import IPv4
# EtherIP packet
from hiplib.packets import EtherIP
# Configuration
from hiplib.config import config
# HIT
from hiplib.utils.hit import HIT
from hiplib.utils.hi import RSAHostID, ECDSAHostID, ECDSALowHostID
from hiplib.utils.di import DIFactory
# Utilities
from hiplib.utils.misc import Utils, Math
# Puzzle solver
from hiplib.utils.puzzles import PuzzleSolver
# Crypto
from hiplib.crypto import factory
from hiplib.crypto.asymmetric import RSAPublicKey, RSAPrivateKey, ECDSAPublicKey, ECDSAPrivateKey, RSASHA256Signature, ECDSALowPublicKey, ECDSALowPrivateKey, ECDSASHA384Signature, ECDSASHA1Signature
from hiplib.crypto.factory import HMACFactory, SymmetricCiphersFactory, ESPTransformFactory
from hiplib.crypto.digest import SHA256HMAC
from hiplib.crypto.symmetric import NullCipher
# Tun interface
from hiplib.network import tun
# Routing
from hiplib.network import routing
# Kernel data-plane (XFRM ESP + gretap bridge) helpers
from hiplib.network import xfrm
# States
from hiplib.databases import HIPState
from hiplib.databases import SA
from hiplib.databases import resolver
from hiplib.databases import Firewall
# Utilities
from hiplib.utils.misc import Utils

REKEY_RETRY_SECONDS = 2
REKEY_MAX_RETRIES = 3
MAX_PENDING_R1 = 8


@dataclass(frozen=True)
class _R1Challenge:
    dh: object
    random_i: bytes
    difficulty: int
    opaque: bytes
    expires: float

    def matches(self, solution, rhash):
        return (time.monotonic() < self.expires
                and solution.get_length() == 4 + 2 * rhash.LENGTH
                and solution.get_random(rhash.LENGTH) == self.random_i
                and solution.get_k_value() == self.difficulty
                and solution.get_opaque() == self.opaque)


@dataclass
class _Rekey:
    seq: int
    spi: int
    dh: object
    packet: tuple
    retry_at: float
    retries: int = 0
    peer_seq: int = -1
    records: tuple = None


class HIPLib():
    def __init__(self, config):
        self.config = config
        self.MTU = self.config["network"]["mtu"]
        # Hoisted out of the per-packet data path (config is static).
        self.ual = self.config["general"]["UAL"]

        self.firewall = Firewall.BasicFirewall()
        self.firewall.load_rules(self.config["firewall"]["rules_file"])

        # HIP v2 https://tools.ietf.org/html/rfc7401#section-3
        # Configure resolver
        logging.info("Using hosts file to resolve HITS %s" % (self.config["resolver"]["hosts_file"]))
        self.hit_resolver = resolver.HostsFileResolver(filename = self.config["resolver"]["hosts_file"])

        # Security association database
        self.ip_sec_sa = SA.SecurityAssociationDatabase()
        self._sa_lock = threading.Lock()
        self._threads = self.config["switch"].get("dataplane_mode", "threads") == "threads"
        # Domain identifier
        self.di = DIFactory.get(self.config["resolver"]["domain_identifier"]["type"], 
            bytearray(self.config["resolver"]["domain_identifier"]["value"], encoding="ascii"))

        #logging.debug(di);
        logging.info("Loading public key and constructing HIT")
        self.pubkey       = None
        self.privkey      = None
        self.hi           = None
        self.ipv6_address = None
        self.own_hit      = None
        self.own_hi_param = None
        if self.config["security"]["sig_alg"] == 0x5: # RSA
            if self.config["security"]["hash_alg"] != 0x1: # SHA 256
                raise Exception("Invalid hash algorithm. Must be 0x1")
            self.pubkey = RSAPublicKey.load_pem(self.config["security"]["public_key"])
            self.privkey = RSAPrivateKey.load_pem(self.config["security"]["private_key"])
            self.hi = RSAHostID(self.pubkey.get_public_exponent(), self.pubkey.get_modulus())
            self.ipv6_address = HIT.get_hex_formated(self.hi.to_byte_array(), HIT.SHA256_OGA)
            self.own_hit = HIT.get(self.hi.to_byte_array(), HIT.SHA256_OGA)
        elif self.config["security"]["sig_alg"] == 0x7: # ECDSA
            if self.config["security"]["hash_alg"] != 0x2: # SHA 384
                raise Exception("Invalid hash algorithm. Must be 0x2")
            self.pubkey = ECDSAPublicKey.load_pem(self.config["security"]["public_key"])
            self.privkey = ECDSAPrivateKey.load_pem(self.config["security"]["private_key"])
            logging.debug(self.pubkey.get_key_info())
            self.hi = ECDSAHostID(self.pubkey.get_curve_id(), self.pubkey.get_x(), self.pubkey.get_y())
            self.ipv6_address = HIT.get_hex_formated(self.hi.to_byte_array(), HIT.SHA384_OGA)
            logging.debug(list(self.hi.to_byte_array()))
            self.own_hit = HIT.get(self.hi.to_byte_array(), HIT.SHA384_OGA)
            logging.debug("Responder's OGA ID %d" % (HIT.SHA384_OGA))
            logging.debug(list(self.hi.to_byte_array()))
            logging.debug(list(self.own_hit))
        elif self.config["security"]["sig_alg"] == 0x9: # ECDSA LOW
            if self.config["security"]["hash_alg"] != 0x3: # SHA 1
                raise Exception("Invalid hash algorithm. Must be 0x3")
            self.pubkey = ECDSALowPublicKey.load_pem(self.config["security"]["public_key"])
            self.privkey = ECDSALowPrivateKey.load_pem(self.config["security"]["private_key"])
            self.hi = ECDSALowHostID(self.pubkey.get_curve_id(), self.pubkey.get_x(), self.pubkey.get_y())
            self.ipv6_address = HIT.get_hex_formated(self.hi.to_byte_array(), HIT.SHA1_OGA)
            self.own_hit = HIT.get(self.hi.to_byte_array(), HIT.SHA1_OGA)
        else:
            raise Exception("Unsupported Host ID algorithm")
        self.hip_state_machine = HIPState.StateMachine()
        self.keymat_storage    = HIPState.Storage()
        self.dh_storage        = {}
        self.dh_storage_I2     = HIPState.Storage()
        self.dh_storage_R1     = HIPState.Storage()
        self.j_storage         = HIPState.Storage()
        self.i_storage         = HIPState.Storage()
        self.cipher_storage    = HIPState.Storage()
        self.pubkey_storage    = HIPState.Storage()
        self.state_variables   = HIPState.Storage()
        self.key_info_storage  = HIPState.Storage()
        self.esp_transform_storage = HIPState.Storage()
        self.spi_storage       = HIPState.Storage()
        self.hi_param_storage  = HIPState.Storage()

        if not self._threads and self.config["general"]["rekey_after_packets"] > ((1<<32)-1):
            self.config["general"]["rekey_after_packets"] = (1<<32)-1

    def get_own_hit(self):
        return self.own_hit

    def reload_config(self):
        self.firewall.load_rules(self.config["firewall"]["rules_file"])
        logging.info("Using hosts file to resolve HITS %s" % (self.config["resolver"]["hosts_file"]))
        self.hit_resolver.load_records(filename = self.config["resolver"]["hosts_file"])

    def install_kernel_dataplane_sa(self, ihit, rhit, keymat, keymat_index, selected_esp_transform):
        """
        Kernel data-plane only: when an association reaches ESTABLISHED, install
        the kernel XFRM ESP states for it. Keys and SPIs are derived
        deterministically from the shared keymat and the global HIT ordering, so
        both PEs install matching states without relying on HIP's (inconsistent)
        ESP_INFO SPI values. The Python ESP loop is not used in this mode.

        The ESP suite is chosen the same deterministic way: we take the strongest
        suite the config offers that the kernel can install (the largest ID in
        xfrm.TRANSFORMS). Both PEs share the same config, so they pick the same
        suite on their own. `selected_esp_transform` is what the HIP base
        exchange negotiated; we log it for reference but do not depend on it.
        """
        if self.config["switch"].get("dataplane_mode") != "kernel":
            return
        try:
            supported = self.config["security"]["supported_esp_transform_suits"]
            transform = xfrm.select_transform(supported)
            if transform is None:
                logging.error("None of the configured ESP suites %s can be "
                    "installed by the kernel data plane", supported)
                return
            spec = xfrm.TRANSFORMS[transform]

            # Canonical ordering shared by both PEs.
            if Utils.is_hit_smaller(ihit, rhit):
                smaller, larger = ihit, rhit
            else:
                smaller, larger = rhit, ihit

            # Per-direction key material. The block is chosen purely by the
            # sender/receiver HIT order, so "smaller->larger" derives the same
            # bytes on both ends. CBC suites need a cipher key + an HMAC key;
            # AEAD suites (GCM) need a cipher key + a salt instead.
            if spec["kind"] == "cbc":
                (cipher, hmac) = ESPTransformFactory.get(transform)
                (enc_s2l, auth_s2l) = Utils.get_keys_esp(keymat, keymat_index,
                    hmac.ALG_ID, cipher.ALG_ID, smaller, larger)
                (enc_l2s, auth_l2s) = Utils.get_keys_esp(keymat, keymat_index,
                    hmac.ALG_ID, cipher.ALG_ID, larger, smaller)
                keys_s2l = {"enc": enc_s2l, "auth": auth_s2l}
                keys_l2s = {"enc": enc_l2s, "auth": auth_l2s}
            else:
                (key_s2l, salt_s2l) = Utils.get_keys_esp_aead(keymat, keymat_index,
                    spec["enc_key_len"], spec["salt_len"], smaller, larger)
                (key_l2s, salt_l2s) = Utils.get_keys_esp_aead(keymat, keymat_index,
                    spec["enc_key_len"], spec["salt_len"], larger, smaller)
                keys_s2l = {"key": key_s2l, "salt": salt_s2l}
                keys_l2s = {"key": key_l2s, "salt": salt_l2s}

            (spi_s2l, spi_l2s) = xfrm.derive_spis(keymat)

            local_ip = self.config["switch"]["source_ip"]
            if Utils.hits_equal(ihit, self.own_hit):
                remote_hit = rhit
            else:
                remote_hit = ihit
            remote_ip = self.hit_resolver.resolve(
                Utils.ipv6_bytes_to_hex_formatted_resolver(remote_hit))
            if not remote_ip:
                logging.error("Cannot resolve peer HIT to provider IP; kernel SA not installed")
                return
            remote_ip = remote_ip.strip()

            # Decide which direction is "out" (local->remote) for this PE.
            if Utils.hits_equal(self.own_hit, smaller):
                out_keys, out_spi = keys_s2l, spi_s2l
                in_keys,  in_spi  = keys_l2s, spi_l2s
            else:
                out_keys, out_spi = keys_l2s, spi_l2s
                in_keys,  in_spi  = keys_s2l, spi_s2l

            # ---- Sanity log: what we picked and are about to inject into the
            # ---- kernel XFRM data plane. The per-SA key details are logged by
            # ---- xfrm.install_state().
            slog = logging.getLogger("hipvpls")
            slog.setLevel(logging.INFO)
            slog.info("================ HIP BEX -> kernel XFRM ================")
            slog.info("  local provider IP  : %s", local_ip)
            slog.info("  remote provider IP : %s", remote_ip)
            slog.info("  own HIT            : %s", Utils.ipv6_bytes_to_hex_formatted(self.own_hit))
            slog.info("  this PE role       : %s", "smaller-HIT" if Utils.hits_equal(self.own_hit, smaller) else "larger-HIT")
            slog.info("  ESP suite (kernel) : 0x%x (%s); HIP BEX negotiated 0x%x",
                transform, spec["kind"], selected_esp_transform)
            slog.info("  keymat_index       : %d", keymat_index)
            slog.info("  OUT SA  %s -> %s   spi 0x%08x", local_ip, remote_ip, out_spi)
            slog.info("  IN  SA  %s -> %s   spi 0x%08x", remote_ip, local_ip, in_spi)
            slog.info("=======================================================")

            xfrm.install_state(local_ip, remote_ip, out_spi, transform, out_keys)   # OUT: local -> remote
            xfrm.install_state(remote_ip, local_ip, in_spi, transform, in_keys)     # IN:  remote -> local
            logging.info("Installed kernel XFRM SAs %s<->%s suite 0x%x (out spi 0x%08x, in spi 0x%08x)",
                local_ip, remote_ip, transform, out_spi, in_spi)
        except Exception as e:
            logging.critical("Failed to install kernel data-plane SA: %s", e)
            logging.critical(traceback.format_exc())

    def initiate_bex(self, ihit, rhit):
        """
        Kernel data-plane only: proactively (re)start the HIP base exchange
        towards peer `rhit`. There is no Python L2 loop to trigger BEX on the
        first data frame, so the switch calls this for each configured mesh
        peer. Returns a list of (packet_bytes, dest) to send on the HIP socket,
        or [] if the association is already establishing/established.
        """
        response = []
        try:
            # Deterministic single initiator: only the numerically smaller HIT
            # starts the exchange; the larger-HIT peer simply responds. This
            # avoids simultaneous-BEX races now that both PEs run this loop.
            if not Utils.is_hit_smaller(ihit, rhit):
                return []

            if Utils.is_hit_smaller(rhit, ihit):
                hip_state = self.hip_state_machine.get(
                    Utils.ipv6_bytes_to_hex_formatted(rhit),
                    Utils.ipv6_bytes_to_hex_formatted(ihit))
            else:
                hip_state = self.hip_state_machine.get(
                    Utils.ipv6_bytes_to_hex_formatted(ihit),
                    Utils.ipv6_bytes_to_hex_formatted(rhit))
            # Only (re)start BEX from a quiescent state; process_hip_packet and
            # maintenance() drive the in-flight handshake and its retransmits.
            if not (hip_state.is_unassociated() or hip_state.is_failed()
                    or hip_state.is_closed()):
                return []

            src_str = self.config["switch"]["source_ip"]
            dst_str = self.hit_resolver.resolve(
                Utils.ipv6_bytes_to_hex_formatted_resolver(rhit))
            if not dst_str:
                return []
            dst_str = dst_str.strip()
            dst = Math.int_to_bytes(Utils.ipv4_to_int(dst_str))
            src = Math.int_to_bytes(Utils.ipv4_to_int(src_str))

            dh_groups_param = HIP.DHGroupListParameter()
            dh_groups_param.add_groups(self.config["security"]["supported_DH_groups"])

            hip_i1_packet = HIP.I1Packet()
            hip_i1_packet.set_senders_hit(ihit)
            hip_i1_packet.set_receivers_hit(rhit)
            hip_i1_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
            hip_i1_packet.set_version(HIP.HIP_VERSION)
            hip_i1_packet.add_parameter(dh_groups_param)

            checksum = Utils.hip_ipv4_checksum(src, dst, HIP.HIP_PROTOCOL,
                hip_i1_packet.get_length() * 8 + 8, hip_i1_packet.get_buffer())
            hip_i1_packet.set_checksum(checksum)

            ipv4_packet = IPv4.IPv4Packet()
            ipv4_packet.set_version(IPv4.IPV4_VERSION)
            ipv4_packet.set_destination_address(dst)
            ipv4_packet.set_source_address(src)
            ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
            ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
            ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)
            ipv4_packet.set_payload(hip_i1_packet.get_buffer())

            hip_state.i1_sent()
            if Utils.is_hit_smaller(rhit, ihit):
                key1 = Utils.ipv6_bytes_to_hex_formatted(rhit)
                key2 = Utils.ipv6_bytes_to_hex_formatted(ihit)
            else:
                key1 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                key2 = Utils.ipv6_bytes_to_hex_formatted(rhit)
            sv = self.state_variables.get(key1, key2)
            if not sv:
                sv = HIPState.StateVariables(hip_state.get_state(), ihit, rhit, src, dst)
                self.state_variables.save(key1, key2, sv)
            sv.state = hip_state.get_state()
            sv.ihit = ihit
            sv.rhit = rhit
            sv.src = src
            sv.dst = dst
            sv.is_responder = False
            sv.i1_groups = tuple(dh_groups_param.get_groups())
            sv.i1_timeout = time.time() + self.config["general"]["i1_timeout_s"]
            sv.i1_retries = 1
            response.append((bytearray(ipv4_packet.get_buffer()), (dst_str, 0)))
            logging.info("Kernel mode: initiated HIP BEX towards %s", dst_str)
        except Exception as e:
            logging.critical("Failed to initiate BEX: %s", e)
            logging.critical(traceback.format_exc())
        return response

    def refresh_kernel_timers(self):
        """
        Kernel data-plane only: the Python process never sees data packets, so
        keep ESTABLISHED associations from idle-closing or rekeying (either
        would desync the kernel SAs). Pin the data/update timers forward.
        """
        if self.config["switch"].get("dataplane_mode") != "kernel":
            return
        now = time.time()
        for key in self.state_variables.keys():
            sv = self.state_variables.get_by_key(key)
            if Utils.is_hit_smaller(sv.rhit, sv.ihit):
                hip_state = self.hip_state_machine.get(
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                    Utils.ipv6_bytes_to_hex_formatted(sv.ihit))
            else:
                hip_state = self.hip_state_machine.get(
                    Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
            if hip_state.is_established():
                sv.data_timeout = now + self.ual
                sv.update_timeout = now + self.config["general"]["update_timeout_s"]

    def _make_update(self, sv, *, seq=None, ack=None, esp=None, dh=None):
        """Sign keepalives, ESP rekeys and their ACKs with the original HIP keys."""
        peer = sv.ihit if sv.is_responder else sv.rhit
        hits = (Utils.ipv6_bytes_to_hex_formatted(sv.ihit), Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
        alg = HIT.get_responders_oga_id(sv.rhit)
        _, key = Utils.get_keys(self.keymat_storage.get(*hits), alg,
                                self.cipher_storage.get(*sorted(hits)), self.own_hit, peer)
        update = HIP.UpdatePacket()
        update.set_senders_hit(self.own_hit)
        update.set_receivers_hit(peer)
        update.set_next_header(HIP.HIP_IPPROTO_NONE)
        update.set_version(HIP.HIP_VERSION)
        if esp:
            update.add_parameter(esp)
        if seq is not None:
            param = HIP.SequenceParameter()
            param.set_id(seq)
            update.add_parameter(param)
        if ack is not None:
            param = HIP.AckParameter()
            param.set_ids([ack])
            update.add_parameter(param)
        if dh:
            update.add_parameter(dh)
        mac = HIP.MACParameter()
        mac.set_hmac(HMACFactory.get(alg, key).digest(update.get_buffer()))
        update.add_parameter(mac)
        if isinstance(self.privkey, RSAPrivateKey):
            signer = RSASHA256Signature(self.privkey.get_key_info())
        elif isinstance(self.privkey, ECDSAPrivateKey):
            signer = ECDSASHA384Signature(self.privkey.get_key_info())
        elif isinstance(self.privkey, ECDSALowPrivateKey):
            signer = ECDSASHA1Signature(self.privkey.get_key_info())
        sig = HIP.SignatureParameter()
        sig.set_signature_algorithm(self.config["security"]["sig_alg"])
        sig.set_signature(signer.sign(update.get_buffer()))
        update.add_parameter(sig)
        update.set_checksum(Utils.hip_ipv4_checksum(sv.src, sv.dst, HIP.HIP_PROTOCOL,
                                                     len(update.get_buffer()), update.get_buffer()))
        ip = IPv4.IPv4Packet()
        ip.set_version(IPv4.IPV4_VERSION)
        ip.set_source_address(sv.src)
        ip.set_destination_address(sv.dst)
        ip.set_ttl(IPv4.IPV4_DEFAULT_TTL)
        ip.set_protocol(HIP.HIP_PROTOCOL)
        ip.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)
        ip.set_payload(update.get_buffer())
        return bytes(ip.get_buffer()), (Utils.ipv4_bytes_to_string(sv.dst), 0)

    def _esp_records(self, sv):
        peer = sv.ihit if sv.is_responder else sv.rhit
        tx = self.ip_sec_sa.get_record(Utils.ipv6_bytes_to_hex_formatted(self.own_hit),
                                       Utils.ipv6_bytes_to_hex_formatted(peer))
        rx = self.ip_sec_sa.get_record(Utils.ipv4_bytes_to_string(sv.dst), Utils.ipv4_bytes_to_string(sv.src))
        return tx, rx

    def _rekey_info(self, sv):
        hits = sorted(map(Utils.ipv6_bytes_to_hex_formatted, (sv.ihit, sv.rhit)))
        return self.key_info_storage.get(*hits)

    def _new_rekey(self, sv, rx, ack=None):
        # RFC 7402 section 6.8. Advertise our new inbound SPI and a fresh DH key.
        info = self._rekey_info(sv)
        dh = factory.DHFactory.get(info.dh_group)
        dh.generate_private_key()
        dh.generate_public_key()
        public = HIP.DHParameter()
        public.set_group_id(info.dh_group)
        public.add_public_value(dh.encode_public_key())
        spi = randbits(32)
        while spi < 256 or spi == rx.get_spi():
            spi = randbits(32)
        esp = HIP.ESPInfoParameter()
        esp.set_keymat_index(0)
        esp.set_old_spi(rx.get_spi())
        esp.set_new_spi(spi)
        sv.update_seq += 1
        packet = self._make_update(sv, seq=sv.update_seq, ack=ack, esp=esp, dh=public)
        return _Rekey(sv.update_seq, spi, dh, packet, time.monotonic() + REKEY_RETRY_SECONDS)

    def _rekey_records(self, sv, pending, tx, rx, esp, public):
        dh = pending.dh
        value = public.get_public_value()
        if len(value) != public.get_public_value_length():
            return None
        peer_key = dh.decode_public_key(value)
        if isinstance(peer_key, int):
            if not 1 < peer_key < dh.p - 1:
                return None
        else:
            x, y, p = peer_key.x, peer_key.y, dh.modulus
            if (len(value) != 2 * dh.get_component_length() or x >= p or y >= p or
                    (y*y - x*x*x - dh.a*x - dh.b) % p):
                return None
        secret = dh.compute_shared_secret(peer_key)
        info = self._rekey_info(sv)
        size = tx.aes_alg.KEY_SIZE_BITS + tx.hmac_alg.LENGTH
        material = Utils.kdf(HIT.get_responders_oga_id(sv.rhit), info.salt,
                             Math.int_to_bytes(secret), info.info, 2 * size)

        def replacement(old, spi, sender, receiver):
            aes, mac = old.aes_alg.ALG_ID, old.hmac_alg.ALG_ID
            keys = Utils.get_keys_esp(material, 0, mac, aes, sender, receiver)
            record = SA.SecurityAssociationRecord(aes, mac, *keys, old.src, old.dst)
            record.set_spi(spi)
            return record

        peer = sv.ihit if sv.is_responder else sv.rhit
        return (replacement(tx, esp.get_new_spi(), self.own_hit, peer),
                replacement(rx, pending.spi, peer, self.own_hit))

    def _handle_rekey(self, sv, esp, seq, ack, public):
        """Called under update_lock only after checking both HIP authenticators."""
        pending = sv.rekey
        tx, rx = self._esp_records(sv)
        reply = None
        if seq == sv.last_rekey_seq and sv.last_rekey_ack and ack == sv.last_rekey_ack[0]:
            return [sv.last_rekey_ack[1]]  # The final ACK was lost. Never reinstall.
        if ack is not None and (not pending or ack != pending.seq):
            return []
        if esp:
            info = self._rekey_info(sv)
            if (seq <= sv.last_rekey_seq or esp.get_length() != 12 or esp.get_keymat_index() != 0 or
                    esp.get_old_spi() != tx.get_spi() or esp.get_new_spi() == tx.get_spi() or
                    esp.get_new_spi() < 256 or public.get_group_id() != info.dh_group or
                    not public.get_public_value_length() or public.get_length() != 3 + public.get_public_value_length()):
                return []
            if pending and pending.peer_seq >= 0:
                return [pending.packet] if seq == pending.peer_seq and ack is None else []
            if ack is None:
                # Simultaneous requests converge on the smaller HIT as initiator.
                if pending and Utils.is_hit_smaller(self.own_hit, rx.dst):
                    return []
                pending = self._new_rekey(sv, rx, ack=seq)
            records = self._rekey_records(sv, pending, tx, rx, esp, public)
            if not records:
                return []
            pending.records = records
            pending.peer_seq = seq
            if ack is None:
                pending.dh = None
                sv.rekey = pending
                return [pending.packet]
            reply = self._make_update(sv, ack=seq)
        elif not pending or not pending.records:
            return []

        # Both the peer's proposal and the ACK for our own proposal are present.
        new_tx, new_rx = pending.records
        with self._sa_lock:
            sv.previous_rx = (rx, time.monotonic() + self.config["general"]["MSL"])
            self.ip_sec_sa.add_record(Utils.ipv4_bytes_to_string(sv.dst), Utils.ipv4_bytes_to_string(sv.src), new_rx)
            self.ip_sec_sa.add_record(Utils.ipv6_bytes_to_hex_formatted(self.own_hit),
                                      Utils.ipv6_bytes_to_hex_formatted(rx.dst), new_tx)
        sv.last_rekey_seq = pending.peer_seq
        sv.last_rekey_ack = (ack, reply) if reply else None
        sv.rekey = None
        sv.update_timeout = time.time() + self.config["general"]["update_timeout_s"]
        logging.info("ESP rekey complete for %s", Utils.ipv4_bytes_to_string(sv.dst))
        return [reply] if reply else []

    def process_hip_packet(self, packet):
        try:
            response = []
            # IP reassmebly is done automatically so we can read large enough packets
            #buf = bytearray(hip_socket.recv(4*MTU));
            ipv4_packet = IPv4.IPv4Packet(packet)

            src = ipv4_packet.get_source_address()
            dst = ipv4_packet.get_destination_address()

            dst_str = Utils.ipv4_bytes_to_string(dst)
            src_str = Utils.ipv4_bytes_to_string(src)

            if ipv4_packet.get_protocol() != HIP.HIP_PROTOCOL:
                logging.debug("Invalid protocol type")
                return []

            if len(ipv4_packet.get_payload()) % 8:
                logging.debug("Invalid length of the payload. Must be multiple of 8 bytes")
                return []

            hip_packet = HIP.HIPPacket(ipv4_packet.get_payload())

            # RFC 7401 section 6.13 allows ignoring NOTIFY without creating state.
            if hip_packet.get_packet_type() == HIP.HIP_NOTIFY_PACKET:
                return []

            ihit = hip_packet.get_senders_hit()
            rhit = hip_packet.get_receivers_hit()

            if not self.firewall.allow(Utils.ipv6_bytes_to_hex_formatted_resolver(ihit), Utils.ipv6_bytes_to_hex_formatted_resolver(rhit)):
                logging.critical("Blocked by firewall...")
                return []
        
            if Utils.is_hit_smaller(rhit, ihit):
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit))
            else:
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(rhit))

            if hip_packet.get_version() != HIP.HIP_VERSION:
                logging.critical("Only HIP version 2 is supported")
                return []

            # Check wether the destination address is our own HIT
            if not Utils.hits_equal(rhit, self.own_hit) and not Utils.hits_equal(rhit, [0] * 16):
                logging.critical("Not our HIT")
                logging.critical(Utils.ipv6_bytes_to_hex_formatted(rhit))
                logging.critical(Utils.ipv6_bytes_to_hex_formatted(self.own_hit))
                return []

            # https://tools.ietf.org/html/rfc7401#section-5
            original_checksum = hip_packet.get_checksum()
            hip_packet.set_checksum(0x0)
            # Verify checksum
            checksum = Utils.hip_ipv4_checksum(
                src, 
                dst, 
                HIP.HIP_PROTOCOL, 
                hip_packet.get_length() * 8 + 8, 
                hip_packet.get_buffer())
            
            if original_checksum != checksum:
                logging.critical("Invalid checksum")
                return []

            if hip_packet.get_packet_type() == HIP.HIP_I1_PACKET:
                logging.info("I1 packet")

                if hip_state.is_i1_sent() and Utils.is_hit_smaller(rhit, ihit):
                    logging.debug("Staying in I1-SENT state")
                    return []

                sv = None
                

                if Utils.is_hit_smaller(rhit, ihit):
                    key1 = Utils.ipv6_bytes_to_hex_formatted(rhit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                else:
                    key1 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(rhit)

                # Retrieve or create the state variables
                sv = self.state_variables.get(key1, key2)

                if sv is None:
                    sv = HIPState.StateVariables(
                        hip_state.get_state(),
                        ihit,
                        rhit,
                        dst,
                        src
                    )
                    self.state_variables.save(key1, key2, sv)

                # An I1 can arrive while the original association is still in use.
                if not self._threads:
                    sv.state = hip_state.get_state()
                    sv.is_responder = True
                    sv.ihit = ihit
                    sv.rhit = rhit

                # Construct R1 packet
                hip_r1_packet = HIP.R1Packet()
                hip_r1_packet.set_senders_hit(rhit)
                #hip_r1_packet.set_receivers_hit(ihit);
                hip_r1_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_r1_packet.set_version(HIP.HIP_VERSION)

                r_hash = HIT.get_responders_hash_algorithm(rhit)

                # R1 Counter 
                r1counter_param = HIP.R1CounterParameter()
                sv.r1_counter += 1
                r1counter_param.set_counter(sv.r1_counter)

                # Prepare puzzle
                irandom = PuzzleSolver.generate_irandom(r_hash.LENGTH)
                puzzle_param = HIP.PuzzleParameter(buffer = None, rhash_length = r_hash.LENGTH)
                puzzle_param.set_k_value(self.config["security"]["puzzle_difficulty"])
                puzzle_param.set_lifetime(self.config["security"]["puzzle_lifetime_exponent"])
                puzzle_param.set_random([0] * r_hash.LENGTH, rhash_length = r_hash.LENGTH)
                puzzle_param.set_opaque(bytearray([0, 0]))
                
                # HIP DH groups parameter
                dh_groups_param = HIP.DHGroupListParameter()
                # Prepare Diffie-Hellman parameters
                dh_groups_param_initiator = None
                parameters = hip_packet.get_parameters()
                for parameter in parameters:
                    if isinstance(parameter, HIP.DHGroupListParameter):
                        dh_groups_param_initiator = parameter
                if not dh_groups_param_initiator:
                    # Drop HIP BEX?
                    logging.debug("No DH groups parameter found. Dropping I1 packet")
                    return []
                offered_dh_groups = dh_groups_param_initiator.get_groups()
                supported_dh_groups = self.config["security"]["supported_DH_groups"]
                if not supported_dh_groups:
                    return []
                # RFC 7401 sections 6.7 and 6.8. Advertise the selected group first.
                selected_dh_group = next(
                    (g for g in supported_dh_groups if g in offered_dh_groups),
                    supported_dh_groups[0])
                remaining = [g for g in supported_dh_groups if g != selected_dh_group]
                dh_groups_param.add_groups([selected_dh_group] + remaining)

                dh = factory.DHFactory.get(selected_dh_group)
                private_key = dh.generate_private_key()
                public_key = dh.generate_public_key()

                if not self._threads:
                    if not self.dh_storage.get(r1counter_param.get_counter(), None):
                        self.dh_storage[r1counter_param.get_counter()] = HIPState.Storage()

                    self.dh_storage[r1counter_param.get_counter()].save(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit), dh)
                

                dh_param = HIP.DHParameter()
                dh_param.set_group_id(selected_dh_group)
                dh_param.add_public_value(dh.encode_public_key())

                # HIP cipher parameter
                cipher_param = HIP.CipherParameter()
                cipher_param.add_ciphers(self.config["security"]["supported_ciphers"])

                # ESP transform parameter
                esp_transform_param = HIP.ESPTransformParameter()
                esp_transform_param.add_suits(self.config["security"]["supported_esp_transform_suits"])

                # HIP host ID parameter
                hi_param = HIP.HostIdParameter()
                hi_param.set_host_id(self.hi)
                # It is important to set domain ID after host ID was set
                logging.debug(self.di)
                hi_param.set_domain_id(self.di)

                self.own_hi_param = hi_param

                # HIP HIT suit list parameter
                hit_suit_param = HIP.HITSuitListParameter()
                hit_suit_param.add_suits(self.config["security"]["supported_hit_suits"])

                # Transport format list
                transport_param = HIP.TransportListParameter()
                transport_param.add_transport_formats(self.config["security"]["supported_transports"])

                # HIP signature parameter
                signature_param = HIP.Signature2Parameter()

                # Compute signature here
                # R1 8
                #Puzzle 257
				#DH groups 511
				#DH 513
				#Cipher 579
				#HI 705
				#HIT suit 715
				#Transport 2049
				#ESP transform 4095
				#Signature2 61633
				# Compute signature here
                buf = r1counter_param.get_byte_buffer() + \
                        puzzle_param.get_byte_buffer() + \
                        dh_groups_param.get_byte_buffer() + \
                        dh_param.get_byte_buffer() + \
                        cipher_param.get_byte_buffer() + \
                        hi_param.get_byte_buffer() + \
                        hit_suit_param.get_byte_buffer() + \
                        transport_param.get_byte_buffer() + \
                        esp_transform_param.get_byte_buffer()
                original_length = hip_r1_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_r1_packet.set_length(int(packet_length / 8))
                buf = hip_r1_packet.get_buffer() + buf

                if isinstance(self.privkey, RSAPrivateKey):
                    signature_alg = RSASHA256Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSAPrivateKey):
                    signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSALowPrivateKey):
                    signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())

                #logging.debug(privkey.get_key_info());
                signature = signature_alg.sign(bytearray(buf))
                signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
                signature_param.set_signature(signature)

                # Add parameters to R1 packet (order is important)
                hip_r1_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)
                # List of mandatory parameters in R1 packet...
                
                # R1 8
                #Puzzle 257
				#DH groups 511
				#DH 513
				#Cipher 579
				#HI 705
				#HIT suit 715
				#Transport 2049
				#ESP transform 4095
				#Signature2 61633
                puzzle_param.set_random(irandom, r_hash.LENGTH)
                puzzle_param.set_opaque(bytearray(Utils.generate_random(2)))
                hip_r1_packet.add_parameter(r1counter_param)
                hip_r1_packet.add_parameter(puzzle_param)
                hip_r1_packet.add_parameter(dh_groups_param)
                hip_r1_packet.add_parameter(dh_param)
                hip_r1_packet.add_parameter(cipher_param)
                hip_r1_packet.add_parameter(hi_param)
                hip_r1_packet.add_parameter(hit_suit_param)
                hip_r1_packet.add_parameter(transport_param)
                hip_r1_packet.add_parameter(esp_transform_param)
                hip_r1_packet.add_parameter(signature_param)

                # Swap the addresses
                temp = src
                src = dst
                dst = temp

                # Set receiver's HIT
                hip_r1_packet.set_receivers_hit(ihit)

                # Create IPv4 packet
                ipv4_packet = IPv4.IPv4Packet()
                ipv4_packet.set_version(IPv4.IPV4_VERSION)
                ipv4_packet.set_destination_address(dst)
                ipv4_packet.set_source_address(src)
                ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)

                # Calculate the checksum
                checksum = Utils.hip_ipv4_checksum(
                    src, 
                    dst, 
                    HIP.HIP_PROTOCOL, 
                    hip_r1_packet.get_length() * 8 + 8, 
                    hip_r1_packet.get_buffer())
                hip_r1_packet.set_checksum(checksum)
                ipv4_packet.set_payload(hip_r1_packet.get_buffer())
                # Send the packet
                dst_str = Utils.ipv4_bytes_to_string(dst)
                if self._threads:
                    # Bound outstanding generations while allowing retransmitted I1s.
                    with sv.update_lock:
                        if len(sv.r1_challenges) >= MAX_PENDING_R1:
                            del sv.r1_challenges[next(iter(sv.r1_challenges))]
                        sv.r1_challenges[sv.r1_counter] = _R1Challenge(
                            dh, bytes(irandom), puzzle_param.get_k_value(), bytes(puzzle_param.get_opaque()),
                            time.monotonic() + 2 ** (puzzle_param.get_lifetime() - 32))
                response.append((bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))
                # Stay in current state
            elif hip_packet.get_packet_type() == HIP.HIP_R1_PACKET:
                logging.info("----------------------------- R1 packet ----------------------------- ")
                
                # 1 0 1
                # 1 1 1
                if (hip_state.is_unassociated() 
                    or hip_state.is_r2_sent() 
                    or hip_state.is_established()
                    or hip_state.is_failed()):
                    logging.debug("Dropping packet... Invalid state")
                    return []

                if Utils.is_hit_smaller(rhit, ihit):
                    key1 = Utils.ipv6_bytes_to_hex_formatted(rhit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                else:
                    key1 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(rhit)

                # Retrieve or create the state variables
                sv = self.state_variables.get(key1, key2)

                if sv is None:
                    sv = HIPState.StateVariables(
                        hip_state.get_state(),
                        rhit,
                        ihit,
                        dst,
                        src
                    )
                    self.state_variables.save(key1, key2, sv)

                sv.state = hip_state.get_state()
                sv.is_responder = False
                sv.ihit = rhit
                sv.rhit = ihit
                
                oga = HIT.get_responders_oga_id(ihit)
                

                if (oga << 4) not in self.config["security"]["supported_hit_suits"]:
                    logging.critical("Unsupported HIT suit")
                    logging.critical("OGA %d"  % (oga))
                    logging.critical(self.config["security"]["supported_hit_suits"])
                    # Send I1
                    return []

                puzzle_param       = None
                r1_counter_param   = None
                irandom            = None
                opaque             = None
                esp_transform_param = None
                dh_param           = None
                cipher_param       = None
                hi_param           = None
                hit_suit_param     = None
                dh_groups_param    = None
                transport_param    = None
                echo_signed        = None
                echo_signed_resp   = None
                signature_param    = None
                public_key         = None
                echo_unsigned      = []
                parameters         = hip_packet.get_parameters()
                
                st = time.time()

                hip_r1_packet = HIP.R1Packet()
                hip_r1_packet.set_senders_hit(hip_packet.get_senders_hit())
                hip_r1_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_r1_packet.set_version(HIP.HIP_VERSION)

                r_hash = HIT.get_responders_hash_algorithm(ihit)
                logging.debug(r_hash)
                logging.debug(parameters)
                logging.debug("!!!!!!!!!!!!!!!!!!!!!!")

                for parameter in parameters:
                    if isinstance(parameter, HIP.DHGroupListParameter):
                        logging.debug("DH groups parameter")
                        dh_groups_param = parameter
                    if isinstance(parameter, HIP.R1CounterParameter):
                        logging.debug("R1 counter")
                        r1_counter_param = parameter
                    if isinstance(parameter, HIP.PuzzleParameter):
                        logging.debug("Puzzle parameter")
                        puzzle_param = parameter
                        irandom = puzzle_param.get_random(rhash_length = r_hash.LENGTH)
                        opaque = puzzle_param.get_opaque()
                        puzzle_param.set_random([0] * r_hash.LENGTH, r_hash.LENGTH)
                        puzzle_param.set_opaque(bytearray([0, 0]))
                    if isinstance(parameter, HIP.DHParameter):	
                        logging.debug("DH parameter")
                        dh_param = parameter
                    if isinstance(parameter, HIP.HostIdParameter):
                        logging.debug("DI type: %d " % parameter.get_di_type())
                        logging.debug("DI value: %s " % parameter.get_domain_id())
                        logging.debug("Host ID")
                        hi_param = parameter
                        # Check the algorithm and construct the HI based on the proposed algorithm
                        if hi_param.get_algorithm() == 0x5: #RSA
                            responder_hi = RSAHostID.from_byte_buffer(hi_param.get_host_id())
                            repsonder_hit_calculated = HIT.get(responder_hi.to_byte_array(), HIT.SHA256_OGA)
                        elif hi_param.get_algorithm() == 0x7: #ECDSA
                            responder_hi = ECDSAHostID.from_byte_buffer(hi_param.get_host_id())
                            repsonder_hit_calculated = HIT.get(responder_hi.to_byte_array(), HIT.SHA384_OGA)
                        elif hi_param.get_algorithm() == 0x9: #ECDSA LOW
                            responder_hi = ECDSALowHostID.from_byte_buffer(hi_param.get_host_id())
                            repsonder_hit_calculated = HIT.get(responder_hi.to_byte_array(), HIT.SHA1_OGA)
                        else:
                            raise Exception("Invalid signature algorithm")
                        
                        # Calculate to make firewall verification secure...
                        if ihit != repsonder_hit_calculated:
                            raise Exception("Invalid source HIT")
                        if rhit != self.own_hit:
                            raise Exception("Invalid destination HIT")
                            
                        oga = HIT.get_responders_oga_id(ihit)
                        logging.debug("Responder's OGA ID %d" % (oga))
                        logging.debug(bytearray(responder_hi.to_byte_array()))
                        responders_hit = HIT.get(responder_hi.to_byte_array(), oga)
                        logging.debug(list(responders_hit))
                        logging.debug(list(ihit))
                        logging.debug(list(self.own_hit))
                        if not Utils.hits_equal(ihit, responders_hit):
                            logging.critical("Invalid HIT")
                            raise Exception("Invalid HIT")
                        
                        if isinstance(responder_hi, RSAHostID): #RSA
                            responders_public_key = RSAPublicKey.load_from_params(
                                responder_hi.get_exponent(), 
                                responder_hi.get_modulus())
                        elif isinstance(responder_hi, ECDSAHostID): #ECDSA
                            responders_public_key = ECDSAPublicKey.load_from_params(
                                responder_hi.get_curve_id(), 
                                responder_hi.get_x(),
                                responder_hi.get_y())
                        elif isinstance(responder_hi, ECDSALowHostID): #ECDSA LOW
                            responders_public_key = ECDSALowPublicKey.load_from_params(
                                responder_hi.get_curve_id(), 
                                responder_hi.get_x(),
                                responder_hi.get_y())
                        else:
                            raise Exception("Invalid signature algorithm")
                        
                        self.pubkey_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(rhit), 
                            responders_public_key)
                    if isinstance(parameter, HIP.HITSuitListParameter):
                        logging.debug("HIT suit list")
                        hit_suit_param = parameter
                    if isinstance(parameter, HIP.TransportListParameter):
                        logging.debug("Transport parameter")
                        logging.debug(parameter.get_transport_formats())
                        transport_param = parameter
                    if isinstance(parameter, HIP.Signature2Parameter):
                        logging.debug("Signature parameter")
                        signature_param = parameter
                    if isinstance(parameter, HIP.EchoRequestSignedParameter):
                        logging.debug("Echo request signed parameter")
                        #echo_signed = HIP.EchoResponseSignedParameter();
                        #echo_signed.add_opaque_data(parameter.get_opaque_data());
                        echo_signed = parameter
                        echo_signed_resp = HIP.EchoResponseSignedParameter()
                        echo_signed_resp.add_opaque_data(parameter.get_opaque_data())
                    if isinstance(parameter, HIP.EchoRequestUnsignedParameter):
                        logging.debug("Echo request unsigned parameter")
                        echo_unsigned_param = HIP.EchoResponseUnsignedParameter()
                        echo_unsigned_param.add_opaque_data(parameter.get_opaque_data())
                        echo_unsigned.append(echo_unsigned_param)
                    if isinstance(parameter, HIP.CipherParameter):
                        logging.debug("Ciphers")
                        cipher_param = parameter
                    if isinstance(parameter, HIP.ESPTransformParameter):
                        logging.debug("ESP transform")
                        esp_transform_param = parameter

                if not puzzle_param:
                    logging.critical("Missing puzzle parameter")
                    return []
                if not dh_param:
                    logging.critical("Missing DH parameter")
                    return []
                if not cipher_param:
                    logging.critical("Missing cipher parameter")
                    return []
                if not esp_transform_param:
                    logging.critical("Missing ESP transform parameter")
                    return []
                if not hi_param:
                    logging.critical("Missing HI parameter")
                    return []
                if not hit_suit_param:
                    logging.critical("Missing HIT suit parameter")
                    return []
                if not dh_groups_param:
                    logging.critical("Missing DH groups parameter")
                    return []
                if not transport_param:
                    logging.critical("Missing transport parameter")
                    return []
                if not signature_param:
                    logging.critical("Missing signature parameter")
                    return []

                buf = bytearray([])

                #R1 counter 8
				#Puzzle 257
				#DH groups 511
				#DH 513
				#Cipher 579
				#HI 705
				#HIT suit 715
				#Echo signed 897
				#Transport 2049
				#ESP transform 4095
				#Signature2 61633

                if r1_counter_param:
                    buf += r1_counter_param.get_byte_buffer()

                if not echo_signed:
                    buf += puzzle_param.get_byte_buffer() + \
                        dh_groups_param.get_byte_buffer() + \
                        dh_param.get_byte_buffer() + \
                        cipher_param.get_byte_buffer() + \
                        hi_param.get_byte_buffer() + \
                        hit_suit_param.get_byte_buffer() + \
                        transport_param.get_byte_buffer() + \
                        esp_transform_param.get_byte_buffer()
                else:
                    buf += puzzle_param.get_byte_buffer() + \
                        dh_groups_param.get_byte_buffer() + \
                        dh_param.get_byte_buffer() + \
                        cipher_param.get_byte_buffer() + \
                        hi_param.get_byte_buffer() + \
                        hit_suit_param.get_byte_buffer() + \
                        echo_signed.get_byte_buffer() + \
                        transport_param.get_byte_buffer() + \
                        esp_transform_param.get_byte_buffer()
                original_length = hip_r1_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_r1_packet.set_length(int(packet_length / 8))
                buf = bytearray(hip_r1_packet.get_buffer()) + bytearray(buf)
                if isinstance(responders_public_key, RSAPublicKey):
                    signature_alg = RSASHA256Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSAPublicKey):
                    signature_alg = ECDSASHA384Signature(responders_public_key.get_key_info())
                    logging.debug(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSALowPublicKey):
                    signature_alg = ECDSASHA1Signature(responders_public_key.get_key_info())

                #logging.debug(privkey.get_key_info());

                if not signature_alg.verify(signature_param.get_signature(), bytearray(buf)):
                    logging.critical("Invalid signature in R1 packet. Dropping the packet")
                    return []
                
                logging.debug("DH public key value: %d ", Math.bytes_to_int(dh_param.get_public_value()))

                selected_dh_group = dh_param.get_group_id()
                groups = dh_groups_param.get_groups()
                if (not groups or selected_dh_group != groups[0]
                        or selected_dh_group not in sv.i1_groups):
                    return []

                # PuzzleSolver takes HIT-R first and hashes HIT-I before HIT-R.
                start = time.monotonic()
                jrandom = PuzzleSolver.solve_puzzle(
                    irandom, sv.rhit, sv.ihit, puzzle_param.get_k_value(), r_hash)
                if time.monotonic() - start > 2 ** (puzzle_param.get_lifetime() - 32):
                    hip_state.unassociated()
                    self._clear_state(sv)
                    return []

                dh = factory.DHFactory.get(selected_dh_group)
                private_key  = dh.generate_private_key()
                public_key_i = dh.generate_public_key()
                public_key_r = dh.decode_public_key(dh_param.get_public_value())
                shared_secret = dh.compute_shared_secret(public_key_r)
                #if not self.dh_storage.get(r1_counter_param.get_counter(), None):
                #    self.dh_storage[r1_counter_param.get_counter()] = HIPState.Storage()
                #self.dh_storage[r1_counter_param.get_counter()].save(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                #    Utils.ipv6_bytes_to_hex_formatted(rhit), dh);

                info = Utils.sort_hits(ihit, rhit)
                salt = irandom + jrandom
                hmac_alg  = HIT.get_responders_oga_id(ihit)

                key_info = HIPState.KeyInfo(info, salt, dh.ALG_ID)

                if Utils.is_hit_smaller(rhit, ihit):
                    self.hi_param_storage.save(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit), hi_param)
                    self.key_info_storage.save(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit), key_info)
                else:
                    self.hi_param_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit), hi_param)
                    self.key_info_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit), key_info)

                offered_ciphers = cipher_param.get_ciphers()
                supported_ciphers = self.config["security"]["supported_ciphers"]
                selected_cipher = None

                for cipher in offered_ciphers:
                    if cipher in supported_ciphers:
                        selected_cipher = cipher
                        break

                if not selected_cipher:
                    logging.critical("Unsupported cipher")
                    # Transition to unassociated state
                    raise Exception("Unsupported cipher")

                offered_esp_transforms = esp_transform_param.get_suits()
                supported_esp_transform_suits = self.config["security"]["supported_esp_transform_suits"]
                selected_esp_transform = None
                for suit in offered_esp_transforms:
                    if suit in supported_esp_transform_suits:
                        selected_esp_transform = suit
                        break

                if not selected_esp_transform:
                    logging.critical("Unsupported ESP transform suit")
                    raise Exception("Unsupported ESP transform suit")

                if Utils.is_hit_smaller(rhit, ihit):
                    self.esp_transform_storage.save(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit), [selected_esp_transform])
                else:
                    self.esp_transform_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit), 
						Utils.ipv6_bytes_to_hex_formatted(rhit), [selected_esp_transform])

                if Utils.is_hit_smaller(rhit, ihit):
                    self.cipher_storage.save(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit), selected_cipher)
                else:
                    self.cipher_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit), selected_cipher)
                keymat_length_in_octets = Utils.compute_keymat_length(hmac_alg, selected_cipher)
                keymat = Utils.kdf(hmac_alg, salt, Math.int_to_bytes(shared_secret), info, keymat_length_in_octets)
                self.keymat_storage.save(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit), keymat)
                logging.debug("Saving keying material in R1 %s %s" % (dst_str, src_str))

                logging.debug("Processing R1 packet %f" % (time.time() - st))

                st = time.time()

                # Transition to I2 state
                hip_i2_packet = HIP.I2Packet()
                hip_i2_packet.set_senders_hit(rhit)
                hip_i2_packet.set_receivers_hit(ihit)
                hip_i2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_i2_packet.set_version(HIP.HIP_VERSION)

                solution_param = HIP.SolutionParameter(buffer = None, rhash_length = r_hash.LENGTH)
                solution_param.set_k_value(puzzle_param.get_k_value())
                solution_param.set_opaque(opaque)
                solution_param.set_random(irandom, r_hash.LENGTH)
                solution_param.set_solution(jrandom, r_hash.LENGTH)

                dh_param = HIP.DHParameter()
                dh_param.set_group_id(selected_dh_group)
                dh_param.add_public_value(dh.encode_public_key())

                cipher_param = HIP.CipherParameter()
                cipher_param.add_ciphers([selected_cipher])

                esp_transform_param = HIP.ESPTransformParameter()
                esp_transform_param.add_suits([selected_esp_transform])

                keymat_index = Utils.compute_hip_keymat_length(hmac_alg, selected_cipher)

                esp_info_param = HIP.ESPInfoParameter()
                esp_info_param.set_keymat_index(keymat_index)
                initiators_spi = Math.bytes_to_int(Utils.generate_random(HIP.HIP_ESP_INFO_NEW_SPI_LENGTH))
                self.spi_storage.save(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit), initiators_spi)
                esp_info_param.set_new_spi(initiators_spi)

                # Keying material generation
                # https://tools.ietf.org/html/rfc7402#section-7

                hi_param = HIP.HostIdParameter()
                hi_param.set_host_id(self.hi)
                hi_param.set_domain_id(self.di)

                transport_param = HIP.TransportListParameter()
                transport_param.add_transport_formats(self.config["security"]["supported_transports"])

                mac_param = HIP.MACParameter()

                # Compute HMAC here
                # ESP_INFO (65), optional R1_COUNTER (129)
				#Solution 321
				#DH 513
				#Cipher 579
				#HI 705
				#Echo 961
				#Transport 2049
				#Esp transform 4095
				#MAC 61505
                #buf = esp_info_param.get_byte_buffer();
                #if r1_counter_param:
                #    buf += r1_counter_param.get_byte_buffer();

                #buf += solution_param.get_byte_buffer() + \
                #        dh_param.get_byte_buffer() + \
                #        cipher_param.get_byte_buffer() + \
                #        esp_tranform_param.get_byte_buffer() + \
                #        hi_param.get_byte_buffer();

                #if echo_signed:
                #    buf += echo_signed.get_byte_buffer();

                #buf += transport_param.get_byte_buffer();

                buf = esp_info_param.get_byte_buffer()
                if r1_counter_param:
                    buf += r1_counter_param.get_byte_buffer()
				
                buf += solution_param.get_byte_buffer() + \
                        dh_param.get_byte_buffer() + \
                        cipher_param.get_byte_buffer() + \
                        hi_param.get_byte_buffer()

                if echo_signed_resp:
                    buf += echo_signed_resp.get_byte_buffer()

                buf += transport_param.get_byte_buffer()
                buf += esp_transform_param.get_byte_buffer()

                original_length = hip_i2_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_i2_packet.set_length(int(packet_length / 8))
                buf = hip_i2_packet.get_buffer() + buf
                # R1 packet incomming, IHIT - sender (Initiator), RHIT - own HIT (responder)
                # From this two we need to choose
                (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, selected_cipher, rhit, ihit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)
                mac_param.set_hmac(hmac.digest(bytearray(buf)))

                # Compute signature here
                
                hip_i2_packet = HIP.I2Packet()
                hip_i2_packet.set_senders_hit(rhit)
                hip_i2_packet.set_receivers_hit(ihit)
                hip_i2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_i2_packet.set_version(HIP.HIP_VERSION)
                hip_i2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                #buf = esp_info_param.get_byte_buffer();

                #if r1_counter_param:
                #    buf += r1_counter_param.get_byte_buffer();

                #buf += solution_param.get_byte_buffer() + \
                #        dh_param.get_byte_buffer() + \
                #        cipher_param.get_byte_buffer() + \
                #        esp_tranform_param.get_byte_buffer() + \
                #        hi_param.get_byte_buffer();

                #if echo_signed:
                #    buf += echo_signed.get_byte_buffer();

                #buf += transport_param.get_byte_buffer() + \
                #        mac_param.get_byte_buffer();

                # ESP_INFO (65), optional R1_COUNTER (129)
				#Solution 321
				#DH 513
				#Cipher 579
				#HI 705
				#Echo 961
				#Transport 2049
				#Esp transform 4095
				#MAC 61505

				# Compute HMAC here
                buf = esp_info_param.get_byte_buffer()
                if r1_counter_param:
                    buf += r1_counter_param.get_byte_buffer()
				
                buf += solution_param.get_byte_buffer() + \
                        dh_param.get_byte_buffer() + \
                        cipher_param.get_byte_buffer() + \
                        hi_param.get_byte_buffer()

                if echo_signed_resp:
                    buf += echo_signed_resp.get_byte_buffer()

                buf += transport_param.get_byte_buffer()
                buf += esp_transform_param.get_byte_buffer() + \
                    mac_param.get_byte_buffer()
                
                original_length = hip_i2_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_i2_packet.set_length(int(packet_length / 8))
                buf = hip_i2_packet.get_buffer() + buf
                #signature_alg = RSASHA256Signature(privkey.get_key_info());
                if isinstance(self.privkey, RSAPrivateKey):
                    signature_alg = RSASHA256Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSAPrivateKey):
                    signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSALowPrivateKey):
                    signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())

                signature = signature_alg.sign(bytearray(buf))

                signature_param = HIP.SignatureParameter()
                signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
                signature_param.set_signature(signature)

                total_param_length = 0

                hip_i2_packet = HIP.I2Packet()
                hip_i2_packet.set_senders_hit(rhit)
                hip_i2_packet.set_receivers_hit(ihit)
                hip_i2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_i2_packet.set_version(HIP.HIP_VERSION)
                hip_i2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                # ESP_INFO (65), optional R1_COUNTER (129)
				#Solution 321
				#DH 513
				#Cipher 579
				#HI 705
				#Echo 961
				#Transport 2049
				#Esp transform 4095
				#MAC 61505

                
                hip_i2_packet.add_parameter(esp_info_param)
                if r1_counter_param:
                    hip_i2_packet.add_parameter(r1_counter_param)
                hip_i2_packet.add_parameter(solution_param)
                hip_i2_packet.add_parameter(dh_param)
                hip_i2_packet.add_parameter(cipher_param)
                hip_i2_packet.add_parameter(hi_param)
                if echo_signed_resp:
                    hip_i2_packet.add_parameter(echo_signed_resp)
                hip_i2_packet.add_parameter(transport_param)
                hip_i2_packet.add_parameter(esp_transform_param)
                hip_i2_packet.add_parameter(mac_param)
                hip_i2_packet.add_parameter(signature_param)
                for unsigned_param in echo_unsigned:
                    hip_i2_packet.add_parameter(unsigned_param)

                # Swap the addresses
                temp = src
                src = dst
                dst = temp

                # Calculate the checksum
                checksum = Utils.hip_ipv4_checksum(
                    src, 
                    dst, 
                    HIP.HIP_PROTOCOL, 
                    hip_i2_packet.get_length() * 8 + 8, 
                    hip_i2_packet.get_buffer())
                hip_i2_packet.set_checksum(checksum)

                buf = hip_i2_packet.get_buffer()
                
                total_length = len(buf)
                fragment_len = HIP.HIP_FRAGMENT_LENGTH
                num_of_fragments = int(ceil(total_length / fragment_len))
                offset = 0
                # Create IPv4 packet
                ipv4_packet = IPv4.IPv4Packet()
                ipv4_packet.set_version(IPv4.IPV4_VERSION)
                ipv4_packet.set_destination_address(dst)
                ipv4_packet.set_source_address(src)
                ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)
                #	# Send the packet
                ipv4_packet.set_payload(buf)
                dst_str = Utils.ipv4_bytes_to_string(dst)
                    
                logging.debug(list(ipv4_packet.get_buffer()))

                logging.debug("Sending I2 packet to %s %d" % (dst_str, len(ipv4_packet.get_buffer())))
                response.append((bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))

                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                sv.i2_packet = ipv4_packet

                if hip_state.is_i1_sent() or hip_state.is_closing() or hip_state.is_closed():
                    hip_state.i2_sent()
            elif hip_packet.get_packet_type() == HIP.HIP_I2_PACKET:
                logging.info("---------------------------- I2 packet ---------------------------- ")
                st = time.time()
                
                if hip_state.is_i2_sent() and Utils.is_hit_smaller(rhit, ihit):
                    logging.debug("Staying in I2-SENT state. Dropping the packet...")
                    return []

                if Utils.is_hit_smaller(rhit, ihit):
                    key1 = Utils.ipv6_bytes_to_hex_formatted(rhit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                else:
                    key1 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(rhit)

                sv = self.state_variables.get(key1, key2)

                if self._threads:
                    if sv is None or hip_state.is_failed():
                        return []
                    # An exact I2 retry after a lost R2 must not reset ESP replay state.
                    if (hip_state.is_r2_sent() and sv.last_i2 == hip_packet.get_buffer()
                            and sv.src == dst and sv.dst == src):
                        return [sv.last_r2]

                if sv is None:
                    sv = HIPState.StateVariables(
                        hip_state.get_state(),
                        rhit,
                        ihit,
                        dst,
                        src
                    )
                    self.state_variables.save(key1, key2, sv)

                if not self._threads:
                    sv.state = hip_state.get_state()
                    sv.is_responder = True
                    sv.ihit = ihit
                    sv.rhit = rhit

                solution_param      = None
                r1_counter_param    = None
                dh_param            = None
                cipher_param        = None
                esp_transform_param = None
                esp_info_param      = None
                hi_param            = None
                transport_param     = None
                mac_param           = None
                signature_param     = None
                echo_signed         = None
                parameters = hip_packet.get_parameters()
                if any(a.get_type() > b.get_type() for a, b in zip(parameters, parameters[1:])):
                    return []
                iv_length           = None
                encrypted_param     = None

                initiators_spi     = None
                initiators_keymat_index = None

                for parameter in parameters:
                    if isinstance(parameter, HIP.ESPInfoParameter):
                        logging.debug("ESP info parameter")
                        esp_info_param = parameter
                    if isinstance(parameter, HIP.R1CounterParameter):
                        logging.debug("R1 counter")
                        r1_counter_param = parameter
                    if isinstance(parameter, HIP.SolutionParameter):
                        logging.debug("Puzzle solution parameter")
                        solution_param = parameter
                    if isinstance(parameter, HIP.DHParameter):	
                        logging.debug("DH parameter")
                        dh_param = parameter
                    if isinstance(parameter, HIP.EncryptedParameter):
                        logging.debug("Encrypted parameter")
                        encrypted_param = parameter
                    if isinstance(parameter, HIP.HostIdParameter):
                        logging.debug("Host ID")
                        hi_param = parameter
                        #responder_hi = RSAHostID.from_byte_buffer(hi_param.get_host_id());
                        #if hi_param.get_algorithm() != self.config["security"]["sig_alg"]:
                        #	logging.critical("Invalid signature algorithm");
                        #	return;
                        if hi_param.get_algorithm() == 0x5: #RSA
                            responder_hi = RSAHostID.from_byte_buffer(hi_param.get_host_id())
                        elif hi_param.get_algorithm() == 0x7: #ECDSA
                            responder_hi = ECDSAHostID.from_byte_buffer(hi_param.get_host_id())
                        elif hi_param.get_algorithm() == 0x9: #ECDSA LOW
                            responder_hi = ECDSALowHostID.from_byte_buffer(hi_param.get_host_id())
                        else:
                            raise Exception("Invalid signature algorithm")
                        oga = HIT.get_responders_oga_id(ihit)
                        logging.debug("OGA ID %d " % (oga))
                        responders_hit = HIT.get(responder_hi.to_byte_array(), oga)

                        if ihit != responders_hit:
                            raise Exception("Invalid source HIT")
                        if rhit != self.own_hit:
                            raise Exception("Invalid destination HIT")
                        
                        logging.debug(list(rhit))
                        logging.debug(list(ihit))
                        logging.debug(list(responders_hit))
                        if not Utils.hits_equal(ihit, responders_hit):
                            logging.critical("Invalid HIT")
                            raise Exception("Invalid HIT")

                        if isinstance(responder_hi, RSAHostID): #RSA
                            responders_public_key = RSAPublicKey.load_from_params(
                                responder_hi.get_exponent(), 
                                responder_hi.get_modulus())
                        elif isinstance(responder_hi, ECDSAHostID): #ECDSA
                            responders_public_key = ECDSAPublicKey.load_from_params(
                                responder_hi.get_curve_id(), 
                                responder_hi.get_x(),
                                responder_hi.get_y())
                        elif isinstance(responder_hi, ECDSALowHostID): #ECDSA LOW
                            responders_public_key = ECDSALowPublicKey.load_from_params(
                                responder_hi.get_curve_id(), 
                                responder_hi.get_x(),
                                responder_hi.get_y())
                        else:
                            raise Exception("Invalid signature algorithm")

                        if not self._threads:
                            self.pubkey_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit),
                                Utils.ipv6_bytes_to_hex_formatted(rhit),
                                responders_public_key)
                    if isinstance(parameter, HIP.TransportListParameter):
                        logging.debug("Transport parameter")
                        transport_param = parameter
                    if isinstance(parameter, HIP.SignatureParameter):
                        logging.debug("Signature parameter")
                        signature_param = parameter
                    if isinstance(parameter, HIP.CipherParameter):
                        logging.debug("Ciphers parameter")
                        cipher_param = parameter
                    if isinstance(parameter, HIP.ESPTransformParameter):
                        logging.debug("ESP transform parameter")
                        esp_transform_param = parameter
                    if isinstance(parameter, HIP.MACParameter):
                        logging.debug("MAC parameter")
                        mac_param = parameter
                    if isinstance(parameter, HIP.EchoResponseSignedParameter):
                        logging.debug("Echo response signed")
                        echo_signed = parameter
                if not solution_param:
                    logging.critical("Missing solution parameter")
                    return []
                if not dh_param:
                    logging.critical("Missing DH parameter")
                    return []
                if not cipher_param:
                    logging.critical("Missing cipher parameter")
                    return []
                if not esp_info_param:
                    logging.critical("Missing ESP info parameter")
                    return []
                if not hi_param:
                    logging.critical("Missing HI parameter")
                    return []
                if not transport_param:
                    logging.critical("Missing transport parameter")
                    return []
                if not signature_param:
                    logging.critical("Missing signature parameter")
                    return []
                if not mac_param:
                    logging.critical("Missing MAC parameter")
                    return []
                
                oga = HIT.get_responders_oga_id(rhit)

                if (oga << 4) not in self.config["security"]["supported_hit_suits"]:
                    logging.critical("Unsupported HIT suit")
                    logging.critical("OGA %d"  % (oga))
                    logging.critical(self.config["security"]["supported_hit_suits"])
                    return []

                if hip_state.is_i2_sent():
                    if Utils.is_hit_smaller(rhit, ihit):
                        logging.debug("Dropping I2 packet...")
                        return []

                r_hash = HIT.get_responders_hash_algorithm(rhit)
                if not r1_counter_param:
                    return []
                counter = r1_counter_param.get_counter()
                if self._threads:
                    challenge = sv.r1_challenges.get(counter)
                    if challenge is None or not challenge.matches(solution_param, r_hash):
                        return []
                    dh = challenge.dh
                else:
                    pending = self.dh_storage.get(counter)
                    if pending is None:
                        return []
                    dh = pending.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                                     Utils.ipv6_bytes_to_hex_formatted(rhit))
                if dh is None or dh_param.get_group_id() != dh.ALG_ID:
                    return []

                jrandom = solution_param.get_solution(r_hash.LENGTH)
                irandom = solution_param.get_random(r_hash.LENGTH)
                if not PuzzleSolver.verify_puzzle(irandom, jrandom, rhit, ihit,
                                                  solution_param.get_k_value(), r_hash):
                    return []

                public_key_r = dh.decode_public_key(dh_param.get_public_value())
                shared_secret = dh.compute_shared_secret(public_key_r)

                info = Utils.sort_hits(ihit, rhit)
                salt = irandom + jrandom
                hmac_alg  = HIT.get_responders_oga_id(rhit)

                key_info = HIPState.KeyInfo(info, salt, dh.ALG_ID)

                if not self._threads:
                    self.key_info_storage.save(key1, key2, key_info)

                offered_ciphers = cipher_param.get_ciphers()
                supported_ciphers = self.config["security"]["supported_ciphers"]
                selected_cipher = None

                for cipher in offered_ciphers:
                    if cipher in supported_ciphers:
                        selected_cipher = cipher
                        break

                if not selected_cipher:
                    logging.critical("Unsupported cipher")
                    # Transition to unassociated state
                    raise Exception("Unsupported cipher")

                if len(esp_transform_param.get_suits()) == 0:
                    logging.critical("ESP transform suit was not negotiated.")
                    raise Exception("ESP transform suit was not negotiated.")

                selected_esp_transform = esp_transform_param.get_suits()[0]

                initiators_spi = esp_info_param.get_new_spi()
                initiators_keymat_index = esp_info_param.get_keymat_index()

                keymat_length_in_octets = Utils.compute_keymat_length(hmac_alg, selected_cipher)
                keymat = Utils.kdf(hmac_alg, salt, Math.int_to_bytes(shared_secret), info, keymat_length_in_octets)

                if not self._threads:
                    self.keymat_storage.save(Utils.ipv6_bytes_to_hex_formatted(ihit),
                                             Utils.ipv6_bytes_to_hex_formatted(rhit), keymat)
                    self.cipher_storage.save(key1, key2, selected_cipher)

                if encrypted_param:
                    # I2 packet incomming, IHIT - sender (Initiator), RHIT - own HIT (responder)
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, selected_cipher, ihit, rhit)
                    cipher = SymmetricCiphersFactory.get(selected_cipher)
                    iv_length = cipher.BLOCK_SIZE
                    iv = encrypted_param.get_iv(iv_length)
                    data = encrypted_param.get_encrypted_data(iv_length)
                    host_id_data = cipher.decrypt(aes_key, iv, data)
                    hi_param = HIP.HostIdParameter(host_id_data)
                    #responder_hi = RSAHostID.from_byte_buffer(hi_param.get_host_id());
                    #if hi_param.get_algorithm() != self.config["security"]["sig_alg"]:
                    #	logging.critical("Invalid signature algorithm");
                    #	raise Exception("Invalid signature algorithm");
                    if hi_param.get_algorithm() == 0x5: #RSA
                        responder_hi = RSAHostID.from_byte_buffer(hi_param.get_host_id())
                    elif hi_param.get_algorithm() == 0x7: #ECDSA
                        responder_hi = ECDSAHostID.from_byte_buffer(hi_param.get_host_id())
                    elif hi_param.get_algorithm() == 0x9: #ECDSA LOW
                        responder_hi = ECDSALowHostID.from_byte_buffer(hi_param.get_host_id())
                    else:
                        raise Exception("Invalid signature algorithm")
                    oga = HIT.get_responders_oga_id(rhit)
                    responders_hit = HIT.get(responder_hi.to_byte_array(), oga)
                    if not Utils.hits_equal(ihit, responders_hit):
                        logging.critical("Invalid HIT")
                        raise Exception("Invalid HIT")
                    
                    if isinstance(responder_hi, RSAHostID): #RSA
                        responders_public_key = RSAPublicKey.load_from_params(
                            responder_hi.get_exponent(), 
                            responder_hi.get_modulus())
                    elif isinstance(responder_hi, ECDSAHostID): #ECDSA
                        responders_public_key = ECDSAPublicKey.load_from_params(
                            responder_hi.get_curve_id(), 
                            responder_hi.get_x(),
                            responder_hi.get_y())
                    elif isinstance(responder_hi, ECDSALowHostID): #ECDSA LOW
                        responders_public_key = ECDSALowPublicKey.load_from_params(
                            responder_hi.get_curve_id(), 
                            responder_hi.get_x(),
                            responder_hi.get_y())
                    else:
                        raise Exception("Invalid signature algorithm")

                hip_i2_packet = HIP.I2Packet()
                hip_i2_packet.set_senders_hit(ihit)
                hip_i2_packet.set_receivers_hit(rhit)
                hip_i2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_i2_packet.set_version(HIP.HIP_VERSION)
                hip_i2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                # ESP_INFO (65), optional R1_COUNTER (129)
				#Solution 321
				#DH 513
				#Cipher 579
				#HI 705
				#Echo 961
				#Transport 2049
				#Esp transform 4095
				#MAC 61505

                # Compute HMAC here
                buf = esp_info_param.get_byte_buffer()
                if r1_counter_param:
                    buf += r1_counter_param.get_byte_buffer()

                buf += solution_param.get_byte_buffer() + \
                    dh_param.get_byte_buffer() + \
                    cipher_param.get_byte_buffer() + \
                    hi_param.get_byte_buffer()

                if echo_signed:
                    buf += echo_signed.get_byte_buffer()

                buf += transport_param.get_byte_buffer()
                buf += esp_transform_param.get_byte_buffer()

                original_length = hip_i2_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_i2_packet.set_length(int(packet_length / 8))
                buf = hip_i2_packet.get_buffer() + buf
                
                # I2 packet incomming, IHIT - sender (Initiator), RHIT - own HIT (responder)
                (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, selected_cipher, ihit, rhit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)

                if hmac.digest(buf) != mac_param.get_hmac():
                    logging.critical("Invalid HMAC (I2). Dropping the packet")
                    return []

                # Compute signature here
                hip_i2_packet = HIP.I2Packet()
                hip_i2_packet.set_senders_hit(ihit)
                hip_i2_packet.set_receivers_hit(rhit)
                hip_i2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_i2_packet.set_version(HIP.HIP_VERSION)
                hip_i2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                # ESP_INFO (65), optional R1_COUNTER (129)
				#Solution 321
				#DH 513
				#Cipher 579
				#HI 705
				#Echo 961
				#Transport 2049
				#Esp transform 4095
				#MAC 61505

                buf = esp_info_param.get_byte_buffer()
                if r1_counter_param:
                    buf += r1_counter_param.get_byte_buffer()
				
                buf += solution_param.get_byte_buffer() + \
                    dh_param.get_byte_buffer() + \
                    cipher_param.get_byte_buffer() + \
                    hi_param.get_byte_buffer()

                if echo_signed:
                    buf += echo_signed.get_byte_buffer()

                buf += transport_param.get_byte_buffer() + \
                    esp_transform_param.get_byte_buffer() + \
                    mac_param.get_byte_buffer()
                
                original_length = hip_i2_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                
                hip_i2_packet.set_length(int(packet_length / 8))
                buf = hip_i2_packet.get_buffer() + buf

                #signature_alg = RSASHA256Signature(responders_public_key.get_key_info());
                if isinstance(responders_public_key, RSAPublicKey):
                    signature_alg = RSASHA256Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSAPublicKey):
                    signature_alg = ECDSASHA384Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSALowPublicKey):
                    signature_alg = ECDSASHA1Signature(responders_public_key.get_key_info())

                if not signature_alg.verify(signature_param.get_signature(), bytearray(buf)):
                    logging.critical("Invalid signature. Dropping the packet")
                    return []
                else:
                    logging.debug("Signature is correct")

                logging.debug("Processing I2 packet %f" % (time.time() - st))
                
                st = time.time()

                hip_r2_packet = HIP.R2Packet()
                hip_r2_packet.set_senders_hit(rhit)
                hip_r2_packet.set_receivers_hit(ihit)
                hip_r2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_r2_packet.set_version(HIP.HIP_VERSION)
                hip_r2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                keymat_index = Utils.compute_hip_keymat_length(hmac_alg, selected_cipher)

                initiator = Utils.ipv6_bytes_to_hex_formatted(ihit)
                responder = Utils.ipv6_bytes_to_hex_formatted(rhit)
                if self._threads:
                    responders_spi = randbits(32)
                    while responders_spi < 256 or responders_spi == self.spi_storage.get(responder, initiator):
                        responders_spi = randbits(32)
                else:
                    responders_spi = self.spi_storage.get(responder, initiator)
                    if not responders_spi:
                        responders_spi = Math.bytes_to_int(Utils.generate_random(HIP.HIP_ESP_INFO_NEW_SPI_LENGTH))
                        self.spi_storage.save(responder, initiator, responders_spi)
                if initiators_keymat_index != keymat_index:
                    raise Exception("Keymat index should match....")

                esp_info_param = HIP.ESPInfoParameter()
                esp_info_param.set_keymat_index(keymat_index)
                esp_info_param.set_new_spi(responders_spi)

                hip_r2_packet.add_parameter(esp_info_param)

                # R2 packet outgoing, IHIT - sender (Initiator), RHIT - own HIT (responder), IHIT - 1, RHIT - 2
                (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, selected_cipher, rhit, ihit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)

                hip_r2_packet.add_parameter(self.own_hi_param)

                mac_param = HIP.MAC2Parameter()
                mac_param.set_hmac(hmac.digest(bytearray(hip_r2_packet.get_buffer())))

                # Compute signature here
                
                hip_r2_packet = HIP.R2Packet()
                hip_r2_packet.set_senders_hit(rhit)
                hip_r2_packet.set_receivers_hit(ihit)
                hip_r2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_r2_packet.set_version(HIP.HIP_VERSION)
                hip_r2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                buf = esp_info_param.get_byte_buffer()

                buf += mac_param.get_byte_buffer()
                original_length = hip_r2_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_r2_packet.set_length(int(packet_length / 8))
                buf = hip_r2_packet.get_buffer() + buf
                #signature_alg = RSASHA256Signature(privkey.get_key_info());
                if isinstance(self.privkey, RSAPrivateKey):
                    signature_alg = RSASHA256Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSAPrivateKey):
                    signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSALowPrivateKey):
                    signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())

                signature = signature_alg.sign(bytearray(buf))

                signature_param = HIP.SignatureParameter()
                signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
                signature_param.set_signature(signature)

                hip_r2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                hip_r2_packet.add_parameter(esp_info_param)
                hip_r2_packet.add_parameter(mac_param)
                hip_r2_packet.add_parameter(signature_param)
                
                # Swap the addresses
                temp = src
                src = dst
                dst = temp

                # Create IPv4 packet
                ipv4_packet = IPv4.IPv4Packet()
                ipv4_packet.set_version(IPv4.IPV4_VERSION)
                ipv4_packet.set_destination_address(dst)
                ipv4_packet.set_source_address(src)
                ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)

                # Calculate the checksum
                checksum = Utils.hip_ipv4_checksum(
                    src, 
                    dst, 
                    HIP.HIP_PROTOCOL, 
                    hip_r2_packet.get_length() * 8 + 8, 
                    hip_r2_packet.get_buffer())
                hip_r2_packet.set_checksum(checksum)
                ipv4_packet.set_payload(hip_r2_packet.get_buffer())
                # Send the packet
                dst_str = Utils.ipv4_bytes_to_string(dst)
                src_str = Utils.ipv4_bytes_to_string(src)
                
                # Transition to an Established state
                logging.debug("Current system state is %s" % (str(hip_state)))
                
                if (hip_state.is_established() 
                    or hip_state.is_unassociated() 
                    or hip_state.is_i1_sent() 
                    or hip_state.is_i2_sent() 
                    or hip_state.is_r2_sent()
                    or hip_state.is_closing()
                    or hip_state.is_closed()):
                    if not self._threads:
                        hip_state.r2_sent()
                    logging.debug("Sending R2 packet to %s %f" % (dst_str, time.time() - st))
                    response.append((bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))

                logging.debug("Setting SA records...")

                (cipher, hmac) = ESPTransformFactory.get(selected_esp_transform)

                logging.debug("DERIVING KEYS")
                logging.debug(keymat)
                # I2 PACKET
                # Responder
                # OUT DIRECTION (IHIT - sender, RHIT - OWN)
                (cipher_key, hmac_key) = Utils.get_keys_esp(
                        keymat,
                        keymat_index, 
                        hmac.ALG_ID, 
                        cipher.ALG_ID,
                        rhit, ihit)
                
                
                logging.debug(" DERVIVING KEYS OUT I2")
                logging.debug(hexlify(hmac_key))
                logging.debug(hexlify(cipher_key))
                logging.debug(hexlify(self.own_hit))
                
                logging.debug(hexlify(ihit))
                logging.debug(hexlify(rhit))
                
                sa_record = SA.SecurityAssociationRecord(cipher.ALG_ID, hmac.ALG_ID, cipher_key, hmac_key, src, dst)
                sa_record.set_spi(initiators_spi)
                outbound = sa_record
                if not self._threads:
                    self.ip_sec_sa.add_record(responder, initiator, outbound)
                
                logging.debug("I2 Initiators SPI: %s %s %s", hex(initiators_spi), src_str, dst_str)
                
                # IN DIRECTION (IHIT - sender, RHIT - OWN)
                (cipher_key, hmac_key) = Utils.get_keys_esp(
                    keymat,
                    keymat_index, 
                    hmac.ALG_ID, 
                    cipher.ALG_ID,
                    ihit, rhit)
                

                logging.debug(" DERVIVING KEYS IN I2")
                logging.debug(hexlify(hmac_key))
                logging.debug(hexlify(cipher_key))

                logging.debug(hexlify(self.own_hit))
                logging.debug(hexlify(rhit))
                logging.debug(hexlify(ihit))

                sa_record = SA.SecurityAssociationRecord(cipher.ALG_ID, hmac.ALG_ID, cipher_key, hmac_key, rhit, ihit)
                sa_record.set_spi(responders_spi)
                if self._threads:
                    # Publish both SAs and the new roles only after all I2 checks and R2 construction.
                    with sv.update_lock, self._sa_lock:
                        if (self.state_variables.get(key1, key2) is not sv
                                or sv.r1_challenges.get(counter) is not challenge):
                            return []
                        if not sv.is_responder:
                            self.keymat_storage.save(responder, initiator, None)
                        self.pubkey_storage.save(initiator, responder, responders_public_key)
                        self.key_info_storage.save(key1, key2, key_info)
                        self.keymat_storage.save(initiator, responder, keymat)
                        self.cipher_storage.save(key1, key2, selected_cipher)
                        self.spi_storage.save(responder, initiator, responders_spi)
                        self.ip_sec_sa.add_record(responder, initiator, outbound)
                        self.ip_sec_sa.add_record(dst_str, src_str, sa_record)
                        sv.is_responder = True
                        sv.ihit, sv.rhit = ihit, rhit
                        sv.src, sv.dst = src, dst
                        sv.reset_exchange()
                        sv.last_i2 = bytes(hip_packet.get_buffer())
                        sv.last_r2 = (bytes(response[0][0]), response[0][1])
                        sv.reset_rekey(reset_update_id=True)
                        sv.ec_complete_timeout = time.time() + self.config["general"]["EC"]
                        hip_state.r2_sent()
                        sv.state = hip_state.get_state()
                    return response

                self.ip_sec_sa.add_record(dst_str, src_str, sa_record)
                
                # Kernel data-plane: push the freshly negotiated keys into XFRM.
                self.install_kernel_dataplane_sa(ihit, rhit, keymat, keymat_index, selected_esp_transform)

                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))

                sv.reset_rekey(reset_update_id=self._threads)
                sv.ec_complete_timeout = time.time() + self.config["general"]["EC"]
            elif hip_packet.get_packet_type() == HIP.HIP_R2_PACKET:
                
                if (hip_state.is_unassociated() 
                    or hip_state.is_i1_sent() 
                    or hip_state.is_r2_sent() 
                    or hip_state.is_established()
                    or hip_state.is_closing()
                    or hip_state.is_closed()):
                    logging.debug("Dropping the packet")
                    return []

                if Utils.is_hit_smaller(rhit, ihit):
                    key1 = Utils.ipv6_bytes_to_hex_formatted(rhit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                else:
                    key1 = Utils.ipv6_bytes_to_hex_formatted(ihit)
                    key2 = Utils.ipv6_bytes_to_hex_formatted(rhit)

                sv = self.state_variables.get(key1, key2)

                if sv is None:
                    sv = HIPState.StateVariables(
                        hip_state.get_state(),
                        rhit,
                        ihit,
                        dst,
                        src
                    )
                    self.state_variables.save(key1, key2, sv)

                sv.state = hip_state.get_state()
                sv.is_responder = False
                sv.ihit = rhit
                sv.rhit = ihit
                
                st = time.time()

                logging.info("R2 packet")
                
                hmac_alg  = HIT.get_responders_oga_id(ihit)

                if Utils.is_hit_smaller(rhit, ihit):
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit))
                
                # R2 packet incomming, IHIT - sender (Responder), RHIT - own HIT (Initiator)
                (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, ihit, rhit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)
                parameters       = hip_packet.get_parameters()
                
                esp_info_param  = None
                hmac_param      = None
                signature_param = None
                
                initiators_spi          = self.spi_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit))
                responders_spi          = None
                keymat_index            = None

                for parameter in parameters:
                    if isinstance(parameter, HIP.ESPInfoParameter):
                        logging.debug("ESP info parameter")
                        esp_info_param = parameter
                    if isinstance(parameter, HIP.SignatureParameter):
                        logging.debug("Signature parameter")
                        signature_param = parameter
                    if isinstance(parameter, HIP.MAC2Parameter):
                        logging.debug("MAC2 parameter")
                        hmac_param = parameter
                
                if not esp_info_param:
                    logging.critical("Missing ESP info parameter")
                    return []

                if not hmac_param:
                    logging.critical("Missing HMAC parameter")
                    return []

                if not signature_param:
                    logging.critical("Missing signature parameter")
                    return []

                hip_r2_packet = HIP.R2Packet()
                hip_r2_packet.set_senders_hit(ihit)
                hip_r2_packet.set_receivers_hit(rhit)
                hip_r2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_r2_packet.set_version(HIP.HIP_VERSION)
                hip_r2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                hip_r2_packet.add_parameter(esp_info_param)

                if Utils.is_hit_smaller(rhit, ihit):
                    hi_param = self.hi_param_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    hi_param = self.hi_param_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                
                hip_r2_packet.add_parameter(hi_param)

                if hmac.digest(hip_r2_packet.get_buffer()) != hmac_param.get_hmac():
                    logging.critical("Invalid HMAC (R2). Dropping the packet")
                    return []
                else:
                    logging.debug("HMAC is ok. return with signature")

                buf = bytearray([])
                hip_r2_packet = HIP.R2Packet()
                hip_r2_packet.set_senders_hit(ihit)
                hip_r2_packet.set_receivers_hit(rhit)
                hip_r2_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_r2_packet.set_version(HIP.HIP_VERSION)
                hip_r2_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                #hip_r2_packet.add_parameter(hmac_param);
                buf = esp_info_param.get_byte_buffer()

                buf += hmac_param.get_byte_buffer()
                original_length = hip_r2_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_r2_packet.set_length(int(packet_length / 8))
                buf = hip_r2_packet.get_buffer() + buf

                responders_public_key = self.pubkey_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(rhit))

                if isinstance(responders_public_key, RSAPublicKey):
                    signature_alg = RSASHA256Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSAPublicKey):
                    signature_alg = ECDSASHA384Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSALowPublicKey):
                    signature_alg = ECDSASHA1Signature(responders_public_key.get_key_info())
                
                if not signature_alg.verify(signature_param.get_signature(), bytearray(buf)):
                    logging.critical("Invalid signature. Dropping the packet")
                    return []
                else:
                    logging.debug("Signature is correct")

                responders_spi = esp_info_param.get_new_spi()
                
                keymat_index = esp_info_param.get_keymat_index()

                logging.debug("Processing R2 packet %f" % (time.time() - st))
                logging.debug("Ending HIP BEX %f" % (time.time()))

                dst_str = Utils.ipv4_bytes_to_string(dst)
                src_str = Utils.ipv4_bytes_to_string(src)

                logging.debug("Setting SA records... %s - %s" % (src_str, dst_str))

                if Utils.is_hit_smaller(rhit, ihit):
                    selected_esp_transform = self.esp_transform_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit))[0]
                else:
                    selected_esp_transform = self.esp_transform_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit))[0]

                (cipher, hmac) = ESPTransformFactory.get(selected_esp_transform)

                logging.debug(hmac.ALG_ID)
                logging.debug(cipher.ALG_ID)
                
                logging.debug("DERIVING KEYS")
                logging.debug(keymat)

                (cipher_key, hmac_key) = Utils.get_keys_esp(
                    keymat,
                    keymat_index, 
                    hmac.ALG_ID, 
                    cipher.ALG_ID,
                    rhit, ihit)
                
                logging.debug(" DERVIVING KEYS OUT R2")
                logging.debug(hexlify(hmac_key))
                logging.debug(hexlify(cipher_key))

                logging.debug(hexlify(self.own_hit))
                logging.debug(hexlify(ihit))
                logging.debug(hexlify(rhit))
                
                sa_record = SA.SecurityAssociationRecord(cipher.ALG_ID, hmac.ALG_ID, cipher_key, hmac_key, dst, src)
                sa_record.set_spi(responders_spi)

                logging.debug("R2 Responders SPI: %s %s %s", hex(responders_spi), dst_str, src_str)
                
                self.ip_sec_sa.add_record(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit), sa_record)
                
                # IN DIRECTION (IHIT - sender, RHIT - OWN)
                (cipher_key, hmac_key) = Utils.get_keys_esp(
                    keymat, 
                    keymat_index, 
                    hmac.ALG_ID, 
                    cipher.ALG_ID, 
                    ihit, rhit)
                
                logging.debug(" DERVIVING KEYS IN R2")
                logging.debug(hexlify(hmac_key))
                logging.debug(hexlify(cipher_key))

                logging.debug(hexlify(self.own_hit))
                logging.debug(hexlify(rhit))
                logging.debug(hexlify(ihit))
                
                sa_record = SA.SecurityAssociationRecord(cipher.ALG_ID, hmac.ALG_ID, cipher_key, hmac_key, rhit, ihit)
                sa_record.set_spi(initiators_spi)
                self.ip_sec_sa.add_record(src_str, dst_str, sa_record)

                # Kernel data-plane: push the freshly negotiated keys into XFRM.
                self.install_kernel_dataplane_sa(ihit, rhit, keymat, keymat_index, selected_esp_transform)

                # Transition to an Established state
                hip_state.established()
                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                if self._threads:
                    sv.reset_exchange()
                sv.reset_rekey(reset_update_id=self._threads)
                sv.data_timeout = time.time() + self.config["general"]["UAL"]
                #sv.state = HIPState.HIP_STATE_ESTABLISHED;
            elif hip_packet.get_packet_type() == HIP.HIP_UPDATE_PACKET:
                logging.info("UPDATE packet")
                if (hip_state.is_i1_sent() 
                    or hip_state.is_unassociated() 
                    or hip_state.is_i2_sent() 
                    or hip_state.is_closing()
                    or hip_state.is_closed()):
                    logging.debug("Dropping the packet")
                    return []
                # Process the packet
                parameters       = hip_packet.get_parameters()

                ack_param        = None
                seq_param        = None
                signature_param  = None
                mac_param        = None
                dh_param         = None
                esp_info_param   = None

                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                if sv.is_responder:
                    
                    logging.debug("Reponder's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(ihit)))
                    logging.debug("Initiator's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(rhit)))
                    hmac_alg  = HIT.get_responders_oga_id(rhit)
                    logging.debug("Responders's HMAC algorithm %d" % (hmac_alg))
                else:
                    logging.debug("Reponder's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(rhit)))
                    logging.debug("Initiator's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(ihit)))					
                    hmac_alg  = HIT.get_responders_oga_id(ihit)
                    logging.debug("Reponder's HMAC algorithm %d" % (hmac_alg))

                if Utils.is_hit_smaller(rhit, ihit):
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                # UPDATE packet incomming, IHIT - sender (Initiator), RHIT - own HIT (responder)
                if sv.is_responder:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)
                else:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)

                for parameter in parameters:
                    if isinstance(parameter, HIP.AckParameter):
                        logging.debug("Acknowledgement parameter")
                        ack_param = parameter
                    if isinstance(parameter, HIP.SequenceParameter):
                        logging.debug("Sequence parameter")
                        seq_param = parameter
                    if isinstance(parameter, HIP.MACParameter):	
                        logging.debug("MAC parameter")
                        mac_param = parameter
                    if isinstance(parameter, HIP.SignatureParameter):
                        logging.debug("Signature parameter")
                        signature_param = parameter
                    if isinstance(parameter, HIP.DHParameter):
                        logging.debug("DH parameter")
                        dh_param = parameter
                    if isinstance(parameter, HIP.ESPInfoParameter):
                        logging.debug("ESP info parameter")
                        esp_info_param = parameter

                if not mac_param:
                    logging.debug("Missing MAC parameter")
                    return []

                if not signature_param:
                    logging.debug("Missing signature parameter")
                    return []
                
                # Reject duplicate, reordered or unrecognized TLVs. Authenticate the
                # complete UPDATE body, including both ESP_INFO and DIFFIE_HELLMAN.
                raw = hip_packet.get_buffer()
                signed = HIP.UpdatePacket(bytearray(raw[:HIP.HIP_PARAMETERS_OFFSET]))
                for param in (esp_info_param, seq_param, ack_param, dh_param):
                    if param:
                        signed.add_parameter(param)
                body = signed.get_buffer()[HIP.HIP_PARAMETERS_OFFSET:]
                if raw[HIP.HIP_PARAMETERS_OFFSET:] != body + mac_param.get_byte_buffer() + signature_param.get_byte_buffer():
                    return []
                if not compare_digest(hmac.digest(signed.get_buffer()), mac_param.get_hmac()):
                    if ack_param:
                        logging.critical("Invalid HMAC (UPDATE ACK packet). Dropping the packet %s %s" % (src_str, dst_str))
                    else:
                        logging.critical("Invalid HMAC (UPDATE packet). Dropping the packet %s %s" % (src_str, dst_str))
                    return []

                responders_public_key = self.pubkey_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(rhit))
                
                if isinstance(responders_public_key, RSAPublicKey):
                    signature_alg = RSASHA256Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSAPublicKey):
                    signature_alg = ECDSASHA384Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSALowPublicKey):
                    signature_alg = ECDSASHA1Signature(responders_public_key.get_key_info())

                signed.add_parameter(mac_param)
                if not signature_alg.verify(signature_param.get_signature(), signed.get_buffer()):
                    logging.critical("Invalid signature. Dropping the packet")
                    return []
                else:
                    logging.debug("Signature is correct")

                if (seq_param and seq_param.get_length() != 4) or (ack_param and ack_param.get_length() != 4):
                    return []
                seq = seq_param.get_id() if seq_param else None
                ack = ack_param.get_ids()[0] if ack_param else None
                with sv.update_lock:
                    if not (hip_state.is_established() or hip_state.is_r2_sent()):
                        return []
                    if esp_info_param or dh_param:
                        if not (self._threads and esp_info_param and dh_param and seq_param):
                            return []
                        response = self._handle_rekey(sv, esp_info_param, seq, ack, dh_param)
                    elif ack_param:
                        if seq_param or not sv.rekey:
                            return []
                        return self._handle_rekey(sv, None, None, ack, None)
                    elif seq_param:
                        response = [self._make_update(sv, ack=seq)]
                    if response and hip_state.is_r2_sent():
                        if self._threads:
                            sv.data_timeout = time.time() + self.ual
                        hip_state.established()
            elif hip_packet.get_packet_type() == HIP.HIP_CLOSE_PACKET:
                logging.info("CLOSE packet")
                if hip_state.is_i1_sent() or hip_state.is_unassociated():
                    logging.debug("Dropping the packet...")
                # send close ack packet
                parameters       = hip_packet.get_parameters()

                echo_param       = None
                signature_param  = None
                mac_param        = None

                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))

                if not sv:
                    logging.debug("Not state exists. Skipping the packet...")
                    return []

                keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                if sv.is_responder:
                    hmac_alg  = HIT.get_responders_oga_id(rhit)
                    logging.debug("Responder's HMAC algorithm %d" % (hmac_alg))
                else:
                    hmac_alg  = HIT.get_responders_oga_id(ihit)
                    logging.debug("Responder's HMAC algorithm %d" % (hmac_alg))

                if Utils.is_hit_smaller(rhit, ihit):
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit))

                logging.debug("Cipher algorithm %d " % (cipher_alg))
                logging.debug("HMAC algorithm %d" % (hmac_alg))
                # CLOSE packet incomming, IHIT - sender (Initiator), RHIT - own HIT (responder)
                if sv.is_responder:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)
                else:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)

                for parameter in parameters:
                    if isinstance(parameter, HIP.EchoRequestSignedParameter):
                        logging.debug("Echo request signed parameter")
                        echo_param = parameter
                        logging.debug(list(echo_param.get_byte_buffer()))
                    if isinstance(parameter, HIP.MACParameter):	
                        logging.debug("MAC parameter")
                        mac_param = parameter
                    if isinstance(parameter, HIP.SignatureParameter):
                        logging.debug("Signature parameter")
                        signature_param = parameter

                if not mac_param:
                    logging.debug("Missing MAC parameter")
                    return []

                if not signature_param:
                    logging.debug("Missing signature parameter")
                    return []
                
                hip_close_packet = HIP.ClosePacket()
                logging.debug("Sender's HIT %s" % (Utils.ipv6_bytes_to_hex_formatted(ihit)))
                logging.debug("Receiver's HIT %s" % (Utils.ipv6_bytes_to_hex_formatted(rhit)))
                hip_close_packet.set_senders_hit(ihit)
                hip_close_packet.set_receivers_hit(rhit)
                hip_close_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_close_packet.set_version(HIP.HIP_VERSION)
                hip_close_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                # Compute HMAC here
                buf = bytearray([])
                buf += echo_param.get_byte_buffer()

                original_length = hip_close_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_close_packet.set_length(int(packet_length / 8))
                buf = hip_close_packet.get_buffer() + buf

                logging.debug("------------------------------------")
                logging.debug(list((buf)))
                logging.debug("------------------------------------")

                if hmac.digest(bytearray(buf)) != mac_param.get_hmac():
                    logging.critical("Invalid HMAC (CLOSE). Dropping the packet")
                    return []
                logging.debug("HMAC OK")

                responders_public_key = self.pubkey_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(rhit))

                if isinstance(responders_public_key, RSAPublicKey):
                    signature_alg = RSASHA256Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSAPublicKey):
                    signature_alg = ECDSASHA384Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSALowPublicKey):
                    signature_alg = ECDSASHA1Signature(responders_public_key.get_key_info())

                hip_close_packet = HIP.ClosePacket()
                hip_close_packet.set_senders_hit(ihit)
                hip_close_packet.set_receivers_hit(rhit)
                hip_close_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_close_packet.set_version(HIP.HIP_VERSION)
                hip_close_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                buf = bytearray([])
                buf += echo_param.get_byte_buffer()
                buf += mac_param.get_byte_buffer()

                original_length = hip_close_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_close_packet.set_length(int(packet_length / 8))
                buf = hip_close_packet.get_buffer() + buf

                if not signature_alg.verify(signature_param.get_signature(), bytearray(buf)):
                    logging.critical("Invalid signature. Dropping the packet")
                    return []
                else:
                    logging.debug("Signature is correct")

                #(aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, rhit, ihit);
                if sv.is_responder:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
                else:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)

                hip_close_ack_packet = HIP.CloseAckPacket()
                hip_close_ack_packet.set_senders_hit(rhit)
                hip_close_ack_packet.set_receivers_hit(ihit)
                hip_close_ack_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_close_ack_packet.set_version(HIP.HIP_VERSION)
                hip_close_ack_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                echo_response_param = HIP.EchoResponseSignedParameter()
                echo_response_param.add_opaque_data(echo_param.get_opaque_data())
                hip_close_ack_packet.add_parameter(echo_response_param)

                mac_param = HIP.MACParameter()
                mac_param.set_hmac(hmac.digest(bytearray(hip_close_ack_packet.get_buffer())))
                hip_close_ack_packet.add_parameter(mac_param)

                if isinstance(self.privkey, RSAPrivateKey):
                    signature_alg = RSASHA256Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSAPrivateKey):
                    signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
                elif isinstance(self.privkey, ECDSALowPrivateKey):
                    signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())

                signature = signature_alg.sign(bytearray(hip_close_ack_packet.get_buffer()))

                signature_param = HIP.SignatureParameter()
                signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
                signature_param.set_signature(signature)

                hip_close_ack_packet.add_parameter(signature_param)

                # Swap the addresses
                temp = src
                src = dst
                dst = temp

                # Create IPv4 packet
                ipv4_packet = IPv4.IPv4Packet()
                ipv4_packet.set_version(IPv4.IPV4_VERSION)
                ipv4_packet.set_destination_address(dst)
                ipv4_packet.set_source_address(src)
                ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)

                # Calculate the checksum
                checksum = Utils.hip_ipv4_checksum(
                    src, 
                    dst, 
                    HIP.HIP_PROTOCOL, 
                    hip_close_ack_packet.get_length() * 8 + 8, 
                    hip_close_ack_packet.get_buffer())
                hip_close_ack_packet.set_checksum(checksum)
                ipv4_packet.set_payload(hip_close_ack_packet.get_buffer())
                # Send the packet
                dst_str = Utils.ipv4_bytes_to_string(dst)
                src_str = Utils.ipv4_bytes_to_string(src)
                
                logging.debug("Sending CLOSE ACK packet %s" % (dst_str))
                response.append((bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))
                if hip_state.is_r2_sent() or hip_state.is_established() or hip_state.is_i2_sent() or hip_state.is_closing():
                    hip_state.closed()
                    if Utils.is_hit_smaller(rhit, ihit):
                        sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                            Utils.ipv6_bytes_to_hex_formatted(ihit))
                    else:
                        sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                            Utils.ipv6_bytes_to_hex_formatted(rhit))
                    sv.closed_timeout = time.time() + self.config["general"]["UAL"] + 2*self.config["general"]["MSL"]
            elif hip_packet.get_packet_type() == HIP.HIP_CLOSE_ACK_PACKET:
                logging.info("CLOSE ACK packet")
                if self._threads:
                    if not (hip_state.is_closing() or hip_state.is_closed()):
                        return []
                elif hip_state.is_r2_sent() or hip_state.is_established() or hip_state.is_i1_sent() or hip_state.is_i2_sent() or hip_state.is_unassociated() or hip_state.is_closing():
                    logging.debug("Dropping packet")
                    return []
                
                parameters       = hip_packet.get_parameters()

                echo_param       = None
                signature_param  = None
                mac_param        = None

                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))

                if not sv:
                    logging.debug("Not state exists. Skipping the packet...")
                    return []

                keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                if sv.is_responder:
                    hmac_alg  = HIT.get_responders_oga_id(rhit)
                    logging.debug("Responder's HMAC algorithm %d" % (hmac_alg))
                else:
                    hmac_alg  = HIT.get_responders_oga_id(ihit)
                    logging.debug("Responder's HMAC algorithm %d" % (hmac_alg))

                if Utils.is_hit_smaller(rhit, ihit):
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                else:
                    cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                logging.debug("Cipher algorithm %d " % (cipher_alg))
                logging.debug("HMAC algorithm %d" % (hmac_alg))
                if sv.is_responder:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)
                else:
                    (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
                hmac = HMACFactory.get(hmac_alg, hmac_key)

                for parameter in parameters:
                    if isinstance(parameter, HIP.EchoResponseSignedParameter):
                        logging.debug("Echo response signed parameter")
                        echo_param = parameter
                        logging.debug(list(echo_param.get_byte_buffer()))
                    if isinstance(parameter, HIP.MACParameter):	
                        logging.debug("MAC parameter")
                        mac_param = parameter
                    if isinstance(parameter, HIP.SignatureParameter):
                        logging.debug("Signature parameter")
                        signature_param = parameter

                if self._threads and (echo_param is None or sv.close_echo is None
                                      or echo_param.get_opaque_data() != sv.close_echo):
                    return []

                if not mac_param:
                    logging.debug("Missing MAC parameter")
                    return []

                if not signature_param:
                    logging.debug("Missing signature parameter")
                    return []
                
                hip_close_ack_packet = HIP.CloseAckPacket()
                logging.debug("Sender's HIT %s" % (Utils.ipv6_bytes_to_hex_formatted(ihit)))
                logging.debug("Receiver's HIT %s" % (Utils.ipv6_bytes_to_hex_formatted(rhit)))
                hip_close_ack_packet.set_senders_hit(ihit)
                hip_close_ack_packet.set_receivers_hit(rhit)
                hip_close_ack_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_close_ack_packet.set_version(HIP.HIP_VERSION)
                hip_close_ack_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                # Compute HMAC here
                buf = bytearray([])
                buf += echo_param.get_byte_buffer()

                original_length = hip_close_ack_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_close_ack_packet.set_length(int(packet_length / 8))
                buf = hip_close_ack_packet.get_buffer() + buf

                logging.debug("------------------------------------")
                logging.debug(list((buf)))
                logging.debug("------------------------------------")

                if hmac.digest(bytearray(buf)) != mac_param.get_hmac():
                    logging.critical("Invalid HMAC (CLOSE ACK). Dropping the packet")
                    return []
                logging.debug("HMAC OK")

                responders_public_key = self.pubkey_storage.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(rhit))

                if isinstance(responders_public_key, RSAPublicKey):
                    signature_alg = RSASHA256Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSAPublicKey):
                    signature_alg = ECDSASHA384Signature(responders_public_key.get_key_info())
                elif isinstance(responders_public_key, ECDSALowPublicKey):
                    signature_alg = ECDSASHA1Signature(responders_public_key.get_key_info())

                hip_close_ack_packet = HIP.CloseAckPacket()
                hip_close_ack_packet.set_senders_hit(ihit)
                hip_close_ack_packet.set_receivers_hit(rhit)
                hip_close_ack_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_close_ack_packet.set_version(HIP.HIP_VERSION)
                hip_close_ack_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                buf = bytearray([])
                buf += echo_param.get_byte_buffer()
                buf += mac_param.get_byte_buffer()

                original_length = hip_close_ack_packet.get_length()
                packet_length = original_length * 8 + len(buf)
                hip_close_ack_packet.set_length(int(packet_length / 8))
                buf = hip_close_ack_packet.get_buffer() + buf

                if not signature_alg.verify(signature_param.get_signature(), bytearray(buf)):
                    logging.critical("Invalid signature. Dropping the packet")
                    return []
                else:
                    logging.debug("Signature is correct")

                if hip_state.is_closing() or hip_state.is_closed():
                    logging.debug("Moving to unassociated state...")
                    hip_state.unassociated()
                    self._clear_state(sv)
            return response
        except Exception as e:
            # We need more inteligent handling of exceptions here
            logging.critical("Exception occured. Dropping packet HIPv2.")
            logging.critical(e, exc_info=True)
            traceback.print_exc()
        return []

    def _esp_icv(self, hmac_alg, data, seq):
        if self._threads:
            # The high word is authenticated but never transmitted (RFC 4303, 3.3.2.1).
            data = data + (seq >> 32).to_bytes(4, "big")
        return hmac_alg.digest(data)[:self._esp_icv_length(hmac_alg)]

    def _esp_icv_length(self, hmac_alg):
        # Threaded ESP suites 7, 8 and 9 use HMAC-SHA-256-128 (RFC 4868, section 2.3).
        if self._threads and isinstance(hmac_alg, SHA256HMAC):
            return 16
        return hmac_alg.LENGTH

    def process_ip_sec_packet(self, packet):
        """
        This routine is responsible for reading IPSec packets
        from the raw socket
        """
        #logging.debug("Processing IPSec packet");

        try:
            #buf           = bytearray(ip_sec_socket.recv(2*MTU));
            ipv4_packet   = IPv4.IPv4Packet(packet)

            data          = ipv4_packet.get_payload()
            ip_sec_packet = IPSec.IPSecPacket(data)

            # IPv4 fields
            src           = ipv4_packet.get_source_address()
            dst           = ipv4_packet.get_destination_address()

            src_str       = Utils.ipv4_bytes_to_string(src)
            dst_str       = Utils.ipv4_bytes_to_string(dst)

            #logging.debug("Got packet from %s to %s of %d bytes" % (src_str, dst_str, len(buf)));
            # Get SA record and construct the ESP payload
            sa_record = self.ip_sec_sa.get_record_or_none(src_str, dst_str)
            if not sa_record:
                return (None, None, None)
            ihit        = sa_record.get_src()
            rhit        = sa_record.get_dst()

            # Compute the hex HITs and their ordering once; the same key pair
            # is reused below for the hip_state lookup.
            ihit_hex = Utils.ipv6_bytes_to_hex_formatted(ihit)
            rhit_hex = Utils.ipv6_bytes_to_hex_formatted(rhit)
            if Utils.is_hit_smaller(rhit, ihit):
                sa_key_first, sa_key_second = rhit_hex, ihit_hex
            else:
                sa_key_first, sa_key_second = ihit_hex, rhit_hex
            sv = self.state_variables.get(sa_key_first, sa_key_second)

            if not sv:
                return (None, None, None)
            if ip_sec_packet.get_spi() != sa_record.get_spi():
                previous = sv.previous_rx
                if not previous:
                    return (None, None, None)
                sa_record, expires = previous
                if time.monotonic() >= expires or ip_sec_packet.get_spi() != sa_record.get_spi():
                    return (None, None, None)
            hmac_alg = sa_record.get_hmac_alg()
            cipher = sa_record.get_aes_alg()
            hmac_key = sa_record.get_hmac_key()
            cipher_key = sa_record.get_aes_key()
            """
            logging.debug(hexlify(ihit))
            logging.debug(hexlify(rhit))
            logging.debug("------------------- HMAC key IPSEC ------------------");
            logging.debug(hexlify(hmac_key));
            logging.debug("Cipher key IPSEC");
            logging.debug(hexlify(cipher_key));
            """

            icv_len = self._esp_icv_length(hmac_alg)
            icv = data[-icv_len:]

            #logging.debug("Calculating ICV over IPSec packet");
            #logging.debug(list(ip_sec_packet.get_byte_buffer())[:-hmac_alg.LENGTH]);

            """
            logging.debug("---------------------ICV--------------------")
            logging.debug(bytearray(icv))
            logging.debug("--------------------------------------------")
            """

            _t = perf_counter()
            if self._threads:
                with self._sa_lock:
                    seq = sa_record.receive_sequence(ip_sec_packet.get_sequence())
                    if seq is None:
                        return (None, None, None)
                    if not compare_digest(icv, self._esp_icv(hmac_alg, data[:-icv_len], seq)):
                        return (None, None, None)
                    sa_record.mark_received(seq)
            elif not compare_digest(icv, hmac_alg.digest(data[:-icv_len])[:icv_len]):
                logging.critical("Invalid ICV in IPSec packet")
                return (None, None, None)
            perfstats.record("rx_hmac", perf_counter() - _t)

            sv.data_timeout = time.time() + self.ual
            if sv.previous_rx:
                with self._sa_lock:
                    if sa_record is self.ip_sec_sa.get_record_or_none(src_str, dst_str):
                        sv.previous_rx = None
            padded_data = ip_sec_packet.get_payload()[:-icv_len]
            #logging.debug("Encrypted padded data");
            #logging.debug(padded_data);

            if isinstance(cipher, NullCipher):
                iv          = bytearray([])
            else:
                iv          = padded_data[:cipher.BLOCK_SIZE]
                padded_data = padded_data[cipher.BLOCK_SIZE:]
        
            #logging.debug("IV");
            #logging.debug(iv);            

            #logging.debug("Padded data");
            #logging.debug(padded_data);

            _t = perf_counter()
            decrypted_data = cipher.decrypt(cipher_key, bytearray(iv), bytearray(padded_data))
            perfstats.record("rx_decrypt", perf_counter() - _t)
            # Remove EtherIP header
            decrypted_data = decrypted_data[EtherIP.HEADER_LENGTH:]

            #logging.debug("Decrypted padded data");
            #logging.debug(decrypted_data);

            frame  = IPSec.IPSecUtils.unpad(cipher.BLOCK_SIZE, decrypted_data)
            #next_header    = IPSec.IPSecUtils.get_next_header(decrypted_data);
            

            hip_state = self.hip_state_machine.get(sa_key_first, sa_key_second)
            if not hip_state or not (hip_state.is_established() or hip_state.is_r2_sent()):
                return (None, None, None)
            if hip_state.is_r2_sent():
                hip_state.established()
            #logging.debug("Sending IPv6 packet to %s" % (Utils.ipv6_bytes_to_hex_formatted(ihit)));
            #hip_tun.write(bytearray(ipv6_packet.get_buffer()));
            if ihit != self.own_hit:
                return (frame, rhit, ihit)
            else:
                return (frame, ihit, rhit)

        except Exception as e:
            logging.critical("Exception occured. Dropping IPSec packet.")
            logging.critical(e)
            traceback.print_exc()

    def process_l2_frame(self, frame, ihit, rhit, src_str):
        try:
            response = []
            #logging.debug("Processing L2 frame")
            if Utils.is_hit_smaller(rhit, ihit):
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(ihit))
            else:
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(rhit))
            if hip_state.is_unassociated() or hip_state.is_closing() or hip_state.is_closed():
                #logging.debug("Unassociate state reached");
                #logging.debug("Starting HIP BEX %f" % (time.time()));
                #logging.info("Resolving %s to IPv4 address" % Utils.ipv6_bytes_to_hex_formatted(rhit));

                # Resolve the HIT code can be improved
                if not self.hit_resolver.resolve(Utils.ipv6_bytes_to_hex_formatted_resolver(rhit)):
                    #logging.critical("Cannot resolve HIT to IPv4 address");
                    return []

                # Convert bytes to string representation of IPv6 address
                dst_str = self.hit_resolver.resolve(
                    Utils.ipv6_bytes_to_hex_formatted_resolver(rhit))
                dst = Math.int_to_bytes(
                    Utils.ipv4_to_int(dst_str))
                src = Math.int_to_bytes(
                    Utils.ipv4_to_int(src_str))

                st = time.time()
                # Construct the DH groups parameter
                dh_groups_param = HIP.DHGroupListParameter()
                dh_groups_param.add_groups(self.config["security"]["supported_DH_groups"])

                # Create I1 packet
                hip_i1_packet = HIP.I1Packet()
                hip_i1_packet.set_senders_hit(ihit)
                hip_i1_packet.set_receivers_hit(rhit)
                hip_i1_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                hip_i1_packet.set_version(HIP.HIP_VERSION)
                hip_i1_packet.add_parameter(dh_groups_param)

                # Compute the checksum of HIP packet
                checksum = Utils.hip_ipv4_checksum(
                    src, 
                    dst, 
                    HIP.HIP_PROTOCOL, 
                    hip_i1_packet.get_length() * 8 + 8, 
                    hip_i1_packet.get_buffer())
                hip_i1_packet.set_checksum(checksum)

                # Construct the IPv4 packet
                ipv4_packet = IPv4.IPv4Packet()
                ipv4_packet.set_version(IPv4.IPV4_VERSION)
                ipv4_packet.set_destination_address(dst)
                ipv4_packet.set_source_address(src)
                ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)
                ipv4_packet.set_payload(hip_i1_packet.get_buffer())

                # Send HIP I1 packet to destination
                logging.debug("Sending I1 packet to %s %f" % (dst_str, time.time() - st))
                #hip_socket.sendto(bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0));
                response.append((True, bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))
                # Transition to an I1-Sent state
                hip_state.i1_sent()

                
                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                    if not sv:
                        self.state_variables.save(Utils.ipv6_bytes_to_hex_formatted(rhit),
                            Utils.ipv6_bytes_to_hex_formatted(ihit),
                            HIPState.StateVariables(hip_state.get_state(), ihit, rhit, src, dst))
                    else:
                        sv.state = hip_state.get_state()
                        sv.ihit = ihit
                        sv.rhit = rhit
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(rhit),
                        Utils.ipv6_bytes_to_hex_formatted(ihit))
                    sv.is_responder = False
                    sv.i1_timeout = time.time() + self.config["general"]["i1_timeout_s"]
                    sv.i1_retries += 1
                else:
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                    if not sv:
                        self.state_variables.save(Utils.ipv6_bytes_to_hex_formatted(ihit),
                            Utils.ipv6_bytes_to_hex_formatted(rhit),
                            HIPState.StateVariables(hip_state.get_state(), ihit, rhit, src, dst))
                    else:
                        sv.state = hip_state.get_state()
                        sv.ihit = ihit
                        sv.rhit = rhit
                    sv = self.state_variables.get(Utils.ipv6_bytes_to_hex_formatted(ihit),
                        Utils.ipv6_bytes_to_hex_formatted(rhit))
                    sv.is_responder = False
                    sv.i1_timeout = time.time() + self.config["general"]["i1_timeout_s"]
                    sv.i1_retries += 1
                sv.i1_groups = tuple(dh_groups_param.get_groups())
            elif hip_state.is_established():
                #logging.debug("Sending IPSEC packet...")
                # IPv6 fields
                rhit_str    = Utils.ipv6_bytes_to_hex_formatted(rhit)
                ihit_str    = Utils.ipv6_bytes_to_hex_formatted(ihit)
                #next_header = packet.get_next_header();
                data        = frame.get_buffer()

                if Utils.is_hit_smaller(rhit, ihit):
                    sv = self.state_variables.get(rhit_str,
                        ihit_str)
                else:
                    sv = self.state_variables.get(ihit_str,
                        rhit_str)
                sv.data_timeout = time.time() + self.ual

                # Get SA record and construct the ESP payload
                with self._sa_lock:
                    try:
                        sa_record = self.ip_sec_sa.get_record(ihit_str, rhit_str)
                    except KeyError:
                        sa_record = self.ip_sec_sa.get_record(rhit_str, ihit_str)
                    seq = sa_record.get_sequence()
                    if seq > (SA.ESP_MAX_SEQ if self._threads else 0xffffffff):
                        return []  # Never reuse a sequence under the same key.
                    sa_record.increment_sequence()
                spi        = sa_record.get_spi()
                hmac_alg   = sa_record.get_hmac_alg()
                cipher     = sa_record.get_aes_alg()
                hmac_key   = sa_record.get_hmac_key()
                cipher_key = sa_record.get_aes_key()
                src        = sa_record.get_src()
                dst        = sa_record.get_dst()
                iv         = Utils.generate_random(cipher.BLOCK_SIZE)
                """
                logging.debug("HMAC key L2 frame");
                logging.debug(hexlify(hmac_key));
                logging.debug("Cipher key L2 frame");
                logging.debug(hexlify(cipher_key));
                logging.debug("IV");
                logging.debug(hexlify(iv));
                """

                data = EtherIP.ETHERIP_HEADER + data
                padded_data = IPSec.IPSecUtils.pad(cipher.BLOCK_SIZE, data, EtherIP.ETHER_IP_PROTO)
                #logging.debug("Length of the padded data %d" % (len(padded_data)));

                _t = perf_counter()
                encrypted_data = cipher.encrypt(cipher_key, iv, padded_data)
                perfstats.record("tx_encrypt", perf_counter() - _t)
                
                """
                logging.debug("Padded data");
                logging.debug(iv + list(encrypted_data));
                logging.debug(list(encrypted_data));

                logging.debug("Encrypted padded data");
                logging.debug(padded_data);
                """

                ip_sec_packet = IPSec.IPSecPacket()
                ip_sec_packet.set_spi(spi)
                ip_sec_packet.set_sequence(seq & 0xffffffff)
                if isinstance(cipher, NullCipher):
                    ip_sec_packet.add_payload(encrypted_data)
                else:
                    ip_sec_packet.add_payload(iv + encrypted_data)

                #logging.debug("Calculating ICV over IPSec packet");
                #logging.debug(list(ip_sec_packet.get_byte_buffer()));

                _t = perf_counter()
                icv = self._esp_icv(hmac_alg, ip_sec_packet.get_byte_buffer(), seq)
                perfstats.record("tx_hmac", perf_counter() - _t)
                #logging.debug("---------------------ICV--------------------")
                #logging.debug(bytearray(icv))
                #logging.debug("--------------------------------------------")

                ip_sec_packet.add_payload(icv)

                # Send ESP packet to destination.
                # The IPv4/ESP header is constant for this association (fixed
                # src, dst, proto, ttl; total length and checksum are filled in
                # by the kernel because IP_HDRINCL is set with length 0), so we
                # build it once per SA and only prepend it to the ESP payload.
                ipv4_template = sa_record.tx_ipv4_template
                if ipv4_template is None:
                    ipv4_template = bytearray([0] * IPv4.IPV4_MIN_HEADER_LENGTH)
                    ipv4_template[IPv4.IPV4_VERSION_OFFSET] = (IPv4.IPV4_VERSION << 4) | IPv4.IPV4_IHL_NO_OPTIONS
                    ipv4_template[IPv4.IPV4_TTL_OFFSET] = IPv4.IPV4_DEFAULT_TTL
                    ipv4_template[IPv4.IPV4_PROTOCOL_OFFSET] = IPSec.IPSEC_PROTOCOL
                    ipv4_template[IPv4.IPV4_SOURCE_ADDRESS_OFFSET:IPv4.IPV4_SOURCE_ADDRESS_OFFSET + IPv4.IPV4_SOURCE_ADDRESS_LENGTH] = src
                    ipv4_template[IPv4.IPV4_DESTINATION_ADDRESS_OFFSET:IPv4.IPV4_DESTINATION_ADDRESS_OFFSET + IPv4.IPV4_DESTINATION_ADDRESS_LENGTH] = dst
                    sa_record.tx_ipv4_template = ipv4_template
                    sa_record.tx_dest = (Utils.ipv4_bytes_to_string(dst), 0)

                #logging.debug("Sending IPSEC packet to %s %d bytes" % (Utils.ipv4_bytes_to_string(dst), len(ipv4_packet.get_buffer())));

                #ip_sec_socket.sendto(
                #    bytearray(ipv4_packet.get_buffer()),
                #    (Utils.ipv4_bytes_to_string(dst), 0));
                response.append((False, ipv4_template + ip_sec_packet.get_byte_buffer(), sa_record.tx_dest))
            else:
                pass
                #logging.debug("Unknown state reached.... %s " % (hip_state));
            return response
        except Exception as e:
            logging.critical("Exception occured while processing packet from TUN interface. Dropping the packet.")
            logging.critical(e, exc_info=True)
            traceback.print_exc()
        return []

    def _start_close(self, sv, hip_state, packet, echo):
        # Keep the original authenticated request for retries and simultaneous close.
        now = time.monotonic()
        general = self.config["general"]
        sv.close_echo = bytes(echo.get_opaque_data())
        sv.close_packet = (bytes(packet[0]), packet[1])
        sv.close_retry_at = now + general["close_timeout_s"]
        sv.closing_timeout = now + general["UAL"] + general["MSL"]
        hip_state.closing()

    def exit_handler(self):
        response = []
        for key in self.state_variables.keys():
            logging.debug("Sending close packet....")
            sv = self.state_variables.get_by_key(key)
            if self._threads and sv is None:
                continue
            if Utils.is_hit_smaller(sv.rhit, sv.ihit):
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.ihit))
            else:
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))

            if self._threads and not (hip_state.is_established() or hip_state.is_r2_sent()):
                if hip_state.is_closing() and sv.close_packet:
                    response.append(sv.close_packet)
                continue
            if hip_state.is_unassociated():
                return []

            #if Utils.is_hit_smaller(sv.rhit, sv.ihit):
            #    keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
            #        Utils.ipv6_bytes_to_hex_formatted(sv.ihit));
            #else:
            #    keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
            #        Utils.ipv6_bytes_to_hex_formatted(sv.rhit));
            #if sv.is_responder:
        
            keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
            #if not keymat:
            #    logging.debug("------ GETING KEYMAT IN CLOSE ------- %s %s %d" % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit), Utils.ipv6_bytes_to_hex_formatted(sv.rhit), sv.is_responder))
            #    logging.debug("++++++++++++++++++++++++++++ ERROR INVALID KEYING MATERIAL CLOSE ++++++++++++++++++++++++++++")
            #    keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
            #        Utils.ipv6_bytes_to_hex_formatted(sv.ihit));
            logging.debug("Responder's HIT %s" % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
            logging.debug("Initiator's HIT %s" % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
            hmac_alg  = HIT.get_responders_oga_id(sv.rhit)
            logging.debug("Responder's HMAC algorithm %d " % (hmac_alg))
            #if sv.is_responder:
            #	logging.debug("Host is Responder....")
            #	
            #	logging.debug("Responder's HMAC algorithm %d " % (hmac_alg))
            #else:
            #	hmac_alg  = HIT.get_responders_oga_id(sv.ihit);
            #	logging.debug("Responder's HMAC algorithm %d " % (hmac_alg))

            if Utils.is_hit_smaller(sv.rhit, sv.ihit):
                #hmac_alg  = HIT.get_responders_oga_id(sv.ihit);
                cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.ihit))
            else:
                #hmac_alg  = HIT.get_responders_oga_id(sv.rhit);
                cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
            # OUTGOING
            if sv.is_responder:
                (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
            else:
                (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)
            hmac = HMACFactory.get(hmac_alg, hmac_key)

            hip_close_packet = HIP.ClosePacket()

            if sv.is_responder:
                hip_close_packet.set_senders_hit(sv.rhit)
                hip_close_packet.set_receivers_hit(sv.ihit)
            else:
                hip_close_packet.set_senders_hit(sv.ihit)
                hip_close_packet.set_receivers_hit(sv.rhit)

            hip_close_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
            hip_close_packet.set_version(HIP.HIP_VERSION)
            hip_close_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

            echo_param = HIP.EchoRequestSignedParameter()
            echo_param.add_opaque_data(Utils.generate_random(4))
            hip_close_packet.add_parameter(echo_param)

            mac_param = HIP.MACParameter()
            mac_param.set_hmac(hmac.digest(bytearray(hip_close_packet.get_buffer())))
            hip_close_packet.add_parameter(mac_param)

            #signature_alg = RSASHA256Signature(privkey.get_key_info());
            if isinstance(self.privkey, RSAPrivateKey):
                signature_alg = RSASHA256Signature(self.privkey.get_key_info())
            elif isinstance(self.privkey, ECDSAPrivateKey):
                signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
            elif isinstance(self.privkey, ECDSALowPrivateKey):
                signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())
            
            signature = signature_alg.sign(bytearray(hip_close_packet.get_buffer()))

            signature_param = HIP.SignatureParameter()
            signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
            signature_param.set_signature(signature)

            hip_close_packet.add_parameter(signature_param)

            # Create IPv4 packet
            ipv4_packet = IPv4.IPv4Packet()
            ipv4_packet.set_version(IPv4.IPV4_VERSION)
            ipv4_packet.set_destination_address(sv.dst)
            ipv4_packet.set_source_address(sv.src)
            ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
            ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
            ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)

            # Calculate the checksum
            checksum = Utils.hip_ipv4_checksum(
                sv.dst, 
                sv.src, 
                HIP.HIP_PROTOCOL, 
                hip_close_packet.get_length() * 8 + 8, 
                hip_close_packet.get_buffer())
            hip_close_packet.set_checksum(checksum)
            ipv4_packet.set_payload(hip_close_packet.get_buffer())
            # Send the packet
            dst_str = Utils.ipv4_bytes_to_string(sv.dst)
            src_str = Utils.ipv4_bytes_to_string(sv.src)
                    
            logging.debug("Sending CLOSE PACKET packet %s" % (dst_str))
            response.append((bytearray(ipv4_packet.get_buffer()), (dst_str, 0)))
            if self._threads:
                self._start_close(sv, hip_state, response[-1], echo_param)
            #hip_socket.sendto(
            #    bytearray(ipv4_packet.get_buffer()), 
            #    (dst_str, 0));
        return response

    def maintenance(self):
        response = []
        for key in list(self.state_variables.keys()):
            sv = self.state_variables.get_by_key(key)
            if not sv:
                continue

            if self._threads and sv.r1_challenges:
                with sv.update_lock:
                    now = time.monotonic()
                    sv.r1_challenges = {number: entry for number, entry in sv.r1_challenges.items()
                                        if entry.expires > now}

            if Utils.is_hit_smaller(sv.rhit, sv.ihit):
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.ihit))
            else:
                hip_state = self.hip_state_machine.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
            if hip_state.is_established():
                with sv.update_lock:
                    if self._threads and not hip_state.is_established():
                        continue
                    pending = sv.rekey
                    now = time.monotonic()
                    previous = sv.previous_rx
                    if previous and now >= previous[1]:
                        sv.previous_rx = None
                    expired = pending and pending.retries >= REKEY_MAX_RETRIES and now >= pending.retry_at
                    if time.time() < sv.data_timeout and not expired:
                        if pending:
                            if now >= pending.retry_at:
                                response.append(pending.packet)
                                pending.retries += 1
                                pending.retry_at = now + REKEY_RETRY_SECONDS * 2 ** pending.retries
                            continue
                        if self._threads:
                            tx, rx = self._esp_records(sv)
                            limit = self.config["general"]["rekey_after_packets"]
                            # The next sequence starts at one, so N frames have used 1..N.
                            if tx.get_sequence() > (min(limit, SA.ESP_MAX_SEQ) if limit > 0 else SA.ESP_MAX_SEQ):
                                sv.rekey = self._new_rekey(sv, rx)
                                response.append(sv.rekey.packet)
                                continue
                        if time.time() >= sv.update_timeout:
                            sv.update_timeout = time.time() + self.config["general"]["update_timeout_s"]
                            sv.update_seq += 1
                            response.append(self._make_update(sv, seq=sv.update_seq))
                        continue
                    if expired:
                        logging.warning("ESP rekey timed out, closing association")
                    sv.rekey = None
                    keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                    logging.debug("Reponder's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                    logging.debug("Initiator's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                    hmac_alg  = HIT.get_responders_oga_id(sv.rhit)
                    logging.debug("Responders's HMAC algorithm %d" % (hmac_alg))                    
                    if Utils.is_hit_smaller(sv.rhit, sv.ihit):
                        cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                            Utils.ipv6_bytes_to_hex_formatted(sv.ihit))
                        #hmac_alg  = HIT.get_responders_oga_id(sv.ihit);
                    else:
                        cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                    if sv.is_responder:
                        (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
                    else:
                        (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)

                    hmac = HMACFactory.get(hmac_alg, hmac_key)
                    logging.debug("HMAC algorithm %d" % (hmac_alg))
                    logging.debug(list(hmac_key))

                    hip_close_packet = HIP.ClosePacket()
                    if sv.is_responder:
                        hip_close_packet.set_senders_hit(sv.rhit)
                        hip_close_packet.set_receivers_hit(sv.ihit)
                    else:
                        hip_close_packet.set_senders_hit(sv.ihit)
                        hip_close_packet.set_receivers_hit(sv.rhit)
                    hip_close_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                    hip_close_packet.set_version(HIP.HIP_VERSION)
                    hip_close_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                    echo_param = HIP.EchoRequestSignedParameter()
                    echo_param.add_opaque_data(Utils.generate_random(4))
                    hip_close_packet.add_parameter(echo_param)

                    mac_param = HIP.MACParameter()
                    logging.debug("------------------------------")
                    logging.debug(list(hip_close_packet.get_buffer()))
                    logging.debug("------------------------------")
                    mac_param.set_hmac(hmac.digest(bytearray(hip_close_packet.get_buffer())))
                    hip_close_packet.add_parameter(mac_param)

                    if isinstance(self.privkey, RSAPrivateKey):
                        signature_alg = RSASHA256Signature(self.privkey.get_key_info())
                    elif isinstance(self.privkey, ECDSAPrivateKey):
                        signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
                    elif isinstance(self.privkey, ECDSALowPrivateKey):
                        signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())
                    
                    signature = signature_alg.sign(bytearray(hip_close_packet.get_buffer()))

                    signature_param = HIP.SignatureParameter()
                    signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
                    signature_param.set_signature(signature)

                    hip_close_packet.add_parameter(signature_param)

                    # Create IPv4 packet
                    ipv4_packet = IPv4.IPv4Packet()
                    ipv4_packet.set_version(IPv4.IPV4_VERSION)
                    ipv4_packet.set_destination_address(sv.dst)
                    ipv4_packet.set_source_address(sv.src)
                    ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                    ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                    ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)

                    # Calculate the checksum
                    checksum = Utils.hip_ipv4_checksum(
                        sv.dst, 
                        sv.src, 
                        HIP.HIP_PROTOCOL, 
                        hip_close_packet.get_length() * 8 + 8, 
                        hip_close_packet.get_buffer())
                    hip_close_packet.set_checksum(checksum)
                    ipv4_packet.set_payload(hip_close_packet.get_buffer())
                    # Send the packet
                    dst_str = Utils.ipv4_bytes_to_string(sv.dst)
                    src_str = Utils.ipv4_bytes_to_string(sv.src)
                    logging.debug("Sending CLOSE PACKET packet %s" % (dst_str))
                    response.append((bytearray(ipv4_packet.get_buffer()), (dst_str, 0)))
                    if self._threads:
                        self._start_close(sv, hip_state, response[-1], echo_param)
                    else:
                        hip_state.closing()
                        sv.closing_timeout = time.time() + self.config["general"]["UAL"] + self.config["general"]["MSL"]
            elif hip_state.is_i1_sent():
                if time.time() >= sv.i1_timeout:
                    sv.i1_timeout = time.time() + self.config["general"]["i1_timeout_s"]
                    dh_groups_param = HIP.DHGroupListParameter()
                    dh_groups_param.add_groups(sv.i1_groups)
                    # Create I1 packet
                    hip_i1_packet = HIP.I1Packet()
                    
                    if sv.is_responder:
                        hip_i1_packet.set_senders_hit(sv.rhit)
                        hip_i1_packet.set_receivers_hit(sv.ihit)
                        #sv.ihit = sv.rhit
                        #sv.rhit = sv.ihit
                        logging.debug("Source HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                        logging.debug("Destination HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                    else:
                        hip_i1_packet.set_senders_hit(sv.ihit)
                        hip_i1_packet.set_receivers_hit(sv.rhit)
                        logging.debug("Source HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                        logging.debug("Destination HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))

                    #sv.is_responder = False;
                    hip_i1_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                    hip_i1_packet.set_version(HIP.HIP_VERSION)
                    hip_i1_packet.add_parameter(dh_groups_param)

                    # Compute the checksum of HIP packet
                    checksum = Utils.hip_ipv4_checksum(
                        sv.src, 
                        sv.dst, 
                        HIP.HIP_PROTOCOL, 
                        hip_i1_packet.get_length() * 8 + 8, 
                        hip_i1_packet.get_buffer())
                    hip_i1_packet.set_checksum(checksum)

                    dst_str = Utils.ipv4_bytes_to_string(sv.dst)
                    src_str = Utils.ipv4_bytes_to_string(sv.src)

                    # Construct the IPv4 packet
                    ipv4_packet = IPv4.IPv4Packet()
                    ipv4_packet.set_version(IPv4.IPV4_VERSION)
                    ipv4_packet.set_destination_address(sv.dst)
                    ipv4_packet.set_source_address(sv.src)
                    ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                    ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                    ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)
                    ipv4_packet.set_payload(hip_i1_packet.get_buffer())

                    # Send HIP I1 packet to destination
                    logging.debug("Re-sending I1 packet to %s" % (dst_str))
                    logging.debug("Re-sending I1 packet from %s" % (src_str))
                    logging.debug("Reponder's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                    logging.debug("Initiator's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                    logging.debug("I2 packet buffer------------")
                    logging.debug(ipv4_packet.get_buffer())

                    #hip_socket.sendto(bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0))
                    response.append((bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))
                    
                    if sv.i1_retries > self.config["general"]["i1_retries"]:
                        hip_state.failed()
                        sv.failed_timeout = time.time() + self.config["general"]["failed_timeout"]
                    sv.i1_retries += 1
            elif hip_state.is_i2_sent():
                if sv.i2_timeout <= time.time():
                    dst_str = Utils.ipv4_bytes_to_string(sv.dst)
                    src_str = Utils.ipv4_bytes_to_string(sv.src)
                    # Send HIP I2 packet to destination
                    logging.debug("Re-sending I2 packet to %s" % (dst_str))
                    logging.debug("Re-sending I2 packet from %s" % (src_str))
                    logging.debug("Reponder's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                    logging.debug("Initiator's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                    response.append((bytearray(sv.i2_packet.get_buffer()), (dst_str.strip(), 0)))
                    
                    #if sv.is_responder:
                    #sv.ihit = sv.rhit
                    #sv.rhit = sv.ihit

                    #sv.is_responder = False;

                    if sv.i2_retries > self.config["general"]["i2_retries"]:
                        hip_state.failed()
                        sv.failed_timeout = time.time() + self.config["general"]["failed_timeout"]
                        return response
                    sv.i2_timeout = time.time() + self.config["general"]["i2_timeout_s"]
                    sv.i2_retries += 1
            elif hip_state.is_r2_sent():
                if sv.ec_complete_timeout <= time.time():
                    logging.debug("EC timeout. Moving to established state...")
                    if self._threads:
                        sv.data_timeout = time.time() + self.ual
                    hip_state.established()
            elif self._threads and hip_state.is_closing():
                now = time.monotonic()
                if now >= sv.closing_timeout:
                    hip_state.unassociated()
                    self._clear_state(sv)
                elif now >= sv.close_retry_at:
                    response.append(sv.close_packet)
                    sv.close_retry_at = now + self.config["general"]["close_timeout_s"]
            elif hip_state.is_closing():
                if sv.closing_timeout <= time.time():
                    keymat = self.keymat_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                        Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                    logging.debug("Reponder's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                    logging.debug("Initiator's HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                    hmac_alg  = HIT.get_responders_oga_id(sv.rhit)
                    logging.debug("Responders's HMAC algorithm %d" % (hmac_alg))
                    if Utils.is_hit_smaller(sv.rhit, sv.ihit):
                        cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                            Utils.ipv6_bytes_to_hex_formatted(sv.ihit))
                    else:
                        cipher_alg = self.cipher_storage.get(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                            Utils.ipv6_bytes_to_hex_formatted(sv.rhit))
                    # OUTGOING
                    if sv.is_responder:
                        (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.rhit, sv.ihit)
                    else:
                        (aes_key, hmac_key) = Utils.get_keys(keymat, hmac_alg, cipher_alg, sv.ihit, sv.rhit)

                    logging.debug("HMAC algorithm %d" % (hmac_alg))
                    hmac = HMACFactory.get(hmac_alg, hmac_key)
                    
                    hip_close_packet = HIP.ClosePacket()

                    if sv.is_responder:
                        hip_close_packet.set_senders_hit(sv.rhit)
                        hip_close_packet.set_receivers_hit(sv.ihit)
                        logging.debug("Source HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                        logging.debug("Destination HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                    else:
                        hip_close_packet.set_senders_hit(sv.ihit)
                        hip_close_packet.set_receivers_hit(sv.rhit)
                        logging.debug("Source HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.ihit)))
                        logging.debug("Destination HIT %s " % (Utils.ipv6_bytes_to_hex_formatted(sv.rhit)))
                    hip_close_packet.set_next_header(HIP.HIP_IPPROTO_NONE)
                    hip_close_packet.set_version(HIP.HIP_VERSION)
                    hip_close_packet.set_length(HIP.HIP_DEFAULT_PACKET_LENGTH)

                    echo_param = HIP.EchoRequestSignedParameter()
                    echo_param.add_opaque_data(Utils.generate_random(4))
                    hip_close_packet.add_parameter(echo_param)

                    mac_param = HIP.MACParameter()
                    mac_param.set_hmac(hmac.digest(bytearray(hip_close_packet.get_buffer())))
                    hip_close_packet.add_parameter(mac_param)

                    if isinstance(self.privkey, RSAPrivateKey):
                        signature_alg = RSASHA256Signature(self.privkey.get_key_info())
                    elif isinstance(self.privkey, ECDSAPrivateKey):
                        signature_alg = ECDSASHA384Signature(self.privkey.get_key_info())
                    elif isinstance(self.privkey, ECDSALowPrivateKey):
                        signature_alg = ECDSASHA1Signature(self.privkey.get_key_info())
                    
                    signature = signature_alg.sign(bytearray(hip_close_packet.get_buffer()))

                    signature_param = HIP.SignatureParameter()
                    signature_param.set_signature_algorithm(self.config["security"]["sig_alg"])
                    signature_param.set_signature(signature)

                    hip_close_packet.add_parameter(signature_param)

                    # Create IPv4 packet
                    ipv4_packet = IPv4.IPv4Packet()
                    ipv4_packet.set_version(IPv4.IPV4_VERSION)
                    ipv4_packet.set_destination_address(sv.dst)
                    ipv4_packet.set_source_address(sv.src)
                    ipv4_packet.set_ttl(IPv4.IPV4_DEFAULT_TTL)
                    ipv4_packet.set_protocol(HIP.HIP_PROTOCOL)
                    ipv4_packet.set_ihl(IPv4.IPV4_IHL_NO_OPTIONS)

                    # Calculate the checksum
                    checksum = Utils.hip_ipv4_checksum(
                        sv.dst, 
                        sv.src, 
                        HIP.HIP_PROTOCOL, 
                        hip_close_packet.get_length() * 8 + 8, 
                        hip_close_packet.get_buffer())
                    hip_close_packet.set_checksum(checksum)
                    ipv4_packet.set_payload(hip_close_packet.get_buffer())
                    # Send the packet
                    dst_str = Utils.ipv4_bytes_to_string(sv.dst)
                    src_str = Utils.ipv4_bytes_to_string(sv.src)
                    logging.debug("Sending CLOSE PACKET packet %s" % (dst_str))
                    response.append((bytearray(ipv4_packet.get_buffer()), (dst_str.strip(), 0)))
                else:
                    logging.debug("Transitioning to UNASSOCIATED state....")
                    hip_state.unassociated()
                    self._clear_state(sv)
            elif hip_state.is_closed():
                if sv.closed_timeout <= time.time():
                    logging.debug("Transitioning to UNASSOCIATED state....")
                    hip_state.unassociated()
                    self._clear_state(sv)
            elif hip_state.is_failed():
                if sv.failed_timeout <= time.time():
                    logging.debug("Transitioning to UNASSOCIATED state...")
                    hip_state.unassociated()
                    self._clear_state(sv)
        return response

    def _clear_state(self, sv):
        """
        Clears HIP-VPLS state variables
        """
        try:
            if self._threads:
                peer = sv.ihit if sv.is_responder else sv.rhit
                with sv.update_lock, self._sa_lock:
                    sv.reset_exchange()
                    sv.reset_rekey()
                    self.ip_sec_sa.delete_record(Utils.ipv6_bytes_to_hex_formatted(self.own_hit),
                                                 Utils.ipv6_bytes_to_hex_formatted(peer))
                    # A failed exchange can share an IP pair with another peer.
                    rx = Utils.ipv4_bytes_to_string(sv.dst), Utils.ipv4_bytes_to_string(sv.src)
                    record = self.ip_sec_sa.get_record_or_none(*rx)
                    if record and record.dst == peer:
                        self.ip_sec_sa.delete_record(*rx)

            self.spi_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.spi_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            self.keymat_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            self.keymat_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.state_variables.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.state_variables.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            for key in self.dh_storage.keys():
                self.dh_storage[key].save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
                self.dh_storage[key].save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit), 
                    Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.hi_param_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.hi_param_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            self.esp_transform_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.esp_transform_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            self.cipher_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.cipher_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            self.key_info_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.key_info_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
            self.pubkey_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.rhit),
                Utils.ipv6_bytes_to_hex_formatted(sv.ihit), None)
            self.pubkey_storage.save(Utils.ipv6_bytes_to_hex_formatted(sv.ihit),
                Utils.ipv6_bytes_to_hex_formatted(sv.rhit), None)
        except Exception as e:
            logging.critical(f"Exception occured while cleaning the state: {str(e)}")

