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

import sys
import os
sys.path.append(os.getcwd())

# Logging
import logging

# Crypto stuff
import hiplib.crypto
from hiplib.crypto import factory

import hiplib.utils
from hiplib.utils import misc

ESP_MAX_SEQ = (1 << 64) - 1
REPLAY_WINDOW = 64

class SecurityAssociationRecord():
	def __init__(self, aes_alg, hmac_alg, aes_key, hmac_key, src, dst):
		self.sequnce  = 1
		self.rx_highest = 0
		self.rx_bitmap = 0
		self.spi      = None
		self.aes_key  = aes_key
		self.hmac_key = hmac_key
		self.aes_alg  = factory.SymmetricCiphersFactory.get(aes_alg)
		self.hmac_alg = factory.HMACFactory.get(hmac_alg, self.hmac_key)
		self.src      = src
		self.dst      = dst
		# Lazily-built, constant-per-association data-plane artifacts.
		# For the outgoing (TX) association src/dst are IPv4 addresses, so the
		# 20-byte IPv4/ESP header and the sendto() destination tuple never
		# change between packets and can be cached on first use.
		self.tx_ipv4_template = None
		self.tx_dest          = None

	def receive_sequence(self, low):
		"""Infer the unique ESN in the 32-bit span starting at the window base (RFC 4303 A2)."""
		base = self.rx_highest - REPLAY_WINDOW + 1
		seq = base + ((low - base) & 0xffffffff)
		if not 0 < seq <= ESP_MAX_SEQ:
			return None
		if seq <= self.rx_highest and self.rx_bitmap & (1 << (self.rx_highest - seq)):
			return None
		return seq

	def mark_received(self, seq):
		"""Commit only after the ICV matches, under the same lock as receive_sequence."""
		if seq > self.rx_highest:
			advance = seq - self.rx_highest
			self.rx_bitmap = 0 if advance >= REPLAY_WINDOW else self.rx_bitmap << advance
			self.rx_bitmap &= (1 << REPLAY_WINDOW) - 1
			self.rx_highest = seq
		self.rx_bitmap |= 1 << (self.rx_highest - seq)

	def get_spi(self):
		return self.spi
	def set_spi(self, spi):
		self.spi = spi
	def get_sequence(self):
		return self.sequnce
	def increment_sequence(self):
		self.sequnce += 1
	def get_hmac_alg(self):
		return self.hmac_alg
	def get_aes_alg(self):
		return self.aes_alg
	def get_aes_key(self):
		return self.aes_key
	def get_hmac_key(self):
		return self.hmac_key
	def get_src(self):
		return self.src
	def get_dst(self):
		return self.dst

class SecurityAssociationDatabase():
	def __init__(self):
		self.db = dict()
	def key(self, source, destination):
		# Stable string key (not hash()): hash() is randomized per process,
		# which would break sharing the SA table with a separate data-plane
		# process. source/destination are hex HITs or dotted IPv4 strings, so
		# "+" is an unambiguous separator.
		return source + "+" + destination
	def add_record(self, source, destination, record):
		logging.debug("Adding record for %s - %s" % (source, destination))
		self.db[self.key(source, destination)] = record
	def get_record(self, source, destination):
		return self.db[self.key(source, destination)]
	def get_record_or_none(self, source, destination):
		return self.db.get(self.key(source, destination))
	def delete_record(self, source, destination):
		self.db.pop(self.key(source, destination), None)
