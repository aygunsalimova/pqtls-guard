"""Build synthetic TLS 1.3 handshake pcaps (no real crypto) for testing the sensor."""
import os
import socket
import struct

import dpkt

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
MSS = 1448


def u16(v):
    return struct.pack(">H", v)


def ext(t, body):
    return u16(t) + u16(len(body)) + body


def client_hello(groups, ks, grease=True):
    """groups: list of codepoints; ks: list of (group, key_len)."""
    g = ([0x0A0A] if grease else []) + groups
    exts = b""
    exts += ext(0, b"\x00\x0e\x00\x00\x0bexample.com")
    exts += ext(10, u16(2 * len(g)) + b"".join(u16(x) for x in g))
    exts += ext(43, b"\x04\x03\x04\x03\x03")
    shares = b"".join(u16(gr) + u16(kl) + os.urandom(kl) for gr, kl in ks)
    exts += ext(51, u16(len(shares)) + shares)
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
    body += u16(4) + b"\x13\x01\x13\x02" + b"\x01\x00" + u16(len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(group, kl, hrr=False):
    shares = u16(group) if hrr else u16(group) + u16(kl) + os.urandom(kl)
    exts = ext(43, b"\x03\x04") + ext(51, shares)
    rnd = HRR_RANDOM if hrr else os.urandom(32)
    body = b"\x03\x03" + rnd + b"\x20" + os.urandom(32) + b"\x13\x01\x00" + u16(len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def rec(t, payload):
    return bytes([t, 3, 3]) + u16(len(payload)) + payload


class Flow:
    def __init__(self, t0, cip, cport, sip="10.0.0.2", sport=4433, rtt=0.001):
        self.t = t0
        self.cip, self.cport, self.sip, self.sport = cip, cport, sip, sport
        self.cseq, self.sseq = 1000, 5000
        self.rtt = rtt
        self.pk = []

    def _p(self, from_c, flags, payload=b"", dt=0.0):
        self.t += dt
        if from_c:
            s, d, sp, dp, seq, ack = self.cip, self.sip, self.cport, self.sport, self.cseq, self.sseq
        else:
            s, d, sp, dp, seq, ack = self.sip, self.cip, self.sport, self.cport, self.sseq, self.cseq
        tcp = dpkt.tcp.TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags, data=payload)
        ip = dpkt.ip.IP(src=socket.inet_aton(s), dst=socket.inet_aton(d), p=6, data=tcp)
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x01" * 6, type=0x0800, data=ip)
        self.pk.append((self.t, bytes(eth)))
        n = len(payload) + (1 if flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_FIN) else 0)
        if from_c:
            self.cseq += n
        else:
            self.sseq += n

    def send(self, from_c, data, dt=0.0001):
        for i in range(0, len(data), MSS):
            self._p(from_c, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data[i:i + MSS], dt)

    def syn(self):
        self._p(True, dpkt.tcp.TH_SYN)
        self._p(False, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, dt=self.rtt)
        self._p(True, dpkt.tcp.TH_ACK, dt=0.0001)

    def handshake(self, groups, ks, sh_group, sh_kl, hrr=False, finish=True, alert=False, retrans_ch=False):
        self.syn()
        ch = rec(22, client_hello(groups, ks))
        n0 = len(self.pk)
        self.send(True, ch)
        if retrans_ch:  # duplicate first segment
            self.pk.append((self.t + 0.0001, self.pk[n0][1]))
        if alert:
            self.send(False, rec(21, b"\x02\x28"), dt=self.rtt)
            self._p(False, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, dt=0.0001)
            return self
        if hrr:
            self.send(False, rec(22, server_hello(sh_group, 0, hrr=True)) + rec(20, b"\x01"), dt=self.rtt)
            ch2 = rec(22, client_hello(groups, [(sh_group, sh_kl_for(sh_group))]))
            self.send(True, rec(20, b"\x01") + ch2, dt=self.rtt)
        self.send(False, rec(22, server_hello(sh_group, sh_kl)) + rec(20, b"\x01"), dt=self.rtt)
        self.send(False, rec(23, os.urandom(900)) + rec(23, os.urandom(1200)), dt=0.0005)
        if finish:
            self.send(True, rec(20, b"\x01") + rec(23, os.urandom(53)), dt=self.rtt)
            self.send(True, rec(23, os.urandom(40)), dt=0.001)
        self._p(True, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, dt=0.01)
        return self

    def half_open(self):
        """ClientHello then ServerHello flight, client vanishes (exhaustion-style)."""
        self.syn()
        self.send(True, rec(22, client_hello([0x11EC, 0x1D], [(0x11EC, 1216), (0x1D, 32)])))
        self.send(False, rec(22, server_hello(0x11EC, 1088)) + rec(20, b"\x01"), dt=self.rtt)
        self.send(False, rec(23, os.urandom(900)), dt=0.0005)
        self._p(True, dpkt.tcp.TH_RST, dt=0.02)
        return self


def sh_kl_for(group):
    return {0x11EC: 1216, 0x1D: 32}.get(group, 32)


def write_pcap(path, flows):
    pk = sorted((p for f in flows for p in f.pk), key=lambda x: x[0])
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for ts, buf in pk:
            w.writepkt(buf, ts)
