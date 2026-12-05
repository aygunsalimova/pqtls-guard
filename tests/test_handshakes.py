import csv
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import synth  # noqa: E402
from sensor.handshakes import extract  # noqa: E402

HY = [0x11EC, 0x1D]


def run(flows, ports=None):
    d = tempfile.mkdtemp()
    p, o = os.path.join(d, "t.pcap"), os.path.join(d, "o.csv")
    synth.write_pcap(p, flows)
    n_out, n_skip, _ = extract(p, o, ports)
    with open(o) as fh:
        return list(csv.DictReader(fh)), n_out, n_skip


class T(unittest.TestCase):
    def test_hybrid_success(self):
        f = synth.Flow(1.0, "10.0.0.1", 50000).handshake(
            HY, [(0x11EC, 1216), (0x1D, 32)], 0x11EC, 1120
        )
        (r,), _, _ = run([f])
        self.assertEqual(r["ch_groups"], "11ec 001d")
        self.assertEqual(r["ch_ks_groups"], "11ec 001d")
        self.assertEqual(r["ch_ks_lens"], "1216 32")
        self.assertEqual(r["ch_hybrid_offer"], "1")
        self.assertEqual(r["ch_hybrid_share"], "1")
        self.assertEqual(r["ch_grease"], "1")
        self.assertGreater(int(r["ch_len"]), 1200)
        self.assertEqual(r["sh_group"], "11ec")
        self.assertEqual(r["sh_ks_len"], "1120")
        self.assertEqual(r["observed_state"], "client_encrypted_record_seen")
        self.assertEqual(r["n_hrr"], "0")
        self.assertEqual(r["cli_encrypted_record_seen"], "1")

    def test_two_segment_clienthello(self):
        old, synth.MSS = (
            synth.MSS,
            1000,
        )  # path with a smaller MSS splits the ~1.3 KB hello
        try:
            f = synth.Flow(1.0, "10.0.0.1", 50001).handshake(
                HY, [(0x11EC, 1216), (0x1D, 32)], 0x11EC, 1120
            )
        finally:
            synth.MSS = old
        (r,), _, _ = run([f])
        self.assertEqual(r["ch_segments"], "2")
        self.assertEqual(r["ch_ks_lens"], "1216 32")

    def test_downgrade_to_x25519(self):
        f = synth.Flow(1.0, "10.0.0.1", 50002).handshake(
            HY, [(0x11EC, 1216), (0x1D, 32)], 0x1D, 32
        )
        (r,), _, _ = run([f])
        self.assertEqual(r["ch_hybrid_offer"], "1")
        self.assertEqual(r["sh_group"], "001d")
        self.assertEqual(r["observed_state"], "client_encrypted_record_seen")

    def test_classical_client(self):
        f = synth.Flow(1.0, "10.0.0.1", 50003).handshake(
            [0x1D, 0x17], [(0x1D, 32)], 0x1D, 32
        )
        (r,), _, _ = run([f])
        self.assertEqual(r["ch_hybrid_offer"], "0")
        self.assertEqual(r["ch_segments"], "1")
        self.assertEqual(r["sh_group"], "001d")

    def test_hrr(self):
        f = synth.Flow(1.0, "10.0.0.1", 50004).handshake(
            HY, [(0x1D, 32)], 0x11EC, 1120, hrr=True
        )
        (r,), _, _ = run([f])
        self.assertEqual(r["n_hrr"], "1")
        self.assertEqual(r["hrr_group"], "11ec")
        self.assertEqual(r["sh_group"], "11ec")
        self.assertEqual(r["ch2_ks_lens"], "1216")
        self.assertEqual(r["observed_state"], "client_encrypted_record_seen")

    def test_half_open(self):
        f = synth.Flow(1.0, "10.0.0.9", 50005).half_open()
        (r,), _, _ = run([f])
        self.assertEqual(r["sh_present"], "1")
        self.assertEqual(r["cli_encrypted_record_seen"], "0")
        self.assertEqual(r["observed_state"], "no_client_encrypted_record")
        self.assertEqual(r["rst_by"], "c")
        self.assertGreater(int(r["srv_flight_bytes"]), 0)

    def test_alert_failure(self):
        f = synth.Flow(1.0, "10.0.0.1", 50006).handshake(
            HY, [(0x11EC, 1216)], 0x11EC, 1120, alert=True
        )
        (r,), _, _ = run([f])
        self.assertEqual(r["observed_state"], "alert_observed")
        self.assertEqual(r["alert_srv"], "2/40")

    def test_retransmission_dedup(self):
        f = synth.Flow(1.0, "10.0.0.1", 50007).handshake(
            HY, [(0x11EC, 1216), (0x1D, 32)], 0x11EC, 1120, retrans_ch=True
        )
        (r,), _, _ = run([f])
        self.assertEqual(r["retrans_c"], "1")
        self.assertEqual(r["observed_state"], "client_encrypted_record_seen")

    def test_many_interleaved_connections(self):
        flows = []
        for i in range(30):
            f = synth.Flow(1.0 + i * 0.0003, "10.0.0.%d" % (10 + i % 5), 40000 + i)
            if i % 3 == 0:
                f.half_open()
            else:
                f.handshake(HY, [(0x11EC, 1216), (0x1D, 32)], 0x11EC, 1120)
            flows.append(f)
        rs, n, _ = run(flows)
        self.assertEqual(n, 30)
        self.assertEqual(
            sum(r["observed_state"] == "no_client_encrypted_record" for r in rs), 10
        )
        self.assertEqual(
            sum(r["observed_state"] == "client_encrypted_record_seen" for r in rs), 20
        )

    def test_port_reuse_same_tuple(self):
        a = synth.Flow(1.0, "10.0.0.1", 50010).handshake(
            HY, [(0x11EC, 1216)], 0x11EC, 1120
        )
        b = synth.Flow(5.0, "10.0.0.1", 50010)
        b.cseq = 2000
        b.handshake(HY, [(0x11EC, 1216)], 0x11EC, 1120)
        rs, n, _ = run([a, b])
        self.assertEqual(n, 2)

    def test_syn_only_tuple_reuse(self):
        old = synth.Flow(1.0, "10.0.0.1", 50020)
        old.syn()

        new = synth.Flow(2.0, "10.0.0.1", 50020)
        new.cseq = 2000
        new.handshake(
            HY,
            [(0x11EC, 1216), (0x1D, 32)],
            0x11EC,
            1120,
        )

        rs, n, _ = run([old, new])

        self.assertEqual(n, 1)
        self.assertEqual(rs[0]["sh_group"], "11ec")
        self.assertEqual(float(rs[0]["t_start"]), 2.0)

    def test_syn_retransmission_keeps_connection(self):
        f = synth.Flow(1.0, "10.0.0.1", 50021)
        f.syn()

        # Send ClientHello first.
        ch = synth.rec(22, synth.client_hello(HY, [(0x11EC, 1216)]))
        f.send(True, ch)

        # Retransmit the exact original SYN packet.
        f.pk.append((f.t + 0.0001, f.pk[0][1]))

        # Continue the same TLS handshake.
        sh = synth.rec(22, synth.server_hello(0x11EC, 1120)) + synth.rec(20, b"\x01")
        f.send(False, sh, dt=f.rtt)

        rs, n, _ = run([f])

        self.assertEqual(n, 1)
        self.assertEqual(rs[0]["sh_group"], "11ec")
        self.assertEqual(float(rs[0]["t_start"]), 1.0)

    def test_non_tls_skipped_and_port_filter(self):
        f = synth.Flow(1.0, "10.0.0.1", 50011, sport=9999)
        f.syn()
        f.send(True, b"GET / HTTP/1.1\r\n\r\n")
        _, n, skipped = run([f])
        self.assertEqual(n, 0)
        g = synth.Flow(1.0, "10.0.0.1", 50012).handshake(
            HY, [(0x11EC, 1216)], 0x11EC, 1120
        )
        _, n2, _ = run([g], ports={443})
        self.assertEqual(n2, 0)


if __name__ == "__main__":
    unittest.main()
