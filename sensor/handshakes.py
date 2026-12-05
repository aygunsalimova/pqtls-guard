#!/usr/bin/env python3
"""Handshake sensor: pcap -> one record per TLS connection (cleartext metadata only).

Usage:
    python -m sensor.handshakes capture.pcap -o records.csv [--port 4433 --port 443]

What it extracts (no decryption, no keys):
  ClientHello : length, TCP segments used, offered groups, key-share groups and sizes,
                supported versions, extension order, fingerprints (cohort keys)
  ServerHello : selected group, key-share size, HelloRetryRequest, cipher suite
  Flight      : server encrypted records and client encrypted records after ServerHello
  TCP         : packets, payload bytes, retransmissions, RST/FIN, timing
  State       : observable encrypted-record, alert, and termination indicators

Note: TLS 1.3 encrypts Finished. A passive sensor cannot distinguish an encrypted
Finished message from subsequent encrypted application data.

Group codepoints: 0x11EC = X25519MLKEM768, 0x11EB = SecP256r1MLKEM768,
                  0x11ED = SecP384r1MLKEM1024, 0x001D = X25519.
"""

import argparse
import csv
import hashlib
import socket
import sys

import dpkt

MASK = 0xFFFFFFFF
CAP = 96 * 1024  # bytes kept per direction for handshake parsing
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
HYBRID_GROUPS = {0x11EC, 0x11EB, 0x11ED}
IDLE_EVICT_S = 60.0

FIELDS = [
    "conn_id",
    "t_start",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "ch_present",
    "ch_malformed",
    "ch_len",
    "ch_segments",
    "ch_groups",
    "ch_ks_groups",
    "ch_ks_lens",
    "ch_versions",
    "ch_n_ext",
    "ch_ext_order",
    "ch_fp_groups",
    "ch_fp_full",
    "ch_hybrid_offer",
    "ch_hybrid_share",
    "ch_grease",
    "ch2_ks_lens",
    "sh_present",
    "sh_final_parsed",
    "sh_len",
    "sh_group",
    "sh_ks_len",
    "sh_cipher",
    "sh_version",
    "n_hrr",
    "hrr_group",
    "srv_flight_records",
    "srv_flight_bytes",
    "cli_encrypted_records_after_sh",
    "cli_encrypted_record_seen",
    "cli_encrypted_records_after_final_sh",
    "cli_encrypted_record_seen_after_final_sh",
    "alert_srv",
    "alert_cli",
    "observed_state",
    "t_sh_ms",
    "t_first_cli_encrypted_ms",
    "tcp_rtt_ms",
    "pkts_c",
    "pkts_s",
    "bytes_c",
    "bytes_s",
    "retrans_c",
    "retrans_s",
    "rst_by",
    "fin_c",
    "fin_s",
    "duration_ms",
]


def is_grease(v):
    return (v >> 8) == (v & 0xFF) and (v & 0x0F) == 0x0A


def u16(b, i):
    if i + 2 > len(b):
        raise ValueError("short")
    return (b[i] << 8) | b[i + 1]


def hx(v):
    return "%04x" % v


# ----------------------------------------------------------------------------- TLS parsing
def parse_client_hello(body):
    p = 2 + 32
    if p >= len(body):
        raise ValueError("short")
    p += 1 + body[p]
    n = u16(body, p)
    p += 2 + n
    p += 1 + body[p]
    el = u16(body, p)
    p += 2
    end = p + el
    if end > len(body):
        raise ValueError("ext overflow")
    out = dict(groups=[], ks=[], versions=[], ext_order=[], grease=0, sni=False)
    while p + 4 <= end:
        et, ln = u16(body, p), u16(body, p + 2)
        d = body[p + 4 : p + 4 + ln]
        p += 4 + ln
        if is_grease(et):
            out["grease"] += 1
        else:
            out["ext_order"].append(et)
        if et == 10:
            m = u16(d, 0)
            for i in range(0, m, 2):
                g = u16(d, 2 + i)
                if is_grease(g):
                    out["grease"] += 1
                else:
                    out["groups"].append(g)
        elif et == 51:
            m = u16(d, 0)
            q = 2
            while q + 4 <= 2 + m:
                g, kl = u16(d, q), u16(d, q + 2)
                if is_grease(g):
                    out["grease"] += 1
                else:
                    out["ks"].append((g, kl))
                q += 4 + kl
        elif et == 43:
            m = d[0]
            for i in range(0, m, 2):
                v = u16(d, 1 + i)
                if not is_grease(v):
                    out["versions"].append(v)
        elif et == 0:
            out["sni"] = True
    return out


def parse_server_hello(body):
    legacy = u16(body, 0)
    rnd = body[2:34]
    p = 34
    p += 1 + body[p]
    cipher = u16(body, p)
    p += 3
    out = dict(
        cipher=cipher, version=legacy, group=None, ks_len=0, hrr=(rnd == HRR_RANDOM)
    )
    if p + 2 <= len(body):
        end = min(len(body), p + 2 + u16(body, p))
        p += 2
        while p + 4 <= end:
            et, ln = u16(body, p), u16(body, p + 2)
            d = body[p + 4 : p + 4 + ln]
            p += 4 + ln
            if et == 43 and len(d) >= 2:
                out["version"] = u16(d, 0)
            elif et == 51 and len(d) >= 2:
                out["group"] = u16(d, 0)
                if len(d) >= 4:
                    out["ks_len"] = u16(d, 2)
    return out


def walk_records(stream):
    recs = []
    off = 0
    while off + 5 <= len(stream):
        t, maj = stream[off], stream[off + 1]
        ln = (stream[off + 3] << 8) | stream[off + 4]
        if t not in (20, 21, 22, 23) or maj != 3:
            break
        recs.append((t, off, ln))
        off += 5 + ln
    return recs


def leading_handshake(stream, recs):
    """Plaintext handshake messages at the start of a stream (CCS records are skipped)."""
    buf = bytearray()
    stream_offsets = []
    end_idx = 0
    first_end = None
    for i, (t, off, ln) in enumerate(recs):
        if t == 22:
            payload_start = off + 5
            payload = stream[payload_start : payload_start + ln]
            buf += payload
            stream_offsets.extend(range(payload_start, payload_start + len(payload)))
            end_idx = i + 1
            if first_end is None:
                first_end = payload_start + ln
        elif t == 20:
            end_idx = i + 1
        else:
            break
    msgs = []
    i = 0
    while i + 4 <= len(buf):
        mt = buf[i]
        ml = int.from_bytes(buf[i + 1 : i + 4], "big")
        body = bytes(buf[i + 4 : i + 4 + ml])
        msg_off = stream_offsets[i] if i < len(stream_offsets) else None
        msgs.append((mt, ml, body, len(body) == ml, msg_off))
        i += 4 + ml
    return msgs, end_idx, first_end


# ----------------------------------------------------------------------------- TCP state
class Direction:
    __slots__ = (
        "isn",
        "segs",
        "seen",
        "pkts",
        "nbytes",
        "retrans",
        "syn",
        "fin",
        "rst",
        "ts_first",
        "pure_syn",
    )

    def __init__(self):
        self.isn = None
        self.segs = []
        self.seen = set()
        self.pkts = 0
        self.nbytes = 0
        self.retrans = 0
        self.syn = False
        self.fin = False
        self.rst = False
        self.ts_first = None
        self.pure_syn = False

    def add(self, ts, tcp, payload):
        self.pkts += 1
        if self.ts_first is None:
            self.ts_first = ts
        fl = tcp.flags
        if fl & dpkt.tcp.TH_SYN:
            self.syn = True
            self.isn = tcp.seq
            self.pure_syn = not (fl & dpkt.tcp.TH_ACK)
        if fl & dpkt.tcp.TH_FIN:
            self.fin = True
        if fl & dpkt.tcp.TH_RST:
            self.rst = True
        if not payload:
            return
        if self.isn is None:
            self.isn = (tcp.seq - 1) & MASK
        rel = (tcp.seq - self.isn - 1) & MASK
        if rel > 0x7FFFFFFF:
            return
        key = (rel, len(payload))
        if key in self.seen:
            self.retrans += 1
            return
        self.seen.add(key)
        self.nbytes += len(payload)
        if rel < CAP:
            self.segs.append((rel, ts, payload))

    def stream(self):
        out = bytearray()
        spans = []
        cur = 0
        for rel, ts, p in sorted(self.segs, key=lambda s: s[0]):
            if rel > cur:
                break
            end = rel + len(p)
            if end > cur:
                out += p[cur - rel :]
                spans.append((cur, end, ts))
                cur = end
        return bytes(out), spans


def ts_at(spans, off):
    for s, e, ts in spans:
        if s <= off < e:
            return ts
    return None


class Conn:
    __slots__ = ("a", "b", "dirs", "t_first", "t_last", "order")

    def __init__(self, a, b, ts):
        self.a, self.b = a, b  # endpoints (ip, port)
        self.dirs = {}
        self.t_first = ts
        self.t_last = ts

    def d(self, src):
        if src not in self.dirs:
            self.dirs[src] = Direction()
        return self.dirs[src]

    def has_data_or_end(self):
        return any(d.segs or d.fin or d.rst for d in self.dirs.values())


def looks_like_client_hello(stream):
    return len(stream) > 5 and stream[0] == 0x16 and stream[1] == 3 and stream[5] == 1


def build_record(conn_id, conn):
    items = list(conn.dirs.items())
    if not items:
        return None
    streams = {k: v.stream() for k, v in items}
    client = None
    for k, _ in items:
        if looks_like_client_hello(streams[k][0]):
            client = k
            break
    if client is None:
        for k, v in items:
            if v.pure_syn:
                client = k
                break
    if client is None:
        return None
    server = next((k for k, _ in items if k != client), None)
    cd = conn.dirs[client]
    sd = conn.dirs.get(server) if server else None
    c_stream, c_spans = streams[client]
    s_stream, s_spans = streams[server] if server else (b"", [])
    if not looks_like_client_hello(c_stream):
        return None  # not TLS (or no ClientHello captured)

    r = {f: "" for f in FIELDS}
    r.update(
        conn_id=conn_id,
        t_start="%.6f" % conn.t_first,
        src_ip=client[0],
        src_port=client[1],
        dst_ip=server[0] if server else "",
        dst_port=server[1] if server else "",
    )

    c_recs = walk_records(c_stream)
    s_recs = walk_records(s_stream)
    c_msgs, c_hs_end, c_first_end = leading_handshake(c_stream, c_recs)
    s_msgs, s_hs_end, _ = leading_handshake(s_stream, s_recs)

    # ---- ClientHello
    r["ch_present"] = 1
    r["ch_malformed"] = 0
    chs = [m for m in c_msgs if m[0] == 1]
    ch = None
    if chs and chs[0][3]:
        try:
            ch = parse_client_hello(chs[0][2])
        except (ValueError, IndexError):
            ch = None
    if ch is None:
        r["ch_malformed"] = 1
    else:
        r["ch_len"] = chs[0][1] + 4
        r["ch_groups"] = " ".join(hx(g) for g in ch["groups"])
        r["ch_ks_groups"] = " ".join(hx(g) for g, _ in ch["ks"])
        r["ch_ks_lens"] = " ".join(str(l) for _, l in ch["ks"])
        r["ch_versions"] = " ".join(hx(v) for v in ch["versions"])
        r["ch_n_ext"] = len(ch["ext_order"])
        r["ch_ext_order"] = " ".join(hx(e) for e in ch["ext_order"])
        fpg = r["ch_groups"] + "|" + r["ch_ks_groups"]
        r["ch_fp_groups"] = hashlib.sha1(fpg.encode()).hexdigest()[:10]
        r["ch_fp_full"] = hashlib.sha1(
            (fpg + "|" + r["ch_ext_order"] + "|" + r["ch_ks_lens"]).encode()
        ).hexdigest()[:10]
        r["ch_hybrid_offer"] = int(any(g in HYBRID_GROUPS for g in ch["groups"]))
        r["ch_hybrid_share"] = int(any(g in HYBRID_GROUPS for g, _ in ch["ks"]))
        r["ch_grease"] = ch["grease"]
        if len(chs) > 1 and chs[1][3]:
            try:
                ch2 = parse_client_hello(chs[1][2])
                r["ch2_ks_lens"] = " ".join(str(l) for _, l in ch2["ks"])
            except (ValueError, IndexError):
                pass
    ch_end = c_first_end or 0
    if ch_end:
        r["ch_segments"] = sum(1 for s, e, _ in c_spans if s < ch_end)
    ts_ch = ts_at(c_spans, 0)
    ts_ch_end = ts_at(c_spans, max(ch_end - 1, 0))

    # ---- ServerHello(s)
    shs = [m for m in s_msgs if m[0] == 2 and m[3]]
    r["sh_present"] = int(bool(shs))
    r["n_hrr"] = 0
    final = None
    final_off = None
    parsed = []
    for m in shs:
        try:
            parsed.append((parse_server_hello(m[2]), m[4]))
        except (ValueError, IndexError):
            pass

    if parsed:
        first_sh = parsed[0][0]
        if first_sh["hrr"]:
            r["n_hrr"] = 1
            r["hrr_group"] = (
                hx(first_sh["group"]) if first_sh["group"] is not None else ""
            )
            final_entry = parsed[1] if len(parsed) > 1 else None
        else:
            final_entry = parsed[0]

        if final_entry is not None:
            final, final_off = final_entry
            if not final["hrr"]:
                r["sh_len"] = shs[-1][1] + 4
                r["sh_group"] = (
                    hx(final["group"]) if final["group"] is not None else ""
                )
                r["sh_ks_len"] = final["ks_len"]
                r["sh_cipher"] = hx(final["cipher"])
                r["sh_version"] = hx(final["version"])

    r["sh_final_parsed"] = int(final is not None and not final["hrr"])
    ts_sh = ts_at(s_spans, final_off) if final_off is not None else None

    # ---- encrypted flights and finish
    srv_app = [(o, l) for (t, o, l) in s_recs[s_hs_end:] if t == 23]
    r["srv_flight_records"] = len(srv_app)
    r["srv_flight_bytes"] = sum(5 + l for _, l in srv_app)
    cli_app = [(o, l) for (t, o, l) in c_recs[c_hs_end:] if t == 23]
    r["cli_encrypted_records_after_sh"] = len(cli_app)
    r["cli_encrypted_record_seen"] = int(bool(cli_app) and bool(parsed))

    cli_app_after_final_sh = [
        (o, l) for o, l in cli_app
        if ts_sh is not None
        and ts_at(c_spans, o) is not None
        and ts_at(c_spans, o) > ts_sh
    ]
    r["cli_encrypted_records_after_final_sh"] = len(cli_app_after_final_sh)
    r["cli_encrypted_record_seen_after_final_sh"] = int(
        bool(cli_app_after_final_sh)
    )
    ts_fin = ts_at(c_spans, cli_app[0][0]) if cli_app else None

    def alert(recs, stream):
        for t, off, ln in recs:
            if t == 21 and off + 7 <= len(stream):
                return "%d/%d" % (stream[off + 5], stream[off + 6])
        return ""

    r["alert_srv"] = alert(s_recs, s_stream)
    r["alert_cli"] = alert(c_recs, c_stream)
    if r["alert_srv"] or r["alert_cli"]:
        r["observed_state"] = "alert_observed"
    elif r["cli_encrypted_record_seen"]:
        r["observed_state"] = "client_encrypted_record_seen"
    else:
        r["observed_state"] = "no_client_encrypted_record"

    # ---- timing
    if ts_sh is not None and ts_ch_end is not None:
        r["t_sh_ms"] = "%.3f" % ((ts_sh - ts_ch_end) * 1000)
    if ts_fin is not None and ts_ch is not None:
        r["t_first_cli_encrypted_ms"] = "%.3f" % ((ts_fin - ts_ch) * 1000)
    if sd is not None and cd.syn and sd.syn and sd.ts_first is not None:
        r["tcp_rtt_ms"] = "%.3f" % ((sd.ts_first - cd.ts_first) * 1000)

    # ---- TCP
    r["pkts_c"] = cd.pkts
    r["pkts_s"] = sd.pkts if sd else 0
    r["bytes_c"] = cd.nbytes
    r["bytes_s"] = sd.nbytes if sd else 0
    r["retrans_c"] = cd.retrans
    r["retrans_s"] = sd.retrans if sd else 0
    r["rst_by"] = "c" if cd.rst else ("s" if (sd and sd.rst) else "")
    r["fin_c"] = int(cd.fin)
    r["fin_s"] = int(bool(sd and sd.fin))
    r["duration_ms"] = "%.3f" % ((conn.t_last - conn.t_first) * 1000)
    return r


# ----------------------------------------------------------------------------- pcap reading
def packets(path):
    f = open(path, "rb")
    try:
        rd = dpkt.pcap.Reader(f)
    except ValueError:
        f.seek(0)
        rd = dpkt.pcapng.Reader(f)
    dl = rd.datalink()
    sll2 = getattr(dpkt, "sll2", None)
    for ts, buf in rd:
        try:
            if dl == dpkt.pcap.DLT_EN10MB:
                ip = dpkt.ethernet.Ethernet(buf).data
            elif dl == 113:
                ip = dpkt.sll.SLL(buf).data
            elif dl == 276 and sll2 is not None:
                ip = sll2.SLL2(buf).data
            elif dl in (101, 12, 14):
                ip = dpkt.ip6.IP6(buf) if (buf[0] >> 4) == 6 else dpkt.ip.IP(buf)
            elif dl == 0:
                ip = dpkt.loopback.Loopback(buf).data
            else:
                raise ValueError("unsupported link type %d" % dl)
        except (dpkt.UnpackError, IndexError):
            continue
        if isinstance(ip, dpkt.ip.IP):
            fam = socket.AF_INET
        elif isinstance(ip, dpkt.ip6.IP6):
            fam = socket.AF_INET6
        else:
            continue
        tcp = ip.data
        if not isinstance(tcp, dpkt.tcp.TCP):
            continue
        yield ts, socket.inet_ntop(fam, ip.src), socket.inet_ntop(fam, ip.dst), tcp
    f.close()


def extract(path, out_csv, ports=None, progress=0):
    conns = {}
    n_pkts = 0
    n_out = 0
    n_skip = 0
    next_id = 0
    last_evict = 0.0
    with open(out_csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()

        def emit(c):
            nonlocal next_id, n_out, n_skip
            rec = build_record(next_id, c)
            if rec is None:
                n_skip += 1
                return
            next_id += 1
            n_out += 1
            w.writerow(rec)

        for ts, sip, dip, tcp in packets(path):
            if ports and tcp.sport not in ports and tcp.dport not in ports:
                continue
            n_pkts += 1
            if progress and n_pkts % progress == 0:
                print("  packets:", n_pkts, "records:", n_out, file=sys.stderr)
            a, b = (sip, tcp.sport), (dip, tcp.dport)
            key = (a, b) if a <= b else (b, a)
            c = conns.get(key)
            pure_syn = (tcp.flags & dpkt.tcp.TH_SYN) and not (
                tcp.flags & dpkt.tcp.TH_ACK
            )
            if c is not None and pure_syn:
                old_dir = c.dirs.get(a)
                same_syn = (
                    old_dir is not None and old_dir.syn and old_dir.isn == tcp.seq
                )

                if not same_syn:
                    emit(c)
                    c = None
            if c is None:
                c = Conn(a, b, ts)
                conns[key] = c
            c.t_last = ts
            c.d(a).add(ts, tcp, bytes(tcp.data))
            if ts - last_evict > 30:
                last_evict = ts
                for k in [k for k, v in conns.items() if ts - v.t_last > IDLE_EVICT_S]:
                    emit(conns.pop(k))
        for c in conns.values():
            emit(c)
    return n_out, n_skip, n_pkts


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("pcap")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument(
        "--port",
        type=int,
        action="append",
        help="only TCP flows touching this port (repeatable)",
    )
    ap.add_argument(
        "--progress", type=int, default=0, help="print progress every N packets"
    )
    a = ap.parse_args()
    n_out, n_skip, n_pkts = extract(
        a.pcap, a.out, set(a.port) if a.port else None, a.progress
    )
    print(
        f"packets read: {n_pkts}  connection records: {n_out}  skipped (not TLS): {n_skip}  -> {a.out}"
    )


if __name__ == "__main__":
    main()
