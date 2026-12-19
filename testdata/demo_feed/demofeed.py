#!/usr/bin/env python3
"""DEMO-MD test feed: generate pcaps and decode them. See PROTOCOL.txt.

    python3 demofeed.py generate [out_dir]   # default: ./pcaps next to this script
    python3 demofeed.py dump <file.pcap>

Standard library only. Output is deterministic (fixed seed and start time).
"""

import random
import struct
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Protocol definition (single source of truth for encoding and decoding)
# ---------------------------------------------------------------------------

PACKET_HEADER = struct.Struct(">IQHH")  # session_id, sequence, msg_count, packet_len
MSG_HEADER = struct.Struct(">HcB")  # msg_len, msg_type, version
VERSION = 1
MAX_PAYLOAD = 1400
PRICE_SCALE = 10_000

# Field kinds: struct code -> how to show/convert. "Ns" = char[N], "c" = char.
# (name, struct_code)
MESSAGES = {
    b"H": ("Heartbeat", [("timestamp", "Q")]),
    b"S": ("SystemEvent", [("timestamp", "Q"), ("event_code", "c")]),
    b"T": ("TradingStatus", [("timestamp", "Q"), ("instrument_id", "I"),
                             ("status", "c"), ("reason", "4s")]),
    b"X": ("OrderCancel", [("timestamp", "Q"), ("instrument_id", "I"),
                           ("order_id", "Q"), ("cancelled_qty", "I")]),
    b"A": ("AddOrder", [("timestamp", "Q"), ("instrument_id", "I"), ("order_id", "Q"),
                        ("side", "c"), ("quantity", "I"), ("price", "q")]),
    b"Q": ("BestBidOffer", [("timestamp", "Q"), ("instrument_id", "I"),
                            ("bid_price", "q"), ("bid_qty", "I"),
                            ("ask_price", "q"), ("ask_qty", "I")]),
    b"U": ("OrderReplace", [("timestamp", "Q"), ("instrument_id", "I"),
                            ("orig_order_id", "Q"), ("new_order_id", "Q"),
                            ("quantity", "I"), ("price", "q")]),
    b"E": ("Trade", [("timestamp", "Q"), ("instrument_id", "I"), ("trade_id", "Q"),
                     ("buy_order_id", "Q"), ("sell_order_id", "Q"),
                     ("quantity", "I"), ("price", "q"), ("aggressor", "c")]),
    b"R": ("InstrumentDirectory", [("timestamp", "Q"), ("instrument_id", "I"),
                                   ("symbol", "12s"), ("isin", "12s"), ("name", "40s"),
                                   ("currency", "3s"), ("lot_size", "I"),
                                   ("tick_size", "q"), ("segment", "B")]),
    # 'D' has a fixed part followed by level_count repeated levels.
    b"D": ("DepthSnapshot", [("timestamp", "Q"), ("instrument_id", "I"),
                             ("level_count", "B")]),
}
DEPTH_LEVEL = struct.Struct(">qIqI")  # bid_price, bid_qty, ask_price, ask_qty
PRICE_FIELDS = {"price", "bid_price", "ask_price", "tick_size"}

BODY = {t: struct.Struct(">" + "".join(code for _, code in fields))
        for t, (_, fields) in MESSAGES.items()}


def encode_msg(msg_type: bytes, **values) -> bytes:
    """Encode one message. Text fields are given as str; levels for 'D' as a list of tuples."""
    _, fields = MESSAGES[msg_type]
    args = []
    for name, code in fields:
        v = values[name]
        if code.endswith("s"):
            n = int(code[:-1])
            raw = v.encode("ascii")
            assert len(raw) <= n, f"{name}={v!r} longer than {n}"
            v = raw.ljust(n, b" ")
        elif code == "c":
            v = v.encode("ascii")
        args.append(v)
    body = BODY[msg_type].pack(*args)
    if msg_type == b"D":
        levels = values["levels"]
        assert len(levels) == values["level_count"]
        body += b"".join(DEPTH_LEVEL.pack(*lvl) for lvl in levels)
    return MSG_HEADER.pack(MSG_HEADER.size + len(body), msg_type, VERSION) + body


def decode_msg(buf: bytes) -> dict:
    msg_len, msg_type, version = MSG_HEADER.unpack_from(buf)
    if msg_type not in MESSAGES:
        return {"type": f"unknown {msg_type!r}", "len": msg_len}
    name, fields = MESSAGES[msg_type]
    values = BODY[msg_type].unpack_from(buf, MSG_HEADER.size)
    out = {"type": name}
    for (fname, code), v in zip(fields, values):
        if code.endswith("s") or code == "c":
            v = v.decode("ascii").rstrip(" ")
        elif fname in PRICE_FIELDS:
            v = f"{v / PRICE_SCALE:.4f}"
        out[fname] = v
    if msg_type == b"D":
        off = MSG_HEADER.size + BODY[msg_type].size
        out["levels"] = [
            tuple(f"{x / PRICE_SCALE:.4f}" if i % 2 == 0 else x
                  for i, x in enumerate(DEPTH_LEVEL.unpack_from(buf, off + k * DEPTH_LEVEL.size)))
            for k in range(out["level_count"])
        ]
    expected = MSG_HEADER.size + BODY[msg_type].size + (
        out["level_count"] * DEPTH_LEVEL.size if msg_type == b"D" else 0)
    assert msg_len == expected, f"{name}: msg_len {msg_len} != {expected}"
    return out


# ---------------------------------------------------------------------------
# Ethernet / IPv4 / UDP / pcap writing and reading
# ---------------------------------------------------------------------------

SRC_MAC = bytes.fromhex("020000000001")
DST_MAC = bytes.fromhex("01005e010101")  # multicast MAC for 239.1.1.1
SRC_IP = bytes([10, 0, 0, 1])
DST_IP = bytes([239, 1, 1, 1])
SRC_PORT, DST_PORT = 40000, 30001


def _ip_checksum(header: bytes) -> int:
    s = sum(struct.unpack(f">{len(header) // 2}H", header))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(payload: bytes, ip_id: int) -> bytes:
    udp = struct.pack(">HHHH", SRC_PORT, DST_PORT, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ip_id & 0xFFFF, 0x4000,
                     16, 17, 0, SRC_IP, DST_IP)
    ip = ip[:10] + struct.pack(">H", _ip_checksum(ip)) + ip[12:]
    return DST_MAC + SRC_MAC + b"\x08\x00" + ip + udp


class PcapWriter:
    """Classic libpcap format, microsecond timestamps, Ethernet link type."""

    def __init__(self, path: Path):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.ip_id = 0

    def write(self, ts_ns: int, payload: bytes):
        data = frame(payload, self.ip_id)
        self.ip_id += 1
        sec, usec = divmod(ts_ns // 1000, 1_000_000)
        self.f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)

    def close(self):
        self.f.close()


def read_pcap(path: Path):
    """Yields (ts_ns, udp_payload) for each packet."""
    data = Path(path).read_bytes()
    magic = struct.unpack_from("<I", data)[0]
    assert magic == 0xA1B2C3D4, "only little-endian microsecond pcap supported"
    off = 24
    while off < len(data):
        sec, usec, incl, _ = struct.unpack_from("<IIII", data, off)
        pkt = data[off + 16: off + 16 + incl]
        off += 16 + incl
        ihl = (pkt[14] & 0x0F) * 4
        yield (sec * 1_000_000 + usec) * 1000, pkt[14 + ihl + 8:]


# ---------------------------------------------------------------------------
# Feed publisher: sequencing and packing messages into packets
# ---------------------------------------------------------------------------

SESSION_ID = 20260105
DAY_START_NS = 1_767_571_200 * 1_000_000_000  # 2026-01-05T00:00:00Z


class Publisher:
    def __init__(self, path: Path):
        self.out = PcapWriter(path)
        self.seq = 1
        self.pending: list[bytes] = []
        self.pending_ts = 0

    def add(self, ts: int, msg: bytes):
        size = PACKET_HEADER.size + sum(map(len, self.pending)) + len(msg)
        if self.pending and size > MAX_PAYLOAD:
            self.flush()
        if not self.pending:
            self.pending_ts = ts
        self.pending.append(msg)

    def flush(self):
        if not self.pending:
            return
        body = b"".join(self.pending)
        hdr = PACKET_HEADER.pack(SESSION_ID, self.seq, len(self.pending),
                                 PACKET_HEADER.size + len(body))
        self.out.write(self.pending_ts, hdr + body)
        self.seq += len(self.pending)
        self.pending = []

    def close(self):
        self.flush()
        self.out.close()


# ---------------------------------------------------------------------------
# Sample data
# ---------------------------------------------------------------------------

def px(value: float) -> int:
    return round(value * PRICE_SCALE)


INSTRUMENTS = [
    # id, symbol, isin (fake "XX" country), name, currency, lot, tick, segment, ref price
    (1001, "ALPHA", "XX0000010013", "ALPHA ELECTRONICS CO LTD", "KRW", 1, px(100), 1, 71_500),
    (1002, "BRAVO", "XX0000020020", "BRAVO MOTOR CORPORATION", "KRW", 1, px(50), 1, 24_800),
    (1003, "CHARLIE200", "XX0000030037", "CHARLIE 200 INDEX ETF", "KRW", 1, px(5), 3, 3_215),
]


def directory_msg(ts, inst):
    iid, sym, isin, name, ccy, lot, tick, seg, _ = inst
    return encode_msg(b"R", timestamp=ts, instrument_id=iid, symbol=sym, isin=isin, name=name,
                      currency=ccy, lot_size=lot, tick_size=tick, segment=seg)


def single_type_examples(ts0: int) -> dict[str, list[bytes]]:
    """Three hand-written examples for each message type."""
    t = lambda k: ts0 + k * 1_000_000_000  # noqa: E731
    levels = lambda n, bid, ask, step: [  # noqa: E731
        (px(bid - i * step), 100 * (i + 1), px(ask + i * step), 120 * (i + 1)) for i in range(n)]
    return {
        "01_heartbeat": [encode_msg(b"H", timestamp=t(k)) for k in range(3)],
        "02_system_event": [encode_msg(b"S", timestamp=t(k), event_code=c)
                            for k, c in enumerate("OSM")],
        "03_trading_status": [
            encode_msg(b"T", timestamp=t(0), instrument_id=1001, status="T", reason=""),
            encode_msg(b"T", timestamp=t(1), instrument_id=1002, status="H", reason="VOL"),
            encode_msg(b"T", timestamp=t(2), instrument_id=1002, status="T", reason=""),
        ],
        "04_order_cancel": [
            encode_msg(b"X", timestamp=t(0), instrument_id=1001, order_id=10, cancelled_qty=50),
            encode_msg(b"X", timestamp=t(1), instrument_id=1002, order_id=11, cancelled_qty=200),
            encode_msg(b"X", timestamp=t(2), instrument_id=1003, order_id=12, cancelled_qty=1),
        ],
        "05_add_order": [
            encode_msg(b"A", timestamp=t(0), instrument_id=1001, order_id=10, side="B",
                       quantity=100, price=px(71_400)),
            encode_msg(b"A", timestamp=t(1), instrument_id=1001, order_id=11, side="S",
                       quantity=250, price=px(71_600)),
            encode_msg(b"A", timestamp=t(2), instrument_id=1003, order_id=12, side="B",
                       quantity=1, price=px(3_210)),
        ],
        "06_best_bid_offer": [
            encode_msg(b"Q", timestamp=t(0), instrument_id=1001, bid_price=px(71_400), bid_qty=100,
                       ask_price=px(71_600), ask_qty=250),
            encode_msg(b"Q", timestamp=t(1), instrument_id=1002, bid_price=px(24_750), bid_qty=30,
                       ask_price=0, ask_qty=0),
            encode_msg(b"Q", timestamp=t(2), instrument_id=1003, bid_price=0, bid_qty=0,
                       ask_price=0, ask_qty=0),
        ],
        "07_order_replace": [
            encode_msg(b"U", timestamp=t(0), instrument_id=1001, orig_order_id=10,
                       new_order_id=13, quantity=150, price=px(71_500)),
            encode_msg(b"U", timestamp=t(1), instrument_id=1002, orig_order_id=11,
                       new_order_id=14, quantity=10, price=px(24_800)),
            encode_msg(b"U", timestamp=t(2), instrument_id=1003, orig_order_id=12,
                       new_order_id=15, quantity=5, price=px(3_215)),
        ],
        "08_trade": [
            encode_msg(b"E", timestamp=t(0), instrument_id=1001, trade_id=1, buy_order_id=10,
                       sell_order_id=11, quantity=100, price=px(71_500), aggressor="B"),
            encode_msg(b"E", timestamp=t(1), instrument_id=1002, trade_id=2, buy_order_id=20,
                       sell_order_id=21, quantity=7, price=px(24_800), aggressor="S"),
            encode_msg(b"E", timestamp=t(2), instrument_id=1003, trade_id=3, buy_order_id=30,
                       sell_order_id=31, quantity=1000, price=px(3_215), aggressor="B"),
        ],
        "09_instrument_directory": [directory_msg(t(k), inst) for k, inst in enumerate(INSTRUMENTS)],
        "10_depth_snapshot": [
            encode_msg(b"D", timestamp=t(0), instrument_id=1001, level_count=1,
                       levels=levels(1, 71_400, 71_600, 100)),
            encode_msg(b"D", timestamp=t(1), instrument_id=1002, level_count=5,
                       levels=levels(5, 24_750, 24_800, 50)),
            encode_msg(b"D", timestamp=t(2), instrument_id=1003, level_count=10,
                       levels=levels(10, 3_210, 3_215, 5)),
        ],
    }


class Book:
    def __init__(self, iid, tick):
        self.iid = iid
        self.tick = tick
        self.orders: dict[int, list] = {}  # order_id -> [side, qty, price]

    def side(self, s):
        """Price levels for a side, best first: [(price, qty, [order ids in time order])]."""
        levels: dict[int, list] = {}
        for oid, (sd, qty, price) in self.orders.items():
            if sd == s:
                lvl = levels.setdefault(price, [0, []])
                lvl[0] += qty
                lvl[1].append(oid)
        return sorted(((p, q, ids) for p, (q, ids) in levels.items()), reverse=(s == "B"))

    def bbo(self, ts):
        bids, asks = self.side("B"), self.side("S")
        bp, bq = (bids[0][0], bids[0][1]) if bids else (0, 0)
        ap, aq = (asks[0][0], asks[0][1]) if asks else (0, 0)
        return encode_msg(b"Q", timestamp=ts, instrument_id=self.iid, bid_price=bp, bid_qty=bq,
                          ask_price=ap, ask_qty=aq)

    def depth(self, ts, n=5):
        bids, asks = self.side("B"), self.side("S")
        n = min(n, max(len(bids), len(asks)))
        lv = []
        for i in range(n):
            b = bids[i][:2] if i < len(bids) else (0, 0)
            a = asks[i][:2] if i < len(asks) else (0, 0)
            lv.append((b[0], b[1], a[0], a[1]))
        return encode_msg(b"D", timestamp=ts, instrument_id=self.iid, level_count=n, levels=lv)


def generate_session(path: Path):
    rng = random.Random(42)
    pub = Publisher(path)
    ts = DAY_START_NS + 8 * 3600 * 1_000_000_000  # 08:00 UTC
    next_order_id, next_trade_id = 1, 1
    books = {i[0]: Book(i[0], i[6]) for i in INSTRUMENTS}
    refs = {i[0]: px(i[8]) for i in INSTRUMENTS}
    halted: set[int] = set()

    def step(min_ms=1, max_ms=400):
        nonlocal ts
        gap = rng.randint(min_ms, max_ms) * 1_000_000 + rng.randint(0, 999_999)
        # a heartbeat for every whole second without traffic
        while gap > 1_000_000_000:
            ts += 1_000_000_000
            gap -= 1_000_000_000
            pub.add(ts, encode_msg(b"H", timestamp=ts))
            pub.flush()
        ts += gap

    # Start of day: open, directory, status
    pub.add(ts, encode_msg(b"S", timestamp=ts, event_code="O"))
    pub.flush()
    step()
    for inst in INSTRUMENTS:
        pub.add(ts, directory_msg(ts, inst))
    pub.flush()
    step(500, 2500)
    pub.add(ts, encode_msg(b"S", timestamp=ts, event_code="S"))
    for inst in INSTRUMENTS:
        pub.add(ts, encode_msg(b"T", timestamp=ts, instrument_id=inst[0], status="T", reason=""))
    pub.flush()

    for n in range(400):
        step()
        iid = rng.choice(list(books))
        book = books[iid]

        # halt BRAVO for a while in the middle of the day
        if n == 150:
            halted.add(1002)
            pub.add(ts, encode_msg(b"T", timestamp=ts, instrument_id=1002, status="H", reason="VOL"))
            pub.flush()
            continue
        if n == 220:
            halted.discard(1002)
            pub.add(ts, encode_msg(b"T", timestamp=ts, instrument_id=1002, status="T", reason=""))
            pub.flush()
            continue
        if iid in halted:
            continue

        action = rng.choices(["add", "aggress", "cancel", "replace", "depth"],
                             weights=[50, 15, 15, 12, 8])[0]
        mine = list(book.orders)
        if action in ("cancel", "replace") and not mine:
            action = "add"

        if action == "add":
            side = rng.choice("BS")
            off = rng.randint(1, 6) * book.tick
            price = refs[iid] - off if side == "B" else refs[iid] + off
            qty = rng.choice([1, 5, 10, 50, 100, 200, 500])
            oid, next_order_id = next_order_id, next_order_id + 1
            book.orders[oid] = [side, qty, price]
            pub.add(ts, encode_msg(b"A", timestamp=ts, instrument_id=iid, order_id=oid, side=side,
                                   quantity=qty, price=price))
            pub.add(ts, book.bbo(ts))
        elif action == "aggress":
            side = rng.choice("BS")
            resting = book.side("S" if side == "B" else "B")
            if not resting:
                continue
            qty = rng.choice([1, 10, 50, 100, 300])
            limit = resting[min(1, len(resting) - 1)][0]  # may sweep up to 2 levels
            oid, next_order_id = next_order_id, next_order_id + 1
            remaining = qty
            for price, _, ids in resting:
                if remaining == 0 or (side == "B" and price > limit) or (side == "S" and price < limit):
                    break
                for rid in ids:
                    if remaining == 0:
                        break
                    fill = min(remaining, book.orders[rid][1])
                    remaining -= fill
                    book.orders[rid][1] -= fill
                    if book.orders[rid][1] == 0:
                        del book.orders[rid]
                    buy, sell = (oid, rid) if side == "B" else (rid, oid)
                    pub.add(ts, encode_msg(b"E", timestamp=ts, instrument_id=iid,
                                           trade_id=next_trade_id, buy_order_id=buy,
                                           sell_order_id=sell, quantity=fill, price=price,
                                           aggressor=side))
                    next_trade_id += 1
                    refs[iid] = price
            if remaining:
                book.orders[oid] = [side, remaining, limit]
                pub.add(ts, encode_msg(b"A", timestamp=ts, instrument_id=iid, order_id=oid,
                                       side=side, quantity=remaining, price=limit))
            pub.add(ts, book.bbo(ts))
        elif action == "cancel":
            oid = rng.choice(mine)
            side, qty, _ = book.orders[oid]
            cut = qty if rng.random() < 0.7 else max(1, qty // 2)
            book.orders[oid][1] -= cut
            if book.orders[oid][1] == 0:
                del book.orders[oid]
            pub.add(ts, encode_msg(b"X", timestamp=ts, instrument_id=iid, order_id=oid,
                                   cancelled_qty=cut))
            pub.add(ts, book.bbo(ts))
        elif action == "replace":
            old = rng.choice(mine)
            side, qty, price = book.orders.pop(old)
            price += rng.choice([-1, 1]) * book.tick
            qty = max(1, qty + rng.choice([-10, 0, 10, 50]))
            oid, next_order_id = next_order_id, next_order_id + 1
            book.orders[oid] = [side, qty, price]
            pub.add(ts, encode_msg(b"U", timestamp=ts, instrument_id=iid, orig_order_id=old,
                                   new_order_id=oid, quantity=qty, price=price))
            pub.add(ts, book.bbo(ts))
        else:
            if book.orders:
                pub.add(ts, book.depth(ts))

        # sometimes batch two events into one packet, like a busy feed
        if rng.random() < 0.6:
            pub.flush()

    pub.flush()
    step(1500, 2500)  # produces at least one heartbeat
    pub.add(ts, encode_msg(b"S", timestamp=ts, event_code="M"))
    for inst in INSTRUMENTS:
        pub.add(ts, encode_msg(b"T", timestamp=ts, instrument_id=inst[0], status="C", reason=""))
    pub.flush()
    step()
    pub.add(ts, encode_msg(b"S", timestamp=ts, event_code="C"))
    pub.close()


def generate(out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    ts0 = DAY_START_NS + 7 * 3600 * 1_000_000_000
    for name, msgs in single_type_examples(ts0).items():
        pub = Publisher(out_dir / f"{name}.pcap")
        for msg in msgs:
            ts = struct.unpack_from(">Q", msg, MSG_HEADER.size)[0]
            pub.add(ts, msg)
            pub.flush()
        pub.close()
    generate_session(out_dir / "session.pcap")
    for p in sorted(out_dir.glob("*.pcap")):
        print(f"{p}  {p.stat().st_size} bytes")


# ---------------------------------------------------------------------------
# Dump
# ---------------------------------------------------------------------------

def dump(path: Path):
    expected_seq = None
    counts: dict[str, int] = {}
    for n, (ts_ns, payload) in enumerate(read_pcap(path), 1):
        session, seq, count, plen = PACKET_HEADER.unpack_from(payload)
        assert plen == len(payload), f"packet {n}: packet_len {plen} != {len(payload)}"
        gap = "" if expected_seq in (None, seq) else f"  GAP expected {expected_seq}"
        print(f"packet {n} session={session} seq={seq} msgs={count} len={plen}{gap}")
        off = PACKET_HEADER.size
        for k in range(count):
            msg_len = struct.unpack_from(">H", payload, off)[0]
            msg = decode_msg(payload[off:off + msg_len])
            counts[msg["type"]] = counts.get(msg["type"], 0) + 1
            fields = " ".join(f"{k}={v}" for k, v in msg.items() if k != "type")
            print(f"  #{seq + k} {msg['type']}({msg_len}) {fields}")
            off += msg_len
        assert off == len(payload), f"packet {n}: {len(payload) - off} trailing bytes"
        expected_seq = seq + count
    print("totals:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "generate":
        generate(Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).parent / "pcaps")
    elif len(sys.argv) == 3 and sys.argv[1] == "dump":
        dump(Path(sys.argv[2]))
    else:
        print(__doc__)
        sys.exit(2)
