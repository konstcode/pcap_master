//! Parses the DEMO-MD captures in `testdata/demo_feed` with the definition written from
//! its `PROTOCOL.txt`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use model::ProtocolDef;
use parsers::{Packet, ParseError, Parser, PcapReader, udp_datagram};

fn demo_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/demo_feed")
}

fn demo_def() -> ProtocolDef {
    let text = std::fs::read_to_string(demo_dir().join("demo_md.toml")).unwrap();
    ProtocolDef::from_toml(&text).unwrap()
}

fn payloads(file: &str) -> Vec<Vec<u8>> {
    let file = File::open(demo_dir().join("pcaps").join(file)).unwrap();
    PcapReader::new(BufReader::new(file))
        .unwrap()
        .map(|packet| {
            let packet = packet.unwrap();
            let udp = udp_datagram(&packet.data).unwrap().expect("a UDP packet");
            assert_eq!(udp.source, "10.0.0.1:40000".parse().unwrap());
            assert_eq!(udp.destination, "239.1.1.1:30001".parse().unwrap());
            udp.payload.to_vec()
        })
        .collect()
}

fn parse<'d>(def: &'d ProtocolDef, file: &str) -> Vec<Packet<'d>> {
    let parser = Parser::new(def).unwrap();
    payloads(file)
        .iter()
        .map(|p| parser.parse(p).unwrap())
        .collect()
}

#[test]
fn one_example_of_each_type() {
    let def = demo_def();
    for (file, name, fields) in [
        ("01_heartbeat", "Heartbeat", ""),
        ("02_system_event", "SystemEvent", " event_code=O"),
        (
            "03_trading_status",
            "TradingStatus",
            " instrument_id=1001 status=T reason=",
        ),
        (
            "04_order_cancel",
            "OrderCancel",
            " instrument_id=1001 order_id=10 cancelled_qty=50",
        ),
        (
            "05_add_order",
            "AddOrder",
            " instrument_id=1001 order_id=10 side=B quantity=100 price=71400.0000",
        ),
        (
            "06_best_bid_offer",
            "BestBidOffer",
            " instrument_id=1001 bid_price=71400.0000 bid_qty=100 ask_price=71600.0000 ask_qty=250",
        ),
        (
            "07_order_replace",
            "OrderReplace",
            " instrument_id=1001 orig_order_id=10 new_order_id=13 quantity=150 price=71500.0000",
        ),
        (
            "08_trade",
            "Trade",
            " instrument_id=1001 trade_id=1 buy_order_id=10 sell_order_id=11 quantity=100 \
             price=71500.0000 aggressor=B",
        ),
        (
            "09_instrument_directory",
            "InstrumentDirectory",
            " instrument_id=1001 symbol=ALPHA isin=XX0000010013 name=ALPHA ELECTRONICS CO LTD \
             currency=KRW lot_size=1 tick_size=100.0000 segment=1",
        ),
        (
            "10_depth_snapshot",
            "DepthSnapshot",
            " instrument_id=1001 level_count=1 levels=[{bid_price=71400.0000 bid_qty=100 \
             ask_price=71600.0000 ask_qty=120}]",
        ),
    ] {
        let packets = parse(&def, &format!("{file}.pcap"));
        assert_eq!(packets.len(), 3, "{file}");
        for packet in &packets {
            assert_eq!(packet.records.len(), 1, "{file}");
            assert_eq!(packet.records[0].name, Some(name));
        }
        let record = &packets[0].records[0];
        assert_eq!(record.sequence, Some(1));
        assert_eq!(
            record.fields.to_string(),
            format!("timestamp=1767596400000000000{fields}")
        );
    }
}

#[test]
fn session_totals() {
    let def = demo_def();
    let packets = parse(&def, "session.pcap");
    assert_eq!(packets.len(), 238);

    let records: Vec<_> = packets.iter().flat_map(|p| &p.records).collect();
    let sequences = records.iter().map(|r| r.sequence.unwrap());
    assert!(sequences.eq(1..=782), "sequence gap");

    let mut totals = BTreeMap::new();
    for record in &records {
        *totals.entry(record.name.unwrap()).or_insert(0) += 1;
    }
    let expected = [
        ("AddOrder", 189),
        ("BestBidOffer", 351),
        ("DepthSnapshot", 25),
        ("Heartbeat", 2),
        ("InstrumentDirectory", 3),
        ("OrderCancel", 70),
        ("OrderReplace", 40),
        ("SystemEvent", 4),
        ("Trade", 90),
        ("TradingStatus", 8),
    ];
    assert_eq!(totals, BTreeMap::from(expected));
}

#[test]
fn unknown_type_is_skipped() {
    let def = demo_def();
    let parser = Parser::new(&def).unwrap();
    let payloads = payloads("session.pcap");
    let mut payload = payloads
        .into_iter()
        .find(|p| parser.parse(p).unwrap().records.len() > 1)
        .unwrap();
    let before = parser.parse(&payload).unwrap();
    payload[16 + 2] = b'?';
    let after = parser.parse(&payload).unwrap();
    assert_eq!(after.records[0].name, None);
    assert_eq!(after.records[1..], before.records[1..]);
}

#[test]
fn inconsistent_lengths() {
    let def = demo_def();
    let parser = Parser::new(&def).unwrap();
    let add_order = payloads("05_add_order.pcap").remove(0);
    let with = |at: usize, value: u8| {
        let mut payload = add_order.clone();
        payload[at] = value;
        parser.parse(&payload).unwrap_err()
    };

    // packet_len
    assert!(matches!(with(15, 54), ParseError::PacketLength { .. }));
    // msg_count: too many, then none
    assert!(matches!(with(13, 2), ParseError::Truncated { .. }));
    assert_eq!(with(13, 0), ParseError::TrailingBytes(37));
    // msg_len: past the packet, shorter than its header, shorter than the fields
    assert!(matches!(with(17, 38), ParseError::MessageLength { .. }));
    assert!(matches!(with(17, 3), ParseError::MessageLength { .. }));
    assert!(matches!(with(17, 36), ParseError::Truncated { .. }));
    // Type changed to the shorter Heartbeat
    assert!(matches!(with(18, b'H'), ParseError::MessageSize { .. }));

    // level_count larger than the message
    let mut depth = payloads("10_depth_snapshot.pcap").remove(0);
    depth[16 + 16] = 255;
    assert!(matches!(
        parser.parse(&depth),
        Err(ParseError::Truncated { .. })
    ));
}

/// Any cut is an error, and no corrupted byte may cause a panic.
#[test]
fn damaged_payloads_never_panic() {
    let def = demo_def();
    let parser = Parser::new(&def).unwrap();
    for payload in payloads("session.pcap") {
        for len in 0..payload.len() {
            assert!(parser.parse(&payload[..len]).is_err());
        }
        for at in 0..payload.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut damaged = payload.clone();
                damaged[at] = value;
                let _ = parser.parse(&damaged);
            }
        }
    }
}
