//! Indexes the DEMO-MD session capture and compares the index with a full parse.

use std::fs;
use std::io::Cursor;

use index::{
    BuildSummary, Entry, FilePage, FileQuery, IndexError, IndexFile, build, build_file, fetch,
};
use model::{IndexTemplate, MessageSelection, ProtocolDef, ScalarValue};
use parsers::{Parser, PcapReader, Record, Value, udp_datagram};

fn demo_file(name: &str) -> Vec<u8> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/demo_feed/");
    fs::read(format!("{dir}{name}")).unwrap()
}

fn session() -> Vec<u8> {
    demo_file("pcaps/session.pcap")
}

fn demo_def() -> ProtocolDef {
    ProtocolDef::from_toml(&String::from_utf8(demo_file("demo_md.toml")).unwrap()).unwrap()
}

/// Follows instrument and price in AddOrder (189 in the session) and Trade (90).
fn template() -> IndexTemplate {
    let select = |message: &str| MessageSelection {
        message: message.into(),
        fields: vec!["instrument_id".into(), "price".into()],
    };
    IndexTemplate {
        protocol: "DEMO-MD".into(),
        version: 1,
        destination: Some("239.1.1.1:30001".parse().unwrap()),
        messages: vec![select("AddOrder"), select("Trade")],
    }
}

fn index(pcap: &[u8], template: &IndexTemplate) -> (Vec<u8>, BuildSummary) {
    let mut out = Vec::new();
    let summary = build(pcap, &mut out, &demo_def(), template).unwrap();
    (out, summary)
}

fn query(index: &[u8], query: FileQuery) -> FilePage {
    IndexFile::new(index).unwrap().query(&query).unwrap()
}

/// Every AddOrder and Trade of the session with its capture time, from a full parse.
fn expected(def: &ProtocolDef) -> Vec<(u64, Record<'_>)> {
    let parser = Parser::new(def).unwrap();
    let mut out = Vec::new();
    for packet in PcapReader::new(&session()[..]).unwrap() {
        let packet = packet.unwrap();
        let udp = udp_datagram(&packet.data).unwrap().unwrap();
        for record in parser.parse(udp.payload).unwrap().records {
            if matches!(record.name, Some("AddOrder" | "Trade")) {
                out.push((packet.timestamp_ns, record));
            }
        }
    }
    out
}

#[test]
fn entries_match_a_full_parse() {
    let def = demo_def();
    let template = template();
    let pcap = session();
    let (file, summary) = index(&pcap, &template);
    assert_eq!(
        summary,
        BuildSummary {
            packets: 238,
            entries: 189 + 90,
            ..Default::default()
        }
    );

    let page = query(&file, FileQuery::default());
    assert_eq!(page.next, None);
    let expected = expected(&def);
    assert_eq!(page.entries.len(), expected.len());

    let parser = Parser::new(&def).unwrap();
    for (entry, (timestamp_ns, record)) in page.entries.iter().zip(&expected) {
        assert_eq!(entry.timestamp_ns, *timestamp_ns);
        assert_eq!(entry.sequence, record.sequence);
        let selection = &template.messages[entry.selection as usize];
        assert_eq!(Some(selection.message.as_str()), record.name);
        let values: Vec<_> = entry.values.iter().cloned().map(Value::Scalar).collect();
        let wanted = ["instrument_id", "price"].map(|f| record.fields.get(f).unwrap().clone());
        assert_eq!(values, wanted);

        // The whole message can be read back from the pcap.
        let bytes = fetch(Cursor::new(&pcap), entry).unwrap();
        let fetched = parser.parse_message(&bytes, entry.sequence).unwrap();
        assert_eq!(fetched.name, record.name);
        assert_eq!(fetched.header, record.header);
        assert_eq!(fetched.fields, record.fields);
    }
}

#[test]
fn paging_returns_every_entry_once() {
    let (file, _) = index(&session(), &template());
    let all = query(&file, FileQuery::default()).entries;
    for limit in [1, 100, 279, 1000] {
        let mut paged: Vec<Entry> = Vec::new();
        let mut start = Some(0);
        while let Some(at) = start {
            let page = query(
                &file,
                FileQuery {
                    start: at,
                    limit: Some(limit),
                    ..Default::default()
                },
            );
            assert!(!page.entries.is_empty() && page.entries.len() as u64 <= limit);
            paged.extend(page.entries);
            start = page.next;
        }
        assert_eq!(paged, all, "limit {limit}");
    }
}

#[test]
fn time_range_is_half_open() {
    let (file, _) = index(&session(), &template());
    let all = query(&file, FileQuery::default()).entries;
    let (from, to) = (all[50].timestamp_ns, all[200].timestamp_ns);
    let wanted: Vec<_> = all
        .iter()
        .filter(|e| (from..to).contains(&e.timestamp_ns))
        .cloned()
        .collect();
    assert!(!wanted.is_empty() && wanted.len() < all.len());

    let range = FileQuery {
        from_ns: Some(from),
        to_ns: Some(to),
        ..Default::default()
    };
    let page = query(&file, range.clone());
    assert_eq!(page.entries, wanted);

    // Exactly as many as match: nothing is left, although later entries exist.
    let limit = Some(wanted.len() as u64);
    assert_eq!(query(&file, FileQuery { limit, ..range }).next, None);
}

#[test]
fn other_destinations_are_not_indexed() {
    let mut template = template();
    template.destination = Some("239.1.1.1:30002".parse().unwrap());
    let (file, summary) = index(&session(), &template);
    assert_eq!((summary.other_packets, summary.entries), (238, 0));
    assert_eq!(query(&file, FileQuery::default()), FilePage::default());
}

#[test]
fn damaged_pcaps() {
    // Break the packet length field of the first packet: pcap headers (24 + 16), then
    // Ethernet, IP and UDP headers (42), then offset 14 in the packet header.
    let mut pcap = demo_file("pcaps/05_add_order.pcap");
    pcap[24 + 16 + 42 + 14] = 0xff;
    let (_, summary) = index(&pcap, &template());
    assert_eq!(
        (summary.packets, summary.bad_packets, summary.entries),
        (3, 1, 2)
    );
    assert!(summary.first_bad_packet.is_some());
    assert_eq!(summary.damaged, None);

    // Cut off inside the last packet.
    let pcap = demo_file("pcaps/05_add_order.pcap");
    let (_, summary) = index(&pcap[..pcap.len() - 1], &template());
    assert_eq!((summary.packets, summary.entries), (2, 2));
    assert!(summary.damaged.is_some());
}

#[test]
fn damaged_index_is_an_error() {
    let (file, _) = index(&session(), &template());
    assert!(matches!(
        IndexFile::new(&b"something else"[..]),
        Err(IndexError::BadFormat)
    ));
    let cut = IndexFile::new(&file[..file.len() - 1]).unwrap();
    assert!(matches!(
        cut.query(&FileQuery::default()),
        Err(IndexError::Truncated)
    ));
}

#[test]
fn files_are_replaced_only_on_success() {
    let dir = std::env::temp_dir().join(format!("pm_index_test_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (pcap, idx) = (dir.join("1.pcap"), dir.join("1.idx"));
    fs::write(&pcap, session()).unwrap();

    let (def, first) = (demo_def(), template());
    build_file(&pcap, &idx, &def, &first).unwrap();
    assert!(IndexFile::open(&idx).unwrap().is_built_with(&def, &first));

    // An invalid template fails and leaves the old index alone.
    let mut bad = template();
    bad.messages[0].fields.push("nope".into());
    assert!(matches!(
        build_file(&pcap, &idx, &def, &bad),
        Err(IndexError::Template(_))
    ));
    assert!(IndexFile::open(&idx).unwrap().is_built_with(&def, &first));
    assert!(!dir.join("1.tmp").exists());

    // A changed template is noticed.
    let mut second = template();
    second.messages.remove(0);
    assert!(!IndexFile::open(&idx).unwrap().is_built_with(&def, &second));
    build_file(&pcap, &idx, &def, &second).unwrap();
    let page = IndexFile::open(&idx).unwrap();
    let entries = page.query(&FileQuery::default()).unwrap().entries;
    assert_eq!(entries.len(), 90);
    assert!(matches!(entries[0].values[0], ScalarValue::UInt(_)));

    fs::remove_dir_all(&dir).unwrap();
}
