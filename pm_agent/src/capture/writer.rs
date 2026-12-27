//! Writing recordings to pcap files: ids that are never reused, and files that rotate at
//! a size limit like tcpdump's `-C`. Everything here blocks, so it runs on a blocking
//! thread (the capture thread, once there is real capture).

use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tracing::info;

use super::{CaptureEvent, CaptureId};
use crate::storage::{Storage, write_atomic};

/// Largest packet kept; longer ones are cut, as with a snapshot length.
pub const SNAPLEN: u32 = 262_144;

/// Pcap global header: nanosecond timestamps, version 2.4, link type Ethernet.
const PCAP_HEADER_LEN: u64 = 24;
const RECORD_HEADER_LEN: u64 = 16;

/// Hands out capture ids. The next id is saved before one is handed out, so an id is
/// never used twice, even after a restart or after old captures were deleted.
pub struct CaptureIds {
    storage: Storage,
    next: Mutex<CaptureId>,
}

impl CaptureIds {
    /// Continues after the saved counter and after every capture on disk, whichever is
    /// higher (the counter is missing in data directories from before it existed).
    pub fn load(storage: &Storage) -> anyhow::Result<Self> {
        let saved = match std::fs::read_to_string(storage.next_capture_id_path()) {
            Ok(text) => text.trim().parse()?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 1,
            Err(e) => return Err(e.into()),
        };
        let on_disk = storage.capture_ids()?.last().map_or(1, |last| last + 1);
        Ok(Self {
            storage: storage.clone(),
            next: Mutex::new(saved.max(on_disk)),
        })
    }

    pub fn take(&self) -> std::io::Result<CaptureId> {
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let id = *next;
        let path = self.storage.next_capture_id_path();
        write_atomic(&path, (id + 1).to_string().as_bytes())?;
        *next = id + 1;
        Ok(id)
    }
}

/// Writes one recording, starting a new capture file whenever the next packet would take
/// the current one past `max_bytes`. Announces every file it opens and closes.
pub struct RotatingWriter {
    storage: Storage,
    ids: Arc<CaptureIds>,
    max_bytes: Option<u64>,
    events: mpsc::Sender<CaptureEvent>,
    current: CaptureId,
    file: BufWriter<File>,
    written: u64,
}

impl RotatingWriter {
    /// Opens the first file. Must not be called from async code: events are sent with
    /// `blocking_send`.
    pub fn create(
        storage: &Storage,
        ids: Arc<CaptureIds>,
        max_bytes: Option<u64>,
        events: mpsc::Sender<CaptureEvent>,
    ) -> anyhow::Result<Self> {
        let (current, file) = open_next(storage, &ids, &events)?;
        Ok(Self {
            storage: storage.clone(),
            ids,
            max_bytes,
            events,
            current,
            file,
            written: PCAP_HEADER_LEN,
        })
    }

    /// The file being written.
    pub fn current(&self) -> CaptureId {
        self.current
    }

    /// Append one packet captured at `timestamp_ns`; `data` longer than [`SNAPLEN`] is cut.
    pub fn write_packet(&mut self, timestamp_ns: u64, data: &[u8]) -> anyhow::Result<()> {
        let kept = &data[..data.len().min(SNAPLEN as usize)];
        let record_len = RECORD_HEADER_LEN + kept.len() as u64;
        let full = self
            .max_bytes
            .is_some_and(|max| self.written + record_len > max);
        // A file always takes at least one packet, so an oversized packet can't loop.
        if full && self.written > PCAP_HEADER_LEN {
            self.rotate()?;
        }
        let (secs, nanos) = (timestamp_ns / 1_000_000_000, timestamp_ns % 1_000_000_000);
        let mut header = [0u8; RECORD_HEADER_LEN as usize];
        header[0..4].copy_from_slice(&(secs as u32).to_le_bytes());
        header[4..8].copy_from_slice(&(nanos as u32).to_le_bytes());
        header[8..12].copy_from_slice(&(kept.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(data.len() as u32).to_le_bytes());
        self.file.write_all(&header)?;
        self.file.write_all(kept)?;
        self.written += record_len;
        Ok(())
    }

    /// Close the last file. Returns its id.
    pub fn finish(mut self) -> anyhow::Result<CaptureId> {
        self.close_current()?;
        Ok(self.current)
    }

    fn rotate(&mut self) -> anyhow::Result<()> {
        self.close_current()?;
        let (id, file) = open_next(&self.storage, &self.ids, &self.events)?;
        info!(closed = self.current, opened = id, "capture file rotated");
        (self.current, self.file, self.written) = (id, file, PCAP_HEADER_LEN);
        Ok(())
    }

    fn close_current(&mut self) -> anyhow::Result<()> {
        self.file.flush()?;
        self.file.get_ref().sync_all()?;
        let id = self.current;
        let path = self.storage.capture_path(&id.to_string());
        self.events
            .blocking_send(CaptureEvent::FileClosed { id, path })?;
        Ok(())
    }
}

fn open_next(
    storage: &Storage,
    ids: &CaptureIds,
    events: &mpsc::Sender<CaptureEvent>,
) -> anyhow::Result<(CaptureId, BufWriter<File>)> {
    let id = ids.take()?;
    let path = storage.capture_path(&id.to_string());
    let mut file = BufWriter::new(File::create_new(&path)?);
    let mut header = [0u8; PCAP_HEADER_LEN as usize];
    header[0..4].copy_from_slice(&0xa1b2_3c4du32.to_le_bytes());
    header[4..6].copy_from_slice(&2u16.to_le_bytes());
    header[6..8].copy_from_slice(&4u16.to_le_bytes());
    header[16..20].copy_from_slice(&SNAPLEN.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    file.write_all(&header)?;
    // Announced only once the file exists, so the index task never looks for a missing one.
    events.blocking_send(CaptureEvent::FileOpened { id })?;
    Ok((id, file))
}

#[cfg(test)]
mod tests {
    use parsers::PcapReader;

    use super::*;

    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn storage(name: &str) -> (Storage, TempDir) {
        let dir =
            std::env::temp_dir().join(format!("pm_agent_writer_{name}_{}", std::process::id()));
        let storage = Storage::new(&dir);
        std::fs::create_dir_all(storage.captures_dir()).unwrap();
        (storage, TempDir(dir))
    }

    fn packets(storage: &Storage, id: CaptureId) -> Vec<(u64, usize)> {
        let file = File::open(storage.capture_path(&id.to_string())).unwrap();
        PcapReader::new(file)
            .unwrap()
            .map(|p| p.map(|p| (p.timestamp_ns, p.data.len())).unwrap())
            .collect()
    }

    #[test]
    fn ids_are_never_reused() {
        let (storage, _dir) = storage("ids");
        std::fs::write(storage.capture_path("4"), b"").unwrap();
        let ids = CaptureIds::load(&storage).unwrap();
        assert_eq!((ids.take().unwrap(), ids.take().unwrap()), (5, 6));

        // Every capture deleted: the saved counter still continues.
        std::fs::remove_file(storage.capture_path("4")).unwrap();
        assert_eq!(CaptureIds::load(&storage).unwrap().take().unwrap(), 7);
    }

    #[test]
    fn rotates_at_the_size_limit() {
        let (storage, _dir) = storage("rotate");
        let ids = Arc::new(CaptureIds::load(&storage).unwrap());
        let (events, mut seen) = mpsc::channel(64);
        // Room for three 100-byte packets per file.
        let max = PCAP_HEADER_LEN + 3 * (RECORD_HEADER_LEN + 100);
        let mut writer = RotatingWriter::create(&storage, ids, Some(max), events).unwrap();
        for i in 0..7u64 {
            writer
                .write_packet(1_000_000_000_123 + i, &[i as u8; 100])
                .unwrap();
        }
        assert_eq!(writer.current(), 3);
        assert_eq!(writer.finish().unwrap(), 3);

        let mut log = Vec::new();
        while let Ok(event) = seen.try_recv() {
            log.push(match event {
                CaptureEvent::FileOpened { id } => format!("open {id}"),
                CaptureEvent::FileClosed { id, .. } => format!("close {id}"),
            });
        }
        assert_eq!(
            log,
            [
                "open 1", "close 1", "open 2", "close 2", "open 3", "close 3"
            ]
        );
        let sizes: Vec<usize> = (1..=3).map(|id| packets(&storage, id).len()).collect();
        assert_eq!(sizes, [3, 3, 1]);
        // Nanosecond timestamps survive.
        assert_eq!(packets(&storage, 3), [(1_000_000_000_129, 100)]);
        for id in 1..=2 {
            let len = std::fs::metadata(storage.capture_path(&id.to_string()))
                .unwrap()
                .len();
            assert!(len <= max, "file {id} has {len} bytes");
        }
    }

    #[test]
    fn without_a_limit_one_file_and_long_packets_are_cut() {
        let (storage, _dir) = storage("single");
        let ids = Arc::new(CaptureIds::load(&storage).unwrap());
        let (events, _seen) = mpsc::channel(64);
        let mut writer = RotatingWriter::create(&storage, ids, None, events).unwrap();
        writer
            .write_packet(5, &vec![0; SNAPLEN as usize + 10])
            .unwrap();
        writer.write_packet(6, &[1; 10]).unwrap();
        assert_eq!(writer.finish().unwrap(), 1);
        assert_eq!(packets(&storage, 1), [(5, SNAPLEN as usize), (6, 10)]);
    }
}
