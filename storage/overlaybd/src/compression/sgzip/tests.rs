use super::*;
use flate2::{Compress, Compression, Crc, FlushCompress};
use std::sync::Mutex;

pub(crate) struct RecordingFile {
    bytes: Bytes,
    reads: Mutex<Vec<(u64, usize)>>,
    unreadable_at: Option<std::ops::Range<usize>>,
}

impl RecordingFile {
    fn new(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            bytes: bytes.into(),
            reads: Mutex::default(),
            unreadable_at: None,
        })
    }

    fn take_reads(&self) -> Vec<(u64, usize)> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }
}

#[async_trait]
impl VirtualFile for RecordingFile {
    async fn size(&self) -> Result<u64> {
        Ok(self.bytes.len() as u64)
    }
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        self.reads.lock().unwrap().push((offset, len));
        let start = offset.min(self.bytes.len() as u64) as usize;
        let mut end = start.saturating_add(len).min(self.bytes.len());
        if let Some(fault) = &self.unreadable_at {
            if fault.contains(&start) {
                return Ok(Bytes::new());
            }
            if start < fault.start {
                end = end.min(fault.start);
            }
        }
        Ok(self.bytes.slice(start..end))
    }
    async fn write_at(&self, _: u64, _: &[u8]) -> Result<usize> {
        bail!("read-only fixture")
    }
}

pub(crate) fn encode(data: &[u8]) -> (Vec<u8>, serde_json::Value) {
    const CHUNK: usize = 1 << 20;
    let mut compressed = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut sizes = vec![compressed.len()];
    let (full, tail) = data.as_chunks::<CHUNK>();
    for (chunk, last) in full
        .iter()
        .map(|c| (c.as_slice(), false))
        .chain([(tail, true)])
    {
        let mut block = vec![0; CHUNK + 8192];
        let mut encoder = Compress::new(Compression::fast(), false);
        let status = encoder
            .compress(
                chunk,
                &mut block,
                if last {
                    FlushCompress::Finish
                } else {
                    FlushCompress::Sync
                },
            )
            .unwrap();
        assert_eq!(encoder.total_in(), chunk.len() as u64);
        assert_eq!(status == Status::StreamEnd, last);
        let n = encoder.total_out() as usize;
        compressed.extend(&block[..n]);
        sizes.push(n);
    }
    let mut crc = Crc::new();
    crc.update(data);
    compressed.extend(crc.sum().to_le_bytes());
    compressed.extend((data.len() as u32).to_le_bytes());
    (
        compressed,
        serde_json::json!({"Mode": 2, "Size": data.len(), "CompressionMetadataGzip": {
            "BlockSize": CHUNK, "Size": data.len(), "BlockData": sizes
        }}),
    )
}

pub(crate) fn fixture(data: &[u8]) -> (Arc<RecordingFile>, Arc<RecordingFile>) {
    let (compressed, json) = encode(data);
    (
        RecordingFile::new(compressed),
        RecordingFile::new(serde_json::to_vec(&json).unwrap()),
    )
}

#[tokio::test]
async fn sgzip_positional_reads_and_eof() -> Result<()> {
    for tail in [0, 31] {
        let mut data = vec![0x54; BLOCK_SIZE];
        data.extend(vec![0xc1; BLOCK_SIZE]);
        data.extend(vec![0x2f; tail]);
        let (compressed, sidecar) = fixture(&data);
        let file = open_sgzip_adaptor(compressed.clone(), sidecar.clone()).await?;
        let json: serde_json::Value = serde_json::from_slice(&sidecar.bytes)?;
        let lengths = &json["CompressionMetadataGzip"]["BlockData"];
        let second = 10 + lengths[1].as_u64().unwrap();
        let last = second + lengths[2].as_u64().unwrap();
        let mut expected_open = vec![(0, 10), (compressed.size().await? - 8, 8)];
        if tail == 0 {
            expected_open.push((last, lengths[3].as_u64().unwrap() as usize));
        }
        assert_eq!(compressed.take_reads(), expected_open);
        assert_eq!(sidecar.take_reads(), vec![(0, sidecar.bytes.len())]);
        assert_eq!(file.size().await?, data.len() as u64);
        let start = data.len() - 8;
        assert_eq!(file.read_at(start as u64, 100).await?, &data[start..]);
        let block = if tail == 0 { (second, 2) } else { (last, 3) };
        assert_eq!(
            compressed.take_reads(),
            [(block.0, lengths[block.1].as_u64().unwrap() as usize)]
        );
        let mut out = [0; 27];
        let start = BLOCK_SIZE - 11;
        assert_eq!(file.read_at_into(start as u64, &mut out).await?, out.len());
        assert_eq!(out, data[start..start + out.len()]);
        assert!(file.read_at(u64::MAX, 512).await?.is_empty());
        assert!(file.write_at(0, &[1]).await.is_err());
    }
    let (compressed, sidecar) = fixture(&[]);
    let empty = open_sgzip_adaptor(compressed, sidecar).await?;
    assert!(empty.read_at(0, 42).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn sgzip_rejects_invalid_index_and_stream() -> Result<()> {
    let (compressed, index) = encode(&vec![0xec; BLOCK_SIZE + 19]);
    for (path, val) in [
        ("/Size", serde_json::json!(0)),
        ("/Mode", serde_json::json!(1)),
        ("/CompressionMetadataGzip/BlockSize", serde_json::json!(0)),
        (
            "/CompressionMetadataGzip/BlockData",
            serde_json::json!([10, 1]),
        ),
        ("/CompressionMetadataGzip/BlockData/1", serde_json::json!(0)),
        (
            "/CompressionMetadataGzip/BlockData/1",
            serde_json::json!(1 << 25),
        ),
        (
            "/CompressionMetadataGzip/BlockData/2",
            serde_json::json!(14),
        ),
    ] {
        let mut bad = index.clone();
        *bad.pointer_mut(path).unwrap() = val;
        assert!(
            open_sgzip_adaptor(
                RecordingFile::new(compressed.clone()),
                RecordingFile::new(serde_json::to_vec(&bad)?)
            )
            .await
            .is_err(),
            "accepted {path}"
        );
    }
    let sidecar = RecordingFile::new(serde_json::to_vec(&index)?);
    for pos in [0, compressed.len() - 4] {
        let mut bad = compressed.clone();
        bad[pos] ^= 1;
        assert!(open_sgzip_adaptor(RecordingFile::new(bad), sidecar.clone())
            .await
            .is_err());
    }
    assert!(open_sgzip_adaptor(
        RecordingFile::new(compressed[..compressed.len() - 1].to_vec()),
        sidecar.clone()
    )
    .await
    .is_err());
    // Report the right file size, but stop in the middle of a compressed
    // segment: the adapter must not return a short or zero-filled result.
    let truncated = Arc::new(RecordingFile {
        bytes: compressed.clone().into(),
        reads: Mutex::default(),
        unreadable_at: Some(11..compressed.len() - 8),
    });
    let file = open_sgzip_adaptor(truncated, sidecar.clone()).await?;
    let error = file.read_at(0, 1).await.unwrap_err();
    assert!(format!("{error:#}").contains("unexpected EOF"));
    let mut bad = compressed;
    bad[10] = 0xff; // Invalid raw DEFLATE block type.
    let file = open_sgzip_adaptor(RecordingFile::new(bad), sidecar).await?;
    assert!(file.read_at(0, 1).await.is_err());
    assert_eq!(file.read_at(BLOCK_SIZE as u64, 19).await?, &[0xec; 19][..]);
    Ok(())
}

#[cfg(feature = "full")]
#[tokio::test]
async fn sgzip_cache_is_read_only_and_keys_both_inputs() -> Result<()> {
    use crate::{config::GlobalConfig, ImageService};
    let dir = tempfile::tempdir()?;
    let mut cfg = GlobalConfig::default();
    cfg.gzip_cache_config.enable = true;
    let registry = dir.path().join("registry");
    cfg.cache_config.cache_dir = registry.to_string_lossy().into_owned();
    let service = ImageService::new(cfg.clone()).await?;
    let data = vec![0x60; BLOCK_SIZE + 57];
    let (compressed, sidecar) = fixture(&data);
    let file = service
        .open_sgzip_file(compressed.clone(), sidecar.clone(), "fixed-v1")
        .await?;
    assert_eq!(file.size().await?, data.len() as u64);
    compressed.take_reads();
    assert_eq!(file.read_at(4096, 4096).await?, &[0x60; 4096][..]);
    assert_eq!(compressed.take_reads().len(), 1);
    assert!(file.write_at(4096, &[0x42; 4096]).await.is_err());
    assert_eq!(file.read_at(4096, 4096).await?, &[0x60; 4096][..]);
    assert!(compressed.take_reads().is_empty());
    let reopen = service
        .open_sgzip_file(compressed.clone(), sidecar.clone(), "fixed-v1")
        .await?;
    compressed.take_reads();
    assert_eq!(reopen.read_at(4096, 1).await?, &[0x60][..]);
    assert!(compressed.take_reads().is_empty());
    assert_eq!(
        reopen.read_at(BLOCK_SIZE as u64, 512).await?,
        &[0x60; 57][..]
    );
    let different = service
        .open_sgzip_file(compressed.clone(), sidecar.clone(), "fixed-v2")
        .await?;
    compressed.take_reads();
    different.read_at(4096, 1).await?;
    assert_eq!(compressed.take_reads().len(), 1);
    let mut changed = sidecar.bytes.to_vec();
    changed.push(b'\n');
    let different = service
        .open_sgzip_file(compressed.clone(), RecordingFile::new(changed), "fixed-v1")
        .await?;
    compressed.take_reads();
    different.read_at(4096, 1).await?;
    assert_eq!(compressed.take_reads().len(), 1);

    cfg.gzip_cache_config.enable = false;
    let uncached = ImageService::new(cfg)
        .await?
        .open_sgzip_file(compressed.clone(), sidecar, "")
        .await?;
    compressed.take_reads();
    assert_eq!(uncached.read_at(4096, 1).await?, &[0x60][..]);
    assert_eq!(uncached.read_at(4096, 1).await?, &[0x60][..]);
    assert_eq!(compressed.take_reads().len(), 2);
    assert!(uncached.write_at(4096, &[0x42; 4096]).await.is_err());
    Ok(())
}
