//! Random access to the rclone SGZIP profile: one gzip member with
//! independently decodable DEFLATE segments and an external JSON index.

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use flate2::{Decompress, FlushDecompress, Status};
#[cfg(feature = "full")]
use futures_util::future::FutureExt as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::io::vfile_io::{read_exact, DirectRead, FileReader};
use crate::io::virtual_file::VirtualFile;
#[cfg(feature = "io-uring")]
use crate::{
    vfile_io::CtxRead,
    virtual_file::{IoCtx, LocalBoxFuture},
};

const BLOCK_SIZE: usize = 1 << 20;
const MAX_INDEX_SIZE: u64 = 64 << 20;
// The producer's raw DEFLATE encoder adds at most a small overhead to an
// incompressible block. Cap allocations even if an index is untrusted.
const MAX_SEGMENT_SIZE: u32 = 2 * BLOCK_SIZE as u32;
const HEADER_SIZE: u32 = 10;
const TRAILER_SIZE: u64 = 8;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Sidecar {
    mode: u8,
    size: u64,
    compression_metadata_gzip: GzipIndex,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GzipIndex {
    block_size: usize,
    size: u64,
    block_data: Vec<u32>,
}

pub(crate) struct SgzipFile {
    compressed: Arc<dyn VirtualFile>,
    size: u64,
    // Start offsets for each DEFLATE segment, plus the trailer offset.
    offsets: Vec<u64>,
}

/// Open an immutable SGZIP object and its rclone JSON index as a read-only
/// file in uncompressed byte coordinates. No data segments are read at open,
/// and subsequent reads do not validate the whole-member CRC or MD5.
/// The source must support unaligned positional reads.
pub async fn open_sgzip_adaptor(
    compressed: Arc<dyn VirtualFile>,
    sidecar: Arc<dyn VirtualFile>,
) -> Result<Arc<dyn VirtualFile>> {
    let (file, _) = open(compressed, sidecar).await?;
    Ok(Arc::new(file))
}

pub(crate) async fn read_index(sidecar: &dyn VirtualFile) -> Result<Vec<u8>> {
    let index_size = sidecar.size().await?;
    ensure!(
        (1..=MAX_INDEX_SIZE).contains(&index_size),
        "invalid SGZIP index size: {index_size}"
    );
    let mut json = vec![0; index_size as usize];
    read_exact(&DirectRead, sidecar, 0, &mut json)
        .await
        .context("read SGZIP index")?;
    Ok(json)
}

pub(crate) async fn open(
    compressed: Arc<dyn VirtualFile>,
    sidecar: Arc<dyn VirtualFile>,
) -> Result<(SgzipFile, sha2::digest::Output<Sha256>)> {
    let json = read_index(sidecar.as_ref()).await?;
    open_with_index_bytes(compressed, &json).await
}

pub(crate) async fn open_with_index_bytes(
    compressed: Arc<dyn VirtualFile>,
    json: &[u8],
) -> Result<(SgzipFile, sha2::digest::Output<Sha256>)> {
    ensure!(
        (1..=MAX_INDEX_SIZE as usize).contains(&json.len()),
        "invalid SGZIP index size: {}",
        json.len()
    );
    let index: Sidecar = serde_json::from_slice(json).context("parse SGZIP index")?;
    let gzip = index.compression_metadata_gzip;
    let size = index.size;
    ensure!(index.mode == 2, "unsupported SGZIP mode: {}", index.mode);
    ensure!(
        gzip.block_size == BLOCK_SIZE && gzip.size == size,
        "invalid SGZIP block size or file length"
    );
    // One header, one entry per full block, and one final entry (possibly empty).
    ensure!(
        gzip.block_data.len() as u64 == size / BLOCK_SIZE as u64 + 2,
        "invalid SGZIP block count"
    );
    ensure!(
        gzip.block_data[0] == HEADER_SIZE,
        "unexpected SGZIP header length"
    );
    let mut offset = u64::from(HEADER_SIZE);
    let mut offsets = Vec::with_capacity(gzip.block_data.len());
    offsets.push(offset);
    for len in gzip.block_data.into_iter().skip(1) {
        ensure!(
            (1..=MAX_SEGMENT_SIZE).contains(&len),
            "invalid SGZIP segment length: {len}"
        );
        offset = offset
            .checked_add(u64::from(len))
            .context("SGZIP offset overflow")?;
        offsets.push(offset);
    }
    ensure!(
        offset.checked_add(TRAILER_SIZE) == Some(compressed.size().await?),
        "SGZIP index does not match compressed file size"
    );
    let mut header = [0; HEADER_SIZE as usize];
    read_exact(&DirectRead, compressed.as_ref(), 0, &mut header)
        .await
        .context("read SGZIP header")?;
    ensure!(
        header.starts_with(&[0x1f, 0x8b, 8, 0]),
        "invalid SGZIP gzip header"
    );
    let mut trailer = [0; TRAILER_SIZE as usize];
    read_exact(&DirectRead, compressed.as_ref(), offset, &mut trailer)
        .await
        .context("read SGZIP trailer")?;
    ensure!(
        trailer[4..] == (size as u32).to_le_bytes(),
        "SGZIP trailer ISIZE mismatch"
    );
    let file = SgzipFile {
        compressed,
        size,
        offsets,
    };
    // An aligned stream has an empty final segment, which no data read would
    // otherwise visit. This reads only the terminator, not any payload.
    if size.is_multiple_of(BLOCK_SIZE as u64) {
        file.inflate(&DirectRead, file.offsets.len() - 2).await?;
    }
    Ok((file, Sha256::digest(json)))
}

impl SgzipFile {
    async fn inflate(&self, reader: &impl FileReader, block: usize) -> Result<Vec<u8>> {
        let offset = self.offsets[block];
        let end = self.offsets[block + 1];
        let final_segment = block + 2 == self.offsets.len();
        let expected = if final_segment {
            (self.size % BLOCK_SIZE as u64) as usize
        } else {
            BLOCK_SIZE
        };
        let mut input = vec![0; (end - offset) as usize];
        read_exact(reader, self.compressed.as_ref(), offset, &mut input)
            .await
            .with_context(|| format!("read SGZIP segment {block} at {offset}"))?;
        if !final_segment {
            ensure!(
                input.ends_with(&[0, 0, 0xff, 0xff]),
                "missing SGZIP sync flush in segment {block}"
            );
        }
        let mut decoder = Decompress::new(false);
        // One extra byte detects overflow and leaves room for the decoder to
        // consume the final or sync-flush marker after producing the data.
        let mut output = vec![0; expected + 1];
        let status = decoder
            .decompress(&input, &mut output, FlushDecompress::None)
            .with_context(|| format!("decode SGZIP segment {block}"))?;
        ensure!(
            decoder.total_in() == input.len() as u64
                && decoder.total_out() == expected as u64
                && (status == Status::StreamEnd) == final_segment,
            "invalid SGZIP segment {block} length or termination"
        );
        output.truncate(expected);
        Ok(output)
    }

    fn read_len(&self, offset: u64, len: usize) -> usize {
        self.size.saturating_sub(offset).min(len as u64) as usize
    }

    async fn read_into(
        &self,
        reader: &impl FileReader,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize> {
        let len = self.read_len(offset, dst.len());
        let mut done = 0;
        while done < len {
            let pos = offset + done as u64;
            let block = (pos / BLOCK_SIZE as u64) as usize;
            let skip = (pos % BLOCK_SIZE as u64) as usize;
            let data = self.inflate(reader, block).await?;
            let n = (len - done).min(data.len() - skip);
            dst[done..done + n].copy_from_slice(&data[skip..skip + n]);
            done += n;
        }
        Ok(len)
    }
}

#[async_trait]
impl VirtualFile for SgzipFile {
    async fn size(&self) -> Result<u64> {
        Ok(self.size)
    }

    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        let mut dst = vec![0; self.read_len(offset, len)];
        self.read_into(&DirectRead, offset, &mut dst).await?;
        Ok(dst.into())
    }

    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        self.read_into(&DirectRead, offset, dst).await
    }

    #[cfg(feature = "io-uring")]
    fn read_at_with_ctx<'a>(
        &'a self,
        ctx: IoCtx<'a>,
        offset: u64,
        len: usize,
    ) -> LocalBoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            let mut dst = vec![0; self.read_len(offset, len)];
            self.read_into(&CtxRead { ctx }, offset, &mut dst).await?;
            Ok(dst.into())
        })
    }

    #[cfg(feature = "io-uring")]
    fn read_at_into_with_ctx<'a>(
        &'a self,
        ctx: IoCtx<'a>,
        offset: u64,
        dst: &'a mut [u8],
    ) -> LocalBoxFuture<'a, Result<usize>> {
        Box::pin(async move { self.read_into(&CtxRead { ctx }, offset, dst).await })
    }

    async fn write_at(&self, _: u64, _: &[u8]) -> Result<usize> {
        bail!("SGZIP file is read-only")
    }
}

/// Concurrent misses on one fill unit share its decode.
#[cfg(feature = "full")]
type Fill = futures_util::future::Shared<
    futures_util::future::BoxFuture<'static, std::result::Result<Bytes, Arc<anyhow::Error>>>,
>;

/// An SGZIP file whose decoded bytes the file cache keeps. A miss decodes one
/// fill unit, whole segments that are also whole cache blocks, once, and
/// stores all its blocks. Reads use the cache only: the cache itself never
/// refills from the decoder, so the fills here are its only writers.
#[cfg(feature = "full")]
struct CachedSgzipFile {
    cache: Arc<crate::backend::cache::CachedFile>,
    file: Arc<SgzipFile>,
    unit: u64,
    fills: Arc<parking_lot::Mutex<std::collections::HashMap<u64, Fill>>>,
}

/// `file` read through `cache`, an entry of a file cache with blocks of
/// `block_size` bytes whose source is `file`.
#[cfg(feature = "full")]
pub(crate) fn cache_view(
    cache: Arc<crate::backend::cache::CachedFile>,
    file: Arc<SgzipFile>,
    block_size: u64,
) -> Arc<dyn VirtualFile> {
    Arc::new(CachedSgzipFile {
        cache,
        file,
        // Both are powers of two.
        unit: block_size.max(BLOCK_SIZE as u64),
        fills: Arc::default(),
    })
}

#[cfg(feature = "full")]
impl CachedSgzipFile {
    /// The decoded bytes of fill unit `unit`, kept in the cache unless it is full.
    async fn fill(&self, unit: u64) -> Result<Bytes> {
        let fill = self
            .fills
            .lock()
            .entry(unit)
            .or_insert_with(|| {
                let (file, cache, fills) = (
                    self.file.clone(),
                    self.cache.clone(),
                    Arc::downgrade(&self.fills),
                );
                let start = unit * self.unit;
                let len = file.read_len(start, self.unit as usize);
                async move {
                    let data = file.read_at(start, len).await;
                    if let Ok(data) = &data {
                        // A full cache keeps nothing; the read gets the bytes all the same.
                        let _ = cache.refill_from_slice(start, data).await;
                    }
                    if let Some(fills) = fills.upgrade() {
                        fills.lock().remove(&unit);
                    }
                    data.map_err(Arc::new)
                }
                .boxed()
                .shared()
            })
            .clone();
        fill.await
            .map_err(|e| anyhow::anyhow!("SGZIP cache fill failed: {e:#}"))
    }
}

#[cfg(feature = "full")]
#[async_trait]
impl VirtualFile for CachedSgzipFile {
    async fn size(&self) -> Result<u64> {
        Ok(self.file.size)
    }
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        let mut buf = vec![0; self.file.read_len(offset, len)];
        self.read_at_into(offset, &mut buf).await?;
        Ok(buf.into())
    }
    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        let len = self.file.read_len(offset, dst.len());
        let mut done = 0;
        while done < len {
            let pos = offset + done as u64;
            let unit = pos / self.unit;
            let skip = (pos - unit * self.unit) as usize;
            let n = (len - done).min(self.unit as usize - skip);
            let out = &mut dst[done..done + n];
            match self
                .cache
                .read_at_with_flags(pos, n, crate::backend::cache::RW_V2_CACHE_ONLY)
                .await
            {
                Ok(kept) if kept.len() == n => out.copy_from_slice(&kept),
                _ => out.copy_from_slice(&self.fill(unit).await?[skip..skip + n]),
            }
            done += n;
        }
        Ok(len)
    }
    async fn write_at(&self, _: u64, _: &[u8]) -> Result<usize> {
        bail!("SGZIP file is read-only")
    }
    async fn evict_range(&self, offset: u64, len: u64) -> Result<()> {
        self.cache.evict_range(offset, len).await
    }
    async fn evict_all(&self) -> Result<()> {
        self.cache.evict_all().await
    }
}

#[cfg(test)]
pub(crate) mod tests;
