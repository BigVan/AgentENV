use super::*;
use crate::backend::local::LocalFile;
use crate::index_file::{
    create_file_rw, open_file_index, open_file_ro, open_files_ro,
    open_files_ro_with_premerged_cache, stack_files, CommitArgs, LSMTFile, LayerInfo,
    PremergedIndexCachePolicy,
};
use async_trait::async_trait;
use bytes::Bytes;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const MB: usize = MIB as usize;
const GIB: u64 = 1 << 30;
const BASE: Uuid = uuid!("01234567-89ab-cdef-8102-030405060708");
const CHILD: Uuid = uuid!("fedcba98-7654-3210-8877-665544332211");
const SNAP: Uuid = uuid!("5a5a5a5a-0000-4000-8000-000000000001");
const NATIVE_BASE: Uuid = uuid!("5a5a5a5a-0000-4000-8000-000000000002");

/// Sparse in-memory file: unset bytes read as zero, and every read is logged
/// so tests can check which ranges open and pread touch.
struct Sparse {
    size: u64,
    extents: BTreeMap<u64, Vec<u8>>,
    reads: Mutex<Vec<(u64, usize)>>,
}
#[async_trait]
impl VirtualFile for Sparse {
    async fn size(&self) -> Result<u64> {
        Ok(self.size)
    }
    async fn read_at(&self, off: u64, n: usize) -> Result<Bytes> {
        self.reads.lock().unwrap().push((off, n));
        let end = off.saturating_add(n as u64).min(self.size);
        let start = off.min(end);
        let mut out = vec![0u8; (end - start) as usize];
        for (&o, d) in self.extents.range(..end) {
            let (s, e) = (start.max(o), end.min(o + d.len() as u64));
            if s < e {
                out[(s - start) as usize..(e - start) as usize]
                    .copy_from_slice(&d[(s - o) as usize..(e - o) as usize]);
            }
        }
        Ok(out.into())
    }
    async fn write_at(&self, _: u64, _: &[u8]) -> Result<usize> {
        bail!("read only")
    }
}

fn crc(b: &mut [u8]) {
    b[4..8].fill(0);
    let v = crc32c::crc32c(b);
    b[4..8].copy_from_slice(&v.to_le_bytes());
}

/// `[header area | log | BAT | metadata]` occupy the dense first 4 MiB at
/// 1 MiB boundaries; payload and bitmap blocks are sparse extents after it.
struct Image {
    head: Vec<u8>,
    extents: BTreeMap<u64, Vec<u8>>,
    size: u64,
}
impl Image {
    fn new(uuid: Uuid, parent: Option<Uuid>, sector: u32, block: u64, vsize: u64) -> Self {
        let mut b = vec![0u8; 4 * MB];
        b[..8].copy_from_slice(SIGNATURE);
        for (seq, off) in [(1u64, TABLE), (2, 2 * TABLE)] {
            let h = &mut b[off..off + 4096];
            h[..4].copy_from_slice(b"head");
            h[8..16].copy_from_slice(&seq.to_le_bytes());
            h[32..48].copy_from_slice(&uuid.to_bytes_le());
            h[66] = 1;
            h[68..72].copy_from_slice(&(MB as u32).to_le_bytes());
            h[72..80].copy_from_slice(&MIB.to_le_bytes());
            crc(h);
        }
        for off in [3 * TABLE, 4 * TABLE] {
            let t = &mut b[off..off + TABLE];
            t[..4].copy_from_slice(b"regi");
            t[8] = 2;
            for (i, (id, base)) in [(BAT, 2 * MIB), (METADATA, 3 * MIB)]
                .into_iter()
                .enumerate()
            {
                let e = &mut t[16 + i * 32..][..32];
                e[..16].copy_from_slice(&id.to_bytes_le());
                e[16..24].copy_from_slice(&base.to_le_bytes());
                e[24..28].copy_from_slice(&(MB as u32).to_le_bytes());
                e[28] = 1;
            }
            crc(t);
        }
        let mut params = (block as u32).to_le_bytes().to_vec();
        params.extend_from_slice(&(if parent.is_some() { 2u32 } else { 0 }).to_le_bytes());
        let mut fields = vec![
            (PARAMS, params),
            (SIZE, vsize.to_le_bytes().to_vec()),
            (LOGICAL, sector.to_le_bytes().to_vec()),
            (PHYSICAL, 4096u32.to_le_bytes().to_vec()),
            (DISK_ID, BASE.to_bytes_le().to_vec()),
        ];
        if let Some(parent) = parent {
            let utf16 = |s: &str| {
                s.encode_utf16()
                    .flat_map(|w| w.to_le_bytes())
                    .collect::<Vec<_>>()
            };
            let key = utf16("parent_linkage");
            let val = utf16(&parent.braced().to_string());
            let mut loc = vec![0u8; 32];
            loc[..16].copy_from_slice(&LOCATOR_TYPE.to_bytes_le());
            loc[18] = 1;
            loc[20] = 32;
            loc[24] = 32 + key.len() as u8;
            loc[28] = key.len() as u8;
            loc[30] = val.len() as u8;
            loc.extend(key);
            loc.extend(val);
            fields.push((PARENT, loc));
        }
        let m = &mut b[3 * MB..4 * MB];
        m[..8].copy_from_slice(b"metadata");
        m[10] = fields.len() as u8;
        let mut pos = TABLE;
        for (i, (id, value)) in fields.into_iter().enumerate() {
            let e = &mut m[32 + i * 32..][..32];
            e[..16].copy_from_slice(&id.to_bytes_le());
            e[16..20].copy_from_slice(&(pos as u32).to_le_bytes());
            e[20..24].copy_from_slice(&(value.len() as u32).to_le_bytes());
            e[24] = if matches!(id, PARAMS | PARENT) { 4 } else { 6 };
            m[pos..pos + value.len()].copy_from_slice(&value);
            pos += value.len();
        }
        Self {
            head: b,
            extents: BTreeMap::new(),
            size: 4 * MIB,
        }
    }
    fn bat(&mut self, n: usize, entry: u64) {
        self.head[2 * MB + 8 * n..2 * MB + 8 * n + 8].copy_from_slice(&entry.to_le_bytes());
    }
    fn put(&mut self, off: u64, data: Vec<u8>) {
        self.size = self.size.max(off + data.len() as u64);
        self.extents.insert(off, data);
    }
    fn file(mut self) -> Arc<Sparse> {
        self.extents.insert(0, self.head);
        Arc::new(Sparse {
            size: self.size,
            extents: self.extents,
            reads: Mutex::default(),
        })
    }
}

/// 1 MiB blocks over a `4 MiB + sector` disk.
///
/// Base (8 MiB file): blocks 0..=3 fully present with 0xaa at descending
/// physical offsets; the tail block is not present.
/// Differencing layer (6 MiB file): block 0 partially present (0xcc payload,
/// only the last and third-to-last logical sectors set in the bitmap), and
/// blocks 1..=3 each in one of the three explicit-zero states.
fn image(uuid: Uuid, parent: Option<Uuid>, sector: u32) -> Image {
    let mut img = Image::new(uuid, parent, sector, MIB, 4 * MIB + u64::from(sector));
    let child = parent.is_some();
    img.bat(0, 4 * MIB + if child { 7 } else { 6 });
    img.put(4 * MIB, vec![if child { 0xcc } else { 0xaa }; MB]);
    if child {
        for (i, state) in [(1, 2), (2, 1), (3, 3)] {
            img.bat(i, state);
        }
        let ratio = (1usize << 23) * sector as usize / MB;
        img.bat(ratio, 5 * MIB + 6);
        let mut bitmap = vec![0u8; MB];
        bitmap[MB / sector as usize / 8 - 1] = 0b10100000;
        img.put(5 * MIB, bitmap);
        img.size = 6 * MIB;
    } else {
        for (logical, physical) in [(1, 7), (2, 6), (3, 5)] {
            img.bat(logical, physical * MIB + 6);
            img.put(physical * MIB, vec![0xaa; MB]);
        }
    }
    img
}

async fn expect_fill(f: &impl VirtualFile, off: u64, unit: usize, values: &[u8]) -> Result<()> {
    let got = f.read_at(off, unit * values.len()).await?;
    ensure!(got.len() == unit * values.len(), "short read at {off}");
    for (i, (slice, &v)) in got.chunks_exact(unit).zip(values).enumerate() {
        ensure!(
            slice.iter().all(|&b| b == v),
            "offset {}: expected {v:#x}, got {:#x}",
            off + (i * unit) as u64,
            slice[0]
        );
    }
    Ok(())
}

fn err_text<T>(r: Result<T>) -> String {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => format!("{e:#}"),
    }
}

#[tokio::test]
async fn vhdx_single_layer_reads_payload_zeros_and_holes() -> Result<()> {
    for sector in [512, 4096] {
        let child = image(CHILD, Some(BASE), sector).file();
        let view = open_file_ro(child.clone()).await?;
        assert_eq!(view.get_uuid(0)?, CHILD);
        assert_eq!(view.size().await?, 4 * MIB + u64::from(sector));
        assert!(child
            .reads
            .lock()
            .unwrap()
            .drain(..)
            .all(|(off, n)| off + n as u64 <= 4 * MIB || off >= 5 * MIB));

        let sector = sector as usize;
        expect_fill(
            &view,
            MIB - 4 * sector as u64,
            sector,
            &[0, 0xcc, 0, 0xcc, 0],
        )
        .await?;
        let reads = std::mem::take(&mut *child.reads.lock().unwrap());
        assert!(!reads.is_empty());
        assert!(reads
            .iter()
            .all(|&(off, n)| off >= 4 * MIB && off + n as u64 <= 5 * MIB));

        let mut mappings = Vec::new();
        view.index().lookup(Segment::new(0, 1), &mut mappings);
        assert!(mappings.is_empty());
        for block in 1..=3 {
            expect_fill(&view, block * MIB, 512, &[0]).await?;
            let start = block * MIB / 512;
            mappings.clear();
            view.index().lookup(Segment::new(start, 1), &mut mappings);
            assert!(mappings[0].zeroed && !mappings[0].has_physical_range());
        }
        expect_fill(&view, 4 * MIB, sector, &[0]).await?;
    }
    Ok(())
}

#[tokio::test]
async fn vhdx_sgzip_child_inherits_and_overrides_raw_parent() -> Result<()> {
    use crate::compression::sgzip::tests::fixture;
    use crate::sgzip::open_sgzip_adaptor;

    let base = image(BASE, None, 512).file();
    let child = image(CHILD, Some(BASE), 512).file();
    let raw = child.read_at(0, child.size as usize).await?;
    let (compressed, sidecar) = fixture(&raw);
    let child = open_sgzip_adaptor(compressed, sidecar).await?;
    let disk = open_files_ro(&[base, child]).await?;
    assert_eq!(disk.get_uuid(0)?, CHILD);
    assert_eq!(disk.get_uuid(1)?, BASE);
    expect_fill(&disk, MIB - 3 * 512, 512, &[0xcc, 0xaa, 0xcc, 0]).await?;
    for block in 1..=3 {
        expect_fill(&disk, block * MIB, 512, &[0]).await?;
    }
    Ok(())
}

#[cfg(feature = "full")]
#[tokio::test]
async fn image_service_opens_local_sgzip_lower() -> Result<()> {
    use crate::{compression::sgzip::tests::encode, config::GlobalConfig, ImageService};
    use std::fs;
    let dir = tempfile::tempdir()?;
    let layers = dir.path().join("layers");
    fs::create_dir(&layers)?;
    let base = image(BASE, None, 512).file();
    let child = image(CHILD, Some(BASE), 512).file();
    fs::write(
        layers.join("base"),
        base.read_at(0, base.size as usize).await?,
    )?;
    let (data, index) = encode(&child.read_at(0, child.size as usize).await?);
    fs::write(layers.join("child"), data)?;
    let indexes = dir.path().join("indexes");
    fs::create_dir(&indexes)?;
    let index_path = indexes.join("custom-index.json");
    let image_path = dir.path().join("image.json");
    fs::write(
        &image_path,
        serde_json::to_vec(&serde_json::json!({"lowers": [
            {"file": "layers/base"}, {"file": "layers/child", "compression": {
                "algorithm": "sgzip", "index": "../indexes/custom-index.json"
            }}
        ]}))?,
    )?;
    for enabled in [false, true] {
        let mut cfg = GlobalConfig::default();
        cfg.cache_config.cache_dir = dir.path().join("objects").display().to_string();
        cfg.gzip_cache_config.enable = enabled;
        let service = ImageService::new(cfg).await?;
        fs::write(&index_path, serde_json::to_vec(&index)?)?;
        let disk = service.create_image_file(&image_path).await?;
        expect_fill(&disk, MIB - 3 * 512, 512, &[0xcc, 0xaa, 0xcc, 0]).await?;
        drop(disk);
        fs::remove_file(&index_path)?;
        let missing = err_text(service.create_image_file(&image_path).await);
        assert!(missing.contains("lower layer 1") && missing.contains("open local SGZIP index"));
        fs::write(&index_path, b"invalid")?;
        assert!(
            err_text(service.create_image_file(&image_path).await).contains("parse SGZIP index")
        );
    }
    Ok(())
}
#[tokio::test]
async fn vhdx_large_blocks_split_and_multi_chunk_bat() -> Result<()> {
    // 32 MiB blocks with 512 B sectors: 128 blocks per BAT chunk, so block
    // 128 lives in the second chunk (BAT entry 129, after a bitmap slot).
    let block = 32 * MIB;
    let vsize = 4 * GIB + block + 16 * MIB + 512;
    let mut img = Image::new(BASE, None, 512, block, vsize);
    for (entry, off) in [(0, 4 * MIB), (129, 36 * MIB), (130, 68 * MIB)] {
        img.bat(entry, off + 6);
    }
    for (off, v) in [
        (4 * MIB, 0x11),
        (4 * MIB + 16 * MIB, 0x22),
        (4 * MIB + block - 512, 0x33),
        (36 * MIB, 0x44),
        (68 * MIB + 16 * MIB, 0x55),
        (68 * MIB + 16 * MIB + 512, 0x66),
    ] {
        img.put(off, vec![v; 512]);
    }
    img.size = 100 * MIB;
    let view = open_file_ro(img.file()).await?;
    assert_eq!(view.size().await?, vsize);

    let sectors = block / 512;
    let mut hits = Vec::new();
    view.index()
        .lookup(Segment::new(0, sectors as u32), &mut hits);
    assert!(hits.len() > 1);
    let mut covered = 0;
    for m in &hits {
        assert!(!m.zeroed && m.length() <= Segment::MAX_LENGTH);
        assert_eq!(m.moffset - 4 * MIB / 512, m.offset());
        covered += u64::from(m.length());
    }
    assert_eq!(covered, sectors);

    for (off, v) in [
        (0, 0x11),
        (16 * MIB, 0x22),
        (block - 512, 0x33),
        (block, 0),
        (4 * GIB, 0x44),
        (vsize - 512, 0x55),
    ] {
        expect_fill(&view, off, 512, &[v]).await?;
    }
    // The tail block is clipped at the virtual size.
    let mut tail = Vec::new();
    view.index()
        .lookup(Segment::new(vsize / 512 - 1, 65), &mut tail);
    assert_eq!(tail.last().map(|m| m.end()), Some(vsize / 512));
    Ok(())
}

#[tokio::test]
async fn vhdx_redundant_copies_and_invalid_layouts() -> Result<()> {
    let mut img = image(BASE, None, 512);
    img.head[TABLE + 4] ^= 1;
    img.head[3 * TABLE + 4] ^= 1;
    open_file_ro(img.file()).await?;
    for name in [
        "dirty",
        "new version",
        "payload past EOF",
        "overlap",
        "reserved state",
        "missing bitmap",
        "bad metadata",
        "no header",
    ] {
        let mut img = image(CHILD, Some(BASE), 512);
        match name {
            "dirty" | "new version" => {
                let h = &mut img.head[2 * TABLE..2 * TABLE + 4096];
                if name == "dirty" {
                    h[48] = 1;
                } else {
                    h[66] = 2;
                }
                crc(h);
            }
            "payload past EOF" => img.bat(0, 8 * MIB + 6),
            "overlap" => img.bat(0, 3 * MIB + 6),
            "reserved state" => img.bat(0, 5),
            "missing bitmap" => img.bat(4096, 0),
            "bad metadata" => img.head[3 * MB + 32 + 20] = 0,
            _ => {
                img.head[TABLE + 4] ^= 1;
                img.head[2 * TABLE + 4] ^= 1;
            }
        }
        let err = err_text(open_file_ro(img.file()).await);
        assert!(err.contains("VHDX"), "{name}: {err}");
    }
    Ok(())
}

#[tokio::test]
async fn vhdx_single_layer_capabilities() -> Result<()> {
    let dir = TempDir::new()?;
    let base = image(BASE, None, 512).file();
    let view = open_file_ro(base.clone()).await?;
    let index = open_file_index(base).await?;
    assert_eq!(index.mappings(), view.index_view().unwrap().mappings());

    let dest = |name: &str| -> Result<Arc<dyn VirtualFile>> {
        Ok(Arc::new(LocalFile::new(dir.path().join(name))?))
    };
    assert!(view.commit(dest("commit")?).await.is_err());
    let args = CommitArgs::new(dest("preserve")?);
    assert!(view.commit_preserving_metadata(args).await.is_err());

    let flat = dest("flat")?;
    view.flatten(CommitArgs::new(flat.clone())).await?;
    let native = open_file_ro(flat).await?;
    assert_eq!(native.size().await?, view.size().await?);
    expect_fill(&native, 0, MB, &[0xaa, 0xaa, 0xaa, 0xaa]).await?;
    expect_fill(&native, 4 * MIB, 512, &[0]).await?;
    Ok(())
}
async fn sealed_lsmt(
    dir: &TempDir,
    name: &str,
    uuid: Uuid,
    parent: Option<Uuid>,
    vsize: u64,
    writes: &[(u64, u8)],
    discards: &[u64],
) -> Result<Arc<dyn VirtualFile>> {
    let data = Arc::new(LocalFile::new(dir.path().join(format!("{name}.data")))?);
    let index = Arc::new(LocalFile::new(dir.path().join(format!("{name}.index")))?);
    let mut info = LayerInfo::new(data.clone(), Some(index), vsize);
    info.uuid = uuid;
    info.parent_uuid = parent;
    let layer = create_file_rw(info).await?;
    for &(off, byte) in writes {
        layer.write_at(off, &[byte; 4096]).await?;
    }
    for &off in discards {
        layer.discard_range(off, 4096).await?;
    }
    layer.close_seal().await?;
    Ok(data)
}

async fn writable_upper(dir: &TempDir, name: &str, vsize: u64) -> Result<LSMTFile> {
    let data = Arc::new(LocalFile::new(dir.path().join(format!("{name}.data")))?);
    let index = Arc::new(LocalFile::new(dir.path().join(format!("{name}.index")))?);
    create_file_rw(LayerInfo::new(data, Some(index), vsize)).await
}

#[tokio::test]
async fn mixed_stack_native_layer_over_vhdx_chain() -> Result<()> {
    let vsize = 4 * MIB + 512;
    for (parent, ok) in [(None, true), (Some(CHILD), true), (Some(BASE), false)] {
        let dir = TempDir::new()?;
        let snap = sealed_lsmt(
            &dir,
            "snap",
            SNAP,
            parent,
            vsize,
            &[(0, 0xdd), (MIB, 0xee)],
            &[8192],
        )
        .await?;
        let base = image(BASE, None, 512).file();
        let child = image(CHILD, Some(BASE), 512).file();
        let files = [base as Arc<dyn VirtualFile>, child, snap];
        let cache = TempDir::new()?;
        let result = open_files_ro_with_premerged_cache(
            &files,
            cache.path(),
            PremergedIndexCachePolicy::hybrid(1),
        )
        .await;
        if !ok {
            assert!(err_text(result).contains("parent uuid mismatch"));
            continue;
        }
        let view = result?;
        assert_eq!(cache.path().read_dir()?.count(), 0);
        assert_eq!(
            (view.get_uuid(0)?, view.get_uuid(1)?, view.get_uuid(2)?),
            (SNAP, CHILD, BASE)
        );
        assert_eq!(view.size().await?, vsize);
        // Native data, native hole through the VHDX chain, native zero.
        expect_fill(&view, 0, 4096, &[0xdd, 0xaa, 0]).await?;
        // Native hole through partial VHDX block: child, base, child.
        expect_fill(&view, MIB - 1536, 512, &[0xcc, 0xaa, 0xcc]).await?;
        // Native data over VHDX explicit zero; VHDX zero over base payload.
        expect_fill(&view, MIB, 4096, &[0xee]).await?;
        expect_fill(&view, 2 * MIB, 4096, &[0]).await?;

        let upper = writable_upper(&dir, "upper", vsize).await?;
        stack_files(&upper, &view, true).await?;
    }
    Ok(())
}

#[tokio::test]
async fn mixed_stack_vhdx_differencing_over_native_base() -> Result<()> {
    let dir = TempDir::new()?;
    let vsize = 4 * MIB + 512;
    let native = sealed_lsmt(
        &dir,
        "base",
        NATIVE_BASE,
        None,
        vsize,
        &[(MIB - 4096, 0xbb), (2 * MIB, 0xbb)],
        &[],
    )
    .await?;
    let diff = image(CHILD, Some(NATIVE_BASE), 512).file();
    let view = open_files_ro(&[native.clone(), diff.clone()]).await?;
    expect_fill(&view, MIB - 1536, 512, &[0xcc, 0xbb, 0xcc]).await?;
    expect_fill(&view, 0, 512, &[0]).await?;
    expect_fill(&view, 2 * MIB, 4096, &[0]).await?;

    let wrong_size = sealed_lsmt(&dir, "big", NATIVE_BASE, None, 8 * MIB, &[], &[]).await?;
    let err = err_text(open_files_ro(&[wrong_size, diff.clone()]).await);
    assert!(err.contains("virtual size mismatch"), "{err}");

    let other = sealed_lsmt(&dir, "other", SNAP, None, vsize, &[], &[]).await?;
    let err = err_text(open_files_ro(&[other, diff]).await);
    assert!(err.contains("VHDX parent linkage mismatch"), "{err}");

    let vhdx_base = image(BASE, None, 512).file();
    let err = err_text(open_files_ro(&[native, vhdx_base]).await);
    assert!(err.contains("must be the bottom layer"), "{err}");
    Ok(())
}

#[tokio::test]
async fn vhdx_stack_requires_parent_and_matching_logical_sector_size() {
    let size = 4 * MIB;
    let base = Image::new(BASE, None, 4096, MIB, size).file();
    let child: Arc<dyn VirtualFile> = Image::new(CHILD, Some(BASE), 512, MIB, size).file();
    let err = err_text(open_files_ro(std::slice::from_ref(&child)).await);
    assert!(err.contains("missing its base"), "{err}");
    let err = err_text(open_files_ro(&[base, child]).await);
    assert!(err.contains("logical sector size mismatch"), "{err}");
}

#[cfg(feature = "full")]
#[tokio::test]
async fn image_restack_over_vhdx_lowers() -> Result<()> {
    use crate::config::{CacheConfig, GlobalConfig, ImageConfig, LayerConfig, UpperConfig};
    use crate::index_file::{initialize_file_rw_paths, RwLayout};
    use crate::{ImageFile, ImageService};

    let dir = TempDir::new()?;
    let base_path = dir.path().join("base.vhdx");
    let child_path = dir.path().join("child.vhdx");
    for (path, layer) in [
        (&base_path, image(BASE, None, 512).file()),
        (&child_path, image(CHILD, Some(BASE), 512).file()),
    ] {
        tokio::fs::write(path, layer.read_at(0, layer.size().await? as usize).await?).await?;
    }

    let size = 4 * MIB + 512;
    let upper_path = dir.path().join("upper.data");
    let index_path = dir.path().join("upper.index");
    initialize_file_rw_paths(
        &upper_path,
        Some(&index_path),
        size,
        RwLayout::LogStructured,
    )?;
    let service = ImageService::new(GlobalConfig {
        cache_config: CacheConfig {
            cache_type: "file".to_string(),
            cache_dir: dir.path().join("cache").display().to_string(),
            ..CacheConfig::default()
        },
        ..GlobalConfig::default()
    })
    .await?;
    let image = ImageFile::open(
        ImageConfig {
            lowers: [&base_path, &child_path]
                .into_iter()
                .map(|path| LayerConfig {
                    file: path.display().to_string(),
                    ..LayerConfig::default()
                })
                .collect(),
            upper: UpperConfig {
                data: upper_path.display().to_string(),
                index: index_path.display().to_string(),
                ..UpperConfig::default()
            },
            ..ImageConfig::default()
        },
        service,
        None,
    )
    .await?;

    assert_eq!(image.write_at(4096, &[0x77; 4096]).await?, 4096);
    let snapshot_path = dir.path().join("snapshot.commit");
    image
        .create_snapshot_and_restack(&snapshot_path, None, false)
        .await?;

    assert_eq!(image.size_bytes(), size);
    expect_fill(&image, 0, 4096, &[0xaa, 0x77, 0xaa]).await?;
    expect_fill(&image, MIB - 1536, 512, &[0xcc, 0xaa, 0xcc]).await?;
    expect_fill(&image, MIB, 4096, &[0]).await?;
    assert_eq!(image.write_at(8192, &[0x88; 4096]).await?, 4096);
    expect_fill(&image, 0, 4096, &[0xaa, 0x77, 0x88]).await?;

    let snapshot: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(&snapshot_path)?);
    let snapshot_uuid = open_file_ro(snapshot.clone()).await?.get_uuid(0)?;

    let base: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(&base_path)?);
    let child: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(&child_path)?);
    let reopened = open_files_ro(&[base, child, snapshot]).await?;
    assert_eq!(reopened.get_uuid(0)?, snapshot_uuid);
    assert_eq!(reopened.get_uuid(1)?, CHILD);
    assert_eq!(reopened.get_uuid(2)?, BASE);
    expect_fill(&reopened, 0, 4096, &[0xaa, 0x77, 0xaa]).await?;
    expect_fill(&reopened, MIB - 1536, 512, &[0xcc, 0xaa, 0xcc]).await?;
    expect_fill(&reopened, MIB, 4096, &[0]).await?;
    Ok(())
}

#[tokio::test]
async fn vhdx_4k_three_generations_cross_bitmap_chunk() -> Result<()> {
    let chunk = 32 * GIB;
    let ratio = (chunk / MIB) as usize;
    let size = chunk + 3 * 4096;
    let mut base = Image::new(BASE, None, 4096, MIB, size);
    base.bat(ratio + 1, 4 * MIB + 6);
    base.put(4 * MIB, vec![0xaa; MB]);
    let delta = |uuid, parent, mask, value| {
        let mut img = Image::new(uuid, Some(parent), 4096, MIB, size);
        img.bat(ratio + 1, 4 * MIB + 7);
        img.bat(2 * ratio + 1, 5 * MIB + 6);
        img.put(4 * MIB, vec![value; MB]);
        let mut bitmap = vec![0; MB];
        bitmap[0] = mask;
        img.put(5 * MIB, bitmap);
        img.file()
    };
    let base = base.file();
    let child = delta(CHILD, BASE, 0b110, 0xbb);
    let top = delta(SNAP, CHILD, 0b100, 0xcc);
    assert!(open_files_ro(&[base.clone(), top.clone()]).await.is_err());
    let disk = open_files_ro(&[base, child, top]).await?;
    expect_fill(&disk, chunk - 4096, 4096, &[0, 0xaa, 0xbb, 0xcc]).await
}
