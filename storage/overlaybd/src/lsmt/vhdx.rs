//! Translate MS-VHDX addressing metadata, never payload, into an LSMT layer.
use crate::io::vfile_io::{read_exact, DirectRead};
use crate::io::virtual_file::VirtualFile;
use crate::lsmt::format::NO_PHYSICAL_OFFSET;
use crate::lsmt::index::{ReadOnlyIndex, Segment, SegmentMapping};
use anyhow::{bail, ensure, Context, Result};
use std::collections::{BTreeMap, HashMap};
use uuid::{uuid, Uuid};

pub(super) const SIGNATURE: &[u8] = b"vhdxfile";
const MIB: u64 = 1 << 20;
const TABLE: usize = 1 << 16;
const METADATA: Uuid = uuid!("8b7ca206-4790-4b9a-b8fe-575f050f886e");
const BAT: Uuid = uuid!("2dc27766-f623-4200-9d64-115e9bfd4a08");
const PARAMS: Uuid = uuid!("caa16737-fa36-4d43-b3b6-33f0aa44e76b");
const SIZE: Uuid = uuid!("2fa54224-cd1b-4876-b211-5dbed83bf4b8");
const LOGICAL: Uuid = uuid!("8141bf1d-a96f-4709-ba47-f233a8faab5f");
const PHYSICAL: Uuid = uuid!("cda348c7-445d-4471-9cc9-e9885251c556");
const DISK_ID: Uuid = uuid!("beca12ab-b2e6-4523-93ef-c309e000c746");
const PARENT: Uuid = uuid!("a8d35f2d-b30b-454d-abf7-d3d84834ab0c");
const LOCATOR_TYPE: Uuid = uuid!("b04aefb7-d19e-4a81-b789-25b8e9445913");

// Only called on fixed-size records or explicitly range-checked slices.
fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

fn guid(b: &[u8], i: usize) -> Uuid {
    Uuid::from_bytes_le(b[i..i + 16].try_into().unwrap())
}

async fn bytes(f: &dyn VirtualFile, off: u64, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0; n];
    read_exact(&DirectRead, f, off, &mut b).await?;
    Ok(b)
}

fn valid_crc(b: &mut [u8], magic: &[u8]) -> bool {
    let crc = u32_at(b, 4);
    b[4..8].fill(0);
    b.starts_with(magic) && crc32c::crc32c(b) == crc
}

// Track physical allocations, including metadata. A BAT entry must not alias
// a header, bitmap, region or another payload block.
#[derive(Clone)]
struct Layout {
    size: u64,
    ranges: BTreeMap<u64, u64>,
}

impl Layout {
    fn claim(&mut self, off: u64, len: u64) -> Result<()> {
        let end = off.checked_add(len).context("VHDX extent overflow")?;
        ensure!(
            len > 0 && off.is_multiple_of(MIB) && len.is_multiple_of(MIB) && end <= self.size,
            "invalid VHDX extent at {off} length {len}"
        );
        ensure!(
            self.ranges
                .range(..end)
                .next_back()
                .is_none_or(|(_, &prev_end)| prev_end <= off),
            "overlapping VHDX extent at {off}"
        );
        self.ranges.insert(off, end);
        Ok(())
    }
}

fn parent_id(b: &[u8]) -> Result<Uuid> {
    ensure!(
        b.len() >= 20 && guid(b, 0) == LOCATOR_TYPE,
        "unsupported VHDX parent locator"
    );
    let count = usize::from(u16_at(b, 18));
    let table_end = 20 + 12 * count;
    ensure!(table_end <= b.len(), "truncated parent locator");
    let text = |off: u32, len: u16| -> Result<String> {
        let off = off as usize;
        let len = usize::from(len);
        ensure!(
            off >= table_end && off <= b.len() && len <= b.len() - off && len.is_multiple_of(2),
            "invalid parent locator string"
        );
        Ok(String::from_utf16(
            &(0..len)
                .step_by(2)
                .map(|i| u16_at(b, off + i))
                .collect::<Vec<_>>(),
        )?)
    };
    let mut parent = None;
    for e in b[20..table_end].as_chunks::<12>().0 {
        let key = text(u32_at(e, 0), u16_at(e, 8))?;
        let value = text(u32_at(e, 4), u16_at(e, 10))?;
        if key == "parent_linkage" {
            ensure!(parent.is_none(), "duplicate parent_linkage");
            parent = Some(Uuid::parse_str(&value)?);
        }
    }
    parent.context("missing VHDX parent_linkage")
}

#[derive(Clone, Copy)]
pub(super) struct Geometry {
    pub(super) size: u64,
    pub(super) sector: u32,

    block: u64,
    pub(super) parent: Option<Uuid>,
}

async fn geometry(f: &dyn VirtualFile, (base, len): (u64, u64)) -> Result<Geometry> {
    let t = bytes(f, base, TABLE).await?;
    ensure!(&t[..8] == b"metadata", "invalid VHDX metadata signature");
    let count = usize::from(u16_at(&t, 10));
    ensure!(count <= 2047, "too many VHDX metadata entries");
    let mut items = HashMap::new();
    let mut spans = Vec::new();
    for e in t[32..32 + 32 * count].as_chunks::<32>().0 {
        let id = guid(e, 0);
        let off = u32_at(e, 16) as u64;
        let n = u32_at(e, 20) as usize;
        ensure!(
            (n == 0 && off == 0)
                || (off >= TABLE as u64 && off + n as u64 <= len && n <= MIB as usize),
            "bad VHDX metadata extent"
        );
        if n != 0 {
            spans.push((off, off + n as u64));
        }
        if !matches!(id, PARAMS | SIZE | LOGICAL | PHYSICAL | DISK_ID | PARENT) {
            ensure!(
                u32_at(e, 24) & 4 == 0,
                "unknown required VHDX metadata {id}"
            );
            continue;
        }
        ensure!(
            items.insert(id, (off, n)).is_none(),
            "duplicate VHDX metadata {id}"
        );
    }
    spans.sort_unstable();
    ensure!(
        spans.windows(2).all(|w| w[0].1 <= w[1].0),
        "overlapping VHDX metadata"
    );
    let item = |id: Uuid, expected: Option<usize>| -> Result<(u64, usize)> {
        let &(off, n) = items
            .get(&id)
            .with_context(|| format!("missing VHDX metadata {id}"))?;
        ensure!(
            expected.is_none_or(|k| k == n),
            "bad VHDX metadata length for {id}"
        );
        Ok((base + off, n))
    };
    let (off, n) = item(PARAMS, Some(8))?;
    let params = bytes(f, off, n).await?;
    let block = u64::from(u32_at(&params, 0));
    let flags = u32_at(&params, 4);
    let (off, n) = item(SIZE, Some(8))?;
    let size = u64_at(&bytes(f, off, n).await?, 0);
    let (off, n) = item(LOGICAL, Some(4))?;
    let sector = u32_at(&bytes(f, off, n).await?, 0);
    let (off, n) = item(PHYSICAL, Some(4))?;
    let physical = u32_at(&bytes(f, off, n).await?, 0);
    item(DISK_ID, Some(16))?;
    ensure!(
        matches!(sector, 512 | 4096)
            && matches!(physical, 512 | 4096)
            && size > 0
            && size <= 64 << 40
            && size.is_multiple_of(u64::from(sector)),
        "invalid VHDX sector or virtual size"
    );
    ensure!(
        block.is_power_of_two() && (MIB..=256 * MIB).contains(&block),
        "invalid VHDX block size"
    );
    let parent = if flags & 2 != 0 {
        let (off, n) = item(PARENT, None)?;
        Some(parent_id(&bytes(f, off, n).await?)?)
    } else {
        None
    };
    Ok(Geometry {
        size,
        sector,

        block,
        parent,
    })
}

fn emit(out: &mut Vec<SegmentMapping>, mut start: u64, mut len: u64, mut phys: Option<u64>) {
    while len > 0 {
        let n = len.min(u64::from(Segment::MAX_LENGTH));
        out.push(SegmentMapping::new(
            start,
            n as u32,
            phys.unwrap_or(NO_PHYSICAL_OFFSET),
            phys.is_none(),
            0,
        ));
        len -= n;
        start += n;
        phys = phys.map(|p| p + n);
    }
}

async fn index(
    f: &dyn VirtualFile,
    layout: &mut Layout,
    (bat, len): (u64, u64),
    g: &Geometry,
) -> Result<ReadOnlyIndex> {
    let blocks = g.size.div_ceil(g.block);
    let sector = u64::from(g.sector);
    // A 1 MiB bitmap covers 2^23 logical sectors, not LSMT sectors.
    let ratio = (1 << 23) * sector / g.block;
    let chunks = blocks.div_ceil(ratio);
    let diff = g.parent.is_some();
    let entries = if diff {
        chunks * (ratio + 1)
    } else {
        blocks + chunks - 1
    };
    ensure!(entries * 8 <= len, "truncated VHDX BAT");
    let mut out = Vec::new();
    for chunk in 0..chunks {
        let first = chunk * ratio;
        let count = (blocks - first).min(ratio);
        let has_bitmap_slot = diff || chunk + 1 < chunks;
        let n = if has_bitmap_slot { ratio + 1 } else { count };
        let b = bytes(f, bat + chunk * (ratio + 1) * 8, (n * 8) as usize).await?;
        let mut bitmap = None;
        let sb = if has_bitmap_slot {
            u64_at(&b, (ratio * 8) as usize)
        } else {
            0
        };
        ensure!(
            sb == 0 || (diff && sb & 0xfffff == 6),
            "invalid VHDX bitmap BAT entry"
        );
        let sb_off = sb & !(MIB - 1);
        if sb != 0 {
            layout.claim(sb_off, MIB)?;
        }
        for i in 0..count {
            let entry = u64_at(&b, (i * 8) as usize);
            let state = entry & 7;
            let off = entry & !(MIB - 1);
            ensure!(
                entry & 0xffff8 == 0,
                "invalid VHDX BAT entry at block {}",
                first + i
            );
            if matches!(state, 1 | 3 | 6 | 7) && off != 0 {
                layout.claim(off, g.block)?;
            }
            let start = (first + i) * g.block;
            let len = g.block.min(g.size - start);
            match state {
                0 => {}
                1..=3 => emit(&mut out, start / 512, len / 512, None),
                6 | 7 => {
                    ensure!(off != 0, "missing VHDX payload offset");
                    if state == 6 {
                        emit(&mut out, start / 512, len / 512, Some(off / 512));
                        continue;
                    }
                    ensure!(diff && sb != 0, "partial VHDX block without bitmap");
                    if bitmap.is_none() {
                        bitmap = Some(bytes(f, sb_off, MIB as usize).await?);
                    }
                    let bits = bitmap.as_ref().unwrap();
                    let first_bit = i * g.block / sector;
                    let mut run = None;
                    for j in 0..len / sector {
                        let bit = first_bit + j;
                        if bits[(bit / 8) as usize] & (1 << (bit % 8)) != 0 {
                            run.get_or_insert(j);
                        } else if let Some(k) = run.take() {
                            emit(
                                &mut out,
                                (start + k * sector) / 512,
                                (j - k) * sector / 512,
                                Some((off + k * sector) / 512),
                            );
                        }
                    }
                    if let Some(k) = run {
                        emit(
                            &mut out,
                            (start + k * sector) / 512,
                            (len - k * sector) / 512,
                            Some((off + k * sector) / 512),
                        );
                    }
                }
                _ => bail!("reserved VHDX BAT state {state}"),
            }
        }
    }
    Ok(ReadOnlyIndex::new(out))
}

pub(super) struct Metadata {
    pub(super) uuid: Uuid,
    layout: Layout,
    bat: (u64, u64),
    pub(super) geometry: Geometry,
}

pub(super) async fn probe(f: &dyn VirtualFile) -> Result<Metadata> {
    let mut layout = Layout {
        size: f.size().await?,
        ranges: BTreeMap::new(),
    };
    layout.claim(0, MIB)?;
    let mut active: Option<Vec<u8>> = None;
    for off in [TABLE, 2 * TABLE] {
        let mut h = bytes(f, off as u64, 4096).await?;
        if !valid_crc(&mut h, b"head") {
            continue;
        }
        if let Some(old) = &active {
            ensure!(u64_at(old, 8) != u64_at(&h, 8), "ambiguous VHDX headers");
            if u64_at(old, 8) > u64_at(&h, 8) {
                continue;
            }
        }
        active = Some(h);
    }
    let h = active.context("no valid VHDX header")?;
    ensure!(
        u16_at(&h, 66) == 1,
        "unsupported active VHDX header version"
    );
    ensure!(guid(&h, 48).is_nil(), "VHDX requires log replay");
    ensure!(u16_at(&h, 64) == 0, "unsupported VHDX log version");
    layout.claim(u64_at(&h, 72), u64::from(u32_at(&h, 68)))?;
    let mut table = None;
    for off in [3 * TABLE, 4 * TABLE] {
        let mut t = bytes(f, off as u64, TABLE).await?;
        if valid_crc(&mut t, b"regi") {
            table = Some(t);
            break;
        }
    }
    let t = table.context("no valid VHDX region table")?;
    let count = u32_at(&t, 8) as usize;
    ensure!(count <= 2047, "invalid VHDX region count");
    let mut regions = HashMap::new();
    for e in t[16..16 + 32 * count].as_chunks::<32>().0 {
        let id = guid(e, 0);
        let off = u64_at(e, 16);
        let len = u64::from(u32_at(e, 24));
        ensure!(
            matches!(id, METADATA | BAT) || u32_at(e, 28) & 1 == 0,
            "unknown required VHDX region {id}"
        );
        layout.claim(off, len)?;
        ensure!(
            regions.insert(id, (off, len)).is_none(),
            "duplicate VHDX region {id}"
        );
    }
    let g = geometry(
        f,
        *regions
            .get(&METADATA)
            .context("missing VHDX metadata region")?,
    )
    .await?;
    Ok(Metadata {
        uuid: guid(&h, 32),
        layout,
        bat: *regions.get(&BAT).context("missing VHDX BAT")?,
        geometry: g,
    })
}

impl Metadata {
    pub(super) async fn load(&self, f: &dyn VirtualFile) -> Result<ReadOnlyIndex> {
        index(f, &mut self.layout.clone(), self.bat, &self.geometry).await
    }
}

#[cfg(test)]
mod tests;
