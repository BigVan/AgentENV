# Read-only VHDX layers in OverlayBD

List immutable lowers in `image.json` from oldest to newest. For example, use a fixed or dynamic base with an SGZIP-compressed differencing disk:

```json
{
  "lowers": [
    {"file": "base.vhdx"},
    {"file": "layers/child.vhdx.gz", "compression": {
      "algorithm": "sgzip", "index": "child.vhdx.json"
    }}
  ]
}
```

`file` is relative to `image.json`; a relative `compression.index` is resolved beside the data file (here `layers/child.vhdx.json`). Absolute paths also work. Omit `compression` for an uncompressed file. OverlayBD detects VHDX by the `vhdxfile` signature, not the extension.

## Chain semantics

`open_files_ro` requires each differencing disk's `parent_linkage` to match the immediately preceding layer's UUID (the active header's `DataWriteGuid` for VHDX). Capacities must match. VHDX parents must also match the logical sector size, but payload block sizes may differ. A sealed native LSMT layer can be a parent. A VHDX base must be bottommost. OverlayBD does not follow parent paths or replay dirty logs. `open_file_ro` alone exposes only one layer: inherited ranges read as zero.

Opening checks header and region table checksums and builds an index from metadata, the BAT and required sector bitmaps. Fully present blocks map to the file; partially present blocks map only set bits. Clear bits and absent blocks inherit data. Undefined, zero and unmapped blocks explicitly mask lower data. Both 512-byte and 4096-byte logical sectors translate to 512-byte LSMT units.

Use a native writable upper for copy-on-write. Snapshot and restack leave the VHDX unchanged. Compaction produces native LSMT, not VHDX. As with [QCOW2](qcow2-layers.md), mixed stacks bypass the native premerged index cache.

## SGZIP and object storage

With the OSS backend configured, use full `s3://` or `oss://` object URLs for both data and index:

```json
{"lowers": [
  {"url": "s3://images/base/disk.vhdx"},
  {"url": "s3://images/child/disk.vhdx.gz", "compression": {
    "algorithm": "sgzip", "index": "s3://images/child/disk.vhdx.json"
  }}
]}
```

Only the rclone SGZIP profile (`Mode: 2`, 1 MiB restart segments) is supported, not ordinary gzip. The JSON sidecar is limited to 64 MiB and loaded into memory. If supplied, `size` is the compressed object length. `overlaybd::sgzip::open_sgzip_adaptor` exposes uncompressed offsets and decodes segments on demand. Random reads do not verify the whole-stream CRC or MD5.

Global `gzipCacheConfig.enable` defaults to false. When enabled, the file cache configured by `cacheConfig` stores decoded segments instead of compressed bytes. The key includes the canonical local path or full object URL and a digest of the index. Never overwrite published data or indexes; use new paths for new versions.

## Verification

```sh
cargo test -p overlaybd --lib -- vhdx sgzip
# Fixed and dynamic full-disk comparisons; requires qemu-img and qemu-io.
cargo test -p overlaybd --test qcow2_chain vhdx -- --ignored
```
