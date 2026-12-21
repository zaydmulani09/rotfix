# rotfix

![demo](docs/demo.gif)

rotfix repairs compressed files that have a few flipped bits, using only the
checksums that are already stored inside the file. No backup, no parity data,
no second copy. It works on gzip (including .tar.gz), zip, PNG, xz and zstd.

When a disk, a USB stick or a long copy flips a bit inside a .tar.gz, gzip
reports a CRC error and refuses the whole thing. The CRC that caught the error
is also 32 bits of information about where the error is. rotfix uses that
information to find the exact bits that changed, puts them back, and checks
the result by decompressing it fully and comparing the CRC and the length.
If more than one fix fits the checksum, or the search is too wide for 32 bits
to tell a real fix from a lucky one, it says so and does not write a guess.

## Install

Needs a stable Rust toolchain. There are no other dependencies. From a
checkout of this repository:

```
cargo install --path .
```

or `cargo build --release` and copy `target/release/rotfix` somewhere on your
PATH.

## Usage

```
rotfix [options] FILE
```

```
  -o, --output PATH   write the repaired file here (default: FILE with .fixed before the extension)
  -n, --dry-run       find the fix but do not write anything
  -k, --max-flips N   largest number of flipped bits to search for (default 4)
  -b, --burst N       also try bursts up to N bits long in the whole-file scan (default 1)
  -j, --threads N     worker threads (default: all cores)
  -f, --format F      force the format: gzip, zip, png, xz, zstd, bzip2
  -t, --time-limit S  stop searching after S seconds (default 900)
  -q, --quiet         no progress output
      --no-salvage    do not write a salvage file when repair fails

exit status: 0 clean or repaired, 1 unrepairable, 2 ambiguous, 3 usage or I/O error
```

This is the second part of the demo above, copied from the recording: a
2.5 MB .tar.gz with three random flipped bits.

```
$ python3 scripts/flip.py src.tar.gz 3 3
flipped bit 7 of byte 998095
flipped bit 6 of byte 2282662
flipped bit 1 of byte 2485716
$ gunzip -t src.tar.gz
gzip: src.tar.gz: invalid compressed data--crc error
gzip: src.tar.gz: invalid compressed data--length error
$ rotfix src.tar.gz
rotfix: src.tar.gz (gzip, 2543930 bytes)
  1 deflate block(s) have the wrong symbol count for this encoder; errors are inside them
  checking 15 suspect region(s) first (821.1k candidates)
  stream decodes but CRC/length mismatch (length off by -160); scanning 537.5k single-error candidates
  no single-bit fix; scanning 60.7M burst candidates (2 to 8 bits)
  15 suspect region(s); collecting 1.6M local candidates
  local check passes for a fix near byte 2282652; re-analysing with it applied
  1 deflate block(s) have the wrong symbol count for this encoder; errors are inside them
  checking 16 suspect region(s) first (818.5k candidates)
  stream decodes but CRC/length mismatch (length off by -199); scanning 537.5k single-error candidates
  16 suspect region(s); collecting 1.6M local candidates
  local check passes for a fix near byte 998085; re-analysing with it applied
  checking 2 suspect region(s) first (33.3k candidates)
  member ok
  fix: byte 998095 bit(s) 0x80 in deflate data
  fix: byte 2282662 bit(s) 0x40 in deflate data
  fix: byte 2485716 bit(s) 0x02 in deflate data
src.tar.gz: repaired 3 bit(s) in 28.84s, verified, wrote src.fixed.tar.gz
$ sha256sum src.fixed.tar.gz
a6ed2080e5f5dd6e2c735ed2a89c80e5162a8052e2af43ae6ddea0b12790f6f1  src.fixed.tar.gz
```

That seed was picked for the demo because it works. Three random flips are
usually beyond what one CRC-32 can pin down (see Limits): out of the first 10
seeds of `flip.py ... 3 N` on this file, rotfix repaired 3 (seeds 3, 9 and
10) and refused the other 7 without writing a repaired file.

The 52 MB archive in the first part has one flipped bit, which is the common
case for bit rot and takes a few seconds. I also tried three random flips in
that 52 MB archive with six seeds: all six were refused (five "not
repairable", one "ambiguous"), none repaired, none repaired wrongly. At that
size, an error that leaves no trace cannot be found with 32 bits of CRC; see
Limits.

A PNG with a flipped bit in an IDAT chunk:

```
$ rotfix fractal.png
rotfix: fractal.png (png, 233030 bytes)
  chunk 17 IDAT at byte 61674: CRC mismatch, 1 candidate fix(es) from the CRC syndrome
  fix: byte 61878 bit(s) 0x10 in IDAT chunk data
fractal.png: repaired 1 bit(s) in 0.09s, verified, wrote fractal.fixed.png
```

When it cannot prove a fix, rotfix says so, exits with status 1 or 2, writes
no repaired file, and saves what it can vouch for:

```
$ rotfix -q -j 1 -t 600 -o o3.tar.gz t3.tar.gz
t3.tar.gz: not repairable (85.05s)
  wrote the first 140761600 bytes of output, up to the first damage that could be located, to t3.salvage.tar
```

## How it works

### gzip and raw deflate

Most single bit flips inside deflate data are silent: the decoder does not
fail, Huffman codes resynchronise within a few symbols, and you only learn
about the damage from the CRC-32 and length at the end. In my measurements
on GNU gzip output, almost every random flip decoded to the end without an
error. So rotfix cannot rely on the decoder to say where the error is.

What it does instead:

1. **CRC algebra.** CRC-32 is linear over GF(2). If a candidate flip changes
   output byte `i` by `e`, the CRC changes by `e * x^(8(n-1-i))` modulo the
   polynomial, independent of everything else. rotfix decodes the damaged
   stream once, records every token, and runs a reverse pass that gives each
   output byte a "descendant weight": the combined CRC effect of that byte
   plus every later byte that a back-reference copied from it. With that
   table, the CRC change caused by any candidate flip is computed from a
   small local re-decode of a few symbols, without decompressing the file
   again. When the flip also changes the output length, the shift is folded in
   with a precomputed multiplier. Each candidate's predicted CRC is looked up
   in a hash table of targets.
2. **Encoder fingerprints.** zlib and GNU gzip have habits. zlib ends every
   non-final block after exactly 16383 symbols, GNU gzip after a multiple of
   4096 or 32767, and neither ever emits a match that could have been longer
   (`out[q+L] == out[q+L-d]` with `L < 258`). A flip in a literal usually
   creates such a non-maximal match next to it. rotfix finds these
   violations, and also tar headers that are not where the previous header
   said they would be, and uses them as windows where the error must be.
3. **Several errors.** For two to four flips, candidates from the windows
   are combined. The CRC effects of independent changes compose in order
   (`acc_i = acc_{i-1} * x^(8 delta_i) xor E_i`), so pairs and triples are
   checked with a hash lookup per combination. When one error is found by a
   window and confirmed by local checks, rotfix applies it and starts over on
   the rest.
4. **Risk accounting.** A 32-bit CRC gives about 32 bits of evidence. Every
   comparison against a target has a 1 in 2^32 chance of matching by luck.
   rotfix counts the comparisons it makes and refuses to accept a fix if the
   expected number of lucky matches is above 0.3 for a single flip or 0.03
   for several. It would rather say "not repairable" than hand back a file
   whose CRC matches but whose content is wrong.
5. **Verification.** Every accepted fix is checked by a full decompression,
   CRC-32, ISIZE, block symbol counts for known encoders, and the encoder
   rules above. Flips that only touch padding bits after the final block are
   rejected, because they cannot be told apart.

Hard failures (invalid Huffman code, distance too far back, bad block type)
are handled separately: the failure point bounds the error from above, and
every candidate in the window before it is decoded to see whether it gets
past the failure.

The gzip header is not covered by the data CRC, so rotfix fixes the magic
bytes and impossible flag combinations from structure, and fixes flips in the
stored CRC-32 or ISIZE fields directly (a flip in the trailer is found in
microseconds). Multi-member gzip files are repaired member by member.

### zip

The central directory and each local header store the same fields twice
(CRC, sizes, name, method, times). rotfix finds the end-of-central-directory
record even when its signature is damaged, cross-checks the two copies, uses
the Unicode path extra field and the extended timestamp field when present to
decide which copy of a name or time is right, and repairs the compressed data
of each entry with the same deflate engine against the stored CRC and size.

### PNG

Every chunk has its own CRC-32 over its type and data, so damage in a chunk is
found by solving a small GF(2) system directly. Any error that fits in 32
consecutive bits is determined by the CRC difference at each position, so
rotfix keeps the positions where the solution is short (a single flip, a
pair, a burst or a swap of up to 16 bits) and checks each candidate by
decoding. IDAT data is also checked through the zlib stream (Adler-32, the
exact raw size from IHDR, and valid filter bytes on every row). Damaged length
fields and signatures are rebuilt from structure.

### xz

rotfix contains its own LZMA and LZMA2 decoder. Block headers, the index and
the stream footer have their own CRC-32 and are repaired algebraically. Damage
in compressed data is searched per LZMA2 chunk, with decoder snapshots every
512 input bytes so a candidate only re-decodes from the nearest snapshot, and
checked against the block's CRC-32, CRC-64 or SHA-256.

### zstd

rotfix contains its own zstd decoder (FSE, Huffman, sequences, XXH64). The
frame checksum is the low 32 bits of XXH64, which is not linear, so there is
no algebra to lean on. When decoding fails, the failing block bounds the
search and each candidate is decoded and checked. When decoding succeeds but
the checksum does not match, rotfix can only search the whole frame
exhaustively, which it does for small frames.

### Salvage

If no fix can be proven, rotfix writes the decompressed bytes it can vouch
for, up to the first damage it could locate (cut back to the previous tar
member boundary for tarballs), to `FILE.salvage.tar` or similar.

## Measured results

Produced by `python3 bench/run.py` and `python3 bench/table.py` (4,134 trials in
total). The test files are built by the script from the machine's own
`/usr/include` and Python sources: a tarball compressed with GNU gzip -6 and
with Python's zlib, zip files written by Info-ZIP `zip` and by Python's
`zipfile` (which stores without compression by default), a 1024x768 PNG from
Pillow (6 IDAT chunks), a 1280x720 PNG from ffmpeg (26 IDAT chunks), and the
tarball as .xz and .zst. Each trial corrupts a fresh copy with a seeded random
generator and runs `rotfix -j 1` with a time limit of 120 s (300 s for two
flips in gzip, 180 s for three or four). "Repaired exactly" means the output's
sha256 equals the original file's. "Wrong output" counts every time rotfix
wrote a file that did not match: it is zero in every row. "Damage not
detectable" means at least one flip landed in a byte that no checksum or
second copy covers, so the file could not be told apart from a valid one
(rotfix fixed the rest). Times are wall clock on a shared 4-core Linux box
that was running other jobs at the same time.

| file | damage | trials | repaired exactly | refused or not repairable | damage not detectable | wrong output | median time when repaired |
|---|---|---|---|---|---|---|---|
| gzip (GNU gzip -6) (74 kB) | 1 flip | 300 | 300 (100%) | 0 | 0 | 0 | 0.14 s |
| gzip (GNU gzip -6) (74 kB) | 2 flips | 40 | 18 (45%) | 22 | 0 | 0 | 23 s |
| gzip (GNU gzip -6) (74 kB) | 3 flips | 20 | 4 (20%) | 16 | 0 | 0 | 57 s |
| gzip (GNU gzip -6) (74 kB) | 4 flips | 10 | 0 (0%) | 10 | 0 | 0 | - |
| gzip (GNU gzip -6) (74 kB) | 8-bit burst | 40 | 37 (92%) | 3 | 0 | 0 | 13 s |
| gzip (GNU gzip -6) (74 kB) | byte swap | 100 | 98 (98%) | 2 | 0 | 0 | 0.11 s |
| gzip (Python zlib) (74 kB) | 1 flip | 200 | 200 (100%) | 0 | 0 | 0 | 0.16 s |
| gzip (Python zlib) (74 kB) | 2 flips | 30 | 17 (57%) | 13 | 0 | 0 | 17 s |
| gzip (Python zlib) (74 kB) | 3 flips | 10 | 2 (20%) | 8 | 0 | 0 | 37 s |
| gzip (Python zlib) (74 kB) | 8-bit burst | 20 | 19 (95%) | 1 | 0 | 0 | 12 s |
| gzip (Python zlib) (74 kB) | byte swap | 50 | 46 (92%) | 4 | 0 | 0 | 0.15 s |
| zip (Info-ZIP) (71 kB) | 1 flip | 300 | 268 (89%) | 9 | 23 | 0 | 0.01 s |
| zip (Info-ZIP) (71 kB) | 2 flips | 100 | 80 (80%) | 4 | 16 | 0 | 0.02 s |
| zip (Info-ZIP) (71 kB) | 3 flips | 60 | 42 (70%) | 5 | 13 | 0 | 0.03 s |
| zip (Info-ZIP) (71 kB) | 4 flips | 60 | 37 (62%) | 9 | 14 | 0 | 0.06 s |
| zip (Info-ZIP) (71 kB) | 8-bit burst | 60 | 40 (67%) | 15 | 5 | 0 | 0.26 s |
| zip (Info-ZIP) (71 kB) | byte swap | 60 | 42 (70%) | 16 | 2 | 0 | 0.01 s |
| zip (Python zipfile) (86 kB) | 1 flip | 200 | 199 (100%) | 0 | 1 | 0 | 0.00 s |
| zip (Python zipfile) (86 kB) | 2 flips | 60 | 46 (77%) | 14 | 0 | 0 | 0.01 s |
| zip (Python zipfile) (86 kB) | 8-bit burst | 40 | 6 (15%) | 34 | 0 | 0 | 0.45 s |
| zip (Python zipfile) (86 kB) | byte swap | 40 | 12 (30%) | 28 | 0 | 0 | 0.01 s |
| png (Pillow) (337 kB) | 1 flip | 500 | 500 (100%) | 0 | 0 | 0 | 0.19 s |
| png (Pillow) (337 kB) | 2 flips | 200 | 200 (100%) | 0 | 0 | 0 | 5.21 s |
| png (Pillow) (337 kB) | 3 flips | 200 | 193 (96%) | 7 | 0 | 0 | 7.03 s |
| png (Pillow) (337 kB) | 4 flips | 200 | 150 (75%) | 50 | 0 | 0 | 15 s |
| png (Pillow) (337 kB) | 8-bit burst | 100 | 99 (99%) | 1 | 0 | 0 | 0.20 s |
| png (Pillow) (337 kB) | byte swap | 100 | 95 (95%) | 5 | 0 | 0 | 0.18 s |
| png (ffmpeg) (106 kB) | 1 flip | 300 | 300 (100%) | 0 | 0 | 0 | 0.01 s |
| png (ffmpeg) (106 kB) | 2 flips | 150 | 150 (100%) | 0 | 0 | 0 | 0.01 s |
| png (ffmpeg) (106 kB) | 3 flips | 150 | 150 (100%) | 0 | 0 | 0 | 0.01 s |
| png (ffmpeg) (106 kB) | 4 flips | 150 | 148 (99%) | 2 | 0 | 0 | 0.01 s |
| png (ffmpeg) (106 kB) | 8-bit burst | 60 | 60 (100%) | 0 | 0 | 0 | 0.01 s |
| png (ffmpeg) (106 kB) | byte swap | 60 | 58 (97%) | 2 | 0 | 0 | 0.01 s |
| xz (xz -6) (34 kB) | 1 flip | 40 | 40 (100%) | 0 | 0 | 0 | 3.66 s |
| xz (xz -6) (34 kB) | 2 flips | 12 | 0 (0%) | 12 | 0 | 0 | - |
| xz (xz -6) (34 kB) | 8-bit burst | 15 | 0 (0%) | 15 | 0 | 0 | - |
| xz (xz -6) (34 kB) | byte swap | 15 | 0 (0%) | 15 | 0 | 0 | - |
| zstd (zstd -3) (42 kB) | 1 flip | 40 | 18 (45%) | 22 | 0 | 0 | 12 s |
| zstd (zstd -3) (42 kB) | 2 flips | 12 | 0 (0%) | 12 | 0 | 0 | - |
| zstd (zstd -3) (42 kB) | 8-bit burst | 15 | 0 (0%) | 15 | 0 | 0 | - |
| zstd (zstd -3) (42 kB) | byte swap | 15 | 0 (0%) | 15 | 0 | 0 | - |

The 50 MB case from the demo: one random flip in the 54,127,762 byte
tarball is repaired in 7 to 14 seconds. Three random flips in that file were
refused in all six seeds I tried (see Limits for why).

## Limits

- **32 bits of evidence.** A gzip member has one CRC-32 and a length for the
  whole stream. Finding one flipped bit among 400 million (a 50 MB file) needs
  about 29 bits, so one flip is easy. Three flips anywhere in 50 MB need about
  84 bits, far more than the CRC holds. rotfix gets the rest from structure
  (encoder habits, tar headers, decoder failures), which works when each
  error leaves a trace. A flip that changes one literal into another
  plausible literal leaves no trace; if two such flips are present, rotfix
  cannot locate them and refuses. In the benchmark this is why the gzip
  success rate drops from 100% at one flip to about half at two and a fifth
  at three, and why four flips in gzip were never repaired.
- **Refusing is the point.** Every row of the table above has a wrong-output
  count, which is the number of times rotfix wrote a file whose sha256 differed from
  the original. During development the benchmark did catch false fixes: two
  different bit patterns can decode to the same bytes (a copy from a farther
  position with the same content), and zip metadata copies were sometimes
  resolved in the wrong direction. Those are now detected (gzip and zlib at
  levels 4 to 9 always use the closest match, so a repair that skips a closer
  one is rejected) or refused (zip copies that disagree with no evidence for
  either side). The final run has zero.
- **Undetectable damage.** Some bytes are not covered by any checksum or
  second copy: zip external attributes, "version made by", the access time in
  a local extended timestamp, most of the gzip header (mtime, OS, the
  original file name). A flip there is invisible to rotfix and to
  unzip/gunzip alike, so rotfix reports the file as clean.
- **zstd.** The frame checksum is 32 bits of XXH64, which is not linear. When
  a flip makes decoding fail, the failing block bounds the search. When it
  does not, there is no way to locate it short of trying every position with
  a full decode, which rotfix only does for small frames. In the benchmark
  45% of single flips were repaired and none of the multi-bit cases.
- **xz.** Compressed data is searched by brute force per LZMA2 chunk, with
  decoder snapshots. Single flips work (40 of 40, a few seconds each). Two
  flips, bursts and byte swaps are not searched and are refused.
- **bzip2** is detected but not repaired. bzip2 has a CRC per 900 kB block and
  a combined CRC, but a flip inside the Huffman/MTF/BWT pipeline gives no
  location hint and each candidate needs an inverse BWT of the whole block.
  bzip2recover from the bzip2 package can split out the intact blocks.
- **Time.** Single flips take well under a second on small files and a few
  seconds on 50 MB files. Multi-error searches on large files can take
  minutes; the default limit is 900 seconds (`-t`).
- **Stored zip entries** (no compression, Python's `zipfile` default) only
  have the entry's CRC-32 to go on, with no decoder to double check a
  candidate. rotfix only searches as wide as the CRC can safely cover, so
  bursts and byte swaps in large stored entries are mostly refused.
- **Encoders.** The encoder-habit checks are tuned on GNU gzip and zlib (and
  what is built on zlib: Python, libpng, Pillow, ffmpeg), checked against
  Info-ZIP output too, and turn themselves off when a stream does not follow
  them. Streams from other deflate encoders (7-Zip, zopfli, libdeflate) still
  get the CRC algebra but fewer hints about where errors are.

## Other tools

- [gzrt (gzip recovery toolkit)](https://www.urbanophile.com/arenn/coding/gzrt/gzrt.html)
  skips past damage in a gzip file and resumes decompression further on. It
  recovers the data after the damage but does not fix the damaged part, and
  the output is not byte-identical to the original.
- [bzip2recover](https://cgit.freebsd.org/src/plain/contrib/bzip2/bzip2recover.c)
  splits a bzip2 file into its 900 kB blocks so the undamaged ones can be
  decompressed. Same idea: salvage, not repair.
- `zip -FF` from [Info-ZIP](https://infozip.sourceforge.net/) rebuilds a
  damaged central directory from the local headers. It does not touch
  damaged compressed data.
- [crc-correction](https://docs.rs/crc-correction) is a Rust crate that
  fixes small bit errors in a buffer covered by a CRC. It works on the
  protected bytes directly, so it cannot be used on compressed data whose
  CRC covers the decompressed output.
- Ralf Brown, [Reconstructing Corrupt DEFLATEd Files](https://dfrws.org/sites/default/files/session-files/2011_USA_paper-reconstructing_corrupt_deflated_files.pdf)
  (DFRWS 2011) recovers content from deflate streams that are missing their
  start, using language models to fill unknown back-references. It targets
  forensic recovery of partial files rather than exact repair.

## Tests

`cargo test --release` runs the unit tests and integration tests that build
real files with gzip, Python zlib, Info-ZIP zip, Python zipfile, Pillow, xz
and zstd, damage them in specific places (data, CRC field, ISIZE, header
flags, dynamic Huffman header, stored blocks, multi-member gzip, zip
local/central fields, PNG IHDR and lengths, xz headers, index and footer,
zstd magic and checksum) and check that the repaired file is byte-identical
to the original. The benchmark lives in `bench/run.py`.

## License

MIT
