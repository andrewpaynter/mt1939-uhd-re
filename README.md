# MT1939 UHD Reverse-Engineering Project

> ## ⚠️ WARNING — READ THIS FIRST ⚠️
>
> **This project modifies the firmware of an optical disc drive. Writing modified firmware to a drive can PERMANENTLY BRICK IT (turn it into a paperweight). It can also void your warranty and may be illegal in your jurisdiction.**
>
> - **This does NOT make UHD discs readable.** The firmware patch was flashed and run on a drive (recoverably) and it fixes the disc *classification* step — but a 4K UHD disc still does not read, because of a deeper read-channel wall (see [FINDINGS §5–6](FINDINGS.md)). Eight further test builds (v2, v3a–v3g), most of them guided by the UHD handling in the UHD-capable MT1959 firmware, did not get past it either. Booting a patched image is **not** the same as "it works," and it is certainly not the same as "it is safe to flash on your drive."
> - **These are research notes, not a how-to guide.** There are deliberately **no step-by-step flashing instructions** here.
> - **If you flash anything based on this, you do so entirely at your own risk.** The authors accept **no responsibility** for bricked drives, lost data, voided warranties, or legal consequences. Have a hardware SPI programmer (e.g. CH341A + SOIC-8 clip) and a known-good firmware backup *before* you ever consider writing to a drive.
> - **This is a hobby/learning project with an uncertain outcome.** It may never produce a working UHD-capable drive.
>
> If you don't fully understand the risks, **do not flash anything.** Just read.

---

## What this is

A hobby reverse-engineering project investigating **why an LG WH16NS40 Blu-ray drive built on the MediaTek MT1939 controller refuses to read 4K Ultra HD Blu-ray discs**, and whether a firmware change could fix it. The drive reads regular Blu-rays fine; it rejects UHD discs *before the OS ever sees them*.

The commonly repeated answer online is just "MT1939 can't do UHD, you need an MT1959 drive" — with **no public explanation of the actual mechanism.** This project set out to find the real reason, as a learning exercise. Even a well-documented "here is exactly where and why it stops" is the goal; a working drive is a bonus and is not guaranteed.

## What we've found so far

1. **Root cause (the novel part).** The refusal is a **firmware disc-identification bug, not a hardware limitation.** The drive measures a UHD disc's 3 data layers correctly, provisionally guesses "recordable BDXL" (like any 3-layer disc), and then a **shortcut in the firmware sends every ≥3-layer disc straight to a *recordable*-style disc-info read, skipping the "pressed vs. recordable" test** that normal discs go through. A pressed UHD disc has no recordable wobble-groove addressing, so that read fails → retries → "incompatible medium." Full addresses and the event-by-event trace are in [`FINDINGS.md`](FINDINGS.md).
2. **Firmware integrity = AES-128-CMAC.** Each firmware segment is protected by a 128-bit digest the drive verifies in hardware (and re-checks every boot). It is **AES-128-CMAC** under a **public, fixed integrity key** (identified from the community crate `mediatek-optical`, see Credits, and independently re-verified against our own firmware dump). Because the key is public, patched-segment digests can be regenerated — so a modified image can be made acceptable to the drive.
3. **A firmware patch — flashed and validated on real hardware.** A ~64-byte firmware routine runs the drive's *own* pressed-vs-recordable test on 3-layer discs and reclassifies a pressed one as a 3-layer BD-ROM. It assembles, re-signs (§2 made that possible), and was **flashed to the drive and run** — fully recoverable, boot block never touched. On hardware, it does exactly what it should: a UHD disc that stock firmware rejects outright is now **correctly identified as a pressed 3-layer BD-ROM and routed to the right read path.** The classification half of the problem is firmware, and it's fixed.
4. **The real wall, located.** With classification fixed, the failure moves to the physical read: the drive never gets a readable signal from a UHD disc, neither at the disc-info zone nor anywhere in the data zone (the hardware "read-ready" bit never sets). A UHD disc is the *only* medium that is both **pressed** and **33 GB/layer**, a combination that postdates the chip. The drive reads 25 GB/layer pressed and 33 GB/layer *recordable*, but not 33 GB/layer *pressed*.
5. **Side-by-side with a UHD-capable MT1959 firmware.** LG's official WH16NS60 updater contains a plaintext MT1959 image. It uses the **same register map and largely the same low-level code** as MT1939, plus about 54 UHD-only branches that MT1939 doesn't have (UHD media classes, a dedicated pressed-UHD front-end profile, an inner-zone mode, UHD speed rows). We ported the ones on the identification path to MT1939 step by step, **flashed and tested seven builds (v3a–v3g; one of them a pure trace)**, and confirmed from the drive's log that each change was in force. **None produced a single successful read.** We first read this as most likely a **silicon** limit — but a later decompilation walked that back (item 6, [FINDINGS §12](FINDINGS.md)): those builds each changed a single parameter, and only a couple of MT1959's ~50 UHD-class code paths had actually been replicated. Details: [FINDINGS §6](FINDINGS.md).

6. **Full decompilation (Ghidra), and one lead left.** Both firmwares were then fully decompiled (≈4,800 functions for MT1939, ≈6,700 for MT1959). The C confirms the classifier, the missing pressed-triple-layer case, and that both chips gate the read on the *same* hardware read-ready bit. It also surfaced something the parameter-porting (item 5) could not have covered: **MT1959 runs an adaptive read-channel *equalizer calibration* inside the disc-info read loop — tuning the read channel while watching the read-ready bit — and MT1939 has no such calibration routine or call site there.** That is read-path *structure*, not a value, so the v3 experiments could not have reproduced it. **A quantitative differential then weakened the silicon conclusion** ([FINDINGS §12](FINDINGS.md)): MT1959 branches on the UHD class in ~50 code sites to MT1939's 0, of which the project has replicated ~2; MT1939 even skips its *own* read-channel calibration on a UHD disc (a second firmware omission); and no hardware capability MT1939 lacks has ever been found. So the read block is **unresolved, now leaning toward an unfinished firmware port rather than silicon.** A 12-byte patch (**v4**) that enables MT1939's own calibration for UHD is built but untested.

This turns "MT1939 can't do UHD" from folklore into a specific, instrumented answer: classification is a fixable firmware bug; the read block is **not yet pinned to firmware or silicon**, and most of MT1959's UHD handling has never been replicated on MT1939.

## Scope & ethics (important)

This project is strictly about **interoperability / disc identification** — getting a drive the owner owns to *recognise and mount* a disc the owner owns.

**Explicitly out of scope, and not worked on here:** AACS / AACS 2.0, bus encryption, drive authentication/certificates, device or host keys, Volume IDs, decryption, or any "read the protected content without authorisation" path. Disc *decryption* is the business of licensed software (e.g. MakeMKV) under the user's own licence, for discs they own — this project does not touch it. **Do not use this work to circumvent copy protection or to pirate content.**

The repository intentionally **does not include** LG's copyrighted firmware binaries. To reproduce the analysis you must dump the firmware from **your own drive**.

## Repository layout

```
FINDINGS.md               Technical write-up: root cause, integrity scheme, candidate fix, addresses.
ghidra/                   Full-decompilation pipeline (Ghidra 12.2 headless; see FINDINGS §9).
  Dockerfile              Ghidra 12.2 + JDK 25 image.
  PrepAnalysis.java       Pre-script: vector seeding + per-image analyzer settings.
  SeedThumbProc.java      Post-script: named anchors, Thumb-prologue sweep, orphan-code wrapping.
  ExportDecomp.java       Post-script: emits decompiled C + disassembly + function index.
mt1939/
  re/                     Static-analysis tooling (Python, runs in Docker; see re/Dockerfile).
    fw.py                 Firmware disassembly/search helpers (Capstone).
    cmac.py               AES-128-CMAC verify + re-sign of the firmware integrity table.
    buildpatch.py         Assembles the patched images (offline; writes to out/). Each experiment
                          (v2, v3a–v3g) is a flag, default off; see FINDINGS §6.
    segtable.py           Parses the firmware integrity/segment table.
    mtkunpack.py          Unpacks MT1959's compressed code overlay (Huffman + LZ77 + BL fixup).
    xmatch.py, mmio.py    MT1939 ↔ MT1959 function matcher; MMIO register census.
    typechecks.py, uhdsites*.py   Census of disc-type tests (finds MT1959's UHD-only branches).
    veneers.py            Resolves MT1959 ARM stubs/veneer chains.
    dspparams.py, halmap.py, hwregs.py, regfields.py, argdiff.py   Register/HAL mapping helpers.
    cmdtables.py, xref.py, digesttest.py, _aescore.py, run
  scratch/                Small single-purpose analysis scripts (callers, front-end writes,
                          log-record counting with newrecs.py, ...).
  logparse.py             Decoder for the drive's internal event-log records.
  *.sh                    Drive dump/log helper scripts (read-only; require your own drive).
  dumps/   (gitignored)   Your own firmware dump goes here — NOT distributed.
  logs/    (gitignored)   Drive event/DRAM logs — NOT distributed.
  out/     (gitignored)   Build artifacts (reproducible from buildpatch.py).
  mt1959/  (gitignored)   MT1959 comparison firmware — extract it yourself from LG's official
                          WH16NS60 updater. For analysis only: NEVER flash it to an MT1939 drive.
```

## Reproducing the static analysis (no drive writes)

1. Dump your own drive's 2 MB firmware to `mt1939/dumps/dumpA_0-2M.bin` (read-only; see the notebook for the vendor READ BUFFER method, or use an SPI programmer).
2. Build the analysis container: `docker build -t mt1939-re mt1939/re`.
3. Run tools, e.g. verify the integrity table: `mt1939/re/run re/cmac.py`.
4. Optional full decompilation to C: see [`ghidra/README.md`](ghidra/README.md) (Ghidra 12.2 headless).

All analysis is **read-only** against a firmware dump. The build/patch tools only ever write to `mt1939/out/` — **they never touch a drive.**

## Credits

- **The AES-128-CMAC firmware-integrity scheme and public key** come from **[`mediatek-optical`](https://github.com/MattJackson/mediatek-optical) by MattJackson** (file `src/envelope/image/cmac.rs`). This project independently re-verified it against its own dump.
- Prior reverse-engineering of the same MT1939 controller: **[`coastermelt`](https://github.com/scanlime/coastermelt)** (scanlime) and **[`optical-disc-drive-re`](https://github.com/cyrozap/optical-disc-drive-re)** (cyrozap).
- The **MakeMKV community** forums for firmware/flashing context (LibreDrive, SDFtool Flasher, the UHD drives guide), and for the description of MediaTek's packed code-overlay format that `mtkunpack.py` reimplements.

## License

See [`LICENSE`](LICENSE). Firmware binaries are **not** covered and are **not** included — they remain the copyright of their respective owner.
