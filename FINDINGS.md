# MT1939 UHD Findings

A technical account of reverse-engineering why an LG WH16NS40 (MediaTek **MT1939** controller, firmware 1.00) refuses 4K Ultra HD Blu-ray discs — and how far that refusal can be pushed back. This includes a firmware patch that was **built, flashed, and run on real hardware** (fully recoverable), which fixes the drive's disc *classification*, plus a precise identification of the one remaining wall.

The short version: the common wisdom is "MT1939 can't do UHD, nobody knows why." We now know why — in instrumented detail — and we proved on hardware that a big part of it is a *firmware* decision, not a hardware one. The rest, actually reading the disc, did not move even after porting the UHD-specific settings of a UHD-capable MT1959 firmware (§6), which points to the chip itself.

> Addresses below are flash/CPU offsets in the 2 MB firmware image (code runs execute-in-place, so file offset = CPU address). The controller is 32-bit ARM, mostly Thumb. All static analysis is read-only against a dump from the drive; the one hardware write (the firmware flash) is described in §4 and was fully recoverable. **See the [WARNING in the README](README.md) before doing anything with this.**

## 1. Root cause: a firmware disc-identification bug

The drive physically measures a UHD disc's three data layers correctly. The refusal is in how the firmware **classifies** the disc:

- A provisional type is assigned from the measured **layer count** (voting classifier `0x1326E2`): 3 layers → **E8** ("BD-R XL triple layer"), as for *any* 3-layer disc.
- At **`0x68F96`** a **BDXL shortcut** fires: for any disc with `(type & 0xC8) == 0xC8` (≥3 layers) it jumps **straight to the recordable-style disc-ID decoder `0x10A10A`**, **skipping the pressed-vs-recordable test `0x134C9E`** that single/dual-layer discs go through.
- That pressed test computes a reflectivity ratio and reclassifies a disc as **pressed** (BD-ROM: `C0` single, `C4` dual) — but it has **no triple-layer (`C8`) case**, and its caller only lets `F0`/`F4` reach it.
- So a pressed 3-layer BD-ROM (a UHD "BD-100") stays typed **E8** and is read the **recordable** way — seeking disc-info by wobble/ADIP addresses a pressed disc doesn't have. Result: seek failures, retries, and SCSI sense **`02/30/00` "incompatible medium."**

This was confirmed by capturing the drive's own 128 KB internal event-log ring and diffing a working disc against a UHD disc, event by event.

## 2. Firmware integrity = AES-128-CMAC (and how we can re-sign)

Each firmware segment is protected by a 128-bit digest the drive verifies in hardware (register block `0x04063000`) during an update **and re-checks at every boot**. The digests live in a table at image offset **`0x10400`** (16 entries × 28 bytes: `{enabled, start, end, 16-byte digest}`).

The algorithm is **AES-128-CMAC** (RFC 4493, zero IV) under a **public, fixed integrity key** — not a secret, not an AACS key. The per-segment input is `image[start..=end]` with each 16-byte block byte-reversed, and the output digest byte-reversed before storage. This scheme was identified from the community crate [`mediatek-optical`](https://github.com/MattJackson/mediatek-optical) and then **independently re-verified** here — `re/cmac.py` reproduces all four stored digests exactly and can **re-sign** a modified image so the drive accepts it. This is what makes patching the firmware possible at all.

## 3. The classification fix (a small firmware patch)

Because only the shortcut path reaches identification with a 3-layer provisional type, a single hook suffices. `re/buildpatch.py` produces an image that:

- replaces the `bl 0x10A10A` at **`0x68FB2`** with a call to a ~64-byte routine in free space (`0x1A9C00`);
- the routine temporarily sets the type to `F4`, runs the drive's **own** pressed-test (`0x134C9E`), then **remaps the result**: `C4 → C8` (a pressed 3-layer BD-ROM) or `F4 → E8` (a genuine recordable BDXL disc — restored, no regression);
- calls the original decoder and returns.

The decoder, disc-info read, and per-media SCSI command tables already route `C8` like `C4` once the type byte is set, so no further edits are needed for identification. The image is re-signed (§2) and passes all four CMAC records.

## 4. Flashed and validated on real hardware

The patch was **flashed to the drive and run** (via `makemkvcon rawflash main` with the public integrity re-signing; the drive's pre-2020 firmware accepts cleartext images). Key results:

- **The modified firmware was accepted and booted.** The drive came up normally (not in recovery mode), and a read-back confirmed the live flash matched the patched image byte-for-byte with all CMAC records valid.
- **The boot block (`0x0–0xFFFF`) was never written** — the updater programs from offset `0x10000` by default — so the flash was fully recoverable throughout (see §5).
- **The classification fix works.** With a UHD disc (BD-100) inserted, the event log shows the fix execute end-to-end: the shortcut fires → our routine runs the reflectivity pressed-test → it correctly judges the disc **PRESSED** (measured ratio 0.64 < threshold 0.76) → the type is set to **C8** → and the drive takes the **BD-ROM disc-info read path**, exactly like a normal pressed disc.

In other words: stock firmware rejects a UHD disc outright at classification; the patched firmware **correctly identifies it as a pressed 3-layer BD-ROM and attempts to read it.** That half of the problem is firmware, and it's fixed.

## 5. The one remaining wall: reading *pressed* 33 GB/layer data

With classification fixed, the failure moves one layer deeper — to the physical disc-info read. On the UHD disc, the drive seeks to the correct disc-info location and issues the read, but the hardware "read-ready" status (`0x04206080` bit 14) never asserts (read routine `0x10377C` returns error), with tracking position errors at the disc-info zone. A side-by-side with a working 2-layer disc shows them identical up to the read command, then diverging: the working disc returns read-OK and decodes its disc-info; the UHD disc returns read-fail and retries.

The reason is a genuinely novel observation. Consider what the drive *can* read:

| | pressed (pits) | recordable (grooves) |
|---|---|---|
| **25 GB/layer** | ✅ standard BD-ROM | ✅ BD-R/RE |
| **33 GB/layer** | ❌ **UHD BD-ROM** | ✅ BDXL (BD-R/RE XL) |

A 4K UHD disc is the **only** medium that is both **pressed** and **33 GB/layer** — and that combination did not exist when the MT1939 was designed. The drive has 33 GB/layer read capability, but only in its **recordable** read path (which navigates by the wobble groove a pressed disc lacks, so it can't be reused for pressed media). Its **pressed-pit** read path was only ever tuned for 25 GB/layer.

The first hypothesis was a **missing read-channel/servo parameter set** for the pressed-33 GB combination rather than an optical limit: the laser resolves 33 GB/layer marks either way (reading BDXL requires it), so perhaps only the pressed-media equalizer/tracking configuration was never tuned for the denser pits. We tested the most concrete candidate parameter (a focus-mode bit the recordable path sets and the pressed path doesn't); it flashed and ran cleanly but did not change the outcome.

Those parameters live in **undocumented hardware registers** (servo/front-end blocks in the `0x04030000`/`0x040b0000`/`0x040c0000` ranges) with no public datasheet. With MT1939 firmware alone there was no well-motivated change left to try. §6 describes how the UHD-capable MT1959 firmware was then used as a stand-in for that datasheet, and what testing it showed.

## 6. Comparison with MT1959, and porting its UHD handling (v3a–v3g)

**Getting a reference.** LG's own WH16NS60 (MT1959) updaters are still published on LG's support site. Inside each `.exe`, a resource holds a ZIP with every 16-bit word byte-swapped; un-swapping it gives a **plaintext 2 MB MT1959 image** with the same layout and the same AES-CMAC integrity scheme as ours (`re/cmac.py` verifies all four of its records). Part of its code is a compressed overlay, which `re/mtkunpack.py` unpacks. This firmware is used **only for static comparison**; flashing MT1959 firmware onto an MT1939 drive would brick it.

**What the comparison shows.**
- **Same silicon interface.** Of ~1,400 hardware registers each firmware touches, 1,343 are shared. The low-level servo/front-end accessors are instruction-identical, and the disc-info block read is the same routine with the same read-ready check (MT1939 `0x10377C` ≡ MT1959 `0x851A2`). So whatever makes MT1959 succeed is set up *before* that read.
- **Explicit UHD media classes.** MT1959 tests for `(type>>2)==0x32` (C8–CB, pressed 3-layer) and `type==0xC7` (very likely UHD dual-layer, BD-66) at ~54 places. MT1939 has none of these tests.
- **UHD-specific behaviour on the identification path** (each one found, ported to MT1939, flashed and tested):

| Build | What it changed on MT1939 (only for pressed 3-layer discs) | Result on a UHD disc |
|---|---|---|
| v3a | Classify as a standard dual-layer BD-ROM (C4) instead of C8, approximating MT1959's "inner-zone mode", which treats a UHD's lead-in area like standard BD | Still no read |
| v3b | Probe the **data zone** (PSN 0x100000) instead of the disc-info zone, as MT1959 locks there first | **No lock anywhere on the disc**, so the problem isn't specific to the inner zone |
| v3c | MT1959's UHD spindle-speed row | No effect: that speed routine doesn't run during identification |
| v3d | Trace only: log spindle rpm and read clock at each read | MT1939 already spins and clocks a C8 disc exactly as MT1959 does a UHD disc (3100 rpm at the disc-info read, same ×23 clock formula) |
| v3e | Density-compensated rpm for the disc-info read | Change in force; still no read |
| v3f | MT1959's **dedicated pressed-UHD front-end profile** (MT1939 gave pressed 3-layer discs the recordable BD-R XL profile) | Values confirmed in force at every attempt; still no read |
| v3g | The rest: UHD values in the retry/search routine, a measurement setting, the servo-profile selector MT1959 uses for UHD, and its register bit changes | Every hook confirmed firing; still no read |

Every build was flashed the same recoverable way as §4 (boot block never written, live flash read back and verified), and each change was confirmed from the drive's own event log before its result was counted. Normal discs were unaffected throughout: every change is gated on the pressed 3-layer type.

**Also checked, not ported:** MT1959's UHD read-channel coefficient tables. Its UHD rows differ from its normal BD-ROM rows in only a few entries (none at the lowest speed setting), and they appear to be applied only after identification. Still unported: a layer-2 calibration call, a layer-order table and an alternate front-end branch. None of these looks like it would turn "no signal at all" into a successful read.

**Conclusion (revised 2026-11-29 — see §12).** MT1939 matches MT1959's UHD handling on the
*parameters* found along the identification path, and still never gets a readable signal from a
pressed 33 GB/layer layer. We *originally* read this as most likely a **silicon** limit. A later full
decompilation (§9) and a quantitative differential (§12) have **weakened that conclusion**: MT1959
branches on the UHD media class in ~50 distinct code sites that MT1939 lacks entirely, of which the
whole project has replicated only a handful; the v3a–v3g experiments each changed a single parameter
while the drive's **own** read-channel calibration was never even run on the disc (it is type-gated
and skips UHD — see §12); and no hardware register or capability MT1939 physically lacks has ever
been identified. So the honest status is **unresolved, now leaning toward an unfinished firmware port
rather than silicon.** The silicon hypothesis is not dead, but it was overstated.

**Answer to "why can't MT1939 do UHD":** classification is a firmware bug, and it's fixed here.
Reading still fails — but below a layer of MT1959 UHD handling that MT1939 has barely been given, so
whether the block is firmware or silicon is **not yet established** (§12).

## 7. Update & recovery (why flashing here was safe to attempt)

- `rawflash main` programs from offset **`0x10000`**, so the boot block (`0x0–0xFFFF`) is never written unless an "include boot block" bit is explicitly set (it isn't). The boot block is what makes recovery possible.
- The boot block independently verifies the main firmware's CMAC segments **at every boot** (routine `0x8E94`). If they fail, it refuses to run the bad firmware, reports "not ready," and stays in a recovery mode that advertises itself as `…WH16NS40 BOOT` and can re-program flash over the cable — all traced in the firmware (the boot block has its own flash-controller code at `0x4AC0`).
- So any bad *main*-firmware flash leaves the drive recoverable over SATA by re-flashing the stock image, as long as the boot block stays intact. A hardware SPI programmer remains the ultimate backstop and is strongly recommended before anyone attempts a write.

## 8. What's proven, and what's open

**Proven on hardware:** the AES-CMAC integrity crack and re-signing; that modified MT1939 firmware can be flashed, booted, and recovered (nine builds flashed over the course of the project); that the UHD *classification* failure is firmware and is fixable; and that porting MT1959's UHD settings for the identification path (front-end profile, speed, clock, servo profile and register changes) does **not** make the disc readable.

**Open:** whether the read wall is firmware or silicon — **not yet established** (revised; see §12). The
decompilation (§9) and differential (§12) show the UHD read path in MT1939 has only been partially
enabled: MT1939's own read-channel calibration is type-gated and never runs on a UHD disc, and ~48 of
MT1959's ~50 UHD-class code paths have no MT1939 equivalent and were never ported or tested. The
well-motivated firmware experiments remaining are (a) **v4** — let MT1939 run its own calibration on
the disc (built, `out/patched-v4.bin`, untested) — and (b) a **comprehensive C8 enablement** across
all the unported UHD paths. Only if those fail is "silicon" well-supported. A datasheet or a direct
read-channel signal probe would settle it independently.

**Scope:** this work is about disc *identification and reading* only. It does nothing with AACS/decryption, and it does not produce a working UHD rip. It is a research result, not a product.

## 9. Full decompilation (Ghidra), and a read-loop structural lead

The earlier work (§1–§6) was targeted Capstone disassembly plus on-hardware event-log tracing. To
cross-check it and look for anything missed, both firmwares were then **fully decompiled** with
Ghidra (headless, `ARM:LE:32`, Thumb, execute-in-place so file offset = CPU address): ~4,800
functions for MT1939 and ~6,700 for MT1959, emitted as C. This is static analysis of firmware for
interoperability; the decompiled listings are LG-copyright derivatives and are kept local, not in
this repo (like the dumps and the MT1959 image).

**What the C confirms (independently of the Capstone work).**
- The layer classifier types a 3-layer disc `0xE8` (same as recordable BDXL); the pressed-vs-
  recordable test masks `& 0xCC` and has branches for **`0xC0` and `0xC4` only — no `0xC8`**. The
  missing triple-layer-pressed case is right there in source.
- The disc-info read routine gates on **bit 14** of the hardware status register (`0x04206080`):
  it returns "not ready" while that bit is clear. MT1959's disc-info read is the **same routine with
  the identical bit-14 gate** (`0x851A2` ≡ MT1939 `0x10377C`), so the read-ready mechanism is the
  same silicon concept on both parts.

**The new lead: MT1959 runs an *adaptive read-channel equalizer calibration* inside the read loop;
MT1939 does not.** MT1959's disc-info read loop repeatedly calls a routine that programs the
read-channel calibration block, then **measures signal quality while watching the very same
read-ready bit** that gates the read, and adjusts the equalizer toward media-keyed target codes —
i.e. it *tunes the read channel to the disc while trying to lock*. MT1939's disc-info read loop does
layer/polarity tracking and a capacity check, then reads; it has **no equalizer-calibration call at
all**, and no address-matched twin of that routine. (One thing I first reported here was wrong and is
corrected: the **UHD capacity/density ceiling is present on both** chips — MT1939 has the identical
threshold-and-mode-bit branch in its in-loop step — so that is *not* a difference. The adaptive
calibration is.)

This matters for interpreting the v3a–v3g results (§6). Those experiments ported MT1959's UHD
*parameter values* (front-end profile, speed, clock, servo-profile, register bits). But an adaptive
calibration is read-path *structure*, not a value: you can't port a parameter into a routine and call
site that don't exist. So the previous experiments reproduced MT1959's **pre-read setup** faithfully,
but never *ran an adaptive calibration during the read*. The "silicon limit" conclusion (§6)
therefore remains the most likely answer — the read-ready bit never asserted under any ported setting
— but it is not fully closed: the one firmware experiment not yet genuinely tried is **porting that
calibration routine into MT1939's read loop and testing it**, rather than tweaking another constant.
Feasibility is good: MT1939 has the same calibration hardware blocks and most of the supporting
accessors, so it is a mechanical re-target rather than a rewrite. That prototype is being designed
statically; whether it is ever flashed is a separate, deliberate decision under the same recovery and
safety constraints as §4/§7.

## 10. Method & tooling

Static reverse engineering with Capstone in a container (`re/Dockerfile`); helpers in `mt1939/re/` (`fw.py` disassembly/search, `cmac.py` integrity verify + re-sign, `segtable.py` table parser, `buildpatch.py` the patched images + a small verified Thumb assembler, with one flag per experiment). For the MT1959 comparison: `mtkunpack.py` (overlay unpacker), `xmatch.py` (cross-firmware function matching), `mmio.py` (register census), `typechecks.py`/`uhdsites*.py` (disc-type branch census) and `veneers.py` (MT1959 stub resolution). The drive's internal event log was read read-only via vendor SCSI commands to instrument identification, before and after each experiment; `logparse.py` decodes it and `scratch/newrecs.py` counts key events between two captures. Several test builds added their own log records (event codes `3e01`–`3e07`) so each change could be confirmed as in force.

## 11. Credits & references

- **AES-128-CMAC firmware-integrity scheme + public key:** [`mediatek-optical`](https://github.com/MattJackson/mediatek-optical) by MattJackson (independently re-verified here).
- Prior reverse engineering of the MT1939 platform: [`coastermelt`](https://github.com/scanlime/coastermelt) (Micah Elizabeth Scott) and [`optical-disc-drive-re`](https://github.com/cyrozap/optical-disc-drive-re) (cyrozap).
- The MakeMKV community forums for LibreDrive / firmware-flashing context, and for the description of MediaTek's packed code-overlay format.

## 12. Reassessment (2026-11-29): the firmware case is stronger than §6 implied

A full decompilation of both firmwares (§9) plus a quantitative differential shifted the balance away
from the §6 "most likely silicon" reading. The findings, and an honest account of what was and wasn't
checked:

**Quantitative gap.** Counting genuine disc-type checks (`type>>2`, then compare):

| type-class gate | MT1959 | MT1939 |
|---|---|---|
| **C8–CB (UHD 3-layer)** | **50 sites** | **0 sites** |
| C0–C3 (pressed 1-layer) | 25 | 12 |
| C4–C7 (pressed 2-layer) | 37 | 17 |

MT1959 tailors behaviour for the UHD 3-layer class in ~50 places; MT1939 in none. The entire project
(v1 + v3a–v3g + v4) has touched **two** of those paths.

**A second firmware omission, found late.** Besides the classification bug (§1), MT1939 also skips its
**own** read-channel calibration on a UHD disc: routine `0x1031C4` (the structural twin of MT1959's
in-loop calibration) is invoked via a gate (`0x6A618`) that allows `type>>2 ∈ {0x30,0x31,0x39,0x3d}`
and **omits `0x32` = C8–CB**. So every "the read-ready bit never asserts" observation was collected
with the drive's own calibration loop disabled for UHD. A 12-byte patch (**v4**, `out/patched-v4.bin`,
built and CMAC-verified, **untested on hardware**) adds `0x32` to that gate.

**Why this weakens "silicon."** The read-ready bit (`0x04206080` bit 14) is the *output* of a
servo/read-channel lock loop; if the loop that drives it is never run, the bit can't assert — a
control-flow gap, not proof the hardware can't lock. The v3a–v3g experiments each changed a single
parameter, serially, with that loop off. MT1939 also references the same read-channel hardware blocks
MT1959 uses for UHD (measure `0x0420B400`, calib `0x04205040`, read-ready `0x04206080`), and **no
register or capability MT1939 physically lacks has ever been identified** — "silicon" is an inference
from failure-to-find, not a found gap. And the drive already resolves 33 GB/layer on recordable BDXL.

**What was NOT checked (scope honesty).** The investigation was targeted at the critical path and at
"this is UHD" type checks. Not audited: the other ~27 MT1939 pressed-class gates (for the same
"forgot C8" pattern; 2/2 examined were omissions); a 1:1 map of MT1959's 50 UHD sites to MT1939; the
~474 MT1939 sites that branch on "≥3 layers" (`type & 0xC8 == 0xC8`), where a *pressed* 3-layer disc
is currently treated like *recordable* BDXL; and gates keyed on measured density or raw layer-vote
counts rather than the type byte.

**Revised stance.** Classification is firmware and fixed. The read block is **unresolved** — the
evidence now leans toward an *unfinished firmware port* (most of MT1959's UHD handling was never
replicated, and MT1939's own calibration is disabled for UHD) rather than a proven silicon limit.
Settling it requires running v4 and building a comprehensive C8 enablement across the unported paths,
then testing; only if that fails is silicon well-supported.
