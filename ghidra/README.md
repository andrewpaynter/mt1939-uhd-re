# Full decompilation (Ghidra headless)

Tooling used in [FINDINGS §9](../FINDINGS.md) to fully decompile the MT1939 and MT1959
firmware images to C. **Static analysis only; produces no drive writes.** Firmware images and
the decompiled listings they produce are LG-copyright and are not distributed here — point the
pipeline at your own dump.

## Build
```
docker build -t ghidra-headless:12.2 ./ghidra     # Ghidra 12.2 needs JDK 25
```

## Run (raw ARM firmware, execute-in-place at base 0x0)
```
analyzeHeadless <proj-dir> <name> \
  -import <firmware.bin> -processor ARM:LE:32:v5t \
  -loader BinaryLoader -loader-baseAddr 0x0 -scriptPath ./ghidra \
  -preScript PrepAnalysis.java \
  -postScript SeedThumbProc.java \
  -postScript ExportDecomp.java <out-dir>
```

## Scripts and the non-obvious settings
- `PrepAnalysis.java` — pre-script. Seeds the ARM vector tables (0x0, 0x10000) and leaves the
  default instruction set as ARM (Thumb propagates via flow and odd-address pointers). **Do not
  force Thumb globally** — it makes the reference analyzers decode all data as Thumb (~65k bogus
  functions). For MT1959 it also disables Ghidra's *ARM Constant Reference Analyzer*, whose
  speculative references otherwise invent ~38k tiny bogus functions on that image's layout.
- `SeedThumbProc.java` — post-script. Seeds a set of named analysis anchors, sweeps undefined
  regions for Thumb prologues (`push {..,lr}`), and wraps orphan code runs as functions, to reach
  code only entered through pointer/command tables.
- `ExportDecomp.java` — post-script. Emits `decompiled.c` (C for every function), `disasm.asm`
  (full linear disassembly), and `functions.csv` (address/name/size index).
