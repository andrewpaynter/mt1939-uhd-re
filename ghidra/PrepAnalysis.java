// PrepAnalysis.java — Ghidra headless pre-script (runs after import, before auto-analysis).
//
// Raw XIP ARM firmware, no symbols/entry metadata. Lesson learned: forcing Thumb (TMode=1)
// across the WHOLE image makes the ARM Constant Reference Analyzer decode every data word as
// plausible Thumb and invent tens of thousands of bogus functions. Instead:
//   * leave the default mode as ARM (TMode=0) for the flat flash image;
//   * seed the real ARM vector tables at 0x0 (boot) and 0x10000 (main) and disassemble there;
//   * let normal flow propagate the instruction set — Thumb code reached via BX/BLX stays
//     Thumb, and Thumb function pointers (stored as odd addresses) auto-decode as Thumb;
//   * only the MT1959 code OVERLAY (runtime base 0x01F78000, pure Thumb) gets TMode=1, and
//     only over its own region.
//@category Firmware

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;

public class PrepAnalysis extends GhidraScript {

    @Override
    public void run() throws Exception {
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");

        // MT1959's flash layout makes the ARM Constant Reference Analyzer's speculative
        // reference creation turn large data areas into ~38k tiny bogus functions. Disable
        // just that analyzer for the MT1959 image (it was harmless on MT1939).
        if (currentProgram.getName().toLowerCase().contains("1959")) {
            try { setAnalysisOption(currentProgram, "ARM Constant Reference Analyzer", "false"); }
            catch (Exception e) { println("note: could not disable ARM Constant Reference Analyzer: " + e.getMessage()); }
            println("PrepAnalysis: ARM Constant Reference Analyzer disabled for MT1959");
        }

        // seed the two ARM vector tables (default context is ARM already)
        for (long va : new long[] { 0x0L, 0x10000L }) {
            Address a = sp.getAddress(va);
            if (!currentProgram.getMemory().contains(a)) continue;
            boolean ok = disassemble(a);
            currentProgram.getSymbolTable().addExternalEntryPoint(a);
            println("PrepAnalysis: seeded ARM vector table @ " + a + " (disassemble=" + ok + ")");
        }

        // MT1959 code overlay base (Thumb): seed a SINGLE entry point, Thumb at that point
        // only. Do NOT blanket the whole overlay with TMode=1 — that makes the constant-ref
        // analyzer invent ~40k tiny bogus functions. The SeedThumbProc prologue sweep (run as
        // a second pass) covers the rest of the overlay the same way it covers the flash.
        Address ov = sp.getAddress(0x01F78000L);
        if (tmode != null && currentProgram.getMemory().contains(ov)) {
            currentProgram.getProgramContext().setValue(tmode, ov, ov.add(1), BigInteger.ONE);
            boolean ok = disassemble(ov);
            currentProgram.getSymbolTable().addExternalEntryPoint(ov);
            println("PrepAnalysis: overlay base seeded @ " + ov + " (Thumb, disassemble=" + ok + ")");
        }
    }
}
