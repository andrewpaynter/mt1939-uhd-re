// SeedThumbProc.java — second-pass coverage improver (run with -process on an analyzed project).
//
// Normal flow analysis misses Thumb functions that are only reached through pointer/command
// tables. Those functions still begin with the classic Thumb prologue `push {..., lr}`
// (halfword 0xB5xx). This script scans undefined, executable, initialized bytes for that
// pattern, sets TMode=1 at just that point, disassembles, and makes a function. Because TMode
// is set ONLY at validated prologues (not globally), the constant-reference analyzer is not
// tricked into decoding all data as Thumb — so coverage goes up without the 65k blowup.
// Finally it re-runs auto-analysis to propagate flow/switch/reference analysis from the new
// functions, and prints the resulting count.
//@category Firmware

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;

public class SeedThumbProc extends GhidraScript {

    // Known project anchors (MT1939 WH16NS40 1.00), from the MT1939-UHD project notes.
    // Seeded + named explicitly so the UHD-relevant code is always present and labelled.
    // Applied only to images that actually contain these addresses (i.e. the MT1939 flash).
    private static final long[] ANCHORS_1939 = {
        0x10377cL, 0x10a10aL, 0x134c9eL, 0x1486ecL, 0x68f96L,
        0xb9fb0L, 0xba078L, 0xba10eL, 0xba208L,
        0x45b5aL, 0x45d20L, 0x46c0aL, 0x46bdcL, 0x46d64L,
    };
    private static final String[] ANAMES_1939 = {
        "anchor_di_read_routine", "anchor_di_decoder", "anchor_pressed_vs_recordable_test",
        "anchor_recordable_read", "anchor_bdxl_shortcut_site",
        "anchor_bdrom_read", "anchor_rec_read_dispatch", "anchor_di_block_read", "anchor_ba208",
        "anchor_cfg_setter_45b5a", "anchor_cfg_setter_45d20", "anchor_focus_reg_46c0a",
        "anchor_cfg_46bdc", "anchor_cfg_46d64",
    };
    // MT1959 (WH16NS60 N1.01) UHD-path anchors, from the project notes (FINDINGS §6).
    private static final long[] ANCHORS_1959 = {
        0xea962L, 0xdc31cL, 0xdd598L, 0xff542L, 0xe1148L, 0x6e374L, 0x85148L,
    };
    private static final String[] ANAMES_1959 = {
        "anchor_di_path_uhd_branch", "anchor_arm_stub_to_dd598", "anchor_speed_readchannel_setup",
        "anchor_pressed_uhd_frontend_setup", "anchor_c8cb_dispatch", "anchor_uhd_6e374",
        "anchor_uhd_85148",
    };

    @Override
    public void run() throws Exception {
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        Listing lst = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();

        int before = currentProgram.getFunctionManager().getFunctionCount();
        int tried = 0, disok = 0;

        // --- 1. explicit, named anchors (force Thumb + disassemble + function) ---
        // pick the anchor set matching this image, so MT1939 names aren't applied to MT1959
        String pn = currentProgram.getName().toLowerCase();
        long[] ANCHORS = pn.contains("1959") ? ANCHORS_1959 : ANCHORS_1939;
        String[] ANAMES = pn.contains("1959") ? ANAMES_1959 : ANAMES_1939;
        int anchored = 0;
        for (int i = 0; i < ANCHORS.length; i++) {
            Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(ANCHORS[i]);
            if (!mem.contains(a)) continue;
            if (lst.getInstructionAt(a) == null) {
                // only touch the context register where nothing is disassembled yet
                if (tmode != null) {
                    try { currentProgram.getProgramContext().setValue(tmode, a, a.add(1), BigInteger.ONE); }
                    catch (Exception e) { /* context already fixed by existing code; ignore */ }
                }
                disassemble(a);
            }
            Function fn = getFunctionAt(a);
            if (fn == null) fn = createFunction(a, ANAMES[i]);
            if (fn != null) { try { fn.setName(ANAMES[i], ghidra.program.model.symbol.SourceType.USER_DEFINED); } catch (Exception e) {} anchored++; }
        }
        println("SeedThumbProc: named anchors seeded = " + anchored + "/" + ANCHORS.length);

        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized()) continue;
            Address a = b.getStart();
            if ((a.getOffset() & 1) != 0) a = a.add(1);
            Address end = b.getEnd();
            while (a.compareTo(end) < 0) {
                if (monitor.isCancelled()) break;
                if (lst.getInstructionContaining(a) == null && lst.getDefinedDataContaining(a) == null) {
                    int hw = mem.getShort(a) & 0xFFFF;         // little-endian halfword
                    if ((hw & 0xFF00) == 0xB500) {             // push {..., lr}
                        tried++;
                        if (tmode != null)
                            currentProgram.getProgramContext().setValue(tmode, a, a.add(1), BigInteger.ONE);
                        if (disassemble(a)) {
                            Instruction ins = lst.getInstructionAt(a);
                            if (ins != null && ins.getMnemonicString().toLowerCase().startsWith("push")) {
                                createFunction(a, null);
                                disok++;
                            }
                        }
                    }
                }
                a = a.add(2);
            }
        }
        // --- 3. wrap orphan code: any disassembled instruction run not owned by a function
        //        becomes its own function (catches code reached by flow before it was seeded,
        //        e.g. 0x1486ec, and leaf functions with non-standard prologues). ---
        int wrapped = 0;
        Address prevEnd = null;
        InstructionIterator ii = lst.getInstructions(true);
        while (ii.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = ii.next();
            Address s = ins.getAddress();
            boolean startOfRun = (prevEnd == null) || !s.equals(prevEnd);
            if (startOfRun && currentProgram.getFunctionManager().getFunctionContaining(s) == null) {
                if (createFunction(s, null) != null) wrapped++;
            }
            prevEnd = ins.getMaxAddress().add(1);
        }
        println("SeedThumbProc: orphan code runs wrapped as functions = " + wrapped);

        // Note: disassemble() above already follows direct flow within each new function, so
        // bodies are built. We deliberately do NOT call analyzeAll() — a full re-analysis
        // re-decompiles the whole program (slow) and chases external refs from the few
        // false-positive seeds. The ExportDecomp pass decompiles every function next.
        int after = currentProgram.getFunctionManager().getFunctionCount();
        long instrs = currentProgram.getListing().getNumInstructions();
        println("SeedThumbProc: prologue candidates=" + tried + " disassembled+function=" + disok);
        println("SeedThumbProc: functions " + before + " -> " + after + " ; instructions now " + instrs);
    }
}
