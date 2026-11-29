// ExportDecomp.java — Ghidra headless post-script.
// Exports, for the analyzed program:
//   <outDir>/decompiled.c   : C for every function (Ghidra decompiler), concatenated
//   <outDir>/disasm.asm     : full linear disassembly listing
//   <outDir>/functions.csv  : address,name,size,decompiled(0/1) index
//   <outDir>/summary.txt    : counts + anything that failed to decompile
// Arg 0 = output directory.
//@category Firmware

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ExportDecomp extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = (args.length > 0) ? args[0] : "/work/out";
        File d = new File(outDir);
        d.mkdirs();

        println("ExportDecomp: program=" + currentProgram.getName() + " outDir=" + outDir);

        // ---- full disassembly listing ----
        Listing listing = currentProgram.getListing();
        PrintWriter dw = new PrintWriter(new BufferedWriter(new FileWriter(new File(d, "disasm.asm"))));
        long insCount = 0;
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            dw.println(ins.getAddress().toString() + ":  " + ins.toString());
            insCount++;
        }
        dw.close();
        println("wrote disasm.asm (" + insCount + " instructions)");

        // ---- decompile every function ----
        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(true);
        ifc.setSimplificationStyle("decompile");
        if (!ifc.openProgram(currentProgram)) {
            println("ERROR: could not open program in decompiler: " + ifc.getLastMessage());
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        int total = fm.getFunctionCount();
        println("function count = " + total);

        PrintWriter cw  = new PrintWriter(new BufferedWriter(new FileWriter(new File(d, "decompiled.c"))));
        PrintWriter idx = new PrintWriter(new BufferedWriter(new FileWriter(new File(d, "functions.csv"))));
        PrintWriter sum = new PrintWriter(new BufferedWriter(new FileWriter(new File(d, "summary.txt"))));
        idx.println("address,name,size,decompiled");

        cw.println("/* Decompilation of " + currentProgram.getName()
                 + " — Ghidra " + " — " + total + " functions */");
        cw.println();

        int done = 0, ok = 0, fail = 0;
        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            long size = f.getBody().getNumAddresses();
            // Safety guard: skip pathologically huge "functions" (mis-analysis artifacts)
            // that would stall the decompiler. Real firmware functions are well under this.
            if (size > 200000) {
                cw.println("/* ===== " + f.getName() + " @ " + f.getEntryPoint()
                         + "  (" + size + " bytes) ===== */");
                cw.println("/* SKIPPED: function body too large (" + size + " bytes) */\n");
                sum.println("SKIP " + f.getEntryPoint() + " " + f.getName() + " : size " + size);
                idx.println(f.getEntryPoint() + "," + csv(f.getName()) + "," + size + ",skip");
                fail++; done++;
                continue;
            }
            DecompileResults res = ifc.decompileFunction(f, 180, monitor);
            boolean good = (res != null && res.decompileCompleted());
            cw.println("/* ===== " + f.getName() + " @ " + f.getEntryPoint()
                     + "  (" + size + " bytes) ===== */");
            if (good) {
                DecompiledFunction df = res.getDecompiledFunction();
                cw.println(df != null ? df.getC() : "/* decompiler returned no C */");
                ok++;
            } else {
                String msg = (res != null) ? res.getErrorMessage() : "null result";
                cw.println("/* DECOMPILE FAILED: " + msg + " */");
                sum.println("FAIL " + f.getEntryPoint() + " " + f.getName() + " : " + msg);
                fail++;
            }
            cw.println();
            idx.println(f.getEntryPoint() + "," + csv(f.getName()) + "," + size + "," + (good ? 1 : 0));
            done++;
            if (done % 200 == 0) println("  decompiled " + done + "/" + total);
        }

        cw.close();
        idx.close();
        ifc.dispose();

        sum.println();
        sum.println("program      = " + currentProgram.getName());
        sum.println("functions    = " + total);
        sum.println("decompiled   = " + ok);
        sum.println("failed       = " + fail);
        sum.println("instructions = " + insCount);
        sum.close();

        println("DONE: " + ok + " ok, " + fail + " failed, of " + total + " functions.");
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
