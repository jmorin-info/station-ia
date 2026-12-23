// SiDecompiler.java : script Ghidra headless d'ANALYSE DEFENSIVE (lecture seule du programme importe).
// 09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ghidra_scripts/ par installer-analyse-defensive.sh.
// Arguments : <mode> <cible> <fichier_sortie> [limite]
//   mode "liste"  : ecrit les fonctions (adresse, nom, taille) ; cible ignoree ("-")
//   mode "decomp" : decompile la fonction dont le nom (ou l'adresse 0x...) est <cible> ; au plus 3 homonymes
// Le binaire n'est jamais execute : Ghidra l'analyse statiquement.
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class SiDecompiler extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 3) {
            printerr("usage : <liste|decomp> <cible> <sortie> [limite]");
            return;
        }
        String mode = a[0], cible = a[1], sortie = a[2];
        int limite = a.length > 3 ? Integer.parseInt(a[3]) : 200;
        try (PrintWriter w = new PrintWriter(sortie, "UTF-8")) {
            w.println("Programme : " + currentProgram.getName() + " | format " + currentProgram.getExecutableFormat()
                    + " | langage " + currentProgram.getLanguageID());
            if (mode.equals("liste")) {
                int n = 0;
                FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
                while (it.hasNext() && n < limite) {
                    Function f = it.next();
                    w.println(f.getEntryPoint() + "\t" + f.getName() + "\t" + f.getBody().getNumAddresses() + " octets"
                            + (f.isThunk() ? "\t(thunk)" : "") + (f.isExternal() ? "\t(externe)" : ""));
                    n++;
                }
                w.println("-- " + n + " fonctions listees (limite " + limite + ")");
                return;
            }
            List<Function> trouvees = new ArrayList<>();
            if (cible.startsWith("0x") || cible.startsWith("0X")) {
                try {
                    Address ad = toAddr(cible);
                    Function f = ad == null ? null : currentProgram.getFunctionManager().getFunctionContaining(ad);
                    if (f != null) trouvees.add(f);
                } catch (Exception e) { /* adresse invalide */ }
            } else {
                FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
                while (it.hasNext() && trouvees.size() < 3) {
                    Function f = it.next();
                    if (f.getName().equals(cible)) trouvees.add(f);
                }
            }
            if (trouvees.isEmpty()) {
                w.println("FONCTION INTROUVABLE : " + cible + " (utiliser triage_lister_fonctions)");
                return;
            }
            DecompInterface di = new DecompInterface();
            di.openProgram(currentProgram);
            for (Function f : trouvees) {
                DecompileResults r = di.decompileFunction(f, 90, monitor);
                w.println("\n/* ===== " + f.getName() + " @ " + f.getEntryPoint() + " ===== */");
                if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                    w.println(r.getDecompiledFunction().getC());
                } else {
                    w.println("/* decompilation impossible : " + (r == null ? "?" : r.getErrorMessage()) + " */");
                }
            }
            di.dispose();
        }
    }
}
