package md.guards;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Java's answer to each line of a file made by lines.py. It stands in the package of the library to use its JSON reader:
 * {@code javac -cp target/classes -d <folder> Agree.java && java -cp target/classes:<folder> md.guards.Agree < lines.txt}.
 */
final class Agree {
    private Agree() {}

    private static String shown(GuardsPolicy policy) {
        return "ok\t" + Json.stringify(policy.piiRedaction().denyPaths(), false) + "\t" + Json.stringify(policy.toMap(), false);
    }

    private static String judge(String path, List<String> patterns) {
        return Guards.matchDenyPath(path, patterns) ? "closed" : "open";
    }

    private static String answer(String[] f) {
        String stage = "";
        try {
            if (f[0].equals("match")) return judge(f[2], List.of(f[1]));
            GuardsPolicy policy = Guards.parsePolicy((String) Json.parse(f[1]));
            if (f[0].equals("parse")) return shown(policy);
            if (f[0].equals("fmatch")) return judge(f[2], policy.piiRedaction().denyPaths());
            stage = "lower ";
            String child = (String) Json.parse(f[3]);
            GuardsPolicy merged = f[0].equals("lower")
                    ? Guards.mergeSubfolder(policy, child, f[2])
                    : Guards.mergePolicies(policy, Guards.parsePolicy(child), f[2]);
            return f[0].equals("mmatch") ? judge(f[4], merged.piiRedaction().denyPaths()) : shown(merged);
        } catch (GuardsParseException error) {
            return "error\t" + stage + (error.line() == null ? 0 : error.line());
        }
    }

    public static void main(String[] args) throws Exception {
        String[] lines = new String(System.in.readAllBytes(), StandardCharsets.UTF_8).split("\n", -1);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < lines.length - 1; i++) {
            String said;
            try {
                said = answer(lines[i].split("\t", -1));
            } catch (RuntimeException | StackOverflowError error) {
                String why = String.valueOf(error.getMessage()).replaceAll("\\s+", " ");
                said = "broke\t" + error.getClass().getSimpleName() + " " + why.substring(0, Math.min(160, why.length()));
            }
            out.append(said).append('\n');
        }
        PrintStream stdout = new PrintStream(System.out, false, StandardCharsets.UTF_8);
        stdout.write(out.toString().getBytes(StandardCharsets.UTF_8));
        stdout.flush();
    }
}
