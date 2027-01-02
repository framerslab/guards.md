package md.guards;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Executable JAR command-line entrypoint ({@code java -jar guards-md-1.6.3.jar <subcommand>}).
 *
 * <p>Supported subcommands:
 * <ul>
 *   <li>{@code verify-conformance [--fixtures <path>]}</li>
 *   <li>{@code check [dir] [--dir <path>] [--json]}</li>
 *   <li>{@code redact [--dir <path>] [--strip-ansi]} (aliases: {@code pipe}, {@code stream-redact})</li>
 *   <li>{@code convert-guardrails <source> [--out <dest>] [--dry-run] [--force]}</li>
 *   <li>{@code init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]}</li>
 * </ul>
 */
public final class Cli {

    /** Package version reported by {@code --version}. */
    public static final String VERSION = "1.6.3";

    static final String AGENTS_MD_LINK_BLOCK =
            "<!-- guards-md:start -->\n"
                    + "<!-- guards-md writes this block. Put your own lines below its end. -->\n"
                    + "## Guardrails\n\n"
                    + "- Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.\n"
                    + "- Do not edit `GUARDS.md` or the settings that start its check (`.guards/`, `.claude/`, `.codex/`, `.opencode/`, `.cursor/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.agents/hooks.json`, `.github/hooks/`, `.git/hooks/`) unless a person asks for it.\n"
                    + "- When the check refuses something, stop and say what it refused. Do not look for another way to the same file.\n"
                    + "<!-- guards-md:end -->";

    private static final String LEGACY_FENCE_SNIPPET =
            "Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md)";

    private static final Set<String> SKIP_DIRS =
            Set.of(
                    ".git",
                    "node_modules",
                    "dist",
                    "build",
                    "target",
                    ".next",
                    "coverage",
                    ".turbo",
                    ".cache",
                    "__pycache__",
                    ".venv",
                    "venv");

    private Cli() {}

    /**
     * Process entrypoint exiting with the status code returned by {@link #run(String[], InputStream, PrintStream, PrintStream)}.
     *
     * @param args Command-line arguments
     */
    public static void main(String[] args) {
        PrintStream utf8Out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        PrintStream utf8Err = new PrintStream(System.err, true, StandardCharsets.UTF_8);
        int code = run(args, System.in, utf8Out, utf8Err);
        System.exit(code);
    }

    /**
     * Executes a CLI command using explicit streams for in-process invocation and testing.
     *
     * @param args Command-line arguments
     * @param in Standard input stream
     * @param out UTF-8 standard output print stream
     * @param err UTF-8 standard error print stream
     * @return Process exit code ({@code 0} on success, non-zero on validation or usage failure)
     */
    public static int run(String[] args, InputStream in, PrintStream out, PrintStream err) {
        if (args == null || args.length == 0 || "-h".equals(args[0]) || "--help".equals(args[0])) {
            out.println(
                    "guards-md v"
                            + VERSION
                            + " (Zero-dependency Java 17 CLI)\n\n"
                            + "Usage:\n"
                            + "  java -jar guards-md-"
                            + VERSION
                            + ".jar verify-conformance [--fixtures <path>]\n"
                            + "  java -jar guards-md-"
                            + VERSION
                            + ".jar check [dir] [--json]\n"
                            + "  java -jar guards-md-"
                            + VERSION
                            + ".jar redact [--dir <path>] [--strip-ansi]\n"
                            + "  java -jar guards-md-"
                            + VERSION
                            + ".jar convert-guardrails <source> [--out <dest>] [--dry-run] [--force]\n"
                            + "  java -jar guards-md-"
                            + VERSION
                            + ".jar init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]");
            return 0;
        }

        String cmd = args[0];
        String[] rest = new String[args.length - 1];
        System.arraycopy(args, 1, rest, 0, rest.length);

        return switch (cmd) {
            case "version", "-v", "--version" -> {
                out.println(VERSION);
                yield 0;
            }
            case "verify-conformance" -> cmdVerifyConformance(rest, out, err);
            case "check" -> cmdCheck(rest, out, err);
            case "redact" -> cmdRedact(rest, in, out, err, false);
            case "pipe", "stream-redact" -> cmdRedact(rest, in, out, err, true);
            case "convert-guardrails" -> cmdConvert(rest, out, err);
            case "init" -> cmdInit(rest, out, err);
            default -> {
                err.println("Unknown subcommand \"" + cmd + "\"");
                yield 1;
            }
        };
    }

    private static int cmdVerifyConformance(String[] args, PrintStream out, PrintStream err) {
        Path explicitFixtures = null;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            if ("--fixtures".equals(a) && i + 1 < args.length) {
                explicitFixtures = Path.of(args[i + 1]).toAbsolutePath().normalize();
                i += 2;
            } else {
                err.println("Unknown option \"" + a + "\" for verify-conformance");
                return 1;
            }
        }

        try {
            Conformance.Result res;
            String sourceLabel;
            if (explicitFixtures != null) {
                if (!Files.isRegularFile(explicitFixtures)) {
                    err.println("Fixtures file not found: " + explicitFixtures);
                    return 1;
                }
                sourceLabel = explicitFixtures.toString();
                try (InputStream fis = new FileInputStream(explicitFixtures.toFile())) {
                    res = Conformance.verify(fis);
                }
            } else {
                sourceLabel = "classpath:" + Conformance.BUNDLED_FIXTURES_RESOURCE;
                res = Conformance.verifyBundled();
            }

            if (res.ok()) {
                out.println(
                        "CONFORMANCE PASS: "
                                + res.checksPassed()
                                + " checks verified against "
                                + sourceLabel);
                return 0;
            }
            err.println(
                    "CONFORMANCE FAIL: "
                            + res.failures().size()
                            + " failure(s) against "
                            + sourceLabel);
            for (String f : res.failures()) {
                err.println("  - " + f);
            }
            return 1;
        } catch (IOException | RuntimeException ex) {
            err.println("CONFORMANCE ERROR: " + ex.getMessage());
            return 1;
        }
    }

    private static int cmdCheck(String[] args, PrintStream out, PrintStream err) {
        Path targetDir = Path.of("").toAbsolutePath().normalize();
        boolean jsonOut = false;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            if ("--json".equals(a)) {
                jsonOut = true;
                i++;
            } else if ("--dir".equals(a) && i + 1 < args.length) {
                targetDir = Path.of(args[i + 1]).toAbsolutePath().normalize();
                i += 2;
            } else if (!a.startsWith("-")) {
                targetDir = Path.of(a).toAbsolutePath().normalize();
                i++;
            } else {
                err.println("Unknown option \"" + a + "\" for check");
                return 1;
            }
        }

        List<String> errors = new ArrayList<>();
        List<String> notices = new ArrayList<>();
        List<Path> files = discoverGuardsFiles(targetDir, errors);
        List<Map<String, Object>> policies = new ArrayList<>();

        if (files.isEmpty() && errors.isEmpty()) {
            errors.add("No GUARDS.md found");
        }
        if (!files.isEmpty()) {
            Map<Path, GuardsPolicy> parsedByDir = new LinkedHashMap<>();
            for (Path fpath : files) {
                String rel = targetDir.relativize(fpath).toString().replace('\\', '/');
                try {
                    Path curDir = fpath.getParent();
                    GuardsPolicy effective;
                    if (curDir != null && !curDir.equals(targetDir)) {
                        Path ancestor = curDir.getParent();
                        while (ancestor != null && ancestor.startsWith(targetDir)
                                && !parsedByDir.containsKey(ancestor)) {
                            ancestor = ancestor.getParent();
                        }
                        GuardsPolicy parent = parsedByDir.getOrDefault(ancestor, Guards.defaultPolicy());
                        var child = Guards.readSubfolder(Guards.readPolicyText(fpath));
                        if (child.extra()) {
                            notices.add(rel + ": only its deny_paths are read (a GUARDS.md below the top "
                                    + "adds closed files and sets nothing else)");
                        }
                        effective = Guards.addPaths(
                                parent, child.paths(), targetDir.relativize(curDir).toString());
                    } else {
                        effective = Guards.parsePolicy(fpath);
                    }
                    if (curDir != null) {
                        parsedByDir.put(curDir, effective);
                    }
                    Map<String, Object> summary = new LinkedHashMap<>();
                    summary.put("file", rel);
                    summary.put("mode", effective.mode());
                    summary.put("boundaries", effective.boundaries().toMap());
                    summary.put("denyPathsCount", effective.piiRedaction().denyPaths().size());
                    summary.put("vaultEnabled", effective.piiRedaction().vaultEnabled());
                    policies.add(summary);
                } catch (IOException | RuntimeException ex) {
                    errors.add(rel + ": " + ex.getMessage());
                }
            }
        }

        boolean ok = errors.isEmpty();
        if (!jsonOut) notices.forEach(out::println);
        if (jsonOut) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("ok", ok);
            payload.put("rootDir", targetDir.toString());
            payload.put("filesChecked", files.size());
            payload.put("errors", errors);
            if (!notices.isEmpty()) payload.put("notices", notices);
            payload.put("policies", policies);
            out.println(Json.stringify(payload, true));
        } else if (ok) {
            out.println(
                    "PASS: Verified "
                            + files.size()
                            + " GUARDS.md file(s) under "
                            + targetDir);
        } else {
            err.println(
                    "FAIL: "
                            + errors.size()
                            + " error(s) in GUARDS.md files under "
                            + targetDir);
            for (String e : errors) {
                err.println("  - " + e);
            }
        }
        return ok ? 0 : 1;
    }

    private static int cmdRedact(
            String[] args,
            InputStream in,
            PrintStream out,
            PrintStream err,
            boolean defaultStripAnsi) {
        Path targetDir = Path.of("").toAbsolutePath().normalize();
        boolean stripAnsi = defaultStripAnsi;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            if ("--dir".equals(a) && i + 1 < args.length) {
                targetDir = Path.of(args[i + 1]).toAbsolutePath().normalize();
                i += 2;
            } else if ("--strip-ansi".equals(a)) {
                stripAnsi = true;
                i++;
            } else {
                err.println("Unknown option \"" + a + "\" for redact");
                return 1;
            }
        }

        GuardsPolicy policy;
        try {
            policy = resolveEffectivePolicyForDir(targetDir, err);
        } catch (IOException | RuntimeException ex) {
            err.println("Malformed GUARDS.md: " + ex.getMessage());
            return 2;
        }

        StreamRedactor redactor = new StreamRedactor(policy, stripAnsi);
        Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8);
        char[] buffer = new char[256];
        try {
            int n;
            while ((n = reader.read(buffer)) != -1) {
                if (n > 0) {
                    String safe = redactor.push(new String(buffer, 0, n));
                    if (!safe.isEmpty()) {
                        out.print(safe);
                    }
                }
            }
            String tail = redactor.flush();
            if (!tail.isEmpty()) {
                out.print(tail);
            }
            out.flush();
            return 0;
        } catch (IOException ex) {
            err.println("Stream read error: " + ex.getMessage());
            return 1;
        }
    }

    private static int cmdConvert(String[] args, PrintStream out, PrintStream err) {
        String source = null;
        Path outPath = null;
        boolean force = false;
        boolean dryRun = false;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            if ("--out".equals(a) && i + 1 < args.length) {
                outPath = Path.of(args[i + 1]).toAbsolutePath().normalize();
                i += 2;
            } else if ("--force".equals(a)) {
                force = true;
                i++;
            } else if ("--dry-run".equals(a)) {
                dryRun = true;
                i++;
            } else if (!a.startsWith("-") && source == null) {
                source = a;
                i++;
            } else {
                err.println("Unknown option \"" + a + "\" for convert-guardrails");
                return 1;
            }
        }

        if (source == null) {
            err.println(
                    "Usage: guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]");
            return 1;
        }

        try {
            Path srcPath = Path.of(source).toAbsolutePath().normalize();
            String converted =
                    Guards.convertGuardrails(Files.readString(srcPath, StandardCharsets.UTF_8));
            Guards.parsePolicy(converted);
            if (dryRun) {
                out.print(converted);
                out.flush();
                return 0;
            }
            Path dest =
                    outPath != null
                            ? outPath
                            : (srcPath.getParent() != null
                                    ? srcPath.getParent().resolve("GUARDS.md")
                                    : Path.of("GUARDS.md").toAbsolutePath());
            if (Files.exists(dest) && !force) {
                err.println("Refusing to overwrite existing " + dest + " without --force");
                return 1;
            }
            Files.writeString(dest, converted, StandardCharsets.UTF_8);
            out.println("Converted " + srcPath + " -> " + dest);
            return 0;
        } catch (IOException | RuntimeException ex) {
            err.println("Convert error: " + ex.getMessage());
            return 1;
        }
    }

    private static int cmdInit(String[] args, PrintStream out, PrintStream err) {
        Path targetDir = Path.of("").toAbsolutePath().normalize();
        boolean sawDir = false;
        boolean force = false;
        boolean dryRun = false;
        boolean linkAgentsMd = false;
        boolean noLinkAgentsMd = false;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            if ("--dir".equals(a)) {
                if (i + 1 >= args.length) {
                    err.println("Missing value for --dir");
                    return 1;
                }
                if (sawDir) {
                    err.println("Duplicate target directory specified for init");
                    return 1;
                }
                targetDir = Path.of(args[i + 1]).toAbsolutePath().normalize();
                sawDir = true;
                i += 2;
            } else if (a.startsWith("--dir=")) {
                String val = a.substring("--dir=".length());
                if (val.isEmpty()) {
                    err.println("Missing value for --dir");
                    return 1;
                }
                if (sawDir) {
                    err.println("Duplicate target directory specified for init");
                    return 1;
                }
                targetDir = Path.of(val).toAbsolutePath().normalize();
                sawDir = true;
                i++;
            } else if ("--force".equals(a)) {
                force = true;
                i++;
            } else if ("--dry-run".equals(a)) {
                dryRun = true;
                i++;
            } else if ("--link-agents-md".equals(a)) {
                linkAgentsMd = true;
                i++;
            } else if ("--no-link-agents-md".equals(a)) {
                noLinkAgentsMd = true;
                i++;
            } else if (!a.startsWith("-")) {
                if (sawDir) {
                    err.println("Duplicate target directory specified for init");
                    return 1;
                }
                targetDir = Path.of(a).toAbsolutePath().normalize();
                sawDir = true;
                i++;
            } else {
                err.println("Unknown option \"" + a + "\" for init");
                return 1;
            }
        }

        if (linkAgentsMd && noLinkAgentsMd) {
            err.println(
                    "Conflicting flags: --link-agents-md and --no-link-agents-md cannot be combined");
            return 1;
        }

        try {
            Path guardsPath = targetDir.resolve("GUARDS.md");
            if (Files.isSymbolicLink(guardsPath)) {
                err.println("Refusing to write through symlink destination " + guardsPath);
                return 1;
            }
            boolean guardsExists = Files.exists(guardsPath, LinkOption.NOFOLLOW_LINKS);
            boolean writeGuards = !guardsExists || force;

            Path agentsPath = targetDir.resolve("AGENTS.md");
            String agentsPlan = null;
            if (!noLinkAgentsMd) {
                boolean agentsExists =
                        Files.isSymbolicLink(agentsPath)
                                || Files.exists(agentsPath, LinkOption.NOFOLLOW_LINKS);
                if (agentsExists) {
                    if (Files.isSymbolicLink(agentsPath)) {
                        final Path realDir;
                        final Path realAgents;
                        try {
                            realDir = targetDir.toRealPath();
                            realAgents = agentsPath.toRealPath();
                        } catch (IOException symEx) {
                            err.println(
                                    "Refusing to edit broken AGENTS.md symlink at " + agentsPath);
                            return 1;
                        }
                        if (!realAgents.startsWith(realDir) || realAgents.equals(realDir)) {
                            err.println(
                                    "Refusing to edit AGENTS.md symlink escaping target directory: "
                                            + agentsPath);
                            return 1;
                        }
                        Path relAgents = realDir.relativize(realAgents);
                        boolean inGit = false;
                        for (Path comp : relAgents) {
                            if (".git".equals(comp.toString())) {
                                inGit = true;
                                break;
                            }
                        }
                        String baseName =
                                realAgents.getFileName() != null
                                        ? realAgents.getFileName().toString()
                                        : "";
                        if (inGit || "guards.md".equalsIgnoreCase(baseName)) {
                            err.println(
                                    "Refusing to edit AGENTS.md symlink pointing to protected target: "
                                            + agentsPath);
                            return 1;
                        }
                    }
                    String existing = Files.readString(agentsPath, StandardCharsets.UTF_8);
                    try {
                        agentsPlan = insertOrUpdateEarlyFence(existing);
                    } catch (IllegalArgumentException fenceEx) {
                        err.println(fenceEx.getMessage());
                        return 1;
                    }
                } else if (linkAgentsMd) {
                    agentsPlan = "# AGENTS.md\n\n" + AGENTS_MD_LINK_BLOCK + "\n";
                }
            }

            if (dryRun) {
                if (writeGuards) {
                    out.println("[dry-run] Would write " + guardsPath);
                } else {
                    out.println(
                            "GUARDS.md already exists at "
                                    + guardsPath
                                    + " (pass --force to overwrite)");
                }
                if (agentsPlan != null) {
                    out.println("[dry-run] Would update " + agentsPath);
                }
                return 0;
            }

            Files.createDirectories(targetDir);
            if (writeGuards) {
                Path kept = guardsExists ? keepOldPolicy(guardsPath) : null;
                Files.writeString(guardsPath, Guards.CANONICAL_GUARDS_MD, StandardCharsets.UTF_8);
                out.println(
                        "Wrote "
                                + guardsPath
                                + (kept == null ? "" : ". The old one is kept as " + kept));
            } else {
                out.println(
                        "GUARDS.md already exists at "
                                + guardsPath
                                + " (pass --force to overwrite)");
            }
            if (agentsPlan != null) {
                Files.writeString(agentsPath, agentsPlan, StandardCharsets.UTF_8);
                out.println("Updated " + agentsPath);
            }
            return 0;
        } catch (IOException ex) {
            err.println("Init error: " + ex.getMessage());
            return 1;
        }
    }

    /**
     * Copies the GUARDS.md that {@code init --force} is about to write over, byte for byte, to
     * GUARDS.md.bak or the next free name. Returns null when the new file says the same.
     */
    private static Path keepOldPolicy(Path guardsPath) throws IOException {
        String old = new String(Files.readAllBytes(guardsPath), StandardCharsets.UTF_8);
        if (old.replace("\r\n", "\n").equals(Guards.CANONICAL_GUARDS_MD)) {
            return null;
        }
        Path copy = guardsPath.resolveSibling("GUARDS.md.bak");
        for (int n = 2; ; n++) {
            try {
                return Files.copy(guardsPath, copy);
            } catch (FileAlreadyExistsException taken) {
                copy = guardsPath.resolveSibling("GUARDS.md.bak-" + n);
            }
        }
    }

    static String insertOrUpdateEarlyFence(String existingText) {
        String bom = "";
        String body = existingText != null ? existingText : "";
        if (body.startsWith("\uFEFF")) {
            bom = "\uFEFF";
            body = body.substring(1);
        }
        String nl = body.contains("\r\n") ? "\r\n" : "\n";
        String lf = body.replace("\r\n", "\n");
        if (lf.endsWith("\n")) {
            lf = lf.substring(0, lf.length() - 1);
        }
        List<String> lines = new ArrayList<>();
        if (!lf.isEmpty()) {
            for (String rl : lf.split("\n", -1)) {
                lines.add(rl);
            }
        }

        char openFenceChar = 0;
        int openFenceLen = 0;
        List<Integer> starts = new ArrayList<>();
        List<Integer> ends = new ArrayList<>();
        List<Integer> h2Indices = new ArrayList<>();

        for (int idx = 0; idx < lines.size(); idx++) {
            String line = lines.get(idx);
            int[] fence = parseCodeFenceLine(line);
            if (fence != null) {
                char fChar = (char) fence[0];
                int fLen = fence[1];
                String tail = line.substring(fence[2]);
                if (openFenceLen > 0) {
                    if (fChar == openFenceChar && fLen >= openFenceLen && tail.trim().isEmpty()) {
                        openFenceChar = 0;
                        openFenceLen = 0;
                    }
                    continue;
                } else if (!(fChar == '`' && tail.indexOf('`') >= 0)) {
                    openFenceChar = fChar;
                    openFenceLen = fLen;
                    continue;
                }
            }
            if (openFenceLen > 0) {
                continue;
            }
            String trimmed = line.trim();
            if ("<!-- guards-md:start -->".equals(trimmed)) {
                starts.add(idx);
            } else if ("<!-- guards-md:end -->".equals(trimmed)) {
                ends.add(idx);
            } else if (line.startsWith("## ")) {
                h2Indices.add(idx);
            }
        }

        if (starts.size() > 1
                || ends.size() > 1
                || starts.size() != ends.size()
                || (starts.size() == 1 && ends.get(0) < starts.get(0))) {
            throw new IllegalArgumentException(
                    "Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers");
        }

        List<String> blockLines = List.of(AGENTS_MD_LINK_BLOCK.split("\n", -1));

        if (starts.size() == 1) {
            int s = starts.get(0);
            int e = ends.get(0);
            boolean afterH2 = false;
            for (int h2 : h2Indices) {
                if (h2 < s) {
                    afterH2 = true;
                    break;
                }
            }
            String fencedText = String.join("\n", lines.subList(s, e + 1));
            boolean isLegacyBottom = afterH2 && fencedText.contains(LEGACY_FENCE_SNIPPET);
            if (!isLegacyBottom) {
                List<String> replaced = new ArrayList<>(lines.size() + blockLines.size());
                replaced.addAll(lines.subList(0, s));
                replaced.addAll(blockLines);
                replaced.addAll(lines.subList(e + 1, lines.size()));
                return bom + String.join(nl, replaced) + nl;
            }
            lines.subList(s, e + 1).clear();
            while (s < lines.size()
                    && s > 0
                    && lines.get(s - 1).trim().isEmpty()
                    && lines.get(s).trim().isEmpty()) {
                lines.remove(s);
            }
            while (!lines.isEmpty() && lines.get(lines.size() - 1).trim().isEmpty()) {
                lines.remove(lines.size() - 1);
            }
        }

        int insertIdx = findEarlyInsertionIndex(lines);
        List<String> before = new ArrayList<>(lines.subList(0, insertIdx));
        List<String> after = new ArrayList<>(lines.subList(insertIdx, lines.size()));
        while (!before.isEmpty() && before.get(before.size() - 1).trim().isEmpty()) {
            before.remove(before.size() - 1);
        }
        while (!after.isEmpty() && after.get(0).trim().isEmpty()) {
            after.remove(0);
        }
        while (!after.isEmpty() && after.get(after.size() - 1).trim().isEmpty()) {
            after.remove(after.size() - 1);
        }

        List<String> outLines =
                new ArrayList<>(before.size() + blockLines.size() + after.size() + 2);
        if (!before.isEmpty()) {
            outLines.addAll(before);
            outLines.add("");
        }
        outLines.addAll(blockLines);
        if (!after.isEmpty()) {
            outLines.add("");
            outLines.addAll(after);
        }
        return bom + String.join(nl, outLines) + nl;
    }

    private static int findEarlyInsertionIndex(List<String> lines) {
        int idx = 0;
        if (!lines.isEmpty() && "---".equals(lines.get(0).trim())) {
            for (int j = 1; j < lines.size(); j++) {
                if ("---".equals(lines.get(j).trim())) {
                    idx = j + 1;
                    break;
                }
            }
        }
        while (idx < lines.size() && lines.get(idx).trim().isEmpty()) {
            idx++;
        }
        if (idx < lines.size() && lines.get(idx).startsWith("# ")) {
            idx++;
            while (idx < lines.size() && lines.get(idx).trim().isEmpty()) {
                idx++;
            }
            int paraEnd = idx;
            while (paraEnd < lines.size() && !lines.get(paraEnd).trim().isEmpty()) {
                paraEnd++;
            }
            int paraLen = paraEnd - idx;
            if (paraLen >= 1 && paraLen <= 12) {
                boolean plain = true;
                for (int k = idx; k < paraEnd; k++) {
                    if (isNonParagraphLine(lines.get(k))) {
                        plain = false;
                        break;
                    }
                }
                if (plain) {
                    idx = paraEnd;
                }
            }
        }
        return idx;
    }

    private static int[] parseCodeFenceLine(String line) {
        int lead = 0;
        while (lead < line.length() && line.charAt(lead) == ' ') {
            lead++;
        }
        if (lead > 3 || lead >= line.length()) {
            return null;
        }
        char first = line.charAt(lead);
        if (first != '`' && first != '~') {
            return null;
        }
        int cur = lead;
        while (cur < line.length() && line.charAt(cur) == first) {
            cur++;
        }
        int fenceLen = cur - lead;
        if (fenceLen < 3) {
            return null;
        }
        return new int[] {first, fenceLen, cur};
    }

    private static boolean isNonParagraphLine(String line) {
        int i = 0;
        while (i < line.length() && Character.isWhitespace(line.charAt(i))) {
            i++;
        }
        String t = line.substring(i);
        return t.startsWith("#")
                || t.startsWith("- ")
                || t.startsWith("* ")
                || t.startsWith("+ ")
                || t.startsWith(">")
                || t.startsWith("|")
                || t.startsWith("```")
                || t.startsWith("~~~")
                || t.startsWith("<!--")
                || startsWithOrderedList(t);
    }

    private static boolean startsWithOrderedList(String t) {
        int digits = 0;
        while (digits < t.length() && t.charAt(digits) >= '0' && t.charAt(digits) <= '9') {
            digits++;
        }
        return digits > 0 && t.startsWith(". ", digits);
    }

    private static GuardsPolicy resolveEffectivePolicyForDir(Path targetDir, PrintStream err)
            throws IOException {
        Path file = targetDir.resolve("GUARDS.md");
        if (Files.notExists(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            err.println("No GUARDS.md found. Using defaults.");
            return Guards.defaultPolicy();
        }
        return Guards.parsePolicy(file);
    }

    private static List<Path> discoverGuardsFiles(Path rootDir, List<String> walkErrors) {
        List<Path> found = new ArrayList<>();
        if (!Files.exists(rootDir)) {
            return found;
        }
        try {
            Files.walkFileTree(
                    rootDir,
                    new SimpleFileVisitor<>() {
                        @Override
                        public FileVisitResult preVisitDirectory(
                                Path dir, BasicFileAttributes attrs) {
                            if (!dir.equals(rootDir)) {
                                Path name = dir.getFileName();
                                if (name != null && SKIP_DIRS.contains(name.toString())) {
                                    return FileVisitResult.SKIP_SUBTREE;
                                }
                            }
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                            Path name = file.getFileName();
                            if (name != null && "GUARDS.md".equals(name.toString())) {
                                found.add(file);
                            }
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult visitFileFailed(Path file, IOException exc) {
                            String rel =
                                    file.startsWith(rootDir)
                                            ? rootDir.relativize(file).toString().replace('\\', '/')
                                            : file.toString().replace('\\', '/');
                            walkErrors.add(rel + ": " + exc.getMessage());
                            return FileVisitResult.CONTINUE;
                        }
                    });
        } catch (IOException ex) {
            walkErrors.add(ex.getMessage());
        }
        found.sort(
                Comparator.<Path>comparingInt(Path::getNameCount)
                        .thenComparing(p -> p.toString().replace('\\', '/')));
        return found;
    }
}
