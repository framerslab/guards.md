package md.guards;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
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
 * Executable JAR command-line entrypoint ({@code java -jar guards-md-1.2.0.jar <subcommand>}).
 *
 * <p>Supported subcommands:
 * <ul>
 *   <li>{@code verify-conformance [--fixtures <path>]}</li>
 *   <li>{@code check [dir] [--dir <path>] [--json]}</li>
 *   <li>{@code redact [--dir <path>] [--strip-ansi]} (aliases: {@code pipe}, {@code stream-redact})</li>
 *   <li>{@code convert-guardrails <source> [--out <dest>] [--dry-run] [--force]}</li>
 *   <li>{@code init [--dir <path>] [--force]}</li>
 * </ul>
 */
public final class Cli {

    /** Package version reported by {@code --version}. */
    public static final String VERSION = "1.2.0";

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
                            + ".jar init [--dir <path>] [--force]");
            return 0;
        }

        String cmd = args[0];
        String[] rest = new String[args.length - 1];
        System.arraycopy(args, 1, rest, 0, rest.length);

        return switch (cmd) {
            case "-v", "--version" -> {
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
                    GuardsPolicy parsed = Guards.parsePolicy(fpath);
                    Path curDir = fpath.getParent();
                    GuardsPolicy effective = parsed;
                    Path parentDir = curDir != null ? curDir.getParent() : null;
                    while (parentDir != null && parentDir.startsWith(targetDir)) {
                        if (parsedByDir.containsKey(parentDir)) {
                            effective = Guards.mergePolicies(parsedByDir.get(parentDir), parsed);
                            break;
                        }
                        if (parentDir.equals(targetDir)) {
                            break;
                        }
                        parentDir = parentDir.getParent();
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
        if (jsonOut) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("ok", ok);
            payload.put("rootDir", targetDir.toString());
            payload.put("filesChecked", files.size());
            payload.put("errors", errors);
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
            policy = resolveEffectivePolicyForDir(targetDir);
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
        boolean force = false;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            if ("--dir".equals(a) && i + 1 < args.length) {
                targetDir = Path.of(args[i + 1]).toAbsolutePath().normalize();
                i += 2;
            } else if ("--force".equals(a)) {
                force = true;
                i++;
            } else if (!a.startsWith("-") && i == 0) {
                targetDir = Path.of(a).toAbsolutePath().normalize();
                i++;
            } else {
                err.println("Unknown option \"" + a + "\" for init");
                return 1;
            }
        }

        try {
            Files.createDirectories(targetDir);
            Path guardsPath = targetDir.resolve("GUARDS.md");
            if (Files.exists(guardsPath) && !force) {
                out.println(
                        "GUARDS.md already exists at "
                                + guardsPath
                                + " (pass --force to overwrite)");
                return 0;
            }
            Files.writeString(guardsPath, Guards.CANONICAL_GUARDS_MD, StandardCharsets.UTF_8);
            out.println("Wrote " + guardsPath);
            return 0;
        } catch (IOException ex) {
            err.println("Init error: " + ex.getMessage());
            return 1;
        }
    }

    private static GuardsPolicy resolveEffectivePolicyForDir(Path targetDir) throws IOException {
        List<Path> dirsBottomUp = new ArrayList<>();
        Path cur = targetDir.toAbsolutePath().normalize();
        while (cur != null) {
            dirsBottomUp.add(cur);
            if (Files.exists(cur.resolve(".git"))) {
                break;
            }
            cur = cur.getParent();
        }
        GuardsPolicy effective = null;
        for (int i = dirsBottomUp.size() - 1; i >= 0; i--) {
            Path candidate = dirsBottomUp.get(i).resolve("GUARDS.md");
            if (Files.isRegularFile(candidate)) {
                GuardsPolicy parsed = Guards.parsePolicy(candidate);
                effective = effective != null ? Guards.mergePolicies(effective, parsed) : parsed;
            }
        }
        return effective != null ? effective : Guards.defaultPolicy();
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
