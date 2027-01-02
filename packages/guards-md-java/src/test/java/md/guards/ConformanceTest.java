package md.guards;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.SubmissionPublisher;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConformanceTest {

    private static final Path REPO_ROOT = Path.of("..", "..").toAbsolutePath().normalize();
    private static final Path CANONICAL_FIXTURES =
            REPO_ROOT.resolve("conformance").resolve("guards-md-v1").resolve("fixtures.json");
    private static final Path ROOT_GUARDS_MD = REPO_ROOT.resolve("GUARDS.md");

    @Test
    void actionsBeforeVersion() {
        String start = "---\nactions:\n  send_message: ask\n  deploy: deny\nguards_spec: ";
        var error = assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(start + "1.0\n---"));
        assertEquals("GUARDS.md line 2: actions needs guards_spec: \"1.1\"", error.getMessage());
        var root = Guards.parsePolicy(start + "1.1\n---");
        var merged = Guards.mergeSubfolder(root, "---\nguards_spec: 1.0\nactions: bad\n---", "pkg");
        assertEquals("1.1", merged.guardsSpec());
        assertEquals(List.of("send_message", "deploy"), List.copyOf(merged.actions().keySet()));
        assertEquals(root.actions(), merged.actions());
    }

    @Test
    void readerAgreement(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("GUARDS.md");
        String head = "---\nguards_spec: 1.0\n";
        for (String input : List.of(head + "deny_paths: []\0\n---", head + "# é\n---",
                head + "---\n# é", "ÿþ-\0-\0-\0", head + "mode: bad\nunknown: bad\n---")) {
            Files.write(file, input.getBytes(StandardCharsets.ISO_8859_1));
            var error = assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(file));
            int expected = input.startsWith("ÿ") ? 1 : input.startsWith(head + "---") ? 4 : 3;
            assertEquals(expected, error.lineNumber().orElseThrow());
        }
        Files.writeString(file, head + "---\n# Règles", StandardCharsets.UTF_8);
        Guards.parsePolicy(file);
        var error = assertThrows(GuardsParseException.class,
                () -> Guards.parsePolicy("---\nunknown: bad\nguards_spec: 1.2\n---"));
        assertEquals("GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program",
                error.getMessage());
        assertThrows(GuardsParseException.class, () -> Guards.matchDenyPath("x", List.of("x", "/")));
        byte[] path = "café/.env".getBytes(StandardCharsets.ISO_8859_1);
        assertTrue(Guards.matchDenyPathBytes(path, List.of("**/.env")));
        assertFalse(Guards.matchDenyPathBytes(path, List.of("caf�/.env")));
        Files.write(file, "---\n# é\nguards_spec: 1.2\n---".getBytes(StandardCharsets.ISO_8859_1));
        assertEquals(error.getMessage(), assertThrows(GuardsParseException.class,
                () -> Guards.parsePolicy(file)).getMessage());
    }

    @Test
    void bundledAndCanonicalFixturesPassAllChecks() throws IOException {
        Conformance.Result bundled = Conformance.verifyBundled();
        assertTrue(bundled.ok(), () -> "Bundled failures: " + bundled.failures());
        var cases = (Map<?, ?>) Json.parse(Files.readString(CANONICAL_FIXTURES));
        int count = cases.values().stream().mapToInt(v -> v instanceof List<?> l ? l.size() : 0).sum();
        assertEquals(count, bundled.checksPassed());

        try (InputStream fis = Files.newInputStream(CANONICAL_FIXTURES)) {
            Conformance.Result external = Conformance.verify(fis);
            assertTrue(external.ok(), () -> "Canonical failures: " + external.failures());
            assertEquals(count, external.checksPassed());
        }
    }

    @Test
    void rootJoinAndLegacyNames() {
        String header = "---\nguards_spec: 1.0\n";
        var parent = Guards.parsePolicy(header + "deny_paths: [Docs/x]\nboundaries:\n"
                + "  memory_write: verify_and_redact\nissuer: \"  Example Lab  \"\n---");
        var canonical = Guards.parsePolicy(header + "boundaries:\n  memory_write: redact\n---");
        assertEquals(canonical.boundaries(), parent.boundaries());
        assertEquals("  Example Lab  ", parent.issuer());
        assertEquals(parent, Guards.mergePolicies(parent, canonical));
        var child = Guards.parsePolicy(header + "mode: dry-run\ndeny_paths: [*.csv, /docs/X]\n---");
        var merged = Guards.mergePolicies(parent, child);
        assertEquals("enforce", merged.mode());
        assertEquals(List.of("Docs/x", "**/*.csv"), merged.piiRedaction().denyPaths());
        var tools = Guards.parsePolicy(header + "redaction:\n  vault_allow_tools:\n"
                + "    O'Brien: [x, x]\n    '1':\n      - y\n      - y\n---");
        assertEquals(Map.of("O'Brien", List.of("x"), "1", List.of("y")),
                tools.piiRedaction().vaultAllowTools());
        for (String key : List.of("true", "1", "' '", "0x10")) {
            assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(
                    header + "redaction:\n  vault_allow_tools:\n    " + key + ": [x]\n---"));
        }
        for (String section : List.of("redaction", "pii_redaction")) {
            var error = assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(
                    header + section + ":\n  enabled: wrong\n---"));
            assertTrue(error.getMessage().contains(section + ".enabled"));
            if (section.equals("redaction")) assertFalse(error.getMessage().contains("pii_redaction"));
        }
        for (String mode : List.of("dry-run", "enforce")) {
            var policy = Guards.parsePolicy(header + "mode: " + mode
                    + "\nboundaries:\n  memory_write: block\n---");
            assertEquals("block", policy.boundaries().memoryWrite());
        }
    }

    @Test
    void astralDenylistAtEveryCut() {
        String word = "📗".repeat(33), pad = " ".repeat(80);
        var policy = Guards.parsePolicy("---\nguards_spec: 1.0\nredaction:\n"
                + "  holdback_chars: 64\n  max_token_chars: 64\n  denylist: [" + word + "]\n---");
        for (int cut = 0; cut <= word.length(); cut++) {
            var chunks = List.of(pad + word.substring(0, cut), word.substring(cut) + pad);
            assertEquals(pad + "[CUSTOM_DENYLIST_REDACTED]" + pad,
                    String.join("", Guards.redactStream(chunks, policy)));
        }
    }

    @Test
    void childPathsKeepTheirScopeAndErrorsKeepTheirLines() {
        String header = "---\nguards_spec: 1.0\n";
        var parent = Guards.parsePolicy(header + "deny_paths: []\n---");
        assertEquals(parent, Guards.mergeSubfolder(parent, "# No settings", "apps/pay"));
        var nested = "---\nactions:\n  deny_paths: bad\npii_redaction:\n  other:\n"
                + "    deny_paths: [!ignored]\n  deny_paths: [x]\n---";
        assertEquals(List.of("apps/pay/**/x"),
                Guards.mergeSubfolder(parent, nested, "apps/pay").piiRedaction().denyPaths());
        var duplicate = assertThrows(GuardsParseException.class, () -> Guards.mergeSubfolder(
                parent, "---\ndeny_paths: []\ndeny_paths: []\n---", "apps/pay"));
        assertEquals(3, duplicate.lineNumber().orElseThrow());
        var child = Guards.parsePolicy(header + "pii_redaction:\n  deny_paths: [second, first]\n"
                + "deny_paths: [first]\n---");
        var result = Guards.mergePolicies(parent, child, "apps/pay");
        assertEquals(List.of("apps/pay/**/first", "apps/pay/**/second"),
                result.piiRedaction().denyPaths());
        assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(
                "---\nguards_spec: 1.0\npii_redaction:\n  deny_paths: [a//b]\n---"));
        assertTrue(Guards.matchDenyPath("apps/pay/first/x.pub", List.of("apps/pay/**/first")));
        assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(header + "issuer: @name\n---"));
        var bad = assertThrows(GuardsParseException.class,
                () -> Guards.parsePolicy(header + "redaction:\n  deny_paths: [x]\n---"));
        assertEquals(4, bad.lineNumber().orElseThrow());
        var pattern = assertThrows(GuardsParseException.class,
                () -> Guards.parsePolicy(header + "deny_paths:\n  - ok\n  - a/./b\n---"));
        assertEquals(5, pattern.lineNumber().orElseThrow());
    }

    @Test
    void policyRedactionInOnePassAndOneCharacterAtATime() {
        String lists = "denylist: [\"acme-secret\"]\n  allowlist: [\"help@acme.com\"]";
        String sample = "ACME-secret help@acme.com bob@acme.com";
        checkRedaction(lists, sample, "[CUSTOM_DENYLIST_REDACTED] help@acme.com [EMAIL]");
        checkRedaction(lists + "\n  enabled: false", sample, sample);
        checkRedaction("code_diff_immunity: false", "127.0.0.1", "[IP_ADDRESS]");
        checkRedaction("categories: []", sample, sample);
        checkRedaction("presets: [financial]", sample, sample);
        String unicode = "denylist: [\"🌍café-\"]\n  style: hash";
        checkRedaction(unicode, "🌍CAFÉ-42", "[CUSTOM_DENYLIST_b4646830]");
        checkRedaction("style: hash", "DB_PASSWORD=WinterOrbit9472! bob@acme.com", "DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]");

        String allowed = "my team_" + "a".repeat(130);
        String settings = "denylist: [\"my team_\"]\n  allowlist: [\"" + allowed + "\"]";
        checkRedaction(settings, allowed, allowed);
        checkRedaction(settings, allowed + "B.", "[CUSTOM_DENYLIST_REDACTED].");
    }

    private static void checkRedaction(String settings, String input, String expected) {
        GuardsPolicy policy =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n  "
                                + settings
                                + "\n---\n");
        assertEquals(expected, Guards.redact(input, policy));
        List<String> pieces = Guards.redactStream(splitFixedCharUnits(input, 1), policy);
        assertEquals(expected, String.join("", pieces));
    }

    @Test
    void rootGuardsMdAndEndToEndVectorsPass() throws IOException {
        GuardsPolicy p = Guards.parsePolicy(ROOT_GUARDS_MD);
        assertEquals("1.0", p.guardsSpec());
        assertEquals("enforce", p.mode());
        assertEquals("block_secrets", p.boundaries().toolCall());
        assertTrue(p.piiRedaction().denyPaths().contains("**/.env"));

        assertTrue(Guards.matchDenyPath(".env.production", p.piiRedaction().denyPaths()));
        assertTrue(Guards.matchDenyPath(".ENV.production", p.piiRedaction().denyPaths()));
        assertTrue(Guards.matchDenyPath("packages\\api\\.Env.Local", p.piiRedaction().denyPaths()));
        assertFalse(Guards.matchDenyPath("src/index.ts", p.piiRedaction().denyPaths()));

        assertEquals("Wire [IBAN] USD", Guards.redact("Wire BE68539007547034 USD"));
        assertEquals("Account [IBAN] EUR", Guards.redact("Account BE68 5390 0754 7034 EUR"));
        assertEquals(
                "Mail [EMAIL] and [EMAIL]",
                Guards.redact("Mail alice@company.rs and bob@firm.py"));

        String key = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m";
        String sha = "a571293084dc9f7e8348b866c89e089e6fd2aef1";
        String uuid = "550e8400-e29b-41d4-a716-446655440000";
        String raw = "commit " + sha + "\nreq=" + uuid + "\nOPENAI_API_KEY=" + key + "\n";

        List<String> chunks4 = splitFixedCharUnits(raw, 4);
        StreamRedactor sr = new StreamRedactor(p.piiRedaction().holdbackChars());
        StringBuilder out = new StringBuilder();
        for (String c : chunks4) {
            out.append(sr.push(c));
        }
        out.append(sr.flush());

        String result = out.toString();
        assertTrue(result.contains("[OPENAI_KEY_REDACTED]"), result);
        assertFalse(result.contains(key.substring(0, 12)), result);
        assertTrue(result.contains(sha), result);
        assertTrue(result.contains(uuid), result);
    }

    @Test
    void streamingPartitionEquivalenceAcrossSingleTripleAndRandomSplits() throws IOException {
        @SuppressWarnings("unchecked")
        Map<String, Object> fixtures =
                (Map<String, Object>)
                        Json.parse(Files.readString(CANONICAL_FIXTURES, StandardCharsets.UTF_8));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> vectors =
                (List<Map<String, Object>>) fixtures.get("streamingVectors");

        for (Map<String, Object> vec : vectors) {
            String id = String.valueOf(vec.get("id"));
            @SuppressWarnings("unchecked")
            List<Object> rawParts = (List<Object>) vec.get("payloadParts");
            StringBuilder payloadSb = new StringBuilder();
            for (Object rp : rawParts) {
                payloadSb.append(rp);
            }
            String payload = payloadSb.toString();
            String expected = String.valueOf(vec.get("expected"));

            assertEquals(expected, Guards.redact(payload), id + " one-pass");
            assertEquals(
                    expected,
                    String.join("", Guards.redactStream(splitFixedCharUnits(payload, 1))),
                    id + " 1-char");
            assertEquals(
                    expected,
                    String.join("", Guards.redactStream(splitFixedCharUnits(payload, 3))),
                    id + " 3-char");
            assertEquals(
                    expected,
                    String.join("", Guards.redactStream(splitPseudoRandom(payload))),
                    id + " random");
        }
    }

    @Test
    void surrogatePairsAndUnicodeCodePointWindowNeverSplitOrMiscount() {
        String key = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m";
        String emojiPrefix = "\uD83D\uDE80\uD83D\uDD25\uD83D\uDD11"; // 3 code points, 6 UTF-16 chars
        String emojiSuffix = "\uD83E\uDDEA\uD83D\uDEE1"; // 2 code points, 4 UTF-16 chars
        String payload =
                "Start "
                        + emojiPrefix
                        + " "
                        + key
                        + " "
                        + emojiSuffix
                        + " \uD83D\uDD12 SSN: 412889341 end "
                        + "\uD83C\uDF0D".repeat(150);

        String expected =
                "Start "
                        + emojiPrefix
                        + " [OPENAI_KEY_REDACTED] "
                        + emojiSuffix
                        + " \uD83D\uDD12 SSN: [SSN] end "
                        + "\uD83C\uDF0D".repeat(150);

        assertEquals(expected, Guards.redact(payload));

        // Split by single UTF-16 char unit so every surrogate pair is torn across push() calls!
        StreamRedactor sr = new StreamRedactor(64);
        StringBuilder streamed = new StringBuilder();
        for (int i = 0; i < payload.length(); i++) {
            String piece = sr.push(payload.substring(i, i + 1));
            assertNoUnpairedSurrogates(piece);
            streamed.append(piece);
        }
        String tail = sr.flush();
        assertNoUnpairedSurrogates(tail);
        streamed.append(tail);
        assertEquals(expected, streamed.toString());

        // 64 supplementary emojis = 64 Unicode code points (128 UTF-16 code units).
        // Must pass max_token_chars: 64 because limits count Unicode code points, not UTF-16 units.
        String sixtyFourEmojis = "\uD83D\uDD11".repeat(64);
        assertEquals(128, sixtyFourEmojis.length());
        assertEquals(64, sixtyFourEmojis.codePointCount(0, sixtyFourEmojis.length()));
        GuardsPolicy okEmojiPolicy =
                Guards.parsePolicy(
                        "---\n"
                                + "guards_spec: \"1.0\"\n"
                                + "pii_redaction:\n"
                                + "  max_token_chars: 64\n"
                                + "  denylist: [\""
                                + sixtyFourEmojis
                                + "\"]\n"
                                + "---\n");
        assertEquals(1, okEmojiPolicy.piiRedaction().denylist().size());

        String sixtyFiveEmojis = "\uD83D\uDD11".repeat(65);
        assertThrows(
                GuardsParseException.class,
                () ->
                        Guards.parsePolicy(
                                "---\n"
                                        + "guards_spec: \"1.0\"\n"
                                        + "pii_redaction:\n"
                                        + "  max_token_chars: 64\n"
                                        + "  denylist: [\""
                                        + sixtyFiveEmojis
                                        + "\"]\n"
                                        + "---\n"));

        // Unspaced CJK must stream immediately once buffer exceeds holdbackChars
        StreamRedactor cjkRedactor = new StreamRedactor(64);
        String emittedCjk = cjkRedactor.push("\u6F22".repeat(300));
        assertEquals(236, emittedCjk.length());
        assertEquals(64, cjkRedactor.flush().length());
    }

    @Test
    void longSignInTokensAndKeysInPieces() {
        String token = "";
        for (int length : new int[] {1300, 3000, 9000}) {
            token = "eyJ" + "Ab3_-Z.eyJ" + "z9P_".repeat(length / 4) + "." + "V7w_".repeat(4);
            checkPieces("[" + token + "].", "[[JWT_BEARER_REDACTED]].");
        }
        checkPieces("Bearer " + token + ".+/==, ok", "Bearer [JWT_BEARER_REDACTED], ok");
        checkPieces("AUTH_TOKEN=" + token + "=; ok", "AUTH_TOKEN=[JWT_BEARER_REDACTED]; ok");
        checkPieces("eyJ" + "Ab3_-Z.eyJz9P_Q7." + "a".repeat(683) + ".", "[JWT_BEARER_REDACTED].");
        checkPieces("Bearer " + "Xy3_".repeat(100), "Bearer [API_KEY_REDACTED]");
        checkPieces("Basic " + "Q7+/".repeat(600) + "==; ok", "Basic [API_KEY_REDACTED]; ok");
        String key = "sk-" + "proj-" + "Ab3Z".repeat(10);
        checkPieces("密钥是" + key + "は" + key + "é", "密钥是[OPENAI_KEY_REDACTED]は[OPENAI_KEY_REDACTED]é");
        checkPieces("--db-password S3cret" + "Passw0rd", "--db-password [PASSWORD_REDACTED]");
        checkPieces("--no-password file" + "name.txt", "--no-password filename.txt");
        checkPieces("--skip.password=file" + "name.txt", "--skip.password=filename.txt");

        String header = "eyJ" + "eyJ".repeat(2730) + "-Z";
        String body = ".eyJ" + "z9P_".repeat(4096);
        String signature = "." + "V7w_".repeat(4);
        assertEquals("[JWT_BEARER_REDACTED]", Guards.redact(header + body + signature));
        for (String text : List.of("-" + token, header + "x" + body + signature, header + body + "x" + signature)) {
            assertEquals(text, Guards.redact(text));
        }
        String incomplete = token.substring(0, token.length() - 1);
        checkPieces(incomplete, incomplete);
    }

    private static void checkPieces(String text, String expected) {
        assertEquals(expected, Guards.redact(text));
        for (int size : new int[] {1, 4, 16, 64}) {
            assertEquals(expected, String.join("", Guards.redactStream(splitFixedCharUnits(text, size))));
        }
    }

    @Test
    void pemDrainUriDrainJwtDrainAndOversizedCustomDenylist() {
        String pemBegin = "-----" + "BEGIN PRIVATE KEY" + "-----";
        String pemEnd = "-----" + "END PRIVATE KEY" + "-----";
        String followingKey = "sk-" + "proj-" + "B".repeat(24);

        List<String> pemChunks =
                List.of("x" + pemBegin + "\n" + "A".repeat(4096), pemEnd + followingKey + " ");
        assertEquals(
                "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] ",
                String.join("", Guards.redactStream(pemChunks)));

        List<String> splitFooter =
                List.of("x" + pemBegin + "\n" + "A".repeat(4096), pemEnd, followingKey + " ");
        assertEquals(
                "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] ",
                String.join("", Guards.redactStream(splitFooter)));

        StreamRedactor uriSr = new StreamRedactor(32, 96, 64, 4096);
        String uriOut =
                uriSr.push("postgres://u:" + "A".repeat(80))
                        + uriSr.push(";" + "B".repeat(20) + "@db/app ")
                        + uriSr.flush();
        assertEquals("[DATABASE_URI_REDACTED] ", uriOut);

        StreamRedactor jwtSr = new StreamRedactor(32, 96, 64, 4096);
        String jwtOut =
                jwtSr.push("eyJ" + "Ab3_-Z.eyJ" + "a".repeat(80) + "." + "b".repeat(16))
                        + jwtSr.push(";next=ok")
                        + jwtSr.flush();
        assertEquals("[JWT_BEARER_REDACTED];next=ok", jwtOut);

        GuardsPolicy corpPolicy =
                Guards.parsePolicy(
                        "---\n"
                                + "guards_spec: \"1.0\"\n"
                                + "pii_redaction:\n"
                                + "  holdback_chars: 64\n"
                                + "  max_token_chars: 64\n"
                                + "  denylist: [\"corp_\"]\n"
                                + "---\n");
        String oversizedCorp = "pre corp_" + "A".repeat(80) + " post";
        assertEquals("pre [CUSTOM_DENYLIST_REDACTED] post", Guards.redact(oversizedCorp, corpPolicy));
        assertEquals(
                "pre [CUSTOM_DENYLIST_REDACTED] post",
                String.join(
                        "", Guards.redactStream(splitFixedCharUnits(oversizedCorp, 5), corpPolicy)));
    }

    @Test
    void widenedSecretFormatsStylesAndPolicyMergeRules() {
        List<String[]> samples =
                List.of(
                        new String[] {
                            "aws_secret_access_key = " + "q7Zr".repeat(10), "[AWS_KEY_REDACTED]"
                        },
                        new String[] {
                            "\"SecretAccessKey\": \"" + "k9Lm".repeat(10) + "\"",
                            "[AWS_KEY_REDACTED]"
                        },
                        new String[] {
                            "AWS_SESSION_TOKEN=" + "S8nP".repeat(95), "[AWS_KEY_REDACTED]"
                        },
                        new String[] {
                            "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-" + "aB3d".repeat(24),
                            "[ANTHROPIC_KEY_REDACTED]"
                        },
                        new String[] {
                            "GITLAB_TOKEN=glpat-" + "Xy7K".repeat(6), "[API_KEY_REDACTED]"
                        },
                        new String[] {
                            "GOOGLE_SECRET=GOCSPX-" + "mN4p".repeat(7), "[API_KEY_REDACTED]"
                        },
                        new String[] {"XAI_KEY=xai-" + "rT8v".repeat(20), "[API_KEY_REDACTED]"},
                        new String[] {"GROQ_KEY=gsk_" + "wZ2k".repeat(13), "[API_KEY_REDACTED]"},
                        new String[] {
                            "https://hooks.slack.com/services/T12345678/B87654321/"
                                    + "AbCdEf12".repeat(3),
                            "[SLACK_TOKEN_REDACTED]"
                        },
                        new String[] {
                            "POSTGRES_PASSWORD=correct-horse-battery-staple",
                            "[PASSWORD_REDACTED]"
                        },
                        new String[] {
                            "DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2",
                            "[PASSWORD_REDACTED]"
                        },
                        new String[] {
                            "apiKey: \"" + "Zy9X".repeat(10) + "\"",
                            "[ENV_SECRET_ASSIGNMENT_REDACTED]"
                        },
                        new String[] {
                            "\"client_secret\": \"" + "Lm4N".repeat(10) + "\"",
                            "[ENV_SECRET_ASSIGNMENT_REDACTED]"
                        },
                        new String[] {
                            "AccountKey=" + "Pq7R".repeat(21) + "==",
                            "[ENV_SECRET_ASSIGNMENT_REDACTED]"
                        },
                        new String[] {
                            "Authorization: Basic " + "Uv5W".repeat(10) + "==", "[API_KEY_REDACTED]"
                        },
                        new String[] {
                            "git clone https://deploy:"
                                    + "Gh6J".repeat(5)
                                    + "@git.internal.corp/repo.git",
                            "[DATABASE_URI_REDACTED]"
                        },
                        new String[] {"SSN: 412889341", "[SSN]"});

        for (String[] sample : samples) {
            String full = "Config line:\n" + sample[0] + "\nEnd.\n";
            String onePass = Guards.redact(full);
            assertTrue(onePass.contains(sample[1]), sample[0] + " -> " + onePass);
            String streamed = String.join("", Guards.redactStream(splitFixedCharUnits(full, 16)));
            assertEquals(onePass, streamed, "Streaming mismatch for " + sample[0]);
        }

        // Styles and allowlist
        GuardsPolicy indexedPol =
                Guards.parsePolicy(
                        "---\n"
                                + "guards_spec: \"1.0\"\n"
                                + "pii_redaction:\n"
                                + "  style: indexed-placeholder\n"
                                + "  allowlist: [\"help@company.org\"]\n"
                                + "---\n");
        assertEquals(
                "Reach [EMAIL_1], help@company.org, or [EMAIL_2]",
                Guards.redact(
                        "Reach alice@company.org, help@company.org, or bob@company.org",
                        indexedPol));

        GuardsPolicy maskPol =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\npii_redaction:\n  style: mask\n---\n");
        assertEquals("Email ali***", Guards.redact("Email alice@company.org", maskPol));

        // Monotonic (block_secrets, redact) -> block
        GuardsPolicy p1 =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: block_secrets\n---\n");
        GuardsPolicy p2 =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: redact\n---\n");
        assertEquals(p1, Guards.mergePolicies(p1, p2, "apps/pay"));

        // Quoted boolean fails closed
        assertThrows(
                GuardsParseException.class,
                () ->
                        Guards.parsePolicy(
                                "---\nguards_spec: \"1.0\"\nallow_subdir_relax: \"true\"\n---\n"));
        Guards.ParseResult safe =
                Guards.parsePolicySafe(
                        "---\nguards_spec: \"1.0\"\nallow_subdir_relax: \"true\"\n---\n");
        assertFalse(safe.ok());
        assertEquals("enforce", safe.policy().mode());
        assertNotNull(safe.error());
    }

    @Test
    void flowProcessorSupportsUnboundedAndStepByStepBackpressure() throws InterruptedException {
        String key = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m";
        String input = "Header " + "x".repeat(300) + " token=" + key + " done.";
        String expected = "Header " + "x".repeat(300) + " token=[OPENAI_KEY_REDACTED] done.";
        List<String> chunks = splitFixedCharUnits(input, 7);

        // Step-by-step request(1) backpressure test
        StringBuilder collected = new StringBuilder();
        CountDownLatch doneLatch = new CountDownLatch(1);
        AtomicReference<Throwable> errorRef = new AtomicReference<>();

        try (SubmissionPublisher<String> publisher = new SubmissionPublisher<>()) {
            Flow.Processor<String, String> processor = new StreamRedactor(64).asFlowProcessor();
            publisher.subscribe(processor);
            processor.subscribe(
                    new Flow.Subscriber<>() {
                        private Flow.Subscription sub;

                        @Override
                        public void onSubscribe(Flow.Subscription subscription) {
                            this.sub = subscription;
                            subscription.request(1);
                        }

                        @Override
                        public void onNext(String item) {
                            collected.append(item);
                            sub.request(1);
                        }

                        @Override
                        public void onError(Throwable throwable) {
                            errorRef.set(throwable);
                            doneLatch.countDown();
                        }

                        @Override
                        public void onComplete() {
                            doneLatch.countDown();
                        }
                    });

            for (String c : chunks) {
                publisher.submit(c);
            }
        }

        assertTrue(doneLatch.await(10, TimeUnit.SECONDS), "Flow.Processor timed out");
        assertEquals(null, errorRef.get());
        assertEquals(expected, collected.toString());
    }

    @Test
    void detectorRegexesUseExplicitAsciiClassesOnly() {
        List<String> patterns = new ArrayList<>();
        for (Detectors.Rule r : Detectors.RULES) {
            patterns.add(r.pattern().pattern());
        }
        patterns.add(Detectors.PEM_BEGIN_RE.pattern());
        patterns.add(Detectors.PEM_END_RE.pattern());
        patterns.add(Detectors.PENDING_JWT_RE.pattern());
        patterns.add(Detectors.PENDING_URI_RE.pattern());
        patterns.add(Detectors.PENDING_PWD_P1_RE.pattern());
        patterns.add(Detectors.PENDING_PWD_P2A_RE.pattern());
        patterns.add(Detectors.PENDING_PWD_P2B_RE.pattern());

        for (String pat : patterns) {
            assertFalse(pat.contains("\\d"), "Forbidden \\d in regex: " + pat);
            assertFalse(pat.contains("\\D"), "Forbidden \\D in regex: " + pat);
            assertFalse(pat.contains("\\w"), "Forbidden \\w in regex: " + pat);
            assertFalse(pat.contains("\\W"), "Forbidden \\W in regex: " + pat);
            assertFalse(pat.contains("\\b"), "Forbidden \\b in regex: " + pat);
            assertFalse(pat.contains("\\B"), "Forbidden \\B in regex: " + pat);
        }
    }

    @Test
    void cliCommandsVerifyInitCheckRedactPipeAndConvert(@TempDir Path tempDir) throws IOException {
        // init
        CliRunResult initRes = runCli("init", "--dir", tempDir.toString());
        assertEquals(0, initRes.exitCode(), initRes.err());
        assertTrue(Files.isRegularFile(tempDir.resolve("GUARDS.md")));

        // check --json
        CliRunResult checkRes = runCli("check", tempDir.toString(), "--json");
        assertEquals(0, checkRes.exitCode(), checkRes.err());
        @SuppressWarnings("unchecked")
        Map<String, Object> checkJson = (Map<String, Object>) Json.parse(checkRes.out());
        assertEquals(Boolean.TRUE, checkJson.get("ok"));
        assertEquals(1, ((Number) checkJson.get("filesChecked")).intValue());

        // redact stdin -> stdout
        String key = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m";
        CliRunResult redactRes =
                runCliWithInput(
                        "key=" + key + "\n", "redact", "--dir", tempDir.toString());
        assertEquals(0, redactRes.exitCode(), redactRes.err());
        assertEquals("key=[OPENAI_KEY_REDACTED]\n", redactRes.out());

        // pipe strips ANSI escape sequences mid-token
        String ansiPayload = "key=\u001B[31msk-proj-\u001B[0m9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m\n";
        CliRunResult pipeRes =
                runCliWithInput(ansiPayload, "pipe", "--dir", tempDir.toString());
        assertEquals(0, pipeRes.exitCode(), pipeRes.err());
        assertEquals("key=[OPENAI_KEY_REDACTED]\n", pipeRes.out());

        // convert-guardrails --dry-run
        Path legacyPath = tempDir.resolve("GUARDRAILS.md");
        Files.writeString(
                legacyPath,
                "# Legacy\n\n- Keep credentials out of outputs.\n",
                StandardCharsets.UTF_8);
        CliRunResult convRes =
                runCli("convert-guardrails", legacyPath.toString(), "--dry-run");
        assertEquals(0, convRes.exitCode(), convRes.err());
        assertTrue(convRes.out().contains("guards_spec: \"1.0\""));

        // verify-conformance
        CliRunResult confRes = runCli("verify-conformance");
        assertEquals(0, confRes.exitCode(), confRes.err());
        assertTrue(confRes.out().contains("CONFORMANCE PASS: " + Conformance.verifyBundled().checksPassed() + " checks"));
        assertEquals("1.6.3", Cli.VERSION);

        // Unknown flags fail closed
        assertEquals(1, runCli("verify-conformance", "--unknown").exitCode());
        assertEquals(1, runCli("redact", "--unknown").exitCode());
        assertEquals(1, runCli("check", "--unknown").exitCode());

        // The configured folder is the root, even inside another repository.
        Path rootRepo = tempDir.resolve("nested-repo");
        Path childDir = rootRepo.resolve("services").resolve("billing");
        Files.createDirectories(rootRepo.resolve(".git"));
        Files.createDirectories(childDir);
        Files.writeString(
                rootRepo.resolve("GUARDS.md"),
                "---\nguards_spec: \"1.0\"\npii_redaction:\n  denylist: [\"company-internal-token\"]\n---\n",
                StandardCharsets.UTF_8);
        Files.writeString(
                childDir.resolve("GUARDS.md"),
                "---\nguards_spec: \"1.0\"\nmode: enforce\n---\n",
                StandardCharsets.UTF_8);
        CliRunResult childRedact =
                runCliWithInput(
                        "leak=company-internal-token\n", "redact", "--dir", childDir.toString());
        assertEquals(0, childRedact.exitCode(), childRedact.err());
        assertEquals("leak=company-internal-token\n", childRedact.out());

        var report = runCliWithInput("", "check", rootRepo.toString());
        assertEquals(0, report.exitCode(), report.err());
        assertTrue(report.out().contains("services/billing/GUARDS.md: only its deny_paths are read"));
        Files.writeString(childDir.resolve("GUARDS.md"), "---\nmode: wrong\ndeny_paths: [a//b]\n---");
        var invalid = runCliWithInput("", "check", rootRepo.toString());
        assertEquals(1, invalid.exitCode());
        assertTrue(invalid.err().contains("services/billing/GUARDS.md"));
        assertTrue(invalid.err().contains("line 3"));
        Files.writeString(childDir.resolve("GUARDS.md"), "---\nguards_spec: 1.0\n---");

        // A malformed file matters only inside the configured root.
        Files.writeString(
                rootRepo.resolve("GUARDS.md"),
                "---\nguards_spec: \"2.0\"\n---\n",
                StandardCharsets.UTF_8);
        CliRunResult badAncestor =
                runCliWithInput("hello\n", "redact", "--dir", childDir.toString());
        assertEquals(0, badAncestor.exitCode());
        assertEquals(2, runCliWithInput("hello\n", "redact", "--dir", rootRepo.toString()).exitCode());
    }

    @Test
    void edgeCaseRegressionsForPemIbanDenylistEscapesAnsiAndStreamingBounds(
            @TempDir Path tempDir) throws IOException {
        // 1. Complete PEM block exceeding 16,384 characters in one-pass and single-chunk streaming
        String largePem =
                "-----BEGIN PRIVATE KEY-----\n"
                        + "M".repeat(20000)
                        + "\n-----END PRIVATE KEY-----";
        assertEquals("pre [PEM_PRIVATE_KEY_REDACTED] post", Guards.redact("pre " + largePem + " post"));
        StreamRedactor partial = new StreamRedactor();
        assertEquals("[PEM_PRIVATE_KEY_REDACTED] after",
                partial.push(largePem.substring(0, 2500))
                        + partial.push(largePem.substring(2500)) + partial.push(" after") + partial.flush());
        StreamRedactor pemSr = new StreamRedactor();
        assertEquals(
                "pre [PEM_PRIVATE_KEY_REDACTED] post",
                pemSr.push("pre " + largePem + " post") + pemSr.flush());

        // 2. Consecutive IBANs and invalid IBAN prefix followed by valid IBAN
        assertEquals(
                "[IBAN] [IBAN]",
                Guards.redact("BE68539007547034 BE68539007547034"));
        assertEquals(
                "XX00 [IBAN]",
                Guards.redact("XX00 BE68539007547034"));

        // 3. Case-insensitive denylist after Unicode char whose lowercasing changes UTF-16 length
        GuardsPolicy unicodeDenyPol =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\npii_redaction:\n  denylist: [\"secret\"]\n---\n");
        assertEquals(
                "\u0130[CUSTOM_DENYLIST_REDACTED]",
                Guards.redact("\u0130secret", unicodeDenyPol));

        // 4. Only a quote and a backslash are escaped in a double-quoted string.
        GuardsPolicy escapedYamlPol = Guards.parsePolicy(
                "---\nguards_spec: \"1.0\"\nredaction:\n"
                        + "  denylist: [\"S\\u0045CRET\", \"bad\\qescape\", \"a\\nb\"]\n---\n");
        assertEquals(List.of("S\\u0045CRET", "bad\\qescape", "a\\nb"),
                escapedYamlPol.piiRedaction().denylist());
        assertEquals("[CUSTOM_DENYLIST_REDACTED]", Guards.redact("S\\u0045CRET", escapedYamlPol));

        // 5. Split 19-char true-color ANSI SGR sequence across chunk boundary
        StreamRedactor ansiSr = new StreamRedactor(Guards.defaultPolicy(), true);
        String ansiSplit =
                ansiSr.push("sk-" + "proj-\u001B[38;2;255;255;255")
                        + ansiSr.push("m" + "A".repeat(24) + " ")
                        + ansiSr.flush();
        assertEquals("[OPENAI_KEY_REDACTED] ", ansiSplit);

        // 6. Right-edge growing allowlist prefix vs non-allowlisted extension
        String allowedExact = "corp_" + "A".repeat(100);
        GuardsPolicy growAllowPol =
                Guards.parsePolicy(
                        "---\n"
                                + "guards_spec: \"1.0\"\n"
                                + "pii_redaction:\n"
                                + "  holdback_chars: 64\n"
                                + "  denylist: [\"corp_\"]\n"
                                + "  allowlist: [\""
                                + allowedExact
                                + "\"]\n"
                                + "---\n");
        StreamRedactor growRedactSr = new StreamRedactor(growAllowPol);
        assertEquals(
                "[CUSTOM_DENYLIST_REDACTED] ",
                growRedactSr.push(allowedExact) + growRedactSr.push("B ") + growRedactSr.flush());
        StreamRedactor growKeepSr = new StreamRedactor(growAllowPol);
        assertEquals(
                allowedExact + " ",
                growKeepSr.push(allowedExact) + growKeepSr.push(" ") + growKeepSr.flush());

        // 7. Incomplete 65-char DIGITALOCEAN_TOKEN prefix with holdback_chars: 64
        GuardsPolicy hb64Pol =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n---\n");
        StreamRedactor doSr = new StreamRedactor(hb64Pol);
        assertEquals(
                "[DIGITALOCEAN_TOKEN_REDACTED] ",
                doSr.push("dop_v1_" + "a".repeat(58))
                        + doSr.push("a".repeat(6) + " ")
                        + doSr.flush());

        // 8. Denylist hit overlapping UUID immunity span
        GuardsPolicy overlapPol =
                Guards.parsePolicy(
                        "---\n"
                                + "guards_spec: \"1.0\"\n"
                                + "pii_redaction:\n"
                                + "  holdback_chars: 64\n"
                                + "  denylist: [\"x 550e8400\"]\n"
                                + "---\n");
        StreamRedactor overlapSr = new StreamRedactor(overlapPol);
        String overlapInput = "x 550e8400-e29b-41d4-a716-446655440000" + " ".repeat(27);
        assertEquals(
                Guards.redact(overlapInput, overlapPol),
                overlapSr.push(overlapInput) + overlapSr.flush());

        // 9. The largest header and payload still need the start of a signature.
        StreamRedactor hugeJwtSr = new StreamRedactor(64, 96, 128, 4096);
        assertEquals(
                "[JWT_BEARER_REDACTED];ok",
                hugeJwtSr.push("eyJ" + "a".repeat(8192) + ".eyJ" + "b".repeat(16384))
                        + hugeJwtSr.push("." + "c".repeat(32))
                        + hugeJwtSr.push(";ok")
                        + hugeJwtSr.flush());

        // 10. Conformance.verify rejects empty or incomplete fixture objects
        Conformance.Result emptyFixtures =
                Conformance.verify(
                        new ByteArrayInputStream("{}".getBytes(StandardCharsets.UTF_8)));
        assertFalse(emptyFixtures.ok());
        assertEquals(0, emptyFixtures.checksPassed());

        // 11. convertGuardrails escapes quotes and backslashes in legacy deny_paths
        String migrated =
                Guards.convertGuardrails(
                        "---\ndeny_paths:\n  - 'secret\\\"file'\n---\n\n# Body\n");
        GuardsPolicy migratedPol = Guards.parsePolicy(migrated);
        assertTrue(migratedPol.piiRedaction().denyPaths().contains("secret/\"file"));

        // 12. ssh://git@host/path and git@host:path remain untouched by EMAIL detector
        assertEquals(
                "clone ssh://git@github.com/framerslab/guards.md.git and git@github.com:framerslab/guards.md.git",
                Guards.redact(
                        "clone ssh://git@github.com/framerslab/guards.md.git and git@github.com:framerslab/guards.md.git"));

        // 13. Filesystem Path overload of matchDenyPath resolves symlinks to denied targets
        assertFalse(Guards.matchDenyPath(tempDir.resolve("public.example"), tempDir, List.of("*")));
        Path secretEnv = tempDir.resolve(".env.production");
        Files.writeString(secretEnv, "SECRET=1\n", StandardCharsets.UTF_8);
        Path publicLink = tempDir.resolve("innocent.txt");
        try {
            Files.createSymbolicLink(publicLink, secretEnv.getFileName());
            assertTrue(
                    Guards.matchDenyPath(
                            publicLink,
                            tempDir,
                            Guards.defaultPolicy().piiRedaction().denyPaths()));
        } catch (java.nio.file.FileSystemException | UnsupportedOperationException ignored) {
            // Unprivileged Windows filesystems without symlink privilege skip symlink creation.
        }
    }

    @Test
    void passwordDetectorPositiveNegativeAndOversizedStreamingDrain() {
        assertEquals(19, Guards.SECRET_CATEGORIES.size());
        assertEquals(37, Guards.ALL_CATEGORIES.size());

        List<String[]> positives =
                List.of(
                        new String[] {
                            "POSTGRES_PASSWORD=Tr0ub4dor&3!Prod99",
                            "POSTGRES_PASSWORD=[PASSWORD_REDACTED]"
                        },
                        new String[] {
                            "\"dbPassword\": \"CorrectHorseBattery99!\"",
                            "\"dbPassword\": \"[PASSWORD_REDACTED]\""
                        },
                        new String[] {
                            "user-password: 'Winter2026!Pass'",
                            "user-password: '[PASSWORD_REDACTED]'"
                        },
                        new String[] {
                            "auth.passphrase = \"Hunter2Passphrase99!\"",
                            "auth.passphrase = \"[PASSWORD_REDACTED]\""
                        },
                        new String[] {
                            "password := \"GoServicePass99!\"",
                            "password := \"[PASSWORD_REDACTED]\""
                        },
                        new String[] {
                            "db_pwd = \"PgPoolSecret99!\"", "db_pwd = \"[PASSWORD_REDACTED]\""
                        },
                        new String[] {"dbPwd: PgPoolSecret99!", "dbPwd: [PASSWORD_REDACTED]"},
                        new String[] {
                            "cli --password=Winter2026!Pass --verbose",
                            "cli --password=[PASSWORD_REDACTED] --verbose"
                        },
                        new String[] {
                            "cli --passphrase \"Winter2026!Pass\" ok",
                            "cli --passphrase \"[PASSWORD_REDACTED]\" ok"
                        },
                        new String[] {
                            "mysql -u admin -pMySqlRoot99! app_db",
                            "mysql -u admin -p[PASSWORD_REDACTED] app_db"
                        },
                        new String[] {
                            "mysqldump -h localhost -p\"DumpPass99!\" > out.sql",
                            "mysqldump -h localhost -p\"[PASSWORD_REDACTED]\" > out.sql"
                        },
                        new String[] {
                            "https://api.internal/login?password=UrlQueryPass88!&next=/app",
                            "https://api.internal/login?password=[PASSWORD_REDACTED]&next=/app"
                        },
                        new String[] {
                            "https://api.internal/cb?u=1&pwd=UrlQueryPass88!#done",
                            "https://api.internal/cb?u=1&pwd=[PASSWORD_REDACTED]#done"
                        },
                        new String[] {
                            "password=\"abcdefgh SECRET_TAIL\"",
                            "password=\"[PASSWORD_REDACTED]\""
                        },
                        new String[] {
                            "passphrase: \"correct horse battery staple\"",
                            "passphrase: \"[PASSWORD_REDACTED]\""
                        },
                        new String[] {
                            "cli --password \"correct12 horse battery staple\" --ok",
                            "cli --password \"[PASSWORD_REDACTED]\" --ok"
                        },
                        new String[] {
                            "DB_PASSWORD=prod.db.secret.2024",
                            "DB_PASSWORD=[PASSWORD_REDACTED]"
                        },
                        new String[] {
                            "DB_PASSWORD=new-Prod-Secret-2024",
                            "DB_PASSWORD=[PASSWORD_REDACTED]"
                        },
                        new String[] {
                            "password=\"null-safe-pass-2026\"",
                            "password=\"[PASSWORD_REDACTED]\""
                        });

        for (String[] pair : positives) {
            assertEquals(pair[1], Guards.redact(pair[0]), pair[0]);
            assertEquals(
                    pair[1],
                    String.join("", Guards.redactStream(splitFixedCharUnits(pair[0], 3))),
                    "stream: " + pair[0]);
        }

        List<String> negatives =
                List.of(
                        "PWD=/srv/app/current",
                        "OLDPWD=/srv/app/prev",
                        "db_pwd = \"/var/lib/postgresql/data\"",
                        "pwd = \"./local/workdir\"",
                        "mkdir -p dist/assets/icons",
                        "docker run -p 8080:8080 nginx",
                        "mysql -h db.internal -P3306456789",
                        "password = \"YOUR_PASSWORD\"",
                        "password = \"<password>\"",
                        "password = \"{password}\"",
                        "password = \"[PASSWORD_REDACTED]\"",
                        "password = \"$DB_PASSWORD\"",
                        "password = \"%DB_PASSWORD%\"",
                        "password = \"op://prod/db/password\"",
                        "password = \"************\"",
                        "password = \"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\"",
                        "password = confirmPassword",
                        "password := os.Getenv(\"DB_PASS\")",
                        "password = std::env::var",
                        "if password === confirmPassword {",
                        "mypassword = \"SuperSecret99!\"",
                        "foo-pwd = \"SuperSecret99!\"",
                        "https://api.internal/login?password=" + "A".repeat(140));

        for (String neg : negatives) {
            assertEquals(neg, Guards.redact(neg), "Unexpected redaction on: " + neg);
        }

        StreamRedactor smallPwdSr = new StreamRedactor(32, 96, 64, 4096);
        String oversizedOut =
                smallPwdSr.push("DB_PASSWORD=Tr0ub4dor(1)[2]" + "Z".repeat(70))
                        + smallPwdSr.push(" next=ok")
                        + smallPwdSr.flush();
        assertEquals("DB_PASSWORD=[PASSWORD_REDACTED] next=ok", oversizedOut);

        StreamRedactor smallUrlSr = new StreamRedactor(32, 96, 64, 4096);
        String oversizedUrlOut =
                smallUrlSr.push("https://api.internal/login?password=" + "A".repeat(80))
                        + smallUrlSr.push("B".repeat(20) + "&next=ok")
                        + smallUrlSr.flush();
        assertEquals(
                "https://api.internal/login?password=[PASSWORD_REDACTED]&next=ok",
                oversizedUrlOut);

        StreamRedactor smallQuotedSr = new StreamRedactor(32, 96, 64, 4096);
        String oversizedQuotedOut =
                smallQuotedSr.push("json \"dbPassword\": \"" + "P ".repeat(45))
                        + smallQuotedSr.push("\" ok")
                        + smallQuotedSr.flush();
        assertEquals("json \"dbPassword\": \"[PASSWORD_REDACTED]\" ok", oversizedQuotedOut);

        GuardsPolicy legacyCatPol =
                Guards.parsePolicy(
                        "---\n"
                                + "guards_spec: \"1.0\"\n"
                                + "pii_redaction:\n"
                                + "  categories: [\"ENV_SECRET_ASSIGNMENT\"]\n"
                                + "---\n");
        assertEquals(List.of("ENV_SECRET_ASSIGNMENT"), legacyCatPol.piiRedaction().categories());
        assertTrue(legacyCatPol.piiRedaction().effectiveCategories().contains("PASSWORD"));
        assertEquals(
                "DB_PASSWORD=[PASSWORD_REDACTED]",
                Guards.redact("DB_PASSWORD=prod.db.secret.2024", legacyCatPol));
        assertEquals(
                "DB_PASSWORD=[PASSWORD_REDACTED]",
                String.join(
                        "",
                        Guards.redactStream(
                                splitFixedCharUnits("DB_PASSWORD=prod.db.secret.2024", 3),
                                legacyCatPol)));
    }

    @Test
    void initForceKeepsTheOldPolicy(@TempDir Path tempDir) throws IOException {
        Path policy = tempDir.resolve("GUARDS.md");
        byte[][] old = {{'#', ' ', (byte) 0xe9, '\r', '\n'}, {(byte) 0xff, (byte) 0xfe, '#', 0}};
        String[] names = {"GUARDS.md.bak", "GUARDS.md.bak-2"};
        for (int i = 0; i < old.length; i++) {
            Files.write(policy, old[i]);
            CliRunResult res = runCli("init", "--dir", tempDir.toString(), "--force");
            assertEquals(0, res.exitCode(), res.err());
            assertTrue(res.out().contains(names[i]), res.out());
            assertArrayEquals(old[i], Files.readAllBytes(tempDir.resolve(names[i])));
        }
        // The new file over the same file leaves no third copy.
        assertEquals(0, runCli("init", "--dir", tempDir.toString(), "--force").exitCode());
        assertFalse(Files.exists(tempDir.resolve("GUARDS.md.bak-3")));
    }

    @Test
    void cliInitEarlyAgentsMdFenceEditingAndFlags(@TempDir Path tempDir) throws IOException {
        // 1. Bare init without existing AGENTS.md leaves AGENTS.md absent
        Path d1 = tempDir.resolve("bare");
        CliRunResult r1 = runCli("init", d1.toString());
        assertEquals(0, r1.exitCode(), r1.err());
        assertTrue(Files.isRegularFile(d1.resolve("GUARDS.md")));
        assertFalse(Files.exists(d1.resolve("AGENTS.md"), LinkOption.NOFOLLOW_LINKS));

        // 2. --link-agents-md creates AGENTS.md when absent
        Path d2 = tempDir.resolve("linked");
        CliRunResult r2 = runCli("init", "--dir", d2.toString(), "--link-agents-md");
        assertEquals(0, r2.exitCode(), r2.err());
        assertTrue(Files.isRegularFile(d2.resolve("GUARDS.md")));
        assertEquals(
                "# AGENTS.md\n\n" + Cli.AGENTS_MD_LINK_BLOCK + "\n",
                Files.readString(d2.resolve("AGENTS.md"), StandardCharsets.UTF_8));

        // 3. Early placement after frontmatter + H1 + intro paragraph, and --no-link-agents-md
        Path d3 = tempDir.resolve("existing");
        Files.createDirectories(d3);
        String seedAgents =
                "---\n"
                        + "title: Repo Agents\n"
                        + "---\n\n"
                        + "# Repo Agents\n\n"
                        + "Read GUARDS.md and keep PRs focused.\n\n"
                        + "## Commands\n\n"
                        + "- mvn test\n";
        Files.writeString(d3.resolve("AGENTS.md"), seedAgents, StandardCharsets.UTF_8);

        CliRunResult noLinkRes = runCli("init", d3.toString(), "--no-link-agents-md");
        assertEquals(0, noLinkRes.exitCode(), noLinkRes.err());
        assertEquals(
                seedAgents, Files.readString(d3.resolve("AGENTS.md"), StandardCharsets.UTF_8));

        CliRunResult defaultUpdateRes = runCli("init", d3.toString());
        assertEquals(0, defaultUpdateRes.exitCode(), defaultUpdateRes.err());
        String expectedEarly =
                "---\n"
                        + "title: Repo Agents\n"
                        + "---\n\n"
                        + "# Repo Agents\n\n"
                        + "Read GUARDS.md and keep PRs focused.\n\n"
                        + Cli.AGENTS_MD_LINK_BLOCK
                        + "\n\n"
                        + "## Commands\n\n"
                        + "- mvn test\n";
        String actualEarly = Files.readString(d3.resolve("AGENTS.md"), StandardCharsets.UTF_8);
        assertEquals(expectedEarly, actualEarly);
        assertEquals(expectedEarly, Cli.insertOrUpdateEarlyFence(actualEarly));

        // 4. Code fences containing literal markers are ignored; malformed markers exit 1
        String codeBlockDoc =
                "# Guide\n\n```markdown\n<!-- guards-md:start -->\nexample\n<!-- guards-md:end -->\n```\n";
        String fencedCodeOut = Cli.insertOrUpdateEarlyFence(codeBlockDoc);
        assertTrue(fencedCodeOut.startsWith("# Guide\n\n" + Cli.AGENTS_MD_LINK_BLOCK + "\n\n```"));

        Path dBad = tempDir.resolve("bad-fence");
        Files.createDirectories(dBad);
        Files.writeString(
                dBad.resolve("AGENTS.md"), "<!-- guards-md:start -->\n", StandardCharsets.UTF_8);
        assertEquals(1, runCli("init", dBad.toString()).exitCode());
        assertFalse(Files.exists(dBad.resolve("GUARDS.md")));

        // 5. Legacy bottom block migration + BOM & CRLF preservation
        String legacyDoc =
                "# Agents\n\n"
                        + "Intro line.\n\n"
                        + "## Build\n\n"
                        + "- mvn verify\n\n"
                        + "<!-- guards-md:start -->\n"
                        + "## Guardrails\n\n"
                        + "Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md).\n"
                        + "<!-- guards-md:end -->\n";
        String migrated = Cli.insertOrUpdateEarlyFence(legacyDoc);
        assertTrue(migrated.indexOf("## Guardrails") < migrated.indexOf("## Build"));

        String crlfOut = Cli.insertOrUpdateEarlyFence("\uFEFF# Agents\r\n\r\n## Rules\r\n");
        assertTrue(crlfOut.startsWith("\uFEFF# Agents\r\n\r\n<!-- guards-md:start -->\r\n"));
        assertFalse(crlfOut.replace("\r\n", "").contains("\n"));

        // 6. --dry-run touches nothing; conflicting and unknown flags exit 1
        Path dDry = tempDir.resolve("dry");
        assertEquals(0, runCli("init", "--dir", dDry.toString(), "--dry-run").exitCode());
        assertFalse(Files.exists(dDry));
        assertEquals(1, runCli("init", "--link-agents-md", "--no-link-agents-md").exitCode());
        assertEquals(1, runCli("init", "--dir", dDry.toString(), d1.toString()).exitCode());
        assertEquals(1, runCli("init", "--dir", dDry.toString(), "--dir", d1.toString()).exitCode());
        assertEquals(1, runCli("init", "--unknown-flag").exitCode());

        // 7. Symlink inside targetDir writes through; symlink outside targetDir refuses (exit 1)
        try {
            Path dSymOk = tempDir.resolve("sym-ok");
            Files.createDirectories(dSymOk);
            Files.writeString(dSymOk.resolve("CLAUDE.md"), "# Claude\n", StandardCharsets.UTF_8);
            Files.createSymbolicLink(dSymOk.resolve("AGENTS.md"), Path.of("CLAUDE.md"));
            assertEquals(0, runCli("init", dSymOk.toString()).exitCode());
            assertTrue(Files.isSymbolicLink(dSymOk.resolve("AGENTS.md")));
            assertTrue(
                    Files.readString(dSymOk.resolve("CLAUDE.md"), StandardCharsets.UTF_8)
                            .contains("<!-- guards-md:start -->"));

            Path outside = tempDir.resolve("outside.md");
            Files.writeString(outside, "# Outside\n", StandardCharsets.UTF_8);
            Path dSymEsc = tempDir.resolve("sym-esc");
            Files.createDirectories(dSymEsc);
            Files.createSymbolicLink(dSymEsc.resolve("AGENTS.md"), outside);
            assertEquals(1, runCli("init", dSymEsc.toString()).exitCode());
        } catch (java.nio.file.FileSystemException | UnsupportedOperationException ignored) {
            // Unprivileged Windows filesystems without symlink privilege skip symlink creation.
        }
    }

    private record CliRunResult(int exitCode, String out, String err) {}

    private static CliRunResult runCli(String... args) {
        return runCliWithInput("", args);
    }

    private static CliRunResult runCliWithInput(String stdinText, String... args) {
        ByteArrayInputStream in =
                new ByteArrayInputStream(stdinText.getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        PrintStream outPs = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
        PrintStream errPs = new PrintStream(errBuf, true, StandardCharsets.UTF_8);
        int rc = Cli.run(args, in, outPs, errPs);
        return new CliRunResult(
                rc,
                outBuf.toString(StandardCharsets.UTF_8),
                errBuf.toString(StandardCharsets.UTF_8));
    }

    private static void assertNoUnpairedSurrogates(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                assertTrue(
                        i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1)),
                        "Unpaired high surrogate at index " + i);
                i++;
            } else {
                assertFalse(
                        Character.isLowSurrogate(c),
                        "Unpaired low surrogate at index " + i);
            }
        }
    }

    private static List<String> splitFixedCharUnits(String text, int step) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < text.length(); i += step) {
            out.add(text.substring(i, Math.min(text.length(), i + step)));
        }
        return out;
    }

    private static List<String> splitPseudoRandom(String text) {
        long state = 1337L;
        List<String> out = new ArrayList<>();
        int i = 0;
        while (i < text.length()) {
            state = (state * 1664525L + 1013904223L) & 0xFFFFFFFFL;
            int step = 1 + (int) (state % 7L);
            out.add(text.substring(i, Math.min(text.length(), i + step)));
            i += step;
        }
        return out;
    }
}
