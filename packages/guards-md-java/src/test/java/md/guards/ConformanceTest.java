package md.guards;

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
    void bundledAndCanonicalFixturesPassAllChecks() throws IOException {
        Conformance.Result bundled = Conformance.verifyBundled();
        assertTrue(bundled.ok(), () -> "Bundled failures: " + bundled.failures());
        assertEquals(82, bundled.checksPassed());

        try (InputStream fis = Files.newInputStream(CANONICAL_FIXTURES)) {
            Conformance.Result external = Conformance.verify(fis);
            assertTrue(external.ok(), () -> "Canonical failures: " + external.failures());
            assertEquals(82, external.checksPassed());
        }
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
                jwtSr.push("eyJhbGciOiJIUzI1NiJ9." + "a".repeat(80))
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
        assertEquals("block", Guards.mergePolicies(p1, p2).boundaries().toolCall());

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
        assertTrue(confRes.out().contains("CONFORMANCE PASS: 82 checks"));
        assertEquals("1.3.7", Cli.VERSION);

        // Unknown flags fail closed
        assertEquals(1, runCli("verify-conformance", "--unknown").exitCode());
        assertEquals(1, runCli("redact", "--unknown").exitCode());
        assertEquals(1, runCli("check", "--unknown").exitCode());

        // Ancestor policy inheritance in CLI redact --dir child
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
        CliRunResult inheritedRedact =
                runCliWithInput(
                        "leak=company-internal-token\n", "redact", "--dir", childDir.toString());
        assertEquals(0, inheritedRedact.exitCode(), inheritedRedact.err());
        assertEquals("leak=[CUSTOM_DENYLIST_REDACTED]\n", inheritedRedact.out());

        // Malformed ancestor GUARDS.md fails closed with exit code 2
        Files.writeString(
                rootRepo.resolve("GUARDS.md"),
                "---\nguards_spec: \"2.0\"\n---\n",
                StandardCharsets.UTF_8);
        CliRunResult badAncestor =
                runCliWithInput("hello\n", "redact", "--dir", childDir.toString());
        assertEquals(2, badAncestor.exitCode());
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

        // 4. YAML double-quoted Unicode escapes and fail-closed unknown escapes
        GuardsPolicy escapedYamlPol =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\npii_redaction:\n  denylist: [\"S\\u0045CRET\"]\n---\n");
        assertEquals("[CUSTOM_DENYLIST_REDACTED]", Guards.redact("SECRET", escapedYamlPol));
        assertThrows(
                GuardsParseException.class,
                () ->
                        Guards.parsePolicy(
                                "---\nguards_spec: \"1.0\"\npii_redaction:\n  denylist: [\"bad\\qescape\"]\n---\n"));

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

        // 9. Oversized single-chunk pending JWT (>16,385 chars) triggers fail-closed drain
        StreamRedactor hugeJwtSr = new StreamRedactor(64, 96, 128, 4096);
        assertEquals(
                "[JWT_BEARER_REDACTED];ok",
                hugeJwtSr.push("eyJhbGciOiJIUzI1NiJ9." + "a".repeat(20000))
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

    @Test
    void acceptsSixSpaceDenyPathsItem() {
        GuardsPolicy policy =
                Guards.parsePolicy(
                        "---\nguards_spec: \"1.0\"\npii_redaction:\n  deny_paths:\n      - \"private/**\"\n---\n");
        assertEquals(List.of("private/**"), policy.piiRedaction().denyPaths());
    }

    @Test
    void actionsParsingValidationAndMonotonicMerge() {
        assertEquals(7, Guards.BUILTIN_ACTION_NAMES.size());
        assertTrue(Guards.parsePolicy("---\nguards_spec: \"1.0\"\n---\n").actions().isEmpty());
        assertTrue(Guards.parsePolicy("---\nguards_spec: \"1.0\"\nactions: {}\n---\n").actions().isEmpty());

        GuardsPolicy parsed =
                Guards.parsePolicy(
                        """
                        ---
                        guards_spec: "1.0"
                        actions:
                          send_email: ask
                          send_message: ask
                          post_public: deny
                          deploy:
                            decision: ask
                            commands:
                              - "vercel --prod*"
                          publish_package:
                            decision: deny
                          spend_money:
                            decision: ask
                            tools: ["stripe.create_*"]
                            review: ["amount", "currency"]
                          delete_data: deny
                          rotate_keys:
                            decision: ask
                            tools:
                              - "kms.rotate_*"
                            commands: ["vault key rotate*"]
                        ---
                        """);
        assertEquals("ask", parsed.actions().get("send_email").decision());
        assertEquals("deny", parsed.actions().get("delete_data").decision());
        assertEquals(List.of("kms.rotate_*"), parsed.actions().get("rotate_keys").tools());
        assertEquals(List.of("vault key rotate*"), parsed.actions().get("rotate_keys").commands());
        assertEquals("ask", ((Map<?, ?>) parsed.toMap().get("actions")).get("send_email"));

        List<String> invalidCases =
                List.of(
                        "---\nguards_spec: \"1.0\"\nactions:\n  send_email: allow\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: allow\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  send_emial: ask\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  send_email: {}\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    extra: [\"x\"]\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  constructor: ask\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    __proto__: [\"x\"]\n---\n",
                        "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n    tools: [\"   \"]\n---\n");
        for (String md : invalidCases) {
            assertThrows(GuardsParseException.class, () -> Guards.parsePolicy(md), md);
        }

        GuardsPolicy parent =
                Guards.parsePolicy(
                        """
                        ---
                        guards_spec: "1.0"
                        actions:
                          send_email: ask
                          spend_money: deny
                          rotate_keys:
                            decision: ask
                            tools: ["kms.rotate_*"]
                            review: ["key_id"]
                        ---
                        """);
        GuardsPolicy child =
                Guards.parsePolicy(
                        """
                        ---
                        guards_spec: "1.0"
                        actions:
                          send_email: deny
                          spend_money: ask
                          deploy: ask
                          rotate_keys:
                            decision: deny
                            tools: ["kms.rotate_*", "vault.rotate_*"]
                            commands: ["vault key rotate*"]
                            review: ["key_id", "reason"]
                        ---
                        """);
        GuardsPolicy merged = Guards.mergePolicies(parent, child);
        assertEquals("deny", merged.actions().get("send_email").decision());
        assertEquals("deny", merged.actions().get("spend_money").decision());
        assertEquals("ask", merged.actions().get("deploy").decision());
        GuardsPolicy.ActionRule rk = merged.actions().get("rotate_keys");
        assertEquals("deny", rk.decision());
        assertEquals(List.of("kms.rotate_*", "vault.rotate_*"), rk.tools());
        assertEquals(List.of("vault key rotate*"), rk.commands());
        assertEquals(List.of("key_id", "reason"), rk.review());
    }
}
