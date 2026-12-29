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
    void bundledAndCanonicalFixturesPassAll42Checks() throws IOException {
        Conformance.Result bundled = Conformance.verifyBundled();
        assertTrue(bundled.ok(), () -> "Bundled failures: " + bundled.failures());
        assertEquals(42, bundled.checksPassed());

        try (InputStream fis = Files.newInputStream(CANONICAL_FIXTURES)) {
            Conformance.Result external = Conformance.verify(fis);
            assertTrue(external.ok(), () -> "Canonical failures: " + external.failures());
            assertEquals(42, external.checksPassed());
        }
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
                        + " SSN \uD83D\uDD12: 412889341 end "
                        + "\uD83C\uDF0D".repeat(150);

        String expected =
                "Start "
                        + emojiPrefix
                        + " [OPENAI_KEY_REDACTED] "
                        + emojiSuffix
                        + " SSN \uD83D\uDD12: [SSN] end "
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
                            "[ENV_SECRET_ASSIGNMENT_REDACTED]"
                        },
                        new String[] {
                            "DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2",
                            "[ENV_SECRET_ASSIGNMENT_REDACTED]"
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
        assertTrue(confRes.out().contains("CONFORMANCE PASS: 42 checks"));

        // Unknown flags fail closed
        assertEquals(1, runCli("verify-conformance", "--unknown").exitCode());
        assertEquals(1, runCli("redact", "--unknown").exitCode());
        assertEquals(1, runCli("check", "--unknown").exitCode());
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
