package md.guards;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Cross-language conformance runner verifying the shared GUARDS.md vectors
 * ({@code parseValid}, {@code parseInvalid}, {@code mergeMonotonic}, {@code denyPathCases},
 * {@code streamingVectors}, and {@code convertGuardrailsCases}).
 */
public final class Conformance {

    static final String BUNDLED_FIXTURES_RESOURCE = "/md/guards/fixtures.json";

    private Conformance() {}

    /**
     * Outcome of a conformance verification run.
     *
     * @param ok {@code true} when every conformance vector passed with zero failures
     * @param checksPassed Number of conformance vectors that passed
     * @param failures Failure descriptions (empty when {@code ok} is {@code true})
     */
    public record Result(boolean ok, int checksPassed, List<String> failures) {

        /**
         * Defensively copies the failures list to ensure immutability.
         *
         * @param ok {@code true} when every conformance vector passed with zero failures
         * @param checksPassed Number of conformance vectors that passed
         * @param failures Failure descriptions
         */
        public Result {
            failures = List.copyOf(Objects.requireNonNull(failures, "failures"));
        }
    }

    /**
     * Verifies the runtime against the bundled {@code /md/guards/fixtures.json} classpath resource.
     *
     * @return {@link Result} describing passed checks and any failures
     * @throws IOException If reading the bundled classpath resource fails
     */
    public static Result verifyBundled() throws IOException {
        try (InputStream in = Conformance.class.getResourceAsStream(BUNDLED_FIXTURES_RESOURCE)) {
            if (in == null) {
                throw new IOException(
                        "Missing bundled classpath resource: " + BUNDLED_FIXTURES_RESOURCE);
            }
            return verify(in);
        }
    }

    /**
     * Verifies the runtime against a UTF-8 JSON fixtures stream matching
     * {@code conformance/guards-md-v1/fixtures.json}.
     *
     * @param fixturesStream UTF-8 input stream supplying the conformance fixtures JSON
     * @return {@link Result} describing passed checks and any failures
     * @throws IOException If reading {@code fixturesStream} fails
     */
    @SuppressWarnings("unchecked")
    public static Result verify(InputStream fixturesStream) throws IOException {
        Objects.requireNonNull(fixturesStream, "fixturesStream");
        String jsonText = new String(fixturesStream.readAllBytes(), StandardCharsets.UTF_8);
        Object parsedRoot = Json.parse(jsonText);
        if (!(parsedRoot instanceof Map<?, ?>)) {
            return new Result(false, 0, List.of("Fixtures root must be a JSON object"));
        }
        Map<String, Object> fixtures = (Map<String, Object>) parsedRoot;

        int passed = 0;
        List<String> failures = new ArrayList<>();

        Object specVer = fixtures.get("specVersion");
        if (!"1.0".equals(specVer) && !"1.1".equals(specVer)) {
            failures.add("Unsupported or missing fixtures specVersion: " + specVer);
        }

        // 1. parseValid
        for (Map<String, Object> c : requireSectionMaps(fixtures, "parseValid", failures)) {
            String id = String.valueOf(c.get("id"));
            try {
                GuardsPolicy pol = Guards.parsePolicy(String.valueOf(c.get("markdown")));
                assertSubset(pol.toMap(), c.get("expected"), id);
                passed++;
            } catch (RuntimeException | AssertionError ex) {
                failures.add(id + ": " + ex.getMessage());
            }
        }

        // 2. parseInvalid
        for (Map<String, Object> c : requireSectionMaps(fixtures, "parseInvalid", failures)) {
            String id = String.valueOf(c.get("id"));
            try {
                Guards.parsePolicy(String.valueOf(c.get("markdown")));
                failures.add(id + ": expected GuardsParseException");
            } catch (GuardsParseException expected) {
                passed++;
            } catch (RuntimeException ex) {
                failures.add(id + ": unexpected exception " + ex);
            }
        }

        // 3. mergeMonotonic
        for (Map<String, Object> c : requireSectionMaps(fixtures, "mergeMonotonic", failures)) {
            String id = String.valueOf(c.get("id"));
            try {
                GuardsPolicy parent = Guards.parsePolicy(String.valueOf(c.get("parentMarkdown")));
                boolean expectError = Boolean.TRUE.equals(c.get("expectedError"));
                GuardsPolicy merged;
                try {
                    merged = Guards.mergeSubfolder(parent, (String) c.get("childMarkdown"),
                            (String) c.get("childFolder"));
                } catch (GuardsParseException e) {
                    if (!expectError) throw e;
                    passed++;
                    continue;
                }
                if (expectError) throw new AssertionError("Expected a subfolder error");
                if (c.containsKey("expected")) {
                    assertSubset(merged.toMap(), c.get("expected"), id);
                }
                if (c.containsKey("expectedContainsCategories")) {
                    List<String> cats =
                            merged.piiRedaction().categories() != null
                                    ? merged.piiRedaction().categories()
                                    : List.of();
                    for (String expectedCat : listOfStrings(c.get("expectedContainsCategories"))) {
                        if (!cats.contains(expectedCat)) {
                            throw new AssertionError(id + ": missing category " + expectedCat);
                        }
                    }
                }
                passed++;
            } catch (RuntimeException | AssertionError ex) {
                failures.add(id + ": " + ex.getMessage());
            }
        }

        // 4. denyPathCases
        for (Map<String, Object> c : requireSectionMaps(fixtures, "denyPathCases", failures)) {
            String path = String.valueOf(c.get("path"));
            List<String> patterns = listOfStrings(c.get("patterns"));
            boolean expectedDenied = Boolean.TRUE.equals(c.get("denied"));
            boolean actualDenied = Guards.matchDenyPath(path, patterns);
            if (actualDenied == expectedDenied) {
                passed++;
            } else {
                failures.add(
                        "denyPath "
                                + path
                                + ": expected "
                                + expectedDenied
                                + ", got "
                                + actualDenied);
            }
        }

        // 5. streamingVectors
        for (Map<String, Object> c : requireSectionMaps(fixtures, "streamingVectors", failures)) {
            String id = String.valueOf(c.get("id"));
            List<String> parts = listOfStrings(c.get("payloadParts"));
            String expected = String.valueOf(c.get("expected"));
            String fullPayload = String.join("", parts);
            String onePass = Guards.redact(fullPayload);
            if (!expected.equals(onePass)) {
                failures.add(
                        id + " one-pass mismatch: expected [" + expected + "], got [" + onePass + "]");
                continue;
            }
            StreamRedactor sr = new StreamRedactor();
            StringBuilder streamed = new StringBuilder();
            for (String p : parts) {
                streamed.append(sr.push(p));
            }
            streamed.append(sr.flush());
            if (!expected.equals(streamed.toString())) {
                failures.add(
                        id
                                + " streaming mismatch: expected ["
                                + expected
                                + "], got ["
                                + streamed
                                + "]");
                continue;
            }
            passed++;
        }

        // 6. convertGuardrailsCases
        for (Map<String, Object> c :
                requireSectionMaps(fixtures, "convertGuardrailsCases", failures)) {
            String id = String.valueOf(c.get("id"));
            try {
                String converted = Guards.convertGuardrails(String.valueOf(c.get("sourceMarkdown")));
                GuardsPolicy parsed = Guards.parsePolicy(converted);
                String expectedMode = String.valueOf(c.get("expectedMode"));
                String expectedBody = String.valueOf(c.get("expectedBodyContains"));
                if (!expectedMode.equals(parsed.mode())) {
                    throw new AssertionError(
                            "expected mode " + expectedMode + ", got " + parsed.mode());
                }
                if (!converted.contains(expectedBody)) {
                    throw new AssertionError("converted output missing expected body substring");
                }
                if (c.containsKey("expectedDenyPathsContain")) {
                    for (String pat : listOfStrings(c.get("expectedDenyPathsContain"))) {
                        if (!parsed.piiRedaction().denyPaths().contains(pat)) {
                            throw new AssertionError("missing expected deny_paths entry: " + pat);
                        }
                    }
                }
                passed++;
            } catch (RuntimeException | AssertionError ex) {
                failures.add(id + ": " + ex.getMessage());
            }
        }

        int expectedCount = fixtures.values().stream()
                .mapToInt(value -> value instanceof List<?> list ? list.size() : 0).sum();
        if (passed != expectedCount && failures.isEmpty()) {
            failures.add("Checked " + passed + " of " + expectedCount + " cases");
        }
        if (passed == 0 && failures.isEmpty()) {
            failures.add("Fixtures suite contained zero checks");
        }
        return new Result(failures.isEmpty() && passed > 0, passed, failures);
    }

    @SuppressWarnings("unchecked")
    private static void assertSubset(Object actual, Object expected, String label) {
        if (expected instanceof Map<?, ?> expMap) {
            if (!(actual instanceof Map<?, ?> actMap)) {
                throw new AssertionError(label + ": expected object map, got " + actual);
            }
            if (label.endsWith(".actions") && !List.copyOf(actMap.keySet()).equals(List.copyOf(expMap.keySet())))
                throw new AssertionError(label + ": action names differ or are out of order");
            if ((label.endsWith(".vaultAllowTools") || label.endsWith(".actions")) && !valuesEqual(actMap, expMap)) {
                throw new AssertionError(
                        label + ": expected " + expMap + ", got " + actMap);
            }
            for (Map.Entry<?, ?> entry : expMap.entrySet()) {
                String k = String.valueOf(entry.getKey());
                if (!actMap.containsKey(k)) {
                    throw new AssertionError(label + ": missing key " + k);
                }
                assertSubset(actMap.get(k), entry.getValue(), label + "." + k);
            }
        } else if (!valuesEqual(actual, expected)) {
            throw new AssertionError(label + ": expected " + expected + ", got " + actual);
        }
    }

    private static boolean valuesEqual(Object a, Object b) {
        if (a == b) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        if (a instanceof Number na && b instanceof Number nb) {
            if (a instanceof Double || a instanceof Float || b instanceof Double || b instanceof Float) {
                return Double.compare(na.doubleValue(), nb.doubleValue()) == 0;
            }
            return na.longValue() == nb.longValue();
        }
        if (a instanceof List<?> la && b instanceof List<?> lb) {
            if (la.size() != lb.size()) {
                return false;
            }
            for (int i = 0; i < la.size(); i++) {
                if (!valuesEqual(la.get(i), lb.get(i))) {
                    return false;
                }
            }
            return true;
        }
        if (a instanceof Map<?, ?> ma && b instanceof Map<?, ?> mb) {
            if (ma.size() != mb.size()) {
                return false;
            }
            for (Map.Entry<?, ?> entry : ma.entrySet()) {
                if (!mb.containsKey(entry.getKey())
                        || !valuesEqual(entry.getValue(), mb.get(entry.getKey()))) {
                    return false;
                }
            }
            return true;
        }
        return Objects.equals(a, b);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> requireSectionMaps(
            Map<String, Object> fixtures, String sectionName, List<String> failures) {
        if (!fixtures.containsKey(sectionName)) {
            failures.add("Missing required fixtures section: " + sectionName);
            return List.of();
        }
        Object raw = fixtures.get(sectionName);
        if (!(raw instanceof List<?> list)) {
            failures.add("Fixtures section " + sectionName + " must be a JSON array");
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>(list.size());
        for (int idx = 0; idx < list.size(); idx++) {
            Object item = list.get(idx);
            if (item instanceof Map<?, ?> m) {
                out.add((Map<String, Object>) m);
            } else {
                failures.add(
                        "Fixtures section "
                                + sectionName
                                + "["
                                + idx
                                + "] must be a JSON object");
            }
        }
        return out;
    }

    private static List<String> listOfStrings(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            out.add(String.valueOf(item));
        }
        return out;
    }
}
