import md.guards.Conformance
import md.guards.Guards
import md.guards.StreamRedactor

fun main() {
    val policy = Guards.parsePolicy(Guards.CANONICAL_GUARDS_MD)
    check(policy.guardsSpec() == "1.0") { "Unexpected guardsSpec: ${policy.guardsSpec()}" }
    check(policy.mode() == "enforce") { "Unexpected mode: ${policy.mode()}" }

    val denyPaths = policy.piiRedaction().denyPaths()
    check(Guards.matchDenyPath(".ENV.production", denyPaths)) { "Expected .ENV.production denied" }
    check(!Guards.matchDenyPath("src/Main.kt", denyPaths)) { "Expected src/Main.kt allowed" }

    val child = Guards.parsePolicy("---\nguards_spec: 1.0\ndeny_paths: [ledger.csv]\n---")
    val scoped = Guards.mergePolicies(policy, child, "apps/pay").piiRedaction().denyPaths()
    check(Guards.matchDenyPath("apps/pay/archive/ledger.csv", scoped))
    check(!Guards.matchDenyPath("apps/sales/ledger.csv", scoped))
    check(!Guards.matchDenyPath(".env.example", scoped))

    val key = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
    val onePass = Guards.redact("key=$key")
    check(onePass == "key=[OPENAI_KEY_REDACTED]") { "Unexpected one-pass output: $onePass" }

    val redactor = StreamRedactor(policy)
    val streamed = buildString {
        for (chunk in listOf("Auth ", "sk-", "proj-", key.substring(8), " ok")) {
            append(redactor.push(chunk))
        }
        append(redactor.flush())
    }
    check(streamed == "Auth [OPENAI_KEY_REDACTED] ok") { "Unexpected stream output: $streamed" }

    val conf = Conformance.verifyBundled()
    check(conf.ok() && conf.checksPassed() == 163) { "Conformance failed: ${conf.failures()}" }

    println("Kotlin smoke PASS (${KotlinVersion.CURRENT}): 163 conformance checks verified")
}
