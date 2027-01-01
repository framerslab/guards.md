import md.guards.{Conformance, Guards, StreamRedactor}

object Smoke {
  def main(args: Array[String]): Unit = {
    val policy = Guards.parsePolicy(Guards.CANONICAL_GUARDS_MD)
    assert(policy.guardsSpec() == "1.0", s"Unexpected guardsSpec: ${policy.guardsSpec()}")
    assert(policy.mode() == "enforce", s"Unexpected mode: ${policy.mode()}")

    val denyPaths = policy.piiRedaction().denyPaths()
    assert(Guards.matchDenyPath(".ENV.production", denyPaths), "Expected .ENV.production denied")
    assert(!Guards.matchDenyPath("src/Main.scala", denyPaths), "Expected src/Main.scala allowed")

    val child = Guards.parsePolicy("---\nguards_spec: 1.0\ndeny_paths: [ledger.csv]\n---")
    val scoped = Guards.mergePolicies(policy, child, "apps/pay").piiRedaction().denyPaths()
    assert(Guards.matchDenyPath("apps/pay/archive/ledger.csv", scoped))
    assert(!Guards.matchDenyPath("apps/sales/ledger.csv", scoped))
    assert(!Guards.matchDenyPath(".env.example", scoped))

    val key = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
    val onePass = Guards.redact("key=" + key)
    assert(onePass == "key=[OPENAI_KEY_REDACTED]", s"Unexpected one-pass output: $onePass")

    val redactor = new StreamRedactor(policy)
    val chunks = Array("Auth ", "sk-", "proj-", key.substring(8), " ok")
    val sb = new java.lang.StringBuilder()
    var i = 0
    while (i < chunks.length) {
      sb.append(redactor.push(chunks(i)))
      i += 1
    }
    sb.append(redactor.flush())
    assert(sb.toString == "Auth [OPENAI_KEY_REDACTED] ok", s"Unexpected stream output: ${sb.toString}")

    val conf = Conformance.verifyBundled()
    assert(conf.ok() && conf.checksPassed() == 134, s"Conformance failed: ${conf.failures()}")

    println(s"Scala smoke PASS (${scala.util.Properties.versionNumberString}): 134 conformance checks verified")
  }
}
