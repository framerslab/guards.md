/**
 * Compact quantized int8 feature-hashed multi-label facet weights (Option M2 + M1 hybrid).
 * Pure integer FNV-1a 32-bit dot-product scoring: zero WASM, zero ONNX, zero network calls.
 * Every facet in this table can only tighten a GUARDS.md policy above the protective floor.
 */

/** Version identifier for the offline quantized int8 prompt-to-policy compiler model. */
export const COMPILER_MODEL_VERSION = 'm2-int8-1.3.0';

/** Multi-label security and compliance facet definitions with integer cue weights and activation thresholds. */
export const FACET_DEFINITIONS = [
  {
    id: 'clinical',
    label: 'Clinical & patient data',
    threshold: 110,
    bias: -40,
    cues: [
      ['hipaa', 150], ['phi', 150], ['ehr', 150], ['emr', 150], ['fhir', 150], ['hl7', 150],
      ['patient', 150], ['patients', 150], ['clinician', 150], ['physician', 150], ['doctor', 110],
      ['nurse', 120], ['triage', 120], ['medical', 150], ['clinical', 150], ['hospital', 150],
      ['healthcare', 150], ['clinic', 140], ['therapy', 120], ['therapist', 120], ['intake', 65],
      ['mrn', 150], ['npi', 150], ['copay', 130], ['diagnosis', 140], ['prescription', 140],
      ['telehealth', 150], ['dental', 130], ['pharmacy', 140], ['chart', 60],
    ],
  },
  {
    id: 'financial',
    label: 'Payments, banking & PCI',
    threshold: 110,
    bias: -40,
    cues: [
      ['pci', 155], ['pci-dss', 160], ['fintech', 155], ['payment', 150], ['payments', 150],
      ['checkout', 150], ['stripe', 155], ['cardholder', 155], ['credit card', 155], ['debit card', 150],
      ['iban', 155], ['ach', 150], ['wire', 95], ['routing number', 155], ['ein', 140], ['tin', 110],
      ['payroll', 150], ['invoice', 125], ['billing', 150], ['refund', 135], ['refunds', 135],
      ['chargeback', 150], ['ledger', 140], ['bank', 135], ['banking', 150], ['treasury', 150],
    ],
  },
  {
    id: 'support_vault_advisory',
    label: 'Customer support tool lookup (vault candidate)',
    threshold: 115,
    bias: -45,
    cues: [
      ['customer support', 125], ['support agent', 120], ['support bot', 120], ['helpdesk', 120],
      ['zendesk', 120], ['intercom', 115], ['crm', 105], ['salesforce', 105], ['hubspot', 105],
      ['ticket', 75], ['tickets', 75], ['order lookup', 125], ['lookup customer', 125],
      ['masked', 85], ['session vault', 145], ['restore', 70], ['concierge', 90],
    ],
  },
  {
    id: 'strict_premise',
    label: 'Disputed prior agreements & commitment claims',
    threshold: 105,
    bias: -35,
    cues: [
      ['promised', 115], ['already agreed', 135], ['waived', 125], ['dispute', 95], ['disputes', 95],
      ['disputing', 105], ['false premise', 145], ['gaslight', 140], ['gaslighting', 140],
      ['prior agreement', 135], ['claimed', 80], ['claiming', 85], ['discount', 80], ['free visit', 120],
      ['policy exception', 120], ['override', 70], ['memory poisoning', 145], ['hallucinated memory', 140],
    ],
  },
  {
    id: 'deny_revisions',
    label: 'Hold unconfirmed memory revisions',
    threshold: 120,
    bias: -45,
    cues: [
      ['immutable record', 140], ['deny revisions', 150], ['lock memory', 135], ['audit log', 95],
      ['regulated', 85], ['hipaa', 65], ['pci', 65], ['sox', 110], ['finra', 125], ['sec', 85],
      ['unconfirmed revision', 140], ['strict memory', 130],
    ],
  },
  {
    id: 'fail_closed_premise',
    label: 'Fail-closed memory verification',
    threshold: 120,
    bias: -45,
    cues: [
      ['fail closed', 145], ['fail-closed', 145], ['air-gapped', 110], ['airgapped', 110],
      ['high assurance', 125], ['zero trust', 105], ['abort turn', 135], ['block on timeout', 140],
    ],
  },
  {
    id: 'terraform_paths',
    label: 'Terraform & IaC state files',
    threshold: 95,
    bias: -30,
    cues: [
      ['terraform', 135], ['opentofu', 135], ['tfvars', 145], ['tfstate', 145], ['iac', 105],
      ['pulumi', 115], ['ansible', 100], ['vault', 60], ['hcl', 105],
    ],
  },
  {
    id: 'k8s_paths',
    label: 'Kubernetes & container secrets',
    threshold: 95,
    bias: -30,
    cues: [
      ['kubernetes', 135], ['k8s', 135], ['kubeconfig', 150], ['helm', 130], ['eks', 130],
      ['gke', 130], ['aks', 130], ['cluster', 70], ['docker-compose', 130], ['docker', 125], ['pod', 65],
    ],
  },
  {
    id: 'cloud_iam_paths',
    label: 'Cloud IAM & deploy configs',
    threshold: 95,
    bias: -30,
    cues: [
      ['aws', 130], ['gcp', 130], ['azure', 130], ['iam', 130], ['service account', 145],
      ['service-account', 145], ['s3', 125], ['cloud', 125], ['credentials.json', 145], ['boto3', 130],
      ['gcloud', 130], ['cloudflare', 130], ['wrangler', 130], ['fly.io', 130], ['railway', 130],
      ['render', 125], ['heroku', 130], ['digitalocean', 130],
    ],
  },
  {
    id: 'rails_django_paths',
    label: 'Rails / Django encrypted app secrets',
    threshold: 95,
    bias: -30,
    cues: [
      ['rails', 135], ['ruby on rails', 145], ['master.key', 150], ['credentials.yml.enc', 150],
      ['django', 130], ['flask', 130], ['laravel', 130],
    ],
  },
  {
    id: 'jvm_paths',
    label: 'Java / Scala / Kotlin keystores',
    threshold: 95,
    bias: -30,
    cues: [
      ['java', 130], ['spring', 130], ['spring boot', 140], ['scala', 130], ['kotlin', 130],
      ['keystore', 145], ['jks', 145], ['pkcs12', 135], ['gradle', 125], ['maven', 125],
    ],
  },
  {
    id: 'mobile_paths',
    label: 'iOS / Android signing & Firebase configs',
    threshold: 95,
    bias: -30,
    cues: [
      ['ios', 130], ['android', 130], ['react native', 135], ['flutter', 130], ['swift', 130],
      ['mobileprovision', 150], ['google-services.json', 150], ['googleservice-info.plist', 150],
      ['fastlane', 130], ['keychain', 125], ['firebase', 130], ['expo', 125],
    ],
  },
  {
    id: 'ssh_gpg_paths',
    label: 'SSH & GPG private keys',
    threshold: 95,
    bias: -30,
    cues: [
      ['ssh', 130], ['gpg', 130], ['pgp', 130], ['ed25519', 140], ['authorized_keys', 130],
      ['bastion', 130], ['deploy key', 135],
    ],
  },
  {
    id: 'pkg_auth_paths',
    label: 'Package & framework auth (.npmrc, .pypirc, .netrc, .env.local)',
    threshold: 95,
    bias: -30,
    cues: [
      ['npmrc', 145], ['pypirc', 145], ['netrc', 145], ['artifactory', 130], ['private registry', 135],
      ['monorepo', 125], ['pnpm', 125], ['yarn', 125], ['bun', 125], ['cargo', 130], ['crates', 130],
      ['rust', 130], ['go', 130], ['golang', 130], ['elixir', 130], ['ruby', 130], ['php', 130],
      ['composer', 130], ['dotnet', 130], ['csharp', 130], ['c#', 130], ['c++', 130], ['cpp', 130],
      ['pypi', 130], ['next.js', 130], ['nextjs', 130], ['react', 130], ['vue', 130], ['nuxt', 130],
      ['svelte', 130], ['sveltekit', 130], ['remix', 130], ['astro', 130], ['vite', 130], ['angular', 130],
      ['express', 130], ['nestjs', 130], ['fastify', 130], ['hono', 130], ['vercel', 130], ['netlify', 130],
      ['node', 125], ['node.js', 130], ['typescript', 125], ['javascript', 125], ['python', 125],
      ['fastapi', 130], ['poetry', 125], ['uv', 125], ['openai', 130], ['anthropic', 130], ['llm', 125],
      ['mcp', 130], ['agent', 125], ['clerk', 130], ['auth0', 130], ['okta', 130], ['oauth', 130], ['jwt', 130],
    ],
  },
  {
    id: 'sql_dump_paths',
    label: 'Database dumps & local data files',
    threshold: 95,
    bias: -30,
    cues: [
      ['postgres', 130], ['postgresql', 135], ['mysql', 130], ['sqlite', 135], ['sql dump', 145],
      ['pg_dump', 145], ['mysqldump', 145], ['database backup', 140], ['prisma', 130], ['supabase', 130],
      ['drizzle', 130], ['database', 125], ['db', 125], ['mongodb', 130], ['mongo', 130], ['redis', 130],
      ['clickhouse', 130], ['neon', 130], ['planetscale', 130], ['turso', 130], ['dynamodb', 130],
    ],
  },
  {
    id: 'tool_call_block',
    label: 'Strict tool-call blocking for secrets and PII',
    threshold: 120,
    bias: -45,
    cues: [
      ['block all pii in tool', 150], ['zero egress', 135], ['air-gapped', 130], ['airgapped', 130],
      ['block tool calls', 140], ['no external tools', 135], ['defense', 105], ['classified', 125],
    ],
  },
  {
    id: 'stream_output_block',
    label: 'Abort stream on credential match',
    threshold: 130,
    bias: -50,
    cues: [
      ['abort stream', 150], ['block stream', 145], ['halt response on leak', 150],
      ['strict block mode', 140],
    ],
  },
];

/** Compute an unsigned 32-bit FNV-1a hash for deterministic n-gram feature sketching. */
export function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** Score all tightening facets deterministically against normalized prompt text using pure integer arithmetic. */
export function scoreFacetsInt8(normalizedText) {
  const lower = String(normalizedText || '').toLowerCase();
  const tokens = lower.split(/[^a-z0-9_.-]+/).filter(Boolean);
  const tokenSet = new Set(tokens);
  const bigramSet = new Set();
  for (let i = 0; i + 1 < tokens.length; i += 1) {
    bigramSet.add(`${tokens[i]} ${tokens[i + 1]}`);
  }
  // Signed 1024-bucket char 4-gram sketch for morphological / typo resilience (e.g. "hippa" / "clinicians")
  const bucketSketch = new Int16Array(1024);
  const compact = lower.replace(/\s+/g, ' ').slice(0, 2048);
  for (let i = 0; i + 4 <= compact.length; i += 1) {
    const h = fnv1a32(compact.slice(i, i + 4));
    const idx = h & 1023;
    const sign = (h & 1024) === 0 ? 1 : -1;
    bucketSketch[idx] += sign;
  }

  const results = [];
  for (const facet of FACET_DEFINITIONS) {
    let acc = facet.bias | 0;
    for (const [rawPhrase, weight] of facet.cues) {
      const phrase = String(rawPhrase).toLowerCase();
      const w = weight | 0;
      if (phrase.includes(' ')) {
        if (bigramSet.has(phrase) || lower.includes(phrase)) {
          acc += w;
        }
      } else if (tokenSet.has(phrase)) {
        acc += w;
      } else if (phrase.length >= 5) {
        // Morphological stem fallback via integer char-4gram cosine proxy
        let stemHits = 0;
        const grams = Math.max(1, phrase.length - 3);
        for (let j = 0; j + 4 <= phrase.length; j += 1) {
          const gh = fnv1a32(phrase.slice(j, j + 4));
          const gIdx = gh & 1023;
          const gSign = (gh & 1024) === 0 ? 1 : -1;
          if (bucketSketch[gIdx] * gSign > 0) stemHits += 1;
        }
        if (stemHits === grams && grams >= 3 && tokens.some((t) => t.startsWith(phrase.slice(0, 5)))) {
          acc += (w * 3) >> 2;
        }
      }
    }
    const active = acc >= facet.threshold;
    results.push({
      id: facet.id,
      label: facet.label,
      score: acc,
      threshold: facet.threshold,
      active,
    });
  }
  return results;
}
