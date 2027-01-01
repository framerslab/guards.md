defmodule GuardsMd.Rules do
  @moduledoc false

  # Each capture identifies the value to replace, leaving labels and quotes
  # in place. The CLI and MySQL rules use the first participating value group.
  def all do
    [
      {"ANTHROPIC_KEY", anthropic_key(), 1},
      {"OPENAI_KEY", openai_key(), 1},
      {"GITHUB_PAT", github_pat(), 1},
      {"AWS_KEY", aws_key(), 1},
      {"GCP_API_KEY", gcp_api_key(), 1},
      {"SLACK_TOKEN", slack_token(), 1},
      {"STRIPE_KEY", stripe_key(), 1},
      {"JWT_BEARER", jwt_bearer(), 1},
      {"DATABASE_URI", database_uri(), 1},
      {"NPM_TOKEN", npm_token(), 1},
      {"SENDGRID_KEY", sendgrid_key(), 1},
      {"HUGGINGFACE_TOKEN", huggingface_token(), 1},
      {"DOCKER_PAT", docker_pat(), 1},
      {"DIGITALOCEAN_TOKEN", digitalocean_token(), 1},
      {"TWILIO_KEY", twilio_key(), 1},
      {"API_KEY", api_key(), 1},
      {"API_KEY", authorization(), 1},
      {"ENV_SECRET_ASSIGNMENT", env_secret_assignment(), 1},
      {"PASSWORD", password_double(), 2},
      {"PASSWORD", password_single(), 2},
      {"PASSWORD", password_plain(), 2},
      {"PASSWORD", password_cli(), :flag},
      {"PASSWORD", password_mysql(), :flag},
      {"PASSWORD", password_query(), 1},
      {"CREDIT_CARD", credit_card(), 1},
      {"IBAN", iban(), 1},
      {"ROUTING_NUMBER", routing_number(), 1},
      {"TIN_EIN", tin_ein(), 1},
      {"NPI", npi(), 1},
      {"MRN", mrn(), 1},
      {"SSN", ssn(), 1},
      {"EMAIL", email(), 1},
      {"PHONE", phone(), 1},
      {"IP_ADDRESS", ip_address(), 1},
      {"MAC_ADDRESS", mac_address(), 1},
      {"DATE_OF_BIRTH", date_of_birth(), 1},
      {"PASSPORT", passport(), 1},
      {"DRIVERS_LICENSE", drivers_license(), 1},
      {"STREET_ADDRESS", street_address(), 1},
      {"SOCIAL_HANDLE", social_handle(), 1},
      {"CRYPTO_ADDRESS", crypto_address(), 1}
    ]
  end

  def immunity, do: [uuid(), git_sha(), commit_line(), semver(), loopback_ip()]

  defp anthropic_key do
    ~r"""
    (?<![A-Za-z0-9_])(sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-
    [A-Za-z0-9_-]{16,})(?![A-Za-z0-9_])
    """ux
  end

  defp openai_key do
    ~r"""
    (?<![A-Za-z0-9_])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,})
    (?![A-Za-z0-9_])
    """ux
  end

  defp github_pat do
    ~r"""
    (?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,})(?!
    [A-Za-z0-9_])
    """ux
  end

  defp aws_key do
    ~r"""
    (?<![A-Za-z0-9_])((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})(?![A-Za-z0-9_])
    """ux
  end

  defp gcp_api_key do
    ~r"""
    (?<![A-Za-z0-9_])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_])
    """ux
  end

  defp slack_token do
    ~r"""
    (?<![A-Za-z0-9_])(xox[baprs]-[0-9A-Za-z-]{16,}|https://hooks\.slack\.com/services/T
    [A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,})(?![A-Za-z0-9_])
    """ux
  end

  defp stripe_key do
    ~r"""
    (?<![A-Za-z0-9_])((?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,})(?!
    [A-Za-z0-9_])
    """ux
  end

  defp jwt_bearer do
    ~r"""
    (?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.
    [A-Za-z0-9_-]{16,})
    """ux
  end

  defp database_uri do
    ~r"""
    (?<![A-Za-z0-9_])((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)
    ://[^: \t\r\n'"/@]{1,64}:[^ \t\r\n'"/@]{6,}@[^ \t\r\n'"`<>]{3,})
    """uxi
  end

  defp npm_token do
    ~r"""
    (?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{30,})(?![A-Za-z0-9_])
    """ux
  end

  defp sendgrid_key do
    ~r"""
    (?<![A-Za-z0-9_])(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_])
    """ux
  end

  defp huggingface_token do
    ~r"""
    (?<![A-Za-z0-9_])(hf_[A-Za-z0-9]{24,})(?![A-Za-z0-9_])
    """ux
  end

  defp docker_pat do
    ~r"""
    (?<![A-Za-z0-9_])(dckr_pat_[A-Za-z0-9_-]{24,})(?![A-Za-z0-9_])
    """ux
  end

  defp digitalocean_token do
    ~r"""
    (?<![A-Za-z0-9_])(dop_v1_[a-f0-9]{64})(?![A-Za-z0-9_])
    """ux
  end

  defp twilio_key do
    ~r"""
    (?<![A-Za-z0-9_])(SK[0-9a-f]{32})(?![A-Za-z0-9_])
    """ux
  end

  defp api_key do
    ~r"""
    (?<![A-Za-z0-9_])((?:glpat-[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,}|xai-
    [A-Za-z0-9_-]{32,}|gsk_[A-Za-z0-9]{32,}))(?![A-Za-z0-9_])
    """ux
  end

  defp authorization do
    ~r"""
    (?<![A-Za-z0-9_])(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})
    (?![A-Za-z0-9_~+/=-])
    """ux
  end

  defp env_secret_assignment do
    ~r"""
    (?<![A-Za-z0-9_])(?:[A-Z0-9_]{1,40}_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|
    PRIVATE_KEY|CLIENT_SECRET)[ \t]{0,8}=[ \t]{0,8}["']?([^\t-\r\p{Z}\x{FEFF}'"`,;]{12,})["']?
    """ux
  end

  defp password_double do
    ~r"""
    (?<![A-Za-z0-9_.?&-])["']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?
    (?:password|passwd|passphrase|pwd))
    ["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}"([^"\r\n]{6,})"
    """uxi
  end

  defp password_single do
    ~r"""
    (?<![A-Za-z0-9_.?&-])["']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?
    (?:password|passwd|passphrase|pwd))
    ["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}'([^'\r\n]{6,})'
    """uxi
  end

  defp password_plain do
    ~r"""
    (?<![A-Za-z0-9_.?&-])["']?((?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?
    (?:password|passwd|passphrase|pwd))
    ["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}([^ \t\r\n'"`,;]{6,})
    """uxi
  end

  defp password_cli do
    ~r"""
    (?:^|(?<=[ \t\r\n'"(`]))
    (--(?!(?:no|without|skip|disable|enable|prompt|ask)[-_.])
    (?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})
    |-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)
    (?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|
    ([^\t-\r '"`;|&<>-][^\t-\r '"`;|&<>]{7,255})(?![^\t-\r '"`;|&<>]))
    """uxi
  end

  defp password_mysql do
    ~r"""
    (?<=[ \t])(-p)(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'|([^ \t\r\n'"`;|&<>-]
    [^ \t\r\n'"`;|&<>]{7,}))
    """ux
  end

  defp password_query do
    ~r"""
    [?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n'"`<>]{6,})
    """uxi
  end

  defp credit_card do
    ~r"""
    (?<![A-Za-z0-9_.-])((?:[0-9][ -]?){13,18}[0-9])(?![A-Za-z0-9_.-])
    """ux
  end

  defp iban do
    ~r"""
    (?<![A-Za-z0-9_])([A-Z]{2}[0-9]{2}[A-Z0-9]{11,30})(?![A-Za-z0-9_])
    """ux
  end

  defp routing_number do
    ~r"""
    (?<![A-Za-z0-9_])([0-9]{9})(?![A-Za-z0-9_])
    """ux
  end

  defp tin_ein do
    ~r"""
    (?<![A-Za-z0-9_])(?:EIN|TIN)[ \t:=#-]{1,6}([0-9]{2}-[0-9]{7})(?![A-Za-z0-9_])
    """uxi
  end

  defp npi do
    ~r"""
    (?<![A-Za-z0-9_])NPI[ \t:=#-]{1,6}([0-9]{10})(?![A-Za-z0-9_])
    """uxi
  end

  defp mrn do
    ~r"""
    (?<![A-Za-z0-9_])MRN[ \t:=#-]{1,6}([A-Z0-9-]{6,16})(?![A-Za-z0-9_])
    """uxi
  end

  defp ssn do
    ~r"""
    (?<![A-Za-z0-9-])([0-9]{3}-[0-9]{2}-[0-9]{4})(?![A-Za-z0-9-])
    """ux
  end

  defp email do
    ~r"""
    (?<![A-Za-z0-9_])([A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}(?:\.
    [A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16})(?![A-Za-z0-9_])
    """ux
  end

  defp phone do
    ~r"""
    (?<![0-9])((?:\+?1[-. \t\r\n\x0b\f]?)?(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})
    [-. \t][2-9][0-9]{2}[-. \t][0-9]{4}|
    (?:\+1[ -]?)?\([2-9][0-9]{2}\)[2-9][0-9]{2}-[0-9]{4}|\+[1-9][0-9]{7,14})(?![0-9])
    """ux
  end

  defp ip_address do
    ~r"""
    (?<![.0-9A-Za-z])((?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2
    [0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})(?![.0-9A-Za-z])
    """ux
  end

  defp mac_address do
    ~r"""
    (?<![A-Za-z0-9_])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?![A-Za-z0-9_])
    """ux
  end

  defp date_of_birth do
    ~r"""
    (?<![A-Za-z0-9_])(?:DOB|date[ _-]of[ _-]birth)[ \t:=]{1,6}([0-9]{4}-[0-9]{2}-[0-9]
    {2}|[0-9]{2}/[0-9]{2}/[0-9]{4})(?![A-Za-z0-9_])
    """uxi
  end

  defp passport do
    ~r"""
    (?<![A-Za-z0-9_])passport[ \t:=#-]{1,8}([A-Z0-9]{6,9})(?![A-Za-z0-9_])
    """uxi
  end

  defp drivers_license do
    ~r"""
    (?<![A-Za-z0-9_])(?:DL|driver'?s?[ _-]license)[ \t:=#-]{1,8}([A-Z0-9-]{6,16})(?!
    [A-Za-z0-9_])
    """uxi
  end

  defp street_address do
    ~r"""
    (?<![A-Za-z0-9_])([0-9]{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}
    (?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|
    Terrace|Ter|Circle|Cir|Trail|Trl)
    (?:\.?[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|\#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?)
    (?![A-Za-z0-9_])
    """ux
  end

  defp social_handle do
    ~r"""
    (?<![A-Za-z0-9_])(?:handle|twitter|x|github)[ \t:=]{1,6}(@[A-Za-z0-9_]{2,30})(?!
    [A-Za-z0-9_])
    """uxi
  end

  defp crypto_address do
    ~r"""
    (?<![A-Za-z0-9_])(0x[a-fA-F0-9]{40})(?![A-Za-z0-9_])
    """ux
  end

  defp uuid do
    ~r"""
    (?<![A-Za-z0-9_])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-[89ABab]
    [0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}(?![A-Za-z0-9_])
    """ux
  end

  defp git_sha do
    ~r"""
    (?<![A-Za-z0-9_-])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![A-Za-z0-9_])
    """ux
  end

  defp commit_line do
    ~r"""
    (?<![A-Za-z0-9_])(?:commit[ ][0-9A-Fa-f]{40}|index[ ][0-9A-Fa-f]{7,64}\.\.
    [0-9A-Fa-f]{7,64})(?![A-Za-z0-9_])
    """uxi
  end

  defp semver do
    ~r"""
    (?<![.0-9])(?:v|\^|~|@)?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,32})?
    (?![.0-9])
    """ux
  end

  defp loopback_ip do
    ~r"""
    (?<![.0-9A-Za-z])(?:127\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.(?:25[0-5]
    |2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?
    [0-9])|0\.0\.0\.0|192\.0\.2\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])|198\.51
    \.100\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])|203\.0\.113\.(?:25[0-5]|2
    [0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9]))(?![.0-9A-Za-z])
    """ux
  end
end
