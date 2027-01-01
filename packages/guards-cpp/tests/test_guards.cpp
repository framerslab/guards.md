// The tests of guards.hpp, without a test framework.
//   guards_tests <path to conformance/guards-md-v1/fixtures.json>
// All keys in here are made up. They are written in pieces, so that no scanner takes this file for a leak.

#include <guards.h>
#include <guards.hpp>

#include "../src/conformance.hpp"
#include "../src/json.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <functional>
#include <iterator>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

std::string redact_in_another_file(const std::string& text);  // in second_file.cpp

namespace {

using Texts = std::vector<std::string>;

int checks = 0;
int failures = 0;

void check(bool right, const std::string& what) {
  ++checks;
  if (right) return;
  ++failures;
  std::printf("FAIL %s\n", what.c_str());
}

void same(const std::string& got, const std::string& want, const std::string& what) {
  check(got == want, what + "\n  got  " + got.substr(0, 600) + "\n  want " + want.substr(0, 600));
}

std::string times(std::size_t count, std::string_view text) {
  std::string out;
  for (; count > 0; --count) out += text;
  return out;
}

const std::string key = std::string("sk-") + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m";
const std::string begin_key = std::string("-----BEGIN ") + "PRIVATE KEY-----";
const std::string end_key = std::string("-----END ") + "PRIVATE KEY-----";

std::string in_pieces(const std::string& text, std::size_t size, const guards::StreamOptions& options = {}) {
  return guards_md::stream_in_pieces(text, [size] { return size; }, options);
}

// A whole text through a redactor. In "redactor.push(text) + redactor.flush()" the compiler chooses which of the two runs first.
std::string through(guards::StreamRedactor& redactor, const std::string& text) {
  std::string out = redactor.push(text);
  out += redactor.flush();
  return out;
}

guards::StreamOptions small(std::size_t holdback, std::size_t token) {
  guards::StreamOptions options;
  options.holdback_chars = holdback;
  options.max_token_chars = token;
  return options;
}

// ---- What is found

// One example for every kind, with the mark it has to get.
std::vector<std::pair<std::string, std::string>> examples() {
  const auto secret = [](const char* kind) { return "[" + std::string(kind) + "_REDACTED]"; };
  return {
      {begin_key + "\n" + times(20, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n") + end_key, secret("PEM_PRIVATE_KEY")},
      {"OPENAI=" + key, secret("OPENAI_KEY")},
      {"key sk-" + times(12, "aB3d") + " here", secret("OPENAI_KEY")},
      {"CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-" + times(24, "aB3d"), secret("ANTHROPIC_KEY")},
      {"GITHUB=ghp_" + times(9, "aB3d"), secret("GITHUB_PAT")},
      {"GITHUB=github_pat_" + times(9, "aB3_"), secret("GITHUB_PAT")},
      {"AWS ID AKIA" + times(4, "WX7Z"), secret("AWS_KEY")},
      {"aws_secret_access_key = " + times(10, "q7Zr"), secret("AWS_KEY")},
      {"\"SecretAccessKey\": \"" + times(10, "k9Lm") + "\"", secret("AWS_KEY")},
      {"AWS_SESSION_TOKEN=" + times(95, "S8nP"), secret("AWS_KEY")},
      {"GCP=AIza" + times(5, "A1b2C3d"), secret("GCP_API_KEY")},
      {"STRIPE=sk_" + std::string("live_") + times(6, "aB3d"), secret("STRIPE_KEY")},
      {"HOOK=whsec_" + times(8, "aB3d"), secret("STRIPE_KEY")},
      {"SLACK=xoxb-" + times(4, "1234abcd"), secret("SLACK_TOKEN")},
      {"https://hooks.slack.com/services/T12345678/B87654321/" + times(3, "AbCdEf12"), secret("SLACK_TOKEN")},
      {"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + times(3, "AbCdEf12_-"), secret("JWT_BEARER")},
      {"git clone https://deploy:" + times(5, "Gh6J") + "@git.internal.corp/repo.git", secret("DATABASE_URI")},
      {"postgresql://svc_app:" + std::string("SuperSecret99!") + "@prod.cluster.internal:5432/billing", secret("DATABASE_URI")},
      {"NPM=npm_" + times(5, "a1B2c3D4"), secret("NPM_TOKEN")},
      {"SG=SG." + times(5, "aB1_") + "." + times(9, "cD2-"), secret("SENDGRID_KEY")},
      {"HF=hf_" + times(4, "kL9mN2pQ"), secret("HUGGINGFACE_TOKEN")},
      {"DOCKER=dckr_pat_" + times(4, "xY7zW8vU"), secret("DOCKER_PAT")},
      {"DO=dop_v1_" + times(8, "a1b2c3d4"), secret("DIGITALOCEAN_TOKEN")},
      {"twilio key SK" + times(4, "0123abcd"), secret("TWILIO_KEY")},
      {"apiKey: \"" + times(10, "Zy9X") + "\"", secret("ENV_SECRET_ASSIGNMENT")},
      {"\"client_secret\": \"" + times(10, "Lm4N") + "\"", secret("ENV_SECRET_ASSIGNMENT")},
      {"AccountKey=" + times(21, "Pq7R") + "==", secret("ENV_SECRET_ASSIGNMENT")},
      {"POSTGRES_PASSWORD=correct-horse-battery-staple", secret("PASSWORD")},
      {"DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2", secret("PASSWORD")},
      {"GITLAB_TOKEN=glpat-" + times(6, "Xy7K"), secret("API_KEY")},
      {"GOOGLE_SECRET=GOCSPX-" + times(7, "mN4p"), secret("API_KEY")},
      {"XAI_KEY=xai-" + times(20, "rT8v"), secret("API_KEY")},
      {"GROQ_KEY=gsk_" + times(13, "wZ2k"), secret("API_KEY")},
      {"Authorization: Basic " + times(10, "Uv5W") + "==", secret("API_KEY")},
      {"card 4111 1111 1111 1111 2026", "[CREDIT_CARD]"},
      {"amex 3782-822463-10005", "[CREDIT_CARD]"},
      {"Wire BE68539007547034 USD", "[IBAN]"},
      {"Account BE68 5390 0754 7034 EUR", "[IBAN]"},
      {"wire routing 021000021", "[ROUTING_NUMBER]"},
      {"employer id 12-3456789", "[TIN_EIN]"},
      {"provider npi 1234567893", "[NPI]"},
      {"patient id: AB1234567", "[MRN]"},
      {"SSN: 412889341", "[SSN]"},
      {"Taxpayer SSN 123-45-6789 submitted", "[SSN]"},
      {"Mail alice@company.rs and bob", "[EMAIL]"},
      {"call (415) 555-2671 now", "[PHONE]"},
      {"call +1 415-555-2671 now", "[PHONE]"},
      {"client ip 203.0.114.42 connected", "[IP_ADDRESS]"},
      {"nic 00:1A:2B:3C:4D:5E up", "[MAC_ADDRESS]"},
      {"dob: 1991-08-24", "[DATE_OF_BIRTH]"},
      {"born on 8/24/1991", "[DATE_OF_BIRTH]"},
      {"passport # A1234567", "[PASSPORT]"},
      {"driver's license: D1234567", "[DRIVERS_LICENSE]"},
      {"ship to 742 Evergreen Terrace, Apt 2B", "[STREET_ADDRESS]"},
      {"profile https://x.com/framerslab", "[SOCIAL_HANDLE]"},
      {"eth wallet 0x71C7656EC7ab88b098defB751B7401B5f6d8976F", "[CRYPTO_ADDRESS]"},
      {"pay bc1q" + times(10, "xy2k") + " soon", "[CRYPTO_ADDRESS]"},
  };
}

// What looks like a secret and is none. It has to come back as it is.
Texts innocent() {
  return {
      "invalid luhn 4111-1111-1111-1112",
      "invalid aba wire routing 021000022",
      "invalid npi provider npi 1234567890",
      "invalid iban Wire BE68539007547035 USD",
      "invalid ssn 000-12-3456 and 666-12-3456 and 900-12-3456",
      "doc example alice@example.com and git@github.com:framerslab/guards.md.git and logo@2x.png",
      "placeholder OPENAI_API_KEY=process.env.OPENAI_API_KEY and YOUR_API_KEY",
      "PWD=/srv/app/current\nOLDPWD=/srv/app/previous",
      "db_pwd=/var/lib/postgresql/data\npwd=./scripts/run.sh\ndbPwd=~/secrets/db\npwd=C:\\Users\\admin\\app",
      "mkdir -p dist/assets/icons\ndocker run -p 8080:8080 mysql\nmysql -u root -P 33061234",
      "password := os.Getenv(\"DB_PASS\")",
      "password = process.env.DB_PASSWORD",
      "password = std::env::var(\"DB_PASSWORD\")",
      "if password == confirmPassword { return }",
      "if password === confirmPassword { return }",
      "if password != \"SuperSecret99!\" { return }",
      "password = \"YOUR_PASSWORD\"",
      "password = \"replace-me\"",
      "autocomplete=\"current-password\" and \"new-password\"",
      "type Login struct { password: string }",
      "db_pwd = \"<password>\"",
      "password = \"{password}\"",
      "password = \"[PASSWORD_REDACTED]\"",
      "password = \"$DB_PASSWORD\"",
      "password = \"${DB_PASSWORD}\"",
      "password = \"{{ secrets.DB_PASSWORD }}\"",
      "password = \"${{ secrets.DB_PASSWORD }}\"",
      "password = \"%DB_PASSWORD%\"",
      "password = \"op://prod/postgres/password\"",
      "password = \"vault:secret/data/db#password\"",
      "password = \"arn:aws:secretsmanager:us-east-1:123456789012:secret:db\"",
      "password = \"/run/secrets/postgres_password\"",
      "password = \"********\"",
      "password = \"xxxxxxxx\"",
      "password = \"\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\"",
      "password = \"--------\"",
      "password = confirmPassword",
      "password = \"short7!\"",
      "https://api.internal/sso?password=" + times(35, "A1b2") + "&next=/app",
      "commit 50d1bdd8916a70320743b33e746a4817513fbe7d\nconst req = \"550e8400-e29b-41d4-a716-446655440000\";",
      "listen(\"127.0.0.1\", 3000); // v1.2.3, 0.0.0.0, 192.0.2.7",
      "@@ -12,7 +12,9 @@ index 1a2b3c4..5d6e7f8 100644",
      begin_key + end_key,
      "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30",
  };
}

// Passwords in the forms in which they are written down: what goes in, and what has to come out.
std::vector<std::pair<std::string, std::string>> passwords() {
  const std::string mark = "[PASSWORD_REDACTED]";
  return {
      {"{\"dbPassword\": \"CorrectHorseBattery99!\", \"userPassphrase\": \"Winter2026!Passphrase\"}",
       "{\"dbPassword\": \"" + mark + "\", \"userPassphrase\": \"" + mark + "\"}"},
      {"auth-password: SuperSecretYaml99!\nspring.datasource.password = SuperSecretProp99!",
       "auth-password: " + mark + "\nspring.datasource.password = " + mark},
      {"adminPassword := \"GoShortVarPass99!\"", "adminPassword := \"" + mark + "\""},
      {"password = \"password9876!\"", "password = \"" + mark + "\""},
      {"db_pwd=ProdDbSecret99! DB_PWD=ProdDbSecret88! dbPwd=\"ProdDbSecret77!\" pwd=\"ExactLowerPwd99!\" Pwd=\"TitleCasePwd99!\"",
       "db_pwd=" + mark + " DB_PWD=" + mark + " dbPwd=\"" + mark + "\" pwd=\"" + mark + "\" Pwd=\"" + mark + "\""},
      {"cli --password=Winter2026!Pass --passwd \"QuotedCliPass99!\" --passphrase 'SingleCliPass88!' --pwd=PipePass99!|cat",
       "cli --password=" + mark + " --passwd \"" + mark + "\" --passphrase '" + mark + "' --pwd=" + mark + "|cat"},
      {"run --db-password Winter2026!Pass -Dspring.datasource.password=Winter2026!Pass --no-password",
       "run --db-password " + mark + " -Dspring.datasource.password=" + mark + " --no-password"},
      {"mysql -u admin -pMySqlRoot99! && mysqldump -h db -p\"DumpSecret88!\" app && mariadb -u root -pMariaSecret77!",
       "mysql -u admin -p" + mark + " && mysqldump -h db -p\"" + mark + "\" app && mariadb -u root -p" + mark},
      {"https://api.internal/login?password=UrlQueryPass88!&next=/app",
       "https://api.internal/login?password=" + mark + "&next=/app"},
      {"https://api.internal/auth?user=alice&passwd=SecondPass88!&pwd=ThirdPass99!#done",
       "https://api.internal/auth?user=alice&passwd=" + mark + "&pwd=" + mark + "#done"},
      {"password=\"abcdefgh SECRET_TAIL\"", "password=\"" + mark + "\""},
      {"passphrase: \"correct horse battery staple\"", "passphrase: \"" + mark + "\""},
      {"cli --password \"correct12 horse battery staple\" --ok", "cli --password \"" + mark + "\" --ok"},
      {"DB_PASSWORD=prod.db.secret.2024", "DB_PASSWORD=" + mark},
      {"DB_PASSWORD=new-Prod-Secret-2024", "DB_PASSWORD=" + mark},
      {"password=\"null-safe-pass-2026\"", "password=\"" + mark + "\""},
      {"DB_PASSWORD=Tr0ub4dor(1)[2]Prod", "DB_PASSWORD=" + mark},
  };
}

void test_kinds() {
  std::set<std::string> found;
  for (const auto& [line, mark] : examples()) {
    const std::string text = "Config line:\n" + line + "\nEnd.\n";
    const std::string out = guards::redact(text);
    check(out.find(mark) != std::string::npos, mark + " is missing in " + out);
    for (const std::size_t size : {1U, 2U, 3U, 7U, 16U, 64U}) same(in_pieces(text, size), out, "in pieces: " + line);
    for (const guards::Detection& one : guards::scan(text)) {
      found.insert(std::string(one.category));
      check(one.start < one.end && one.end <= text.size(), "the place of " + std::string(one.category));
      check(one.is_secret == (mark.find("_REDACTED") != std::string::npos), std::string(one.category) + " is a secret");
    }
  }
  for (const std::string& category : guards::Policy().effective_categories()) {
    check(found.count(category) == 1, "no example finds " + category);
  }
  check(guards::Policy().effective_categories().size() == 36, "there are 36 kinds");
  for (const std::string& text : innocent()) {
    same(guards::redact(text), text, "nothing in this is a secret");
    for (const std::size_t size : {1U, 3U, 16U}) same(in_pieces(text, size), text, "nothing in this is a secret, in pieces");
  }
  for (const auto& [text, want] : passwords()) {
    same(guards::redact(text), want, "password");
    for (const std::size_t size : {1U, 3U, 16U}) same(in_pieces(text, size), want, "password in pieces");
  }
}

// Where this library finds more than the JavaScript reference. The README names these.
void test_more_than_the_reference() {
  const std::string iban = "DE89 3704 0044 0532 0130 00";
  same(guards::redact(iban + " GB82 WEST 1234 5698 7654 32"), "[IBAN] [IBAN]", "two IBANs in a row");
  same(guards::redact("REF AB12 3456 789 " + iban), "REF AB12 3456 789 [IBAN]", "an IBAN behind a reference number");
  same(guards::redact("card 4111 1111 1111 1111 12/28 123"), "card [CREDIT_CARD] 12/28 123", "a card with its date");
  same(guards::redact("4111111111111111 12/28"), "[CREDIT_CARD] 12/28", "a card with its date, without gaps");
  same(guards::redact("list 1234 4111 1111 1111 1111 5678"), "list 1234 4111 1111 1111 1111 5678", "a list of numbers");
  same(guards::redact("17 4111-1111-1111-1111"), "17 [CREDIT_CARD]", "a card behind a number");
  same(guards::redact("123456 3782 822463 10005, 5"), "123456 [CREDIT_CARD], 5", "a card of 4, 6 and 5 digits behind a number");
  const std::string jwt = std::string("eyJhbGciOiJSUzI1NiJ9") + ".eyJ" + times(1500, "aB") + "." + times(86, "cD3_");
  same(guards::redact("token " + jwt + " end"), "token [JWT_BEARER_REDACTED] end", "a JWT of 3,000 characters");
  same(guards::redact("x " + begin_key + "\n" + times(300, times(8, "QUJDREVG") + "\n") + end_key + " y"),
       "x [PEM_PRIVATE_KEY_REDACTED] y", "a key block of 19,500 characters");
  // The key and the block share five dashes and a word. The longer one wins, and nothing is left of the other.
  same(guards::redact("a " + key + begin_key + "\n" + times(9, "QUJDREVGR0hJSktM\n") + end_key + " b"),
       "a [OPENAI_KEY_REDACTED][PEM_PRIVATE_KEY_REDACTED] b", "two secrets that overlap");
}

// The options, with one pass and in pieces.
void test_options() {
  const std::string lists = "denylist: [\"acme-secret\", \"team_\"]\n  allowlist: [\"help@acme.com\", \"team_ok\"]";
  const std::string sample = "ACME-secret help@acme.com bob@acme.com team_ok TEAM_A-b2.";
  const std::string allowed = "team_" + times(130, "a");
  const std::string tail = "-e29b-41d4-a716-446655440000" + times(40, " ");
  const std::string globe = "\xF0\x9F\x8C\x8D";
  struct Case {
    std::string settings, input, want;
  };
  const std::vector<Case> cases = {
      {lists, sample, "[CUSTOM_DENYLIST_REDACTED] help@acme.com [EMAIL] team_ok [CUSTOM_DENYLIST_REDACTED]."},
      {lists + "\n  style: mask", "ACME-secret bob@acme.com", "[CUSTOM_DENYLIST_REDACTED] bob***"},
      {lists + "\n  style: category-tag", "ACME-secret bob@acme.com", "[CUSTOM_DENYLIST] [EMAIL]"},
      {lists + "\n  style: indexed-placeholder", "ACME-secret team_X", "[CUSTOM_DENYLIST_1] [CUSTOM_DENYLIST_2]"},
      {lists + "\n  enabled: false", sample, sample},
      {"allowlist: [\"help.desk@acme.com\"]", "help.desk@acme.com", "help.desk@acme.com"},
      {"denylist: [\"" + globe + "caf\xC3\xA9-\"]\n  style: hash", globe + "CAF\xC3\x89-42", "[CUSTOM_DENYLIST_b4646830]"},
      {"style: hash", "DB_PASSWORD=WinterOrbit9472! bob@acme.com", "DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]"},
      {"style: indexed-placeholder", "a@acme.com b@acme.com", "[EMAIL_1] [EMAIL_2]"},
      {"code_diff_immunity: false", "127.0.0.1", "[IP_ADDRESS]"},
      {"categories: [IP_ADDRESS]", "127.0.0.1 bob@acme.com", "127.0.0.1 bob@acme.com"},
      {"categories: [ENV_SECRET_ASSIGNMENT]", "DB_PASSWORD=prod.db.secret.2024", "DB_PASSWORD=[PASSWORD_REDACTED]"},
      {"presets: [financial]", "bob@acme.com 4111111111111111", "bob@acme.com [CREDIT_CARD]"},
      {"categories: []", sample, sample},
      {"presets: []", sample, sample},
      {lists + "\n  categories: []", "acme-secret bob@acme.com", "[CUSTOM_DENYLIST_REDACTED] bob@acme.com"},
      {"denylist: [\"team_\"]\n  allowlist: [\"" + allowed + "\"]", allowed + "B.", "[CUSTOM_DENYLIST_REDACTED]."},
      {"denylist: [\"x 550e8400\"]", "x 550e8400" + tail, "[CUSTOM_DENYLIST_REDACTED]" + tail},
  };
  for (const Case& c : cases) {
    const guards::Policy policy =
        guards::parse_policy("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n  " + c.settings + "\n---\n");
    same(guards::redact(c.input, policy), c.want, c.settings);
    for (const std::size_t size : {1U, 3U}) {
      same(in_pieces(c.input, size, guards::StreamOptions::from_policy(policy)), c.want, c.settings + ", in pieces");
    }
  }

  guards::ScanOptions options;
  options.only_secrets = true;
  same(guards::redact("bob@acme.com " + key, options), "bob@acme.com [OPENAI_KEY_REDACTED]", "only secrets");
  same(redact_in_another_file("bob@acme.com " + key), "[EMAIL] [OPENAI_KEY_REDACTED]", "the header in two files");
  options = guards::ScanOptions();
  options.categories = Texts{"EMAIL"};
  options.denylist = {"falcon"};
  same(guards::redact("Falcon bob@acme.com 4111111111111111", options),
       "[CUSTOM_DENYLIST_REDACTED] [EMAIL] 4111111111111111", "a word of your own counts beside a list of kinds");
  options = guards::ScanOptions();
  options.strip_ansi = true;
  same(guards::redact("a \x1b[31mred\x1b[0m \x1b[x \x1b", options), "a red \x1b[x \x1b", "colour codes");
}

// ---- A text in pieces

// Everything there is in one text, with ordinary words between it, in an order that changes with `seed`. The order is the same
// on every system: std::shuffle gives another one with each standard library, and a mistake then shows on one of them only.
std::string mixture(unsigned seed) {
  Texts parts = innocent();
  for (const auto& example : examples()) parts.push_back(example.first);
  for (const auto& password : passwords()) parts.push_back(password.first);
  parts.push_back(times(20, "\xE6\xBC\xA2\xE5\xAD\x97 "));
  parts.push_back("\xF0\x9F\x99\x82\xF0\x9F\x94\x91 caf\xC3\xA9\xC2\xA0" "ok");
  parts.push_back(times(300, "x") + " " + times(200, "ab1_-."));
  std::mt19937 random(seed);
  for (std::size_t n = parts.size(); n > 1; --n) std::swap(parts[n - 1], parts[random() % n]);
  std::string out;
  const Texts gaps = {" ", "\n", ", and then some words that say nothing at all, and ", ". ", "\n\n", "\t"};
  for (const std::string& part : parts) out += part + gaps[random() % gaps.size()];
  return out;
}

void test_pieces() {
  for (unsigned seed = 1; seed <= 18; ++seed) {
    const std::string text = mixture(seed);
    guards::StreamOptions options;
    if (seed % 2 == 0) options.holdback_chars = 64;
    if (seed % 3 == 0) options.max_token_chars = 64;
    const std::string want = guards::redact(text);
    same(in_pieces(text, text.size(), options), want, "the whole text as one piece");
    for (const std::size_t size : {1U, 2U, 3U, 7U, 16U, 64U}) {
      same(in_pieces(text, size, options), want, "pieces of " + std::to_string(size) + " bytes");
    }
    std::mt19937 random(seed);
    same(guards_md::stream_in_pieces(text, [&] { return std::size_t{1} + random() % 100; }, options), want, "random pieces");
  }

  // What comes out early: with ordinary words, no more is held back than the last 256 characters and a started word.
  guards::StreamRedactor redactor;
  const std::string words = times(100, "some words that say nothing ");
  std::string out;
  for (std::size_t n = 0; n < words.size(); ++n) {
    out += redactor.push(words.substr(n, 1));
    check(n + 1 <= out.size() + 256 + 10, "too much is held back after " + std::to_string(n + 1));
    if (failures > 20) return;
  }
  same(out + redactor.flush(), words, "words come back as they are");

  // A character is never let out broken.
  const std::string letters = times(60, "caf\xC3\xA9 \xE6\xBC\xA2\xE5\xAD\x97 \xF0\x9F\x94\x91 ") + key + " \xE5\xAE\x8C\xE4\xBA\x86";
  guards::StreamRedactor one_by_one;
  out.clear();
  for (const char c : letters) {
    const std::string piece = one_by_one.push(std::string(1, c));
    check(guards::detail::unfinished(piece) == 0, "a character is cut in two");
    check(piece.empty() || (static_cast<unsigned char>(piece[0]) & 0xC0) != 0x80, "a character starts in the middle");
    out += piece;
  }
  same(out + one_by_one.flush(), guards::redact(letters), "characters in pieces");
}

// With the smallest limits a JWT of 80 characters is already too long, and is cut out as it comes. What stands behind it, and
// behind everything else, has to stay as it does in one pass.
void test_small_limits() {
  const Texts ends = {"", ".", ". And", "..", ".x.y", ", and", " and", "\n", ")", "\"", "'", "@x.com", "/x", "-", "_.", ":80", "=x"};
  Texts lines = innocent();
  for (const auto& example : examples()) lines.push_back(example.first);
  for (const auto& password : passwords()) lines.push_back(password.first);
  for (const std::string& line : lines) {
    for (const std::string& end : ends) {
      const std::string text = "jwt " + line + end;
      const std::string want = guards::redact(text);
      for (const std::size_t size : {1U, 5U, 10000U}) same(in_pieces(text, size, small(64, 64)), want, "small limits");
    }
  }

  // A known key behind a name, Bearer or Basic keeps its own mark, also when it is longer than the limit.
  const std::string tail = times(9, "Ab3dEf7hIj");
  const Texts keys = {"sk-ant-" "oat01-" + tail, "sk-" "proj-" + tail, "gh" "p_" + times(7, "Ab3dEf7hIj"), "xa" "i-" + tail,
                      "sk_" "live_" + tail, "postgres://app:" + times(8, "Ab3dEf7hIj") + "@db.internal/app"};
  const Texts fronts = {"CLAUDE_CODE_OAUTH_TOKEN=", "API_KEY: ", "\"apiKey\": \"", "Authorization: Bearer ", "Authorization: Basic "};
  for (const std::string& front : fronts) {
    for (const std::string& one : keys) {
      for (const std::string& end : Texts{" next=ok", "\", more", "", "-_" + times(30, "Zz9_") + " next=ok"}) {
        const std::string text = "see " + front + one + end;
        const std::string want = guards::redact(text);
        for (const std::size_t size : {1U, 7U, 64U, 10000U}) {
          same(in_pieces(text, size, small(64, 64)), want, "a known key behind a name with small limits");
        }
      }
    }
  }

  // Values without a limit of their own end at the same place in pieces as in one.
  for (const std::string& front : Texts{"aws_session_token = ", "\"SecretAccessKey\": \"", "Authorization: Basic ", "Bearer "}) {
    for (const std::size_t length : {3U, 12U, 60U}) {
      for (const std::string& end : Texts{"", " next", "\", more", ", more", "==. Then", "=.x", "/+a", ") and"}) {
        const std::string text = "see " + front + times(length, "Ab3dEf7hIj") + end;
        const std::string want = guards::redact(text);
        for (const std::size_t size : {1U, 7U, 64U, 10000U}) {
          same(in_pieces(text, size, small(64, 64)), want, "a long value with small limits");
          same(in_pieces(text, size), want, "a long value");
        }
      }
    }
  }
  // Two rules see this one, and until it ends it has the name of the first.
  for (const std::size_t size : {1U, 7U, 64U}) {
    const std::string text = "AWS_SECRET_ACCESS_KEY=" + times(60, "Ab3dEf7hIj") + ".x!y next";
    same(in_pieces(text, size, small(64, 64)), "AWS_SECRET_ACCESS_KEY=[AWS_KEY_REDACTED] next", "a long value behind a name in capitals");
  }

  // A block with nothing in it stays, also when its two lines are longer than the limit.
  const std::string label = "ABCDEFGHIJKLMNOPQRSTUVW PRIVATE KEY-----";
  const std::string empty_block = "x -----BEGIN " + label + "-----END " + label + " y";
  guards::StreamOptions least = small(0, 0);
  least.max_block_chars = 0;
  for (const std::size_t size : {1U, 7U, 64U, 10000U}) same(in_pieces(empty_block, size, least), empty_block, "an empty block");

  // This is where the texts that Linux and Windows made of std::shuffle showed a mistake: the full stop went with the JWT.
  const std::string jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + times(3, "AbCdEf12_-");
  const std::string two_parts = "eyJhbGciOiJub25lIn0.eyJ" + times(20, "aB3_");
  for (const std::size_t size : {1U, 2U, 7U, 64U, 10000U}) {
    const auto pieces = [&](const std::string& text) { return in_pieces(text, size, small(64, 64)); };
    same(pieces("jwt " + jwt + ". eth wallet"), "jwt [JWT_BEARER_REDACTED]. eth wallet", "the full stop behind a JWT");
    same(pieces("jwt " + jwt + ".abc.def, next"), "jwt [JWT_BEARER_REDACTED].abc.def, next", "more dots behind a JWT");
    same(pieces("jwt " + jwt + "." + jwt + "."), "jwt [JWT_BEARER_REDACTED].[JWT_BEARER_REDACTED].", "a JWT behind a JWT");
    same(pieces("jwt eyJhbGciOiJIUzI1NiJ9." + jwt + "."), guards::redact("jwt eyJhbGciOiJIUzI1NiJ9." + jwt + "."),
         "a JWT in front of whose third part another one seems to begin");
    const std::string no_jwt = "jwt eyJhbGciOiJIUzI1NiJ9.eyJ3w7w." + times(30, "aB3_") + ".- and eyJ" + times(30, "aB3_") + ".eyJ3w7w. So";
    same(pieces(no_jwt), no_jwt, "a second part that is too short");
    same(pieces("jwt " + two_parts + ". Next"), "jwt " + two_parts + ". Next", "no signature");
    same(pieces("jwt " + two_parts + "."), "jwt " + two_parts + ".", "two parts and a dot at the end");
  }
}

void test_long_sign_in_tokens_and_keys_in_pieces() {
  const auto check = [](const std::string& text, const std::string& expected) {
    same(guards::redact(text), expected, "one pass");
    for (const std::size_t size : {1U, 4U, 16U, 64U}) {
      same(in_pieces(text, size), expected, "in pieces");
    }
  };
  std::string token;
  for (const std::size_t length : {1300U, 3000U, 9000U}) {
    token = std::string("eyJ") + "Ab3_-Z.eyJ" + times(length / 4, "z9P_") + "." + times(4, "V7w_");
    check("[" + token + "].", "[[JWT_BEARER_REDACTED]].");
  }
  check("Bearer " + token + ".+/==, ok", "Bearer [JWT_BEARER_REDACTED], ok");
  check("AUTH_TOKEN=" + token + "=; ok", "AUTH_TOKEN=[JWT_BEARER_REDACTED]; ok");
  check(std::string("eyJ") + "Ab3_-Z.eyJz9P_Q7." + times(683, "a") + ".", "[JWT_BEARER_REDACTED].");
  check("Bearer " + times(100, "Xy3_"), "Bearer [API_KEY_REDACTED]");
  check("Basic " + times(600, "Q7+/") + "==; ok", "Basic [API_KEY_REDACTED]; ok");
  const std::string before = "\xE5\xAF\x86\xE9\x92\xA5\xE6\x98\xAF";  // Chinese
  const std::string between = "\xE3\x81\xAF";  // Japanese
  const std::string after = "\xC3\xA9";
  check(before + key + between + key + after, before + "[OPENAI_KEY_REDACTED]" + between + "[OPENAI_KEY_REDACTED]" + after);
  check(std::string("--db-password S3cret") + "Passw0rd", "--db-password [PASSWORD_REDACTED]");
  check(std::string("--no-password file") + "name.txt", "--no-password filename.txt");
  check(std::string("--skip.password=file") + "name.txt", "--skip.password=filename.txt");

  const std::string header = "eyJ" + times(2730, "eyJ") + "-Z";
  const std::string body = ".eyJ" + times(4096, "z9P_");
  const std::string signature = "." + times(4, "V7w_");
  same(guards::redact(header + body + signature), "[JWT_BEARER_REDACTED]", "both limits");
  for (const auto& text : {"-" + token, header + "x" + body + signature, header + body + "x" + signature}) {
    same(guards::redact(text), text, "outside the token rule");
  }
  const auto incomplete = token.substr(0, token.size() - 1);
  check(incomplete, incomplete);
}

// What is longer than the limits is cut out as it comes, and nothing of it gets through.
void test_long_secrets() {
  // A key of RSA 4096 has about 3,300 characters, more than max_token_chars.
  const std::string body = times(50, times(4, "AbCdEfGh01234567") + "\n");
  const std::string block = begin_key + "\n" + body + end_key;
  const std::string long_block = begin_key + "\n" + times(4, body) + end_key;
  for (const std::size_t size : {1U, 16U, 64U, 5000U}) {
    same(in_pieces("a\n" + block + "\nb", size), "a\n[PEM_PRIVATE_KEY_REDACTED]\nb", "a private key in pieces");
    same(in_pieces("a\n" + long_block + "\nb", size), "a\n[PEM_PRIVATE_KEY_REDACTED]\nb", "a long block in pieces");
    same(in_pieces(block + "\n" + long_block + key + " c", size),
         "[PEM_PRIVATE_KEY_REDACTED]\n[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] c", "two blocks and a key in pieces");
    same(in_pieces("a " + begin_key + "\n" + times(4, body), size), "a [PEM_PRIVATE_KEY_REDACTED]", "a block without an end");

    const std::string jwt = std::string("eyJhbGciOiJSUzI1NiJ9") + ".eyJ" + times(300, "aB3_") + "." + times(86, "cD3_");
    same(in_pieces("token " + jwt + ", next", size), "token [JWT_BEARER_REDACTED], next", "a JWT in pieces");
    same(in_pieces("token " + jwt + times(400, "eF4-") + ", next", size), "token [JWT_BEARER_REDACTED], next",
         "a JWT of 3,000 characters in pieces");
    same(in_pieces("token eyJ" + times(1000, "aB3_") + " next", size), "token eyJ" + times(1000, "aB3_") + " next",
         "long and no JWT");

    guards::StreamOptions options;
    options.scan_options.denylist = {"corp_"};
    same(in_pieces("pre corp_" + times(1000, "Ab1-") + " post", size, options), "pre [CUSTOM_DENYLIST_REDACTED] post",
         "a long name that starts with a word of the denylist");
    options.scan_options.style = "hash";
    same(in_pieces("pre corp_" + times(1000, "Ab1-") + " post", size, options),
         in_pieces("pre corp_" + times(1000, "Ab1-") + " post", 1000000, options), "its fingerprint does not depend on the cuts");
  }

  const std::string small_jwt = std::string("eyJ") + "Ab3_-Z.eyJ" + times(80, "a") + "." + times(16, "b");
  for (const std::size_t size : {1U, 4U, 30U}) {
    same(in_pieces("postgres://u:" + times(80, "A") + ";" + times(20, "B") + "@db/app ", size, small(32, 64)),
         "[DATABASE_URI_REDACTED] ", "a long address with small limits");
    same(in_pieces(small_jwt + ";next=ok", size, small(32, 64)), "[JWT_BEARER_REDACTED];next=ok", "a long JWT with small limits");
    same(in_pieces("POSTGRES_PASSWORD=" + times(25, "P9x!") + " next=ok", size, small(32, 64)),
         "POSTGRES_PASSWORD=[PASSWORD_REDACTED] next=ok", "a long password with small limits");
    same(in_pieces("DB_PASSWORD=Tr0ub4dor(1)[2]" + times(70, "Z") + " next=ok", size, small(32, 64)),
         "DB_PASSWORD=[PASSWORD_REDACTED] next=ok", "a long setting with small limits");
    same(in_pieces("json \"dbPassword\": \"" + times(45, "P ") + "\" ok", size, small(32, 64)),
         "json \"dbPassword\": \"[PASSWORD_REDACTED]\" ok", "a long password in quotes with small limits");
    same(in_pieces("https://api.internal/login?password=" + times(80, "A") + times(20, "B") + "&next=ok", size, small(32, 64)),
         "https://api.internal/login?password=[PASSWORD_REDACTED]&next=ok", "a long password in an address with small limits");
    same(in_pieces("sk-" + times(33, "A") + times(20, "B") + "!", size, small(32, 2048)), "[OPENAI_KEY_REDACTED]!",
         "a key that is a key only with its 40th character");
  }
  const std::string marker = "CONFIDENTIAL_TOKEN_" + times(120, "X") + "_END";
  guards::StreamOptions options = small(32, 2048);
  options.scan_options.denylist = {marker};
  same(in_pieces("prefix " + marker + " suffix", 65, options), "prefix [CUSTOM_DENYLIST_REDACTED] suffix",
       "a long word of the denylist that is cut in two");
  // A row of numbers in which every match overlaps the next one: memory must not grow with it.
  guards::StreamRedactor redactor;
  std::size_t out = 0;
  for (int n = 0; n < 3000; ++n) out += redactor.push("1 123 45 6789 ").size();
  check(out > 20000, "a long row of numbers goes on coming out");
}

void test_start_again() {
  guards::StreamRedactor redactor;
  const std::string half = key.substr(0, 20);
  check(redactor.push("one " + half).empty(), "a short text waits");
  redactor.reset();
  same(through(redactor, "two"), "two", "reset drops what was held back");
  // "Hello" and the key are two texts. As one text they would be a single word, and the key would not be seen.
  same(through(redactor, "Hello"), "Hello", "the first text");
  same(through(redactor, key), "[OPENAI_KEY_REDACTED]", "the next text starts anew");
  same(redactor.flush(), "", "nothing is left");

  guards::StreamOptions options;
  options.scan_options.style = "indexed-placeholder";
  guards::StreamRedactor numbered(options);
  for (int n = 0; n < 2; ++n) {
    same(through(numbered, "a@b.co c@d.co"), "[EMAIL_1] [EMAIL_2]", "numbers start again with each text");
  }
  guards::StreamRedactor moved = std::move(numbered);
  same(through(moved, "a@b.co"), "[EMAIL_1]", "a redactor can be moved");
  numbered = guards::StreamRedactor();
  same(through(numbered, "a@b.co"), "[EMAIL]", "and given a new value");

  options = guards::StreamOptions();
  options.scan_options.strip_ansi = true;
  guards::StreamRedactor colours(options);
  std::string out;
  for (const std::string& piece : Texts{"key=\x1b", "[31m", key.substr(0, 8), "\x1b[0", "m" + key.substr(8) + "\n\x1b[3"}) {
    out += colours.push(piece);
  }
  same(out + colours.flush(), "key=[OPENAI_KEY_REDACTED]\n\x1b[3", "colour codes that are cut in two");
}

// ---- Texts at the edge

void test_odd_texts() {
  same(guards::redact(""), "", "an empty text");
  check(guards::scan("").empty(), "nothing in an empty text");
  guards::StreamRedactor redactor;
  same(through(redactor, ""), "", "an empty piece");
  for (int b = 0; b < 256; ++b) {
    const std::string one(1, static_cast<char>(b));
    same(guards::redact(one), one, "one byte");
    same(through(redactor, one), one, "one byte as a piece");
  }
  // Bytes that are not UTF-8 go through as they are, and hide nothing.
  const Texts broken = {"\xFF",         "\xC3",         "\xC3(",         "\xE6\xBC",         "\xF0\x9F\x99",  "\x80\x80\x80",
                        "\xED\xA0\x80", "\xC0\xAF",     "\xF4\x90\x80\x80", "\xF8\x88\x80\x80\x80", "\xE6\xBC\xC3\xA9", std::string(1, '\0')};
  for (const std::string& bytes : broken) {
    const std::string text = bytes + key + bytes + " a@b.co" + bytes;
    const std::string want = bytes + "[OPENAI_KEY_REDACTED]" + bytes + " [EMAIL]" + bytes;
    same(guards::redact(text), want, "bytes that are not UTF-8");
    for (const std::size_t size : {1U, 2U, 3U, 7U}) same(in_pieces(text, size), want, "bytes that are not UTF-8, in pieces");
  }
  std::mt19937 random(11);
  for (int n = 0; n < 200; ++n) {
    std::string noise;
    for (int k = 0; k < 400; ++k) noise += static_cast<char>(random() % (n % 2 == 0 ? 256 : 96) + (n % 2 == 0 ? 0 : 32));
    const std::string want = guards::redact(noise);
    for (const std::size_t size : {1U, 5U, 64U}) same(in_pieces(noise, size), want, "noise in pieces");
  }
}

// The filter in front of the patterns must not leave anything out.
void test_filter() {
  Texts texts;
  for (unsigned seed = 20; seed < 24; ++seed) texts.push_back(mixture(seed));
  std::mt19937 random(5);
  const std::string letters = "abdehikmnoprstuvwxyABDEIKPSTX0123459 -_.:/@+=(\"'#?&";
  for (int n = 0; n < 300; ++n) {
    std::string noise;
    for (int k = 0; k < 300; ++k) noise += letters[random() % letters.size()];
    texts.push_back(noise);
  }
  const guards::detail::Plan plan{guards::ScanOptions()};
  for (const std::string& text : texts) {
    guards::detail::Scanner quick;
    guards::detail::Scanner slow;
    quick.scan(plan, text, 0, true);
    slow.scan_everywhere(plan, text);
    guards::detail::settle(quick.hits);
    guards::detail::settle(slow.hits);
    const auto list = [](const std::vector<guards::detail::Hit>& hits) {
      std::string out;
      for (const guards::detail::Hit& hit : hits) {
        out += std::string(hit.category()) + " " + std::to_string(hit.start) + "-" + std::to_string(hit.end) + ", ";
      }
      return out;
    };
    same(list(quick.hits), list(slow.hits), "with and without the filter");
  }
  // The numbers in the filter's table are 15 bits wide, and the matcher has 10 bits for a step.
  const guards::detail::Library& library = guards::detail::library();
  check(library.triggers.size() * library.width < guards::detail::Library::found, "the filter is too large");
  for (const guards::detail::Rule& rule : library.rules) {
    check(rule.pattern.steps.size() < 1024, std::string("too many steps: ") + rule.text->category);
  }
}

// Four times the text must not take much more than four times as long. Twice as much is allowed for a busy machine.
void test_speed() {
  const std::size_t mega = std::size_t{1} << 20;
  const auto fill = [](const std::string& text, std::size_t size) {
    std::string out;
    while (out.size() < size) out += text;
    out.resize(size);
    return out;
  };
  // The time that this program worked, so that other work on the machine matters less. Windows only has the time of day.
  const auto now = [] {
#ifdef _WIN32
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
#else
    return static_cast<double>(std::clock()) / CLOCKS_PER_SEC;
#endif
  };
  const auto seconds = [&now](std::string_view text) {
    const double start = now();
    guards::redact(text);
    return now() - start;
  };
  const std::vector<std::pair<std::string, std::string>> texts = {
      {"words", "The quick brown fox jumps over the lazy dog, and nothing in this is a secret. "},
      {"secrets", mixture(3)},
      {"digits", "1 2 3 4 5 6 7 8 9 10 11 12 "},
      {"digits without a gap", "1234567890"},
      {"signs", "a@"},
      {"names", "password: "},
      {"quotes", "password=\""},
      {"first lines of keys", begin_key},
      {"starts of a JWT", "eyJabcdefgh.eyJabcdefgh."},
      {"flags", "--a-a-a-a-a-"},
      {"streets", "1 Main Sa Da Ba Ra "},
      {"one word", "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo"},
      {"blanks", " "},
  };
  for (const auto& one : texts) {
    const std::string text = fill(one.second, 5 * mega);
    const std::string_view all = text;
    double short_time = 1e9;
    double long_time = 1e9;
    for (int round = 0; round < (long_time > 0.5 && round > 0 ? 2 : 4); ++round) {
      short_time = (std::min)(short_time, seconds(all.substr(0, mega)));
      long_time = (std::min)(long_time, seconds(all.substr(0, 4 * mega)));
    }
    std::printf("  %-22s 1 MB in %5.1f ms, 4 MB in %6.1f ms, %4.0f MB/s\n", one.first.c_str(), short_time * 1e3,
                long_time * 1e3, 4 * 1.048576 / long_time);
    check(long_time < 8 * short_time + 0.02, one.first + ": the time grows faster than the text");
  }
  const std::string five = fill(mixture(4), 5 * mega);
  const std::string want = guards::redact(five);
  check(want.find("_REDACTED]") != std::string::npos, "5 MB in one piece");
  same(in_pieces(five, 65536), want, "5 MB in pieces");
}

// Runs first: then the tables of the library are made while several threads ask for them.
void test_threads() {
  const std::string text = "Wire BE68539007547034 USD key=" + key + " mail=alice@company.rs";
  const std::string want = "Wire [IBAN] USD key=[OPENAI_KEY_REDACTED] mail=[EMAIL]";
  std::vector<std::thread> threads;
  std::vector<int> wrong(4, 0);
  for (std::size_t n = 0; n < wrong.size(); ++n) {
    threads.emplace_back([&, n] {
      for (int round = 0; round < 50; ++round) {
        guards::StreamRedactor redactor;
        std::string out;
        for (std::size_t at = 0; at < text.size(); at += n + 1) out += redactor.push(text.substr(at, n + 1));
        out += redactor.flush();
        if (out != want || guards::redact(text) != want) ++wrong[n];
        if (!guards::match_deny_path("apps/api/.ENV.production", {"**/.env.*"})) ++wrong[n];
      }
    });
  }
  for (std::thread& thread : threads) thread.join();
  for (const int count : wrong) check(count == 0, "two threads with two objects");
}

// ---- The policy

std::string file(const std::string& inside) { return "---\nguards_spec: \"1.0\"\n" + inside + "---\n"; }

void wrong_file(const std::string& text, std::size_t line, const std::string& message) {
  try {
    guards::parse_policy(text);
    check(false, "this file is wrong and was taken: " + message + "\n" + text);
  } catch (const guards::ParseError& error) {
    same(std::string(error.message()), message, "the message");
    check(error.line() == line, message + ": line " + std::to_string(error.line()) + ", not " + std::to_string(line));
    const std::string place = line == 0 ? "GUARDS.md: " : "GUARDS.md line " + std::to_string(line) + ": ";
    same(error.what(), place + message, "what()");
    const guards::ParseResult result = guards::try_parse_policy(text);
    check(!result && result.error == error.what() && result.line == line, "try_parse_policy says the same");
  }
}

void test_reader() {
  const auto refused = [](const std::string& text, std::size_t line) {
    const guards::ParseResult result = guards::try_parse_policy(text);
    check(!result && result.line == line, "expected a refusal on line " + std::to_string(line) + ", got " + result.error);
  };
  refused(file("mode: enforce" + std::string(1, '\0') + "\n"), 3);
  refused(file("# bad byte \xFF\n"), 3);
  refused(file("") + "one\ntwo\n\xC3", 6);
  refused(std::string("\xFF\xFE-\0-\0-\0", 8), 1);
  for (const char* bad : {"\xC0\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\x80"}) refused(file("") + bad, 4);
  refused(file("issuer: 'a\rb'\n"), 3);
  refused(file("issuer: one\x1F\n"), 3);
  refused(file("mode: loud\nunknown: bad\n"), 3);
  refused(file("redaction:\n  enabled: wrong\n  other: wrong\n"), 4);
  refused(file("redaction:\n  categories:\n    - EMAIL\n    - unknown\n  enabled: wrong\n"), 6);
  refused(file("redaction:\n  denylist:\n    - short\n    - " + times(65, "x") + "\n  max_token_chars: 64\n"), 6);
  refused(file("redaction:\n  denylist:\n    - " + times(2049, "x") + "\n"), 5);
  refused(file("redaction:\n  vault_allow_tools: []\n"), 4);
  refused(file("redaction:\n  vault_allow_tools:\n    0x10: [email]\n"), 5);
  refused(file("redaction:\n  vault_allow_tools:\n    'constructor': [email]\n"), 5);
  refused(file("redaction:\n  vault_allow_tools:\n    '': [email]\n"), 5);
  refused(file("redaction:\n  denylist: [*.txt]\n"), 4);
  refused(file("redaction:\n  max_block_chars: 512.0\n"), 4);
  refused(file("redaction:\n  max_token_chars: 64.0\n"), 4);
  refused(file("issuer: .NaN\n"), 3);
  refused(file("issuer: +0.5\n"), 3);
  refused(file("issuer: 1E-1\n"), 3);
  refused(file("issuer: -\n"), 3);
  refused(file("issuer: ?\n"), 3);
  refused(file("issuer: %x\n"), 3);
  wrong_file("---\n# \xff\nguards_spec: 1.2\n---\n", 3,
             "this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program");
  wrong_file("---\nnew_key: x\n'guards_spec': 1.2\n---\n", 3,
             "this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program");
  const auto policy = guards::parse_policy(file(
      "issuer: '  Example Lab  '\nlicense: \"a\tb\"\nallow_subdir_relax: TrUe\n"
      "redaction:\n  presets: [pii, pii]\n  allowlist: [one, one]\n  denylist:\n    - O'Brien # editor\n    - O'Brien\n"
      "  vault_allow_tools:\n    'a: b': [email, email]\n    mcp:lookup: [a, b, a]\n"));
  same(policy.issuer, "  Example Lab  ", "quoted spaces");
  same(policy.license, "a\tb", "quoted tab");
  check(policy.allow_subdir_relax, "mixed case boolean");
  const auto& p = policy.pii_redaction;
  check(p.presets == Texts{"pii"} && p.allowlist == Texts{"one"} && p.denylist == Texts{"O'Brien"}, "keep the first entry");
  check(p.vault_allow_tools.at("a: b") == Texts{"email"} && p.vault_allow_tools.at("mcp:lookup") == Texts{"a", "b"},
        "tool names and argument lists");
  for (const std::string section : {"redaction", "pii_redaction"}) {
    for (const std::string setting : {"categories: [wrong]", "style: wrong", "presets: [wrong]", "denylist: [1]"}) {
      const auto error = guards::try_parse_policy(file(section + ":\n  " + setting + "\n"));
      check(!error && error.error.find(section) != std::string::npos &&
                (section != "redaction" || error.error.find("pii_redaction") == std::string::npos), "use the section that was written");
    }
  }

  const auto edge = guards::parse_policy(
      file("issuer: :\ndeny_paths: [x\xEF\xBB\xBF]\npremise_guard:\n  min_confidence: 0.99999999999999999999\n"));
  same(edge.issuer, ":", "a colon as a value");
  check(edge.pii_redaction.deny_paths == Texts{"**/x\xEF\xBB\xBF"}, "only the initial byte order mark is removed");
  check(edge.premise_guard.min_confidence == 1, "round a long fraction once");
  const auto secret = guards::parse_policy(file("boundaries:\n  memory_write: block\nredaction:\n  categories: [ENV_SECRET_ASSIGNMENT]\n"));
  check(secret.boundaries.memory_write == "block", "the caller sees block");
  check(secret.pii_redaction.categories == Texts{"ENV_SECRET_ASSIGNMENT"} &&
            secret.effective_categories() == Texts{"ENV_SECRET_ASSIGNMENT", "PASSWORD"}, "PASSWORD is active too");
  const std::string leaf = "\xF0\x9F\x8C\xBF";
  const auto word = times(64, leaf);
  const auto limit = guards::parse_policy(file("redaction:\n  denylist: [" + word + "]\n  max_token_chars: 64\n  holdback_chars: 64\n"));
  refused(file("redaction:\n  max_token_chars: 64\n  denylist: [" + word + leaf + "]\n"), 5);
  const std::string padding(90, ' ');
  const auto input = padding + word + padding;
  const auto expected = padding + "[CUSTOM_DENYLIST_REDACTED]" + padding;
  same(guards::redact(input, limit), expected, "one character per code point");
  for (std::size_t at = 0; at <= word.size(); ++at) {
    guards::StreamRedactor stream(limit);
    std::string out = stream.push(input.substr(0, padding.size() + at));
    out += stream.push(input.substr(padding.size() + at));
    out += stream.flush();
    same(out, expected, "cut a word at byte " + std::to_string(at));
  }
  for (const char* pattern : {"/", "./", "././a", "!x", " ", "", "note{draft}.txt", "x\\y", "a**b"}) {
    try {
      guards::match_deny_path("a", {"a", pattern});
      check(false, "check every pattern even after a match");
    } catch (const guards::ParseError&) {
      check(true, "bad pattern");
    }
  }
  check(guards::match_deny_path("caf\xE9/.env", {"**/.env"}), "a file below a folder with a non-UTF-8 name");
  check(!guards::match_deny_path("caf\xE9", {"caf\xEF\xBF\xBD"}), "an invalid byte differs from a replacement character");
  check(guards::match_deny_path("\xE9/\xC3\xA9", {"??"}), "a non-UTF-8 path is compared byte by byte");
  check(!guards::match_deny_path("cafe\xCC\x81.txt", {"caf\xC3\xA9.txt"}), "keep the spelling of a name");
}

void test_wrong_files() {
  wrong_file("", 1, "Missing opening YAML frontmatter delimiter \"---\"");
  wrong_file("# GUARDS\n", 1, "Missing opening YAML frontmatter delimiter \"---\"");
  wrong_file("---\nguards_spec: \"1.0\"\n", 3, "Missing closing YAML frontmatter delimiter \"---\"");
  wrong_file("---\nmode: enforce\n---\n", 1, "Missing required guards_spec: \"1.0\"");
  wrong_file("{\"guards_spec\": \"1.0\"}\n", 1, "Missing opening YAML frontmatter delimiter \"---\"");
  wrong_file("--- \nguards_spec: \"1.0\"\n---\n", 1, "Missing opening YAML frontmatter delimiter \"---\"");
  wrong_file("---\nguards_spec: \"1.0\"\n --- \n", 3, "Indentation must use multiples of 2 spaces");
  wrong_file("---\nguards_spec: \"2.0\"\n---\n", 2, "this file is written for 2.0, and this program reads 1.0 and 1.1. Update the program");
  // A file for a later version says so before one of its new keys is called unknown.
  wrong_file("---\nguards_spec: \"1.2\"\nnew_key: true\n---\n", 2, "this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program");
  wrong_file("---\nguards_spec: next\n---\n", 2, "this file is written for an unknown version, and this program reads 1.0 and 1.1. Update the program");
  wrong_file("---\nguards_spec:\n---\n", 2, "Write \"1.0\" behind guards_spec:");
  wrong_file(file("\tmode: enforce\n"), 3, "Write spaces in place of the tab");
  wrong_file(file("mode: enforce\t# loud\n"), 3, "Write spaces in place of the tab");
  wrong_file(file("mode:enforce\n"), 3, "Malformed key-value line \"mode:enforce\"");
  wrong_file(file("*mode: enforce\n"), 3, "Write a plain key, or put its name in quotes");
  wrong_file(file("mode:\n"), 3, "Write a value behind mode:, or remove the key");
  wrong_file(file("mode: &a enforce\n"), 3, "Write one plain value behind mode:, or put it in quotes");
  wrong_file(file("issuer: |\n"), 3, "Write one plain value behind issuer:, or put it in quotes");
  wrong_file(file("issuer: 12\n"), 3, "Expected non-empty string for issuer");
  wrong_file(file("license: null\n"), 3, "Expected non-empty string for license");
  wrong_file(file("issuer: \"a\"b\"\n"), 3, "Unterminated double-quoted string");
  wrong_file(file("issuer: 'it's'\n"), 3, "Unterminated single-quoted string");
  wrong_file(file("pii_redaction:\n   enabled: true\n"), 4, "pii_redaction: Indentation must use multiples of 2 spaces");
  wrong_file(file("mode enforce\n"), 3, "Malformed key-value line \"mode enforce\"");
  wrong_file(file("mode: enforce\nmode: dry-run\n"), 4, "Duplicate key \"mode\"");
  wrong_file(file("boundaries:\n  input: redact\n  input: off\n"), 5, "Duplicate key \"boundaries.input\"");
  wrong_file(file("  input: redact\n"), 3, "Indented key \"input\" has no parent section");
  wrong_file(file("boundaries:\n    input: redact\n"), 4, "Deeply indented key \"input\" has no nested map parent");
  wrong_file(file("boundaries:\n  input: redact\n      deep: x\n"), 5, "Maximum nesting depth (4 spaces) exceeded");
  wrong_file(file("__proto__:\n  x: true\n"), 3, "Forbidden key \"__proto__\"");
  wrong_file(file("colour: red\n"), 3, "Unknown top-level key \"colour\"");
  wrong_file(file("$schema: 123\n"), 3, "Expected non-empty string for $schema");
  wrong_file(file("mode: loud\n"), 3, "Invalid mode \"loud\"");
  wrong_file(file("preset: mine\n"), 3, "Invalid preset \"mine\"");
  wrong_file(file("allow_subdir_relax: \"true\"\n"), 3, "Expected boolean for allow_subdir_relax");
  wrong_file(file("issuer: \"half\n"), 3, "Unterminated double-quoted string");
  wrong_file(file("issuer: 'half\n"), 3, "Unterminated single-quoted string");
  wrong_file(file("boundaries: strict\n"), 3, "boundaries must be a mapping");
  wrong_file(file("boundaries:\n  toolcall: block\n"), 4, "Unknown boundaries key \"toolcall\"");
  wrong_file(file("boundaries:\n  input: block_secrets\n"), 4, "Invalid boundaries.input action \"block_secrets\"");
  wrong_file(file("pii_redaction: on\n"), 3, "pii_redaction must be a mapping");
  wrong_file(file("pii_redaction:\n  holdback: 128\n"), 4, "Unknown pii_redaction key \"holdback\"");
  wrong_file(file("pii_redaction:\n  enabled: yes\n"), 4, "Expected boolean for pii_redaction.enabled");
  wrong_file(file("pii_redaction:\n  presets: secrets\n"), 4, "Expected string array for pii_redaction.presets");
  wrong_file(file("pii_redaction:\n  presets: [secret]\n"), 4, "pii_redaction: Unknown PII preset \"secret\"");
  wrong_file(file("pii_redaction:\n  categories: [EMIAL]\n"), 4, "pii_redaction: Unknown PII category \"EMIAL\"");
  wrong_file(file("pii_redaction:\n  categories: [EMAIL, \"SSN]\n"), 4, "pii_redaction: Unterminated quote inside inline array");
  wrong_file(file("pii_redaction:\n  style: stars\n"), 4, "Unknown pii_redaction style \"stars\"");
  wrong_file(file("pii_redaction:\n  holdback_chars: 16\n"), 4, "pii_redaction.holdback_chars must be in [64, 1024]");
  wrong_file(file("pii_redaction:\n  holdback_chars: 64.5\n"), 4, "Expected positive integer for pii_redaction.holdback_chars");
  wrong_file(file("pii_redaction:\n  max_token_chars: 99999999999999999999\n"), 4,
             "pii_redaction.max_token_chars must be in [64, 16384]");
  wrong_file(file("pii_redaction:\n  max_block_chars: 255\n"), 4, "pii_redaction.max_block_chars must be in [256, 65536]");
  wrong_file(file("pii_redaction:\n  max_token_chars: 64\n  denylist: [\"" + times(80, "Z") + "\"]\n"), 5,
             "pii_redaction: denylist literal length (80) exceeds max_token_chars (64)");
  wrong_file(file("pii_redaction:\n  vault_allow_tools: [\"billing.lookup\"]\n"), 4,
             "pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays");
  wrong_file(file("pii_redaction:\n  vault_allow_tools: true\n"), 4, "pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays");
  wrong_file(file("pii_redaction:\n  vault_allow_tools:\n    lookup: email\n"), 5,
             "pii_redaction: Expected string array for vault_allow_tools.lookup");
  const std::string no_text = " entry must be a string. Put quotes around it";
  wrong_file(file("pii_redaction:\n  deny_paths:\n    - 123\n"), 5, "pii_redaction: Each deny_paths" + no_text);
  wrong_file(file("pii_redaction:\n  deny_paths: [secrets/, null]\n"), 4, "pii_redaction: Each deny_paths" + no_text);
  wrong_file(file("deny_paths: [[abc]]\n"), 3, "Each deny_paths" + no_text);
  wrong_file(file("deny_paths:\n  - a: b\n"), 4, "Each deny_paths" + no_text);
  wrong_file(file("pii_redaction:\n  denylist:\n    - 12\n"), 5, "pii_redaction: Each denylist" + no_text);
  wrong_file(file("redaction:\n  allowlist: [true]\n"), 4, "redaction: Each allowlist" + no_text);
  wrong_file(file("- x\n"), 3, "Unexpected list item without a parent key");
  wrong_file(file("boundaries:\n  input: redact\n  - x\n"), 5, "Unexpected list item without a parent key");

  // An entry stands two spaces to the right of its key, and nowhere else.
  wrong_file(file("deny_paths:\n- .env\n"), 4, "Indent the entries of deny_paths by 2 spaces");
  wrong_file(file("deny_paths:\n    - .env\n"), 4, "Indent the entries of deny_paths by 2 spaces");
  wrong_file(file("pii_redaction:\n  deny_paths:\n    - \"**/.env\"\n      - \"**/*.pem\"\n"), 6,
             "pii_redaction: Indent the entries of deny_paths by 4 spaces");
  wrong_file(file("pii_redaction:\n  vault_allow_tools:\n    lookup:\n    - email\n"), 6,
             "pii_redaction: Indent the entries of vault_allow_tools.lookup by 6 spaces");
  wrong_file(file("pii_redaction:\n  vault_allow_tools:\n    \"tickets.read\":\n      - \"customer_email\"\n- \"more\"\n"), 7,
             "pii_redaction: Indent the entries of vault_allow_tools.tickets.read by 6 spaces");

  // A key with nothing behind it is a mistake: read as an empty list, it would close no file.
  wrong_file(file("deny_paths:\nmode: enforce\n"), 3, "Add entries under deny_paths, or write deny_paths: []");
  wrong_file(file("deny_paths:\n"), 3, "Add entries under deny_paths, or write deny_paths: []");
  wrong_file(file("pii_redaction:\n  deny_paths:\n  enabled: true\n"), 4, "pii_redaction: Add entries under deny_paths, or write deny_paths: []");
  wrong_file(file("boundaries:\nmode: enforce\n"), 3, "Add settings under boundaries, or remove the key");
  wrong_file(file("redaction:\n  vault_allow_tools:\n"), 4, "redaction: Add settings under vault_allow_tools, or remove the key");
  wrong_file(file("deny_paths:\n  x: y\n"), 4, "Use - before each entry of deny_paths");
  const std::string empty = "Remove the empty entry in deny_paths, or write [] for a list with nothing in it";
  wrong_file(file("deny_paths: [\"\"]\n"), 3, empty);
  wrong_file(file("deny_paths: [.env, ]\n"), 3, empty);
  wrong_file(file("deny_paths: [.env,, a]\n"), 3, empty);
  wrong_file(file("deny_paths:\n  - .env\n  -\n"), 5, empty);
  wrong_file(file("deny_paths:\n  - '  '\n"), 4, empty);
  wrong_file(file("deny_paths: .env\n"), 3, "Expected string array for deny_paths");

  // Patterns that look like rules and would close nothing.
  const auto wrong_pattern = [&](const std::string& pattern, const std::string& message) {
    wrong_file(file("deny_paths: [" + pattern + "]\n"), 3, "deny_paths: " + message);
    wrong_file(file("pii_redaction:\n  deny_paths:\n    - " + pattern + "\n"), 5, "pii_redaction: deny_paths: " + message);
  };
  wrong_pattern("\"!keep.env\"", "there are no exceptions. List only the files to close");
  wrong_pattern("!keep.env", "there are no exceptions. List only the files to close");
  wrong_pattern("\"{a,b}.txt\"", "write one entry for each name, without braces");
  wrong_pattern("a}", "write one entry for each name, without braces");
  wrong_pattern("'config\\x'", "write / between the names of folders");
  wrong_pattern("\"a**b\"", "write * inside a name, and ** as a whole folder, as in **/keys");
  wrong_pattern("keys/**.txt", "write * inside a name, and ** as a whole folder, as in **/keys");
  wrong_pattern("\"../x\"", "write the path from this folder on, without . or .. in it");
  wrong_pattern("a/./b", "write the path from this folder on, without . or .. in it");
  wrong_pattern("././a", "write the path from this folder on, without . or .. in it");
  wrong_pattern("/", "write a name between two slashes, as in config/keys");
  wrong_pattern("a//b", "write a name between two slashes, as in config/keys");
  wrong_pattern(".//a", "write a name between two slashes, as in config/keys");
  wrong_pattern("./", "write a name between two slashes, as in config/keys");

  // One part of the file under its two names.
  wrong_file(file("redaction:\n  presets: [secrets]\npii_redaction:\n  presets: [pii]\n"), 5,
             "Use redaction alone, and put deny_paths at the top: pii_redaction is its older name");
  wrong_file(file("redaction:\n  deny_paths: [.env]\n"), 4, "Put deny_paths at the top of the file, outside redaction");
  wrong_file(file("redaction:\n  preset: [secrets]\n"), 4, "Unknown redaction key \"preset\"");
  wrong_file(file("redaction:\n  holdback_chars: 16\n"), 4, "redaction.holdback_chars must be in [64, 1024]");
  wrong_file(file("premise_guard:\n  enabled: true\nanti_gaslighting:\n  enabled: true\n"), 5,
             "Use one of premise_guard and anti_gaslighting, and remove the other");
  wrong_file(file("anti_gaslighting:\n  sure: true\n"), 4, "Unknown anti_gaslighting key \"sure\"");
  wrong_file(file("premise_guard: no\n"), 3, "premise_guard must be a mapping");
  wrong_file(file("premise_guard:\n  min_confidence: 1.5\n"), 4, "premise_guard.min_confidence must be in [0, 1]");
  wrong_file(file("premise_guard:\n  revisions: maybe\n"), 4, "Invalid premise_guard.revisions \"maybe\"");
  wrong_file(file("premise_guard:\n  sure: true\n"), 4, "Unknown premise_guard key \"sure\"");
  // `actions` is no key of 1.0.
  wrong_file(file("actions:\n  send_email: ask\n"), 3, "actions needs guards_spec: \"1.1\"");
}

void test_right_files() {
  const guards::Policy plain = guards::parse_policy(file(""));
  check(plain.mode == "enforce" && plain.pii_redaction.deny_paths.size() == 7, "the defaults");
  check(!plain.pii_redaction.categories && plain.pii_redaction.holdback_chars == 256, "the defaults of pii_redaction");
  check(plain.pii_redaction.presets == Texts{"secrets", "pii", "financial", "clinical"}, "default preset order");

  const guards::Policy policy = guards::parse_policy(
      "\xEF\xBB\xBF---\r\n# note\r\nguards_spec: 1.0 # note\r\nmode: dry-run\r\nissuer: \"A \\\"B\\\" \\\\ C # no note\"\r\n"
      "pii_redaction:\r\n  denylist: [a, 'it''s', \"x, y\"]\r\n  vault_allow_tools:\r\n    lookup:\r\n      - email\r\n"
      "premise_guard:\r\n  min_confidence: 0.85\r\n---\r\n\r\n# Text\r\n");
  same(policy.mode, "dry-run", "the mode");
  same(policy.issuer, "A \"B\" \\ C # no note", "quotes and escapes");
  check(policy.pii_redaction.denylist == Texts{"a", "it's", "x, y"}, "a list in one line");
  check(policy.pii_redaction.vault_allow_tools.at("lookup") == Texts{"email"}, "a list with dashes");
  check(policy.premise_guard.min_confidence > 0.8499 && policy.premise_guard.min_confidence < 0.8501, "a number with a dot");
  same(plain.boundaries.memory_write, "redact", "memory_write without a word in the file");
  same(guards::parse_policy(file("boundaries:\n  memory_write: verify_and_redact\n")).boundaries.memory_write, "redact",
       "the older word means redact");
  check(plain.written.defaults, "what the smallest file says itself");
}

// The closed files stand at the top of the file, and `redaction` is the name of what was `pii_redaction`.
void test_final_form() {
  const auto paths = [](const std::string& inside) { return guards::parse_policy(file(inside)).pii_redaction.deny_paths; };
  check(paths("deny_paths:\n  - .env\n  - \"*.pem\"\n  - secrets/\n") == Texts{"**/.env", "**/*.pem", "**/secrets/**"}, "a list at the top");
  check(paths("deny_paths: [.env, /config/prod.json, ./x/y, /secrets/, ./private/, \"**\"]\n") ==
            Texts{"**/.env", "/config/prod.json", "/x/y", "secrets/**", "private/**", "**/**"},
        "a list in one line, and a path from the top keeps its slash");
  check(paths("deny_paths: []\n").empty(), "an empty list closes nothing");
  check(paths("mode: enforce\n").size() == 7, "no list: the seven defaults");
  check(paths("pii_redaction:\n  deny_paths: [.env]\n") == Texts{"**/.env"}, "the older place is read too");
  check(paths("deny_paths:\n  - \"*.pem\"\n  - .env\npii_redaction:\n  deny_paths:\n    - .ENV\n    - \"*.key\"\n    - /.env\n") ==
            Texts{"**/*.pem", "**/.env", "**/*.key", "/.env"},
        "both places together, the top one first, each pattern once whatever its case");
  check(paths("pii_redaction:\n  deny_paths: []\ndeny_paths: [a]\n") == Texts{"**/a"}, "an empty list beside a full one");
  check(paths("deny_paths:\n\n  # the keys\n  - .env # here\n  - \"a#b\"\n") == Texts{"**/.env", "**/a#b"}, "comments and empty lines in a list");

  const guards::Policy policy = guards::parse_policy(
      file("redaction:\n  presets: [secrets]\n  denylist: [\"Project Falcon\"]\n  style: mask\n  vault_allow_tools:\n"
           "    \"billing.lookup\":\n      - email\n"));
  check(policy.pii_redaction.presets == Texts{"secrets"} && policy.pii_redaction.style == "mask", "redaction is read into pii_redaction");
  check(policy.pii_redaction.vault_allow_tools.at("billing.lookup") == Texts{"email"}, "a tool under redaction");
  check(policy.pii_redaction.deny_paths.size() == 7, "redaction leaves the closed files as they are");
  const std::string left = guards::redact("Project Falcon and a@b.io", policy);
  check(left.find("Falcon") == std::string::npos && left.find("a@b.io") != std::string::npos, "and it is applied: " + left);

  const guards::Policy older = guards::parse_policy(
      file("issuer: \"Example\"\nstandard: \"GUARDS.md 1.0\"\nlicense: MIT\npreset: custom\nallow_subdir_relax: true\n"
           "anti_gaslighting:\n  enabled: false\n  min_confidence: 0.5\n"));
  check(older.issuer == "Example" && older.license == "MIT" && older.preset == "custom" && older.allow_subdir_relax, "keys from before 1.0 was final");
  check(!older.premise_guard.enabled && older.premise_guard.min_confidence < 0.51, "anti_gaslighting is read as premise_guard");
}

// A GUARDS.md in a subfolder adds closed files for its folder, and nothing else.
void test_subfolder() {
  const auto merged = [](const std::string& parent, const std::string& child, const std::string& folder) {
    return guards::merge_policies(guards::parse_policy(file(parent)), guards::parse_policy(file(child)), folder);
  };
  const std::string top = "mode: dry-run\nboundaries:\n  tool_call: redact\ndeny_paths: [.env]\n";
  guards::Policy policy = merged(top, "deny_paths:\n  - ledger.csv\n  - /config/x\n  - keys/\n  - data/*.json\n  - .env\n", "apps/pay");
  check(policy.pii_redaction.deny_paths ==
            Texts{"**/.env", "apps/pay/**/ledger.csv", "apps/pay/config/x", "apps/pay/**/keys/**", "apps/pay/data/*.json", "apps/pay/**/.env"},
        "the patterns of the lower file, written from the top, behind those of the upper one");
  check(policy.mode == "dry-run" && policy.boundaries.tool_call == "redact", "everything else is the upper file's");
  const Texts& closed = policy.pii_redaction.deny_paths;
  check(guards::match_deny_path("apps/pay/a/ledger.csv", closed) && guards::match_deny_path("apps/pay/ledger.csv", closed), "closed below");
  check(!guards::match_deny_path("ledger.csv", closed) && !guards::match_deny_path("apps/web/ledger.csv", closed), "and open beside it");
  check(guards::match_deny_path("apps/pay/config/x", closed) && !guards::match_deny_path("apps/pay/a/config/x", closed), "a path from the lower folder");

  check(merged(top, "", "apps/pay").pii_redaction.deny_paths == Texts{"**/.env"}, "the defaults of the lower file are not added");
  check(merged(top, "deny_paths: []\n", "apps/pay").pii_redaction.deny_paths == Texts{"**/.env"}, "an empty list adds nothing");
  check(merged(top, "$schema: \"https://www.guards.md/schemas/guards-md-v1.schema.json\"\npii_redaction:\n  deny_paths: [a]\n", "./apps//pay/")
                .pii_redaction.deny_paths == Texts{"**/.env", "apps/pay/**/a"},
        "$schema, the older place, and a folder that is written loosely");
  // Three files, one below the other: each folder is named from the top.
  const guards::Policy lowest = guards::merge_policies(policy, guards::parse_policy(file("deny_paths: [\"*.pem\"]\n")), "apps/pay/eu");
  check(lowest.pii_redaction.deny_paths.size() == 7 && lowest.pii_redaction.deny_paths.back() == "apps/pay/eu/**/*.pem", "three files");

  const auto join = [&](const std::string& text, const std::string& folder) {
    return guards::merge_policies(guards::parse_policy(file(top)), guards::parse_subfolder_policy(text), folder);
  };
  const std::string mixed = "---\nmode: impossible\n  new: [\npii_redaction:\n  deny_paths: [x, y]\n"
                            "  future: bad\n    deny_paths: [ignore]\ndeny_paths: [X]\nactions: {}\n---\n";
  check(join(mixed, "/./apps\\pay/").pii_redaction.deny_paths == Texts{"**/.env", "apps/pay/**/X", "apps/pay/**/y"},
        "only the two lists count, in order");
  check(guards::merge_policies(guards::parse_policy(file(top)), mixed, ".").pii_redaction.deny_paths == Texts{"**/.env", "**/X", "**/y"},
        "join the text of a lower file directly");
  check(join(mixed, ".").pii_redaction.deny_paths == Texts{"**/.env", "**/X", "**/y"}, "a folder that is the top");
  check(join("no header", "").pii_redaction.deny_paths == Texts{"**/.env"}, "no header adds nothing");
  check(join("---\nguards_spec: 2.0\n---", "app").pii_redaction.deny_paths == Texts{"**/.env"}, "a newer file below");
  check(join(mixed, "app/[id]/(shop)").pii_redaction.deny_paths.back() == "app/[id]/(shop)/**/y", "literal folder names");
  check(merged(top, "mode: enforce\nredaction:\n  enabled: false\n", "apps/pay").mode == "dry-run", "keep the upper mode");
  check(merged(top, "boundaries:\n  tool_call: block\n", "apps/pay").boundaries.tool_call == "redact", "keep the upper steps");
  check(merged("deny_paths: [/app/X]\n", "deny_paths: [/x]\n", "app").pii_redaction.deny_paths == Texts{"/app/X"},
        "keep the first spelling across a join");
  for (const char* folder : {"..", "../pay", "apps/../pay", "a/*", "a?", "{a", "b}", "./!app"}) {
    try {
      join(mixed, folder);
      check(false, "bad folder accepted");
    } catch (const guards::ParseError& error) {
      check(!error.message().empty(), "explain a bad folder");
    }
  }
  for (const auto& bad : std::vector<std::pair<std::string, std::size_t>>{
           {"---\ndeny_paths: []", 2}, {file("deny_paths: x\n"), 3}, {file("deny_paths: []\ndeny_paths: []\n"), 4},
           {file("pii_redaction:\n  deny_paths: []\n  deny_paths: []\n"), 5}, {file("deny_paths:[]\n"), 3},
           {file("deny_paths: []\n  - x\n"), 4}, {file("deny_paths:\n  - a\n  - !bad\n"), 5},
           {file("\x1F" "deny_paths: [x]\n"), 3}, {file("deny_paths\t: [x]\n"), 3},
           {file("pii_redaction:\n  deny_paths:\n    - a**b\n"), 5}, {file("") + "\xFF", 4}}) {
    try {
      join(bad.first, "apps/pay");
      check(false, "unreadable list accepted");
    } catch (const guards::ParseError& error) {
      check(error.line() == bad.second, "line of a bad lower file");
    }
  }

  // A policy that a program made itself: every pattern in its list counts.
  guards::Policy made;
  made.pii_redaction.deny_paths = {"ledger.csv", "/x"};
  check(guards::merge_policies(guards::Policy(), made, "a").pii_redaction.deny_paths.size() == 9, "a lower policy that is not from a file");
  check(guards::match_deny_path("a/b/ledger.csv", guards::merge_policies(guards::Policy(), made, "a").pii_redaction.deny_paths), "and its patterns");
}

void test_merge() {
  wrong_file("---\nactions: {}\nguards_spec: 1.0\n---", 2, "actions needs guards_spec: \"1.1\"");
  const auto left = guards::parse_policy("---\nactions:\n  send_email: ask\n  deploy:\n    decision: ask\n"
                                        "    commands: [one, two]\n    tools: [x]\nguards_spec: 1.1\n---");
  const auto right = guards::parse_policy("---\nguards_spec: 1.1\nactions:\n  deploy:\n    decision: deny\n"
                                         "    commands: [two, three]\n    tools: [y]\n  delete_data: deny\n---");
  const auto lower = guards::merge_policies(left, "---\nguards_spec: 1.0\nactions: bad\n---", "pkg");
  check(lower.guards_spec == "1.1" && lower.actions.at("deploy").decision == "ask", "only root actions count");
  const auto both = guards::combine_policies(left, right);
  check(both.action_order == std::vector<std::string>{"send_email", "deploy", "delete_data"}, "root action order");
  const auto& rule = both.actions.at("deploy");
  check(rule.decision == "deny" && rule.commands == std::vector<std::string>{"one", "two", "three"} &&
            rule.tools == std::vector<std::string>{"x", "y"}, "join both lists and keep deny");
  check(guards::combine_policies(right, left).actions.at("deploy").decision == "deny", "deny in either order");
  check(guards::combine_policies(guards::Policy{}, right).guards_spec == "1.1", "higher root version");

  const auto merged = [](const std::string& parent, const std::string& child) {
    return guards::combine_policies(guards::parse_policy(file(parent)), guards::parse_policy(file(child)));
  };
  check(merged("mode: dry-run\n", "").mode == "enforce", "enforce wins");
  check(merged("mode: enforce\n", "mode: dry-run\n").mode == "enforce", "a lower file does not switch it off");
  const auto tool_call = [&](const std::string& a, const std::string& b) {
    return merged("boundaries:\n  tool_call: " + a + "\n", "boundaries:\n  tool_call: " + b + "\n").boundaries.tool_call;
  };
  same(tool_call("block_secrets", "redact"), "block", "the two together mean block");
  same(tool_call("redact", "block_secrets"), "block", "in both orders");
  same(tool_call("block", "off"), "block", "the stricter one stays");
  same(tool_call("flag", "block_secrets"), "block_secrets", "the stricter one wins");
  same(merged("boundaries:\n  memory_write: redact\n", "boundaries:\n  memory_write: verify_and_redact\n").boundaries.memory_write,
       "redact", "memory_write");

  const std::string pii = "pii_redaction:\n";
  guards::Policy policy = merged(pii + "  deny_paths: [a/b]\n  allowlist: [x, y]\n  denylist: [p]\n  holdback_chars: 64\n  style: mask\n",
                                 pii + "  deny_paths: [c/d]\n  allowlist: [y, z]\n  denylist: [q]\n  holdback_chars: 300\n  style: hash\n");
  check(policy.pii_redaction.deny_paths == Texts{"a/b", "c/d"}, "closed paths add up");
  check(policy.pii_redaction.allowlist == Texts{"y"}, "only what both allow is allowed");
  check(policy.pii_redaction.denylist == Texts{"p", "q"}, "words add up");
  check(policy.pii_redaction.holdback_chars == 300 && policy.pii_redaction.style == "mask", "the larger hold, the upper style");
  policy = merged(pii + "  presets: [secrets]\n", pii + "  categories: [EMAIL]\n");
  check(policy.pii_redaction.categories && policy.pii_redaction.categories->size() == 20, "kinds and presets add up");
  check(merged("allow_subdir_relax: true\nmode: enforce\n", "mode: dry-run\n").mode == "enforce", "allow_subdir_relax lets nothing go");
  check(merged("", "allow_subdir_relax: true\nmode: dry-run\n").mode == "enforce", "in neither of the two");
  check(!merged("allow_subdir_relax: true\n", "allow_subdir_relax: true\n").allow_subdir_relax, "and it is not handed on");
}

void test_paths() {
  struct Case {
    std::string path;
    Texts patterns;
    bool closed;
  };
  const Texts usual = guards::Policy().pii_redaction.deny_paths;
  const std::vector<Case> cases = {
      {".env", usual, true},
      {"a/b/../.env", usual, true},
      {"a/../../.env", usual, true},
      {"./a//b/./.env", usual, true},
      {"apps\\web\\.env.local", usual, true},
      {"C:\\repo\\certs\\prod.PEM", usual, true},
      {"C:/repo/src/index.ts", usual, false},
      {"/abs/repo/.ENV", usual, true},
      {".env/", usual, true},
      {"src/environment.ts", usual, false},
      {".environment", usual, false},
      {"", usual, false},
      {"secrets/a/b.txt", {"secrets/"}, true},
      {"x/Secrets/b.txt", {"secrets/"}, true},
      {"x/secrets", {"secrets/"}, false},
      {"x/secrets/b.txt", {"/secrets/"}, false},
      {"secrets/../src/a.txt", {"secrets/"}, false},
      {"src/../secrets/a.txt", {"/secrets/"}, true},
      {"app/prod.key", {"app/*.key"}, true},
      {"app/x/prod.key", {"app/*.key"}, false},
      {"app/x/y/prod.key", {"app/**/prod.key"}, true},
      {"app/prod.key", {"app/**/prod.key"}, true},
      {"a1.txt", {"a?.txt"}, true},
      {"a12.txt", {"a?.txt"}, false},
      {"a\xC3\xA9.txt", {"a?.txt"}, true},
      {"x+y(1).txt", {"x+y(1).txt"}, true},
      {"xxy1.txt", {"x+y(1).txt"}, false},
      // Only A to Z match in either case. Every other character matches only itself.
      {"GEHEIM/SCHL\xC3\xBCSSEL.txt", {"geheim/schl\xC3\xBCssel.txt"}, true},
      {"GEHEIM/SCHL\xC3\x9CSSEL.txt", {"geheim/schl\xC3\xBCssel.txt"}, false},
      {"\xD0\xBF\xD0\xB0\xD1\x80\xD0\xBE\xD0\xBB\xD1\x8C", {"\xD0\x9F\xD0\x90\xD0\xA0\xD0\x9E\xD0\x9B\xD0\xAC"}, false},
      {"server.\xE2\x84\xAA" "ey", {"*.key"}, false},  // the Kelvin sign
      {"Istanbul.pem", {"\xC4\xB1stanbul.pem"}, false},
      {"id_r\xC5\xBF" "a", {"*id_rsa*"}, false},
      // A pattern that fits a folder closes everything in it.
      {"secrets/a", {"secrets"}, true},
      {"app/Secrets/b/c", {"secrets"}, true},
      {"secrets.txt", {"secrets"}, false},
      {"app/secrets", {"secrets"}, true},
      {"app/secrets", {"secrets/"}, false},
      {".env/x", usual, true},
      {".ssh/id_x", {".ssh"}, true},
      {"a.example/x.txt", {"*.example"}, true},
      {"config/a.json/x", {"config/*.json"}, true},
      {"app/config/a.json/x", {"config/*.json"}, false},
      {"node_modules/p/.env.example", {"node_modules"}, true},
      {"a/b", {"a?b"}, false},
      {"any/thing", {"**"}, true},
      {"a", {}, false},
      {".", usual, false},
      {"config/prod.json", {"/config/prod.json"}, true},
      {"app/config/prod.json", {"/config/prod.json"}, false},
      {"config/b/a.json", {"config/**"}, true},
      {"config", {"config/**"}, false},
      // Files that are made to be shown.
      {".env.example", {".env.*"}, false},
      {"app/.ENV.Local.Example", {".env.*"}, false},
      {".env.example", {".env.example"}, true},
      {".env.example", {"*.EXAMPLE"}, true},
      {".env.sample", usual, false},
      {".env.template", usual, false},
      {"app.defaults", {"app.*"}, false},
      {"key.pem.dist", {"*.pem*"}, false},
      {"db.schema", {"db.*"}, false},
      {"keys.d.ts", {"keys.*"}, false},
      {"keys.d.ts", {"*.ts"}, false},
      {"keys.d.ts", {"*.d.ts"}, true},
      {"id_ed25519.pub", usual, false},
      {"id_ed25519.pub", {"*id_ed25519*", "*.pub"}, true},
      {"id_ed25519", usual, true},
      {"examples.example/.env", {".env"}, true},
      {"secrets/a.example", {"secrets/"}, true},
      {"app/secrets/deep/a.pub", {"secrets/"}, true},
      {"config/a.sample", {"config/**"}, true},
      {"config/a.sample", {"config/*"}, false},
      {"config/deep/a.sample", {"config/*"}, true},
      {"a.sample", {"**"}, true},
      {"a.sample", {"**/*"}, false},
      {"a.sample", {"*"}, false},
      {"x.example", {"*.exampl?"}, false},
      {".env.examples", {".env.*"}, true},
  };
  for (const Case& c : cases) {
    check(guards::match_deny_path(c.path, c.patterns) == c.closed, c.path + (c.closed ? " is open" : " is closed"));
  }
  check(guards::match_deny_path(times(40, "a") + "b", {"*a*a*a*a*a*a*a*a*b"}), "many stars that fit");
  // A pattern that would take a backtracking matcher for ever.
  check(!guards::match_deny_path(times(200, "a"), {times(40, "*a") + "b"}), "many stars");
}

void test_legacy_file() {
  const std::string converted = guards::convert_guardrails(
      "\xEF\xBB\xBF---\r\nmode: dry-run # observe only\r\ndeny_paths:\r\n  - \"secrets/**\"\r\n  - 'a\"b'\r\n  - keys/\r\n  - *.p12\r\n"
      "owner: me\r\n---\r\n\r\n# Old\r\n");
  const guards::Policy policy = guards::parse_policy(converted);
  same(policy.mode, "dry-run", "the mode of an old file");
  check(guards::detail::contains(policy.pii_redaction.deny_paths, "secrets/**"), "the paths of an old file");
  check(guards::detail::contains(policy.pii_redaction.deny_paths, "**/a\"b"), "a path with a quote in it");
  check(guards::detail::contains(policy.pii_redaction.deny_paths, "**/keys/**") && policy.pii_redaction.deny_paths.size() == 11, "a folder and a star");
  check(converted.find("\n# Old\n") != std::string::npos, "the text of an old file");
  same(guards::parse_policy(guards::convert_guardrails("deny_paths: [x]")).mode, "enforce", "an old file without a head");
  // The new file is written in the final form, with the short patterns.
  same(guards::convert_guardrails("# Rules\n"),
       "---\nguards_spec: \"1.0\"\nmode: enforce\ndeny_paths:\n  - \".env\"\n  - \".env.*\"\n  - \"*.pem\"\n  - \"*.key\"\n"
       "  - \"*id_rsa*\"\n  - \"*id_ed25519*\"\n  - \"*id_ecdsa*\"\n---\n\n# Rules\n",
       "what is written for an old file");
  check(converted.find("pii_redaction") == std::string::npos && converted.find("  - \"**/keys/**\"\n") != std::string::npos, "no older name in it");
  try {
    guards::convert_guardrails("---\ndeny_paths:\n  - \"!keep.env\"\n---\n");
    check(false, "an exception in an old file was taken");
  } catch (const guards::ParseError& error) {
    same(error.what(), "GUARDS.md line 3: deny_paths: there are no exceptions. List only the files to close", "a pattern of an old file that closes nothing");
  }
}

// ---- The C interface

void test_c() {
  guards_policy* policy = nullptr;
  guards_text text = {};
  check(guards_policy_parse(nullptr, 3, &policy, nullptr) == GUARDS_WRONG_ARGUMENT, "C: no text");
  check(guards_policy_parse("x", 1, nullptr, nullptr) == GUARDS_WRONG_ARGUMENT, "C: no place for the policy");
  check(guards_policy_parse("x", 1, &policy, &text) == GUARDS_WRONG_FILE && policy == nullptr, "C: a wrong file");
  same(std::string(text.data, text.length), "GUARDS.md line 1: Missing opening YAML frontmatter delimiter \"---\"", "C: the message");
  guards_text_free(&text);
  check(text.data == nullptr && text.length == 0, "C: a freed text is empty");
  check(guards_policy_parse("x", 1, &policy, nullptr) == GUARDS_WRONG_FILE, "C: a wrong file without a place for the message");

  const std::string markdown = file("pii_redaction:\n  denylist: [falcon]\n");
  check(guards_policy_parse(markdown.data(), markdown.size(), &policy, &text) == GUARDS_OK && policy != nullptr, "C: a policy");
  check(text.data == nullptr, "C: no message for a right file");
  int closed = -1;
  check(guards_match_deny_path(policy, "a/.env", 6, &closed) == GUARDS_OK && closed == 1, "C: a closed path");
  check(guards_match_deny_path(policy, "a/.envoy", 8, &closed) == GUARDS_OK && closed == 0, "C: an open path");
  check(guards_match_deny_path(nullptr, "a", 1, &closed) == GUARDS_WRONG_ARGUMENT, "C: a path without a policy");

  check(guards_policy_json(policy, &text) == GUARDS_OK, "C: JSON");
  const guards_md::Json json = guards_md::read_json(std::string_view(text.data, text.length));
  check(json.at("piiRedaction").at("denylist").texts() == Texts{"falcon"}, "C: the words are in the JSON");
  guards_text_free(&text);

  const std::string sample = "Falcon " + key;
  check(guards_redact(policy, sample.data(), sample.size(), &text) == GUARDS_OK, "C: redact");
  same(text.data, "[CUSTOM_DENYLIST_REDACTED] [OPENAI_KEY_REDACTED]", "C: with a policy, and a zero at the end");
  guards_text_free(&text);
  check(guards_redact(nullptr, sample.data(), sample.size(), &text) == GUARDS_OK, "C: redact without a policy");
  same(text.data, "Falcon [OPENAI_KEY_REDACTED]", "C: without a policy");
  guards_text_free(&text);
  check(guards_redact(nullptr, nullptr, 0, &text) == GUARDS_OK && text.length == 0 && text.data != nullptr, "C: an empty text");
  guards_text_free(&text);

  guards_detection* found = nullptr;
  std::size_t count = 9;
  check(guards_scan(policy, sample.data(), sample.size(), &found, &count) == GUARDS_OK && count == 2, "C: scan");
  same(found[1].category, "OPENAI_KEY", "C: the kind");
  check(found[1].is_secret == 1 && found[1].start == 7 && found[1].end == sample.size(), "C: the place");
  guards_detections_free(found);
  check(guards_scan(policy, "x", 1, &found, &count) == GUARDS_OK && count == 0 && found == nullptr, "C: nothing found");

  guards_policy* child = nullptr;
  guards_policy* merged = nullptr;
  const std::string other = file("pii_redaction:\n  denylist: [eagle]\n");
  check(guards_policy_parse(other.data(), other.size(), &child, nullptr) == GUARDS_OK, "C: a full policy");
  check(guards_policy_merge(policy, child, "apps/pay", 8, &merged, &text) == GUARDS_OK, "C: the other settings are ignored");
  guards_policy_free(merged);
  check(guards_policy_merge(policy, child, "a?", 2, &merged, &text) == GUARDS_WRONG_FILE && merged == nullptr && text.length > 0,
        "C: explain a bad folder");
  guards_text_free(&text);
  check(guards_policy_merge(policy, child, "a?", 2, &merged, nullptr) == GUARDS_WRONG_FILE, "C: no place for the message");
  guards_policy_free(child);
  const std::string lower = "---\nguards_spec: 2.0\ndeny_paths: [ledger.csv]\n---\n";
  check(guards_policy_parse_subfolder(lower.data(), lower.size(), &child, nullptr) == GUARDS_OK, "C: a lower file");
  check(guards_policy_merge(policy, child, nullptr, 0, &merged, &text) == GUARDS_OK, "C: merge without a folder");
  guards_policy_free(merged);
  check(guards_policy_merge(policy, child, nullptr, 3, &merged, &text) == GUARDS_WRONG_ARGUMENT, "C: a folder that is not there");
  check(guards_policy_merge(policy, nullptr, "a", 1, &merged, &text) == GUARDS_WRONG_ARGUMENT, "C: merge without a lower policy");
  check(guards_policy_merge(policy, child, "apps/pay", 8, &merged, &text) == GUARDS_OK && text.data == nullptr, "C: merge");
  check(guards_match_deny_path(merged, "apps/pay/eu/ledger.csv", 22, &closed) == GUARDS_OK && closed == 1, "C: closed by the lower file");
  check(guards_match_deny_path(merged, "apps/ledger.csv", 15, &closed) == GUARDS_OK && closed == 0, "C: open beside its folder");
  guards_stream* stream = nullptr;
  check(guards_stream_new(merged, &stream) == GUARDS_OK, "C: a stream");
  std::string out;
  for (const char c : std::string("Falcon eagle ") + key) {  // the words of the upper file count, and only those
    check(guards_stream_push(stream, &c, 1, &text) == GUARDS_OK, "C: push");
    out.append(text.data, text.length);
    guards_text_free(&text);
  }
  check(guards_stream_flush(stream, &text) == GUARDS_OK, "C: flush");
  out.append(text.data, text.length);
  guards_text_free(&text);
  same(out, "[CUSTOM_DENYLIST_REDACTED] eagle [OPENAI_KEY_REDACTED]", "C: a text in pieces");
  check(guards_stream_push(stream, "x", 1, nullptr) == GUARDS_WRONG_ARGUMENT, "C: push without a place for the text");
  check(guards_stream_push(nullptr, "x", 1, &text) == GUARDS_WRONG_ARGUMENT, "C: push without a stream");
  check(guards_stream_push(stream, "abc", 3, &text) == GUARDS_OK && text.length == 0, "C: a short piece waits");
  guards_text_free(&text);
  check(guards_stream_reset(stream) == GUARDS_OK && guards_stream_flush(stream, &text) == GUARDS_OK && text.length == 0, "C: reset");
  guards_text_free(&text);
  guards_stream_free(stream);
  guards_policy_free(merged);
  guards_policy_free(child);
  guards_policy_free(policy);
  guards_stream_free(nullptr);
  guards_policy_free(nullptr);
  guards_text_free(nullptr);
  guards_detections_free(nullptr);
  same(guards_version(), std::string(guards::version), "C: the version");
}

void test_shared_cases(const char* path) {
  std::ifstream in(path, std::ios::binary);
  const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  check(!text.empty(), std::string("cannot read ") + path);
  if (text.empty()) return;
  const guards_md::Report report = guards_md::verify_conformance(guards_md::read_json(text));
  for (const std::string& failure : report.failures) check(false, failure);
  check(report.expected > 0 && report.passed == report.expected, "run every shared case");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::printf("usage: guards_tests <fixtures.json>\n");
    return 2;
  }
  const std::vector<std::pair<const char*, std::function<void()>>> tests = {
      {"threads", test_threads},
      {"shared cases", [&] { test_shared_cases(argv[1]); }},
      {"kinds", test_kinds},
      {"more than the reference", test_more_than_the_reference},
      {"options", test_options},
      {"pieces", test_pieces},
      {"small limits", test_small_limits},
      {"long sign-in tokens and keys in pieces", test_long_sign_in_tokens_and_keys_in_pieces},
      {"long secrets", test_long_secrets},
      {"start again", test_start_again},
      {"odd texts", test_odd_texts},
      {"filter", test_filter},
      {"wrong files", test_wrong_files},
      {"right files", test_right_files},
      {"reading the file", test_reader},
      {"the final form", test_final_form},
      {"subfolders", test_subfolder},
      {"merge", test_merge},
      {"paths", test_paths},
      {"old files", test_legacy_file},
      {"C", test_c},
      {"speed", test_speed},
  };
  for (const auto& test : tests) {
    const int before = checks;
    test.second();
    std::printf("%s: %d checks\n", test.first, checks - before);
    std::fflush(stdout);
  }
  std::printf("%s: %d checks, %d failed\n", failures == 0 ? "PASS" : "FAIL", checks, failures);
  return failures == 0 ? 0 : 1;
}
