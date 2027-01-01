// Asks the JavaScript reference and the C++ program the same: what is left of a few thousand made-up texts?
//   node compare.mjs <path to guards-md> [number of texts] [seed]
// guards.hpp has the reference's patterns word for word. When one changes there, this shows it.
import { spawnSync } from 'node:child_process';
import { redactOnePass } from '../../guards-cli/guards-core.mjs';

const [program, count = '6000', seed = '1'] = process.argv.slice(2);
if (!program) { console.error('usage: node compare.mjs <path to guards-md> [number of texts] [seed]'); process.exit(2); }

let state = Number(seed) >>> 0;
const random = () => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state / 2 ** 32; };
const number = (from, to) => from + Math.floor(random() * (to - from + 1));
const one = (list) => list[Math.floor(random() * list.length)];
const some = (letters, from, to = from) => Array.from({ length: number(from, to) }, () => one(letters)).join('');

const digits = '0123456789';
const small = 'abcdefghijklmnopqrstuvwxyz';
const capitals = small.toUpperCase();
const plain = small + capitals + digits;
const hex = digits + 'abcdef';
const url = `${plain}_-`;

// The last digit that makes a number right by Luhn's rule.
const luhn = (body) => {
  const sum = [...body].reverse().reduce((all, c, n) => all + (n % 2 ? +c : (+c * 2) % 10 + Math.floor(+c / 5)), 0);
  return body + ((10 - (sum % 10)) % 10);
};
const iban = () => {
  const body = some(digits, 18);
  const rest = [...`${body}131400`].reduce((all, c) => (all * 10 + +c) % 97, 0); // DE is 13 14
  return `DE${String(98 - rest).padStart(2, '0')}${body}`;
};
const password = () => one([
  some(`${plain}!#%&*+-./?@^_~()[]{}<>|`, 6, 40), 'process.env.DB_PASSWORD', '$DB_PASSWORD', 'YOUR_PASSWORD', '********', 'xxxxXXXX',
  '<password>', 'op://prod/pg', 'confirmPassword', 'config.db.password', 'correct-horse-battery', '/var/lib/data', 'return value',
  'A::B::cdefgh', '%DB_PASS%', 'null, 1234567', 'truetrue', 'hunter2!\u00e9\u6f22', some(plain, 250, 260),
]);
const name = () => one(['password', 'DB_PASSWORD', 'dbPassword', 'spring.datasource.password', 'passwd', 'userPassphrase', 'pwd', 'PWD',
  'db_pwd', 'dbPwd', 'mypassword', 'password_hash', 'my-pwd']);
const setting = () => one(['API_KEY', 'apiKey', 'STRIPE_SECRET_KEY', 'aws_secret_access_key', 'AWS_SESSION_TOKEN', 'SecretAccessKey',
  'WEBHOOK_SECRET', 'privateKey', 'newAccessToken', 'JWT_SECRET', 'client_secret', 'AccountKey', 'API_KEY_OLD', 'api_key']);
const quote = () => one(['"', "'", '', '']);
const gap = () => one(['', ' ', '  ', '\t', ' '.repeat(17)]);
const sign = () => one(['=', ':', ':=', '==', '=>', '::']);

const makers = [
  () => `sk-ant-${one(['api03', 'oat01', 'api3'])}-${some(url, 22, 164)}`,
  () => `sk-${one(['proj-', 'svcacct-', 'admin-', 'other-', ''])}${some(url, 22, 204)}`,
  () => `sk-${some(plain, 38, 66)}`,
  () => one([`gh${one('pousrx')}_${some(plain, 28, 82)}`, `github_pat_${some(`${plain}_`, 28, 122)}`]),
  () => one(['AKIA', 'ASIA', 'ABIA', 'ACCA', 'AKIB']) + some(capitals + digits, 15, 17),
  () => `AIza${some(url, 34, 36)}`,
  () => `${one(['sk_live', 'rk_test', 'whsec', 'pk_live'])}_${some(plain, 14, 40)}`,
  () => `xox${one('abprsz')}-${some(`${plain}-`, 14, 60)}`,
  () => `https://hooks.slack.com/services/T${some(capitals + digits, 7, 13)}/B${some(capitals + digits, 7, 13)}/${some(plain, 18, 42)}`,
  () => `npm_${some(plain, 28, 62)}`,
  () => `SG.${some(url, 15, 42)}.${some(url, 28, 66)}`,
  () => `hf_${some(plain, 22, 66)}`,
  () => `dckr_pat_${some(url, 22, 66)}`,
  () => `dop_v1_${some(hex, 63, 65)}`,
  () => `${one(['twilio ', '', `${'x'.repeat(40)} Twilio `])}SK${some(hex, 31, 33)}${one(['', ' twilio'])}`,
  () => `${one(['postgres', 'postgresql', 'mysql', 'mongodb+srv', 'rediss', 'https', 'ftp'])}://${some(small, 0, 9)}:${some(plain, 6, 20)}@${some(small, 1, 9)}.io/x`,
  () => `eyJ${some(url, 4, 60)}.eyJ${some(url, 4, 90)}.${some(url, 12, 60)}`,
  () => `${one(['glpat-', 'GOCSPX-', 'xai-'])}${some(url, 18, 90)}`,
  () => `gsk_${some(plain, 30, 90)}`,
  () => `${one(['Bearer', 'Basic', 'bearer'])}${one([' ', '\t', ' '.repeat(9)])}${some(`${plain}._~+/-`, 14, 60)}${one(['', '=', '==='])}`,
  () => quote() + setting() + quote() + gap() + sign() + gap() + quote() + one([some(`${plain}+/`, 10, 60), password()]) + quote(),
  () => quote() + name() + quote() + gap() + sign() + gap() + quote() + password() + quote(),
  () => { const q = one(['"', "'"]); return `${name()}${one([': ', '='])}${q}${password()}${q}`; },
  () => `cli ${one(['--', '--db-', '--no-', '--ask_', '-Ddb.', '--a-b-c-d-e-'])}${one(['password', 'pwd', 'PASSPHRASE', 'passwords'])}${one(['=', ' ', ' '.repeat(9)])}${quote()}${password()}${quote()}`,
  () => `${one(['mysql', 'mysqldump', 'mariadb', 'psql'])} -u root -p${quote()}${password()}${quote()}`,
  () => `https://a.b/c${one(['?', '?u=1&'])}${one(['password', 'passwd', 'token'])}=${password()}${one(['', '&next=/app', '#x'])}`,
  () => one([luhn(`4${some(digits, 14)}`), some(digits, 13, 20)]).replace(/(.{4})(?=.)/g, one(['$1', '$1 ', '$1-'])),
  () => iban().replace(/(.{4})(?=.)/g, one(['$1', '$1 '])) + one(['', ' USD']),
  () => `${one(['wire routing ', 'number '])}0${some(digits, 8)}`,
  () => `${one(['EIN ', 'employer id ', 'no. '])}${some(digits, 2)}-${some(digits, 6, 8)}`,
  () => `${one(['npi ', 'provider number: ', 'phone '])}${luhn(`808401${some(digits, 8)}`).slice(5)}`,
  () => `${one(['mrn', 'Medical record number', 'patient id', 'patient'])}${one([': ', ' ', '#'])}${some(capitals, 0, 4)}${some(digits, 4, 13)}`,
  () => `${some(digits, 3)}${one(['-', ' ', '\n'])}${some(digits, 2)}-${some(digits, 4)}`,
  () => `${one(['SSN ', 'social security number: ', 'id '])}${some(digits, 9)}`,
  () => `${some(small, 1, 8)}${one(['', '.', '+', '_', '-'])}${some(small, 1, 8)}@${some(small, 1, 8)}.${one(['com', 'co.uk', 'x', 'museum'])}`,
  () => one(['alice@example.com', 'git@github.com:a/b.git', 'logo@2x.png', 'x@localhost', '@types/node', 'a@b@c.com']),
  () => `${one(['', '+1', '1-', '+1 '])}${one(['(415)', '415', '115'])}${one([' ', '-', '.', '', '\u00a0'])}555${one([' ', '-', '.'])}${some(digits, 3, 5)}`,
  () => Array.from({ length: one([3, 4, 4, 5]) }, () => number(0, 299)).join('.'),
  () => one(['127.0.0.1', '192.0.2.7', '0.0.0.0', 'v1.22.3-rc.1', '10.0.0.1-beta']),
  () => Array.from({ length: one([5, 6, 7]) }, () => some('0123456789abcdefABCDEF', 2)).join(one([':', '-'])),
  () => `${one(['dob', 'Date of birth', 'born on', 'date'])}${one([': ', ' ', '='])}${one(['1991-08-24', '8/24/1991', '8/24/1'])}`,
  () => `${one(['passport', 'Passport no.', 'passport #'])}${one([' ', ': '])}${some(capitals + digits, 5, 13)}`,
  () => `${one(["driver's license", 'DL', 'dl#'])}${one([' ', ': '])}${some(`${capitals + digits}-`, 5, 17)}`,
  () => `${number(1, 9999999)} ${one(['Evergreen', 'N. Main', 'Martin Luther King', 'a b c d'])} ${one(['Terrace', 'St', 'Streets', 'Ave.', 'road'])}${one(['', ', Apt 2B', ' #12'])}`,
  () => `https://${one(['', 'www.'])}${one(['x.com', 'linkedin.com/in', 'github.com'])}/${some(`${url}.`, 1, 42)}`,
  () => `${one(['u/', 'menu/'])}${some(url, 1, 26)}`,
  () => one([`bc1${some('acdefghjklmnpqrstuvwxyz023456789', 24, 63)}`, `${one('13')}${some('abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ123456789', 24, 36)}`]),
  () => `${one(['eth ', 'hash '])}0x${some(hex, 39, 41)}`,
  () => [some(hex, 8), some(hex, 4), one('149') + some(hex, 3), one('8ac') + some(hex, 3), some(hex, 12)].join('-'),
  () => `${one(['commit ', 'index ', 'bank '])}${some(hex, 39, 41)}`,
  () => `-----BEGIN ${one(['', 'RSA '])}PRIVATE KEY-----\n${some(`${plain}+/`, 64)}\n-----END ${one(['', 'RSA '])}PRIVATE KEY-----`,
  () => `${one(['postgres', 'postgresql', 'redis', 'amqp', 'mongodb', 'HTTPS'])}${one(['', '', '+psycopg2', '+srv', '+SRV', '+a.b'])}://${one(['', '', 'app', 'postgres'])}:${one([
    some(plain, 6, 20), '${REDIS_PASSWORD}', '$PASSWORD', '$1$abcdefgh', '<password>', '%DB_PASS%', 'changeme', 'change-me-now', 'postgres', 'your_password', 'my-secret-token', 'passwordpassword1', '********', 'xxxx.xxxx'])}@${one([
    'db', 'localhost', 'redis:6379/0', 'a.io', '\u6f22\u5b57'])}`,
  () => `sk-or-v1-${some(hex, 30, 66)}`,
  () => `${one(['Basic', 'Bearer'])} ${some(`${plain}+/`, 14, 40)}${one(['=', '==', '', '==='])}${one(['. Then', '.x', '.', ' .'])}`,
  () => `${one(['', 'call ', 'Phone: ', 'my cell is ', 'text ', 'number # ', 'sizes ', 'context ', 'telephones, all day, '])}${some('23456789', 3)}${one([' ', '\t', '-'])}${some('23456789', 3)}${one([' ', '\t'])}${some(digits, 4)}`,
  () => `${one(['2026-12-', '1999-', '12026-12-', '2126-01-', 'at '])}${Array.from({ length: one([6, 7]) }, () => some(digits, 2)).join('-')}`,
  () => `${number(1, 9999)} ${one(['files in Google', 'GB Flash', 'Mb Hard', 'Cherry Tree', 'Long', 'things on the', 'USB'])} ${one(['Drive', 'Dr', 'Way', 'Court', 'Lane', 'Trail', 'Circle'])}${one(['', '.', ', Unit 4'])}`,
  () => `${one(['src/', 'https://reddit.com/', 'old.reddit.com/', '/', ' /', './', 'a_/', 'a-/', '(/'])}u/${some(url, 1, 26)}`,
  () => `${number(0, 30)}.${number(0, 30)}.${number(0, 300)}${one(['', '-rc.1', '-'])}${one('+_')}${one([some(`${plain}.-`, 1, 34), '415-555-0123', '10.0.0.12', 'call.415.555.0123'])}`,
  () => `${one(['git+ssh://', 'ssh://', 'SSH://', '', 'x://'])}git@${some(small, 2, 9)}.com${one(['/a/b.git', ':a/b.git', ' ', '/'])}`,
  () => `${some(small, 1, 6)}@${number(1, 5)}x.${one(['png', 'avif', 'heic', 'ico', 'bmp', 'tif', 'tiff', 'tiffs', 'webm'])}`,
  () => `${one(['aws_session_token', 'aws_secret_access_key', 'AWS_SECRET_ACCESS_KEY'])}${one(['=', ' = ', ': '])}${some(`${plain}+/=`, 20, 700)}${one(['', '.x', ',y'])}`,
];
const edges = ['', '', ' ', ' ', '\n', '\t', ',', '.', ';', ':', '=', '"', "'", '`', '(', ')', '[', ']', '{', '}', '<', '>', '/', '\\', '@', '#',
  '&', '?', '|', '+', '*', '%', '$', '~', '^', '!', '_', '-', 'a', 'Z', '\u00e9', '\u6f22', '\u00a0', '\u2028', '\u2022'];

// One thing is different on purpose. A card with more digits beside it, such as its date, is none for the reference, because its
// pattern takes these digits along. The README names the other differences; none of these texts gets there.
const withMoreCards = (answer) => answer.replace(
  /(?<![.\w])(?<!(?:^|\D)-)(?:(?<!(?<!\d)\d{4}[ -])[3-6]\d{3}(?:[ -]\d{4}){3}(?! \d{4}(?!\d))|[3-6](?:\d{3}[ -]\d{6}[ -]\d{4,5}|\d{13,15}))(?![\w.-])/g,
  (card) => { const all = card.replace(/\D/g, ''); return luhn(all.slice(0, -1)) === all ? '[CREDIT_CARD]' : card; },
);

const texts = Array.from({ length: Number(count) }, (_, n) => one(edges) + makers[n % makers.length]() + one(edges) + one(edges));
// Between two texts stands enough that none of them sees the other.
const between = `\n${'~'.repeat(100)}\n`;
const run = spawnSync(program, ['redact', '--keep-ansi'], { input: texts.join(between), encoding: 'utf8', maxBuffer: 2 ** 28 });
if (run.status !== 0) { console.error(run.error || run.stderr); process.exit(1); }
const answers = run.stdout.split(between);
let different = Math.abs(answers.length - texts.length);
texts.forEach((text, n) => {
  const wanted = withMoreCards(redactOnePass(text));
  if (answers[n] === wanted || ++different > 10) return;
  console.log(`text      ${JSON.stringify(text)}\nreference ${JSON.stringify(wanted)}\nC++       ${JSON.stringify(answers[n])}\n`);
});
console.log(`${texts.length} texts, ${different} answers differ from the JavaScript reference`);
process.exitCode = different === 0 ? 0 : 1;
