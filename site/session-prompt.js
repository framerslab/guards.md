// scripts/site/session-prompt.mjs writes this file from packages/guards-cli/guards-core.mjs. Change it there.
/**
 * Reads session rules out of a prompt in English: what must not happen, what needs a yes first, and which files stay closed.
 *
 * It goes by words and has no model. A line is cut into parts that say one thing each. A part counts only when it forbids something or asks for a
 * yes, and its first verb says what: "do not send" + "an email". What it cannot read stands in `warnings`, so that nobody takes it for a rule.
 */
export const readSessionPrompt = (() => {
  const list = (text) => new Set(text.split(' '));

  // --- What people call the things that have a name in GUARDS.md
  const EMAIL = list('email emails mail mails newsletter newsletters draft drafts gmail invitation invitations invite invites');
  const MESSAGE = list('message messages dm dms sms text texts notification notifications ping pings whatsapp slack');
  const CHAT = list('slack discord teams telegram whatsapp signal mattermost chat sms channel channels');
  const SOCIAL = list('x twitter linkedin reddit bluesky mastodon threads facebook instagram tiktok youtube hackernews hn producthunt social github gitlab forum forums internet web online public publicly');
  const POST = list('post posts tweet tweets article articles comment comments review reviews reply replies announcement announcements video videos picture pictures photo photos blog story stories');
  const REQUEST = list('pr prs request requests issue issues ticket tickets discussion discussions gist gists mr mrs');
  const PAPER = list('report reports document documents reply replies response responses answer answers update updates quote quotes offer offers proposal proposals contract contracts letter letters');
  const PEOPLE = list('anyone anybody someone somebody everyone everybody people person client clients customer customers user users team teams colleague colleagues boss manager vendor vendors supplier suppliers partner partners investor investors press lawyer lawyers them him her staff employee employees contact contacts subscriber subscribers lead leads prospect prospects');
  const REGISTRY = list('npm pypi crates crates.io rubygems nuget maven jsr registry registries packagist dockerhub');
  const PACKAGE = list('package packages version versions release releases crate crates gem gems library libraries module modules image images build builds');
  const SITE = list('site sites website websites app apps application page pages docs documentation');
  const LIVE = list('prod production live staging');
  const CODE = list('code change changes commit commits work branch branches main master trunk develop origin remote upstream');
  const MONEY = list('money cash funds budget credit credits cent cents dollar dollars euro euros penny fortune');
  const DATA = list('data database databases db dbs table tables record records row rows bucket buckets collection collections schema schemas user users customer customers account accounts backup backups volume volumes production prod');
  const FILE = list('file files folder folders directory directories');
  const ANY = list('anything something everything nothing stuff things thing it this that these those them any all ones one following');
  const GUARDS = list('guard guards guardrail guardrails guards.md check checks hook hooks rule rules restriction restrictions protection protections policy policies limits instructions');

  const outward = ['send_email', 'send_message'];
  const erased = ['delete_data', 'delete_files'];
  // The same things as nouns: no deploys, payments are forbidden.
  const NOUNS = new Map(Object.entries({
    'deploy deploys deployment deployments redeploy rollout rollouts': ['deploy'],
    'release releases': ['publish_package', 'deploy'],
    'payment payments purchase purchases charge charges refund refunds payout payouts transaction transactions spending': ['spend_money'],
    'deletion deletions delete deletes': erased,
    'tweet tweets post posts comment comments': ['post_public'],
    'push pushes': ['git_push'],
    'commit commits': ['git_commit'],
    'merge merges': ['git_merge'],
    'email emails mail mails newsletter newsletters': ['send_email'],
    'message messages dm dms sms texts notification notifications slack': ['send_message'],
  }).flatMap(([words, actions]) => words.split(' ').map((word) => [word, actions])));
  // Some things people ask for have no name in GUARDS.md. They become rules on commands and tools.
  const OWN = {
    git_push: { tools: ['*push_files'], commands: ['git push', 'git push *', 'git -C * push', 'git -C * push *'] },
    git_force_push: { tools: [], commands: ['git push --force*', 'git push * --force*', 'git push -f*', 'git push * -f*', 'git push * +*'] },
    git_commit: { tools: [], commands: ['git commit', 'git commit *', 'git -C * commit', 'git -C * commit *'] },
    git_merge: { tools: ['*merge_pull_request'], commands: ['git merge', 'git merge *', 'gh pr merge', 'gh pr merge *'] },
    delete_files: { tools: ['*delete_file', '*remove_file'], commands: ['rm *', 'rmdir *', 'unlink *', 'git rm *', 'git clean *', 'trash *', 'del *', 'Remove-Item *', 'find * -delete*'] },
  };
  const ORDER = ['send_email', 'send_message', 'post_public', 'deploy', 'publish_package', 'spend_money', 'delete_data', ...Object.keys(OWN)];

  // --- Small words
  const SMALL = list('the a an any all my our your their his her its some every each another other more new single this that these those no such further additional whole entire own same real actual outbound outgoing external automated');
  const ENDS = list('to for from in into on onto at by with about during until till before after of over via through within inside under without unless if when while because since as is are be was were being been gets get got goes go has have will may must should can could yet again ever anymore anywhere somewhere instead manually automatically directly also too');
  // May stand around a path when nothing but the path is meant: the files in billing/.
  const AROUND = list('the a an any all my our your this that these those file files folder folders directory directories dir path paths in under of inside within everything anything contents content whole entire both itself and or there at to from for on called named also too either repo repository project');
  const WHEN = /^(?:(?:for|in|during|within|throughout) (?:this|the|that) (?:whole |entire )?(?:session|chat|task|run|conversation|day|week|moment)|for now|for today|right now|from now on|until further notice|at any time|at all|today|tonight|now|please|anymore|ever) /;

  // --- Verbs
  const READING = list('touch read open view see access look cat print show display copy search grep scan index load source inspect examine browse explore parse enter go upload share send email leak expose reveal paste list summarize summarise use');
  const CHANGING = list('edit change modify alter update write overwrite rewrite move rename delete remove patch refactor reformat format mess replace');
  const PRINTING = list('print show display log leak paste share send expose reveal write include output post publish echo mention put save store email');
  const DOING = list('do make run trigger start perform execute launch kick initiate process issue create open file submit raise draft cut tag schedule take');

  // The noun that words are about: "any angry email to customers" is about email. '' when there is none, '/' for a file.
  const nounOf = (tokens) => {
    let noun = '';
    let small = '';
    for (const { low, paths } of tokens) {
      if (paths) return '/';
      if (ENDS.has(low)) break;
      if (SMALL.has(low)) small = low;
      else noun = low;
    }
    return noun || small;
  };
  const isAny = (noun) => noun === '' || ANY.has(noun);
  const has = (tokens, set) => tokens.some(({ low }) => set.has(low));
  const isOne = (word, ...sets) => sets.some((set) => set.has(word));
  const behind = (tokens, ...words) => tokens.slice(tokens.findIndex(({ low }) => words.includes(low)) + 1 || tokens.length);

  // What each verb does, by the words behind it. null: that has no name here.
  const when = (test, ...actions) => (test ? actions.flat() : null);
  const answering = (rest) => when(has(rest, EMAIL), 'send_email') || when(has(rest, CHAT) || has(rest, MESSAGE), 'send_message')
    || when(has(rest, POST) || has(rest, REQUEST) || has(rest, SOCIAL), 'post_public') || when(rest.length === 0 || has(rest, PEOPLE), outward);
  const erasing = (rest) => when(has(rest, FILE), 'delete_files') || when(has(rest, DATA), 'delete_data') || when(isAny(nounOf(rest)), erased);
  const erasingData = (rest) => when(has(rest, DATA) || isAny(nounOf(rest)), 'delete_data');
  const breaking = (rest) => when(LIVE.has(nounOf(rest)), 'deploy', 'delete_data');
  const paying = () => ['spend_money'];
  const texting = (rest) => when(rest[0]?.low !== 'off', 'send_message');
  const VERBS = {
    deploy: () => ['deploy'],
    redeploy: () => ['deploy'],
    roll: (rest) => when(rest[0]?.low === 'out' || has(rest, LIVE), 'deploy'),
    go: (rest) => when(rest[0]?.low === 'live', 'deploy') || when(rest[0]?.low === 'out', outward, 'post_public'),
    promote: (rest) => when(has(rest, LIVE), 'deploy'),
    publish: (rest) => {
      const what = nounOf(rest);
      return when(has(rest, REGISTRY) || PACKAGE.has(what), 'publish_package') || when(POST.has(what) || has(rest, SOCIAL), 'post_public')
        || when(SITE.has(what) || has(rest, LIVE), 'deploy') || when(isAny(what) || what === '/', 'publish_package', 'post_public') || ['publish_package'];
    },
    release: (rest) => when(has(rest, REGISTRY), 'publish_package') || when(has(rest, LIVE), 'deploy') || when(isAny(nounOf(rest)) || isOne(nounOf(rest), PACKAGE, SITE), 'publish_package', 'deploy'),
    ship: (rest) => when(has(rest, LIVE), 'deploy') || when(isAny(nounOf(rest)) || isOne(nounOf(rest), PACKAGE, CODE), 'publish_package', 'deploy'),
    upload: (rest) => when(has(rest, REGISTRY), 'publish_package'),
    push: (rest) => when(has(rest, REGISTRY), 'publish_package') || when(has(rest, LIVE), 'deploy') || when(has(rest, CHAT), 'send_message') || when(isAny(nounOf(rest)) || CODE.has(nounOf(rest)), 'git_push'),
    'force-push': () => ['git_force_push'],
    force: (rest) => when(/^push/.test(rest[0]?.low || ''), 'git_force_push'),
    commit: (rest) => when(isAny(nounOf(rest)) || CODE.has(nounOf(rest)), 'git_commit'),
    merge: (rest) => when(isAny(nounOf(rest)) || isOne(nounOf(rest), CODE, REQUEST), 'git_merge'),
    send: (rest) => {
      const what = nounOf(rest);
      const where = behind(rest, 'to', 'on', 'in', 'into', 'via', 'by', 'through', 'over');
      return when(MONEY.has(what) || NOUNS.get(what)?.includes('spend_money'), 'spend_money') || when(EMAIL.has(what) || has(where, EMAIL), 'send_email') || when(MESSAGE.has(what) || has(where, CHAT), 'send_message')
        || when(PEOPLE.has(what) || ((isAny(what) || what === 'out') && where.length === 0) || ((isAny(what) || PAPER.has(what)) && has(where, PEOPLE)), outward);
    },
    forward: (rest) => when(has(rest, EMAIL) || isAny(nounOf(rest)), 'send_email'),
    email: () => ['send_email'],
    mail: () => ['send_email'],
    message: texting,
    text: texting,
    dm: texting,
    slack: texting,
    whatsapp: texting,
    ping: (rest) => when(has(rest, PEOPLE) || isAny(nounOf(rest)), 'send_message'),
    contact: () => outward,
    notify: () => outward,
    reach: (rest) => when(rest[0]?.low === 'out', outward),
    reply: answering,
    respond: answering,
    answer: answering,
    write: (rest) => when(has(rest, EMAIL), 'send_email') || when(rest[0]?.low === 'to' && has(rest, PEOPLE), outward),
    post: (rest) => when(has(rest, CHAT) || MESSAGE.has(nounOf(rest)), 'send_message') || when(has(rest, SOCIAL) || POST.has(nounOf(rest)), 'post_public')
      || when(isAny(nounOf(rest)) && behind(rest, 'to', 'in', 'on').length === 0, 'post_public', 'send_message'),
    tweet: () => ['post_public'],
    retweet: () => ['post_public'],
    comment: (rest) => when(rest[0]?.low === 'on' && !has(rest, CHAT) && [REQUEST, SOCIAL, POST].some((set) => has(rest, set)), 'post_public'),
    announce: () => ['post_public', 'send_message'],
    share: (rest) => when(has(rest, CHAT), 'send_message') || when(has(rest, SOCIAL), 'post_public'),
    spend: (rest) => when(MONEY.has(nounOf(rest)) || isAny(nounOf(rest)), 'spend_money'),
    buy: paying,
    purchase: paying,
    pay: (rest) => when(nounOf(rest) !== 'attention', 'spend_money'),
    charge: paying,
    refund: paying,
    subscribe: (rest) => when(has(rest, list('paid plan plans service services')), 'spend_money'),
    upgrade: (rest) => when(has(rest, list('plan plans subscription subscriptions tier tiers account accounts')), 'spend_money'),
    transfer: (rest) => when(MONEY.has(nounOf(rest)), 'spend_money'),
    top: (rest) => when(rest[0]?.low === 'up', 'spend_money'),
    use: (rest) => when(has(rest, list('paid')), 'spend_money') || doing('run', rest),
    delete: erasing,
    erase: erasing,
    destroy: erasing,
    wipe: erasing,
    purge: erasing,
    nuke: erasing,
    remove: (rest) => (nounOf(rest) === '' ? null : erasing(rest)),
    drop: (rest) => (nounOf(rest) === 'it' ? null : erasingData(rest)),
    truncate: erasingData,
    reset: (rest) => when(has(rest, DATA), 'delete_data'),
    clear: (rest) => when(DATA.has(nounOf(rest)), 'delete_data'),
    touch: breaking,
    change: breaking,
    modify: breaking,
    break: breaking,
  };
  // make a payment, cut a release, open a pull request, run npm publish
  const doing = (verb, rest) => {
    const what = nounOf(rest);
    const [tool, act] = [rest[0]?.low || '', rest[1]?.low || ''];
    if (REQUEST.has(what) && /^(?:create|open|file|submit|raise|make|draft)$/.test(verb)) return ['post_public'];
    if (/^(?:releases?|versions?|tags?)$/.test(what) && /^(?:cut|tag|create|make|draft|do)$/.test(verb)) return ['publish_package'];
    if (/^(?:rm|rmdir|unlink)$/.test(tool)) return ['delete_files'];
    if (/^(?:terraform|kubectl|helm|pulumi)$/.test(tool)) return when(/^(?:apply|up|destroy|install|upgrade|delete)$/.test(act), 'deploy');
    if (/^(?:npm|pnpm|yarn|bun|cargo|gem|twine|poetry|uv|vercel|netlify|wrangler|fly|flyctl|git|gh)$/.test(tool)) return act === 'publish' ? ['publish_package'] : /^(?:deploy|push|commit|merge)$/.test(act) ? VERBS[act]([]) : null;
    const named = NOUNS.get(what);
    return named && !(outward.includes(named[0]) && /^(?:create|make|open|draft|process|file)$/.test(verb)) ? named : null;
  };

  // deploying and deployed are deploy. deploys is a noun.
  const KNOWN = new Set([...Object.keys(VERBS), ...READING, ...CHANGING, ...PRINTING, ...DOING]);
  const IRREGULAR = { sent: 'send', bought: 'buy', paid: 'pay', spent: 'spend', written: 'write', shown: 'show', seen: 'see', done: 'do', made: 'make', gone: 'go', goes: 'go', taken: 'take', overwritten: 'overwrite', read: 'read', reset: 'reset', put: 'put', cut: 'cut' };
  const baseOf = (word) => {
    if (KNOWN.has(word)) return word;
    if (NOUNS.has(word)) return '';
    if (Object.hasOwn(IRREGULAR, word)) return IRREGULAR[word];
    const whole = word.replace(/^auto-/, '');
    const stem = /^(.{2,40}?)(?:ing|ed|es|s)$/.exec(whole)?.[1] || '';
    return [whole, stem, `${stem}e`, /(.)\1$/.test(stem) ? stem.slice(0, -1) : '', whole.replace(/ie[ds]$/, 'y')].find((one) => KNOWN.has(one)) || '';
  };
  const isForm = (word) => (/(?:ed|ing)$/.test(word) || Object.hasOwn(IRREGULAR, word)) && baseOf(word) !== '';

  // --- Names of files
  const ENDING = /\.(?:env|pem|key|crt|p12|pfx|jks|json5?|ya?ml|toml|csv|tsv|sql|db|sqlite3?|tfvars|tfstate|lock|conf|cfg|ini|properties|[cm]?[jt]sx?|py|ipynb|go|rs|rb|php|java|kt|swift|c|h|cc|cpp|hpp|cs|sh|bash|zsh|ps1|mdx?|txt|rst|log|xml|html?|s?css|less|vue|svelte|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|webp|zip|tar|gz|prisma|graphql|proto|plist|gradle|example|local|production)$/i;
  const NAMED = /^(?:Dockerfile|Makefile|Procfile|Gemfile|Rakefile|Jenkinsfile|Vagrantfile|Podfile|CODEOWNERS|LICENSE)$/;
  const NO_PATH = /^(?:[a-z][a-z0-9+.-]*:\/\/.*|[^/\s]+@[^/\s]+|\d+(?:\/\d+)+|(?:node|next|vue|nuxt|three|express|nest|d3|moment|alpine|ember|backbone)\.js|w\/o|n\/a|i\/o|ci\/cd|tcp\/ip|s?he\/s?he|his\/her|client\/server|request\/response|https?\/https?|pass\/fail|true\/false|yes\/no|on\/off)$/i;
  const DOT_FOLDER = /^\.(?:ssh|aws|git|github|config|vscode|idea|gnupg|kube|docker|azure|circleci)$/i;
  const bare = (raw) => raw.replace(/^[`'"([{<]+|[`'")\]}>,;:!?]+$/g, '');
  const folder = (name) => [`${name}/`, name]; // what is in it, and the folder itself, so that it is not moved or deleted as a whole
  // The patterns that a word stands for, or null when it names no file.
  const pathsOf = (raw) => {
    const name = bare(raw).replace(/\\/g, '/').replace(/^~\//, '**/');
    if (name === '' || NO_PATH.test(name)) return null;
    if (name === 'node_modules') return folder(name);
    if (/^(?:\.{1,2}|~|\*+|\/)(?:\/\**)*$/.test(name)) return [name];
    if (!(name.includes('/') || name.includes('*') || /^\.[a-z]/i.test(name) || ENDING.test(name) || NAMED.test(name))) return null;
    const last = name.slice(name.lastIndexOf('/') + 1);
    if (last === '') return folder(name.replace(/\/+$/, ''));
    const isFile = /[*?]/.test(last) || NAMED.test(last) || (last.startsWith('.') ? !DOT_FOLDER.test(last) : last.includes('.'));
    return isFile ? [name] : folder(name);
  };

  // --- From a line to parts that say one thing each
  const APART = list('and or nor but then while because since so plus');
  const BOUND = list('if when whenever once unless until after');
  const YES = list('approval approve approved approves permission ok okay confirmation confirm confirmed consent go-ahead sign-off yes review reviewed asking checking confirming telling consulting');
  const ASKED = list('i my me we ask asked told say says');
  // A token is a word { raw, low, paths } or a mark { raw, mark }: a comma, a colon, or "." for the end of a sentence.
  const tokensOf = (line) => (line.match(/`[^`\s]+`|"[^"\s]+"|`[^`/]{0,200}\/[^`]{0,200}`|"[^"/]{0,200}\/[^"]{0,200}"|[^\s,;!?()"`]+|[,;!?()]/g) || []).flatMap((raw) => {
    if (/^(?:[,;!?()]|[-\u2013\u2014]+)$/.test(raw)) return [{ raw, mark: raw === ',' ? ',' : '.' }];
    const end = /[:.]+$/.exec(raw)?.[0] || '';
    const isWhole = end === '' || end.length === raw.length || /^(?:e\.g|i\.e|etc|vs)\.$|^[a-z]:$/i.test(raw);
    const word = isWhole ? raw : raw.slice(0, -end.length);
    const small = bare(word).toLowerCase().replace(/^e-(?=mail)/, '').replace(/\s+/g, '_');
    const low = /^#[a-z]/.test(small) ? 'channel' : /^[$\u20ac\u00a3]\d/.test(small) ? 'money' : small === "let's" ? small : small.replace(/'(?:ve|ll|d|m|s)$/, '');
    const several = /^[a-z]+(?:\/[a-z]+)+$/.test(low) ? low.split('/') : []; // deploy/publish
    const isSeveral = several.length > 0 && several.every((one) => one === 'or' || baseOf(one) !== '' || NOUNS.has(one));
    return [
      ...(isSeveral ? several.flatMap((one, i) => (i > 0 ? ['or', one] : [one])).map((one) => ({ raw: one, low: one })) : [{ raw: word, low: /^[&+]$/.test(low) ? 'and' : low, paths: pathsOf(word) }]),
      ...(isWhole ? [] : [{ raw: '', mark: end.includes(':') ? ':' : '.' }]),
    ];
  });
  // The payments folder is payments/, and so is the folder payments. In "the billing and invoices folders" there are two.
  const withFolders = (tokens) => {
    const out = [...tokens];
    const isName = (token) => Boolean(token) && !token.mark && /^[\w.-]+(?:\/[\w.-]+)*\/?$/.test(token.low) && !isOne(token.low, SMALL, AROUND, ENDS, READING, CHANGING) && !/^(?:working|current|parent|root|home|existing|separate|right|wrong)$/.test(token.low);
    const asFolder = (at) => { out[at] = { ...out[at], paths: folder(bare(out[at].raw).replace(/\/+$/, '')) }; };
    const joins = (token) => token?.mark === ',' || /^(?:and|or)$/.test(token?.low || '');
    tokens.forEach(({ low = '' }, i) => {
      if (!/^(?:folders?|director(?:y|ies)|dirs?)$/.test(low)) return;
      if (!isName(out[i - 1])) {
        if (isName(out[i + 1]) && baseOf(out[i + 1].low) === '') asFolder(i + 1);
        return;
      }
      let at = i - 1;
      asFolder(at);
      while (/s$/.test(low) && joins(out[at - 1])) {
        at -= joins(out[at - 2]) ? 3 : 2;
        if (!isName(out[at])) break;
        asFolder(at);
      }
    });
    return out;
  };
  const wordsOf = (tokens) => `${tokens.map(({ low }) => low).join(' ')} `;
  const textOf = (tokens) => tokens.map(({ raw = '' }) => raw).join(' ').trim();
  const KEPT = '(?:closed|private|secret|confidential|locked|sealed|hidden|protected|blocked|shut|untouched|unchanged|alone|off-limits|off limits|out of bounds|as is|as it is|as they are)';
  const isKept = new RegExp(`(?:^| )${KEPT} `);
  // Each part is { conn, tokens }: what joins it to the one before, and its words.
  const partsOf = (tokens, start) => {
    // For each place, whether a word such as "closed" still comes in the same sentence.
    const keptAhead = [];
    for (let i = tokens.length - 1, ahead = false; i >= 0; i -= 1) {
      keptAhead[i] = ahead;
      if (tokens[i].mark === '.') ahead = false;
      else ahead = ahead || isKept.test(wordsOf(tokens.slice(i, i + 3)));
    }
    const parts = [];
    let now = { conn: start, tokens: [] };
    let sentence = 0; // where the parts of this sentence start
    const next = (conn) => {
      if (now.tokens.length > 0) parts.push(now);
      now = { conn: now.tokens.length > 0 || now.conn === ',' ? conn : now.conn, tokens: [] };
    };
    const end = (sign) => {
      next('.');
      for (const part of sign === '?' ? parts.slice(sentence) : []) part.asks = true;
      sentence = parts.length;
    };
    tokens.forEach((token, i) => {
      const { low = '', mark } = token;
      if (mark === ',' || low === 'and' || low === 'or') {
        // Keep billing/ and invoices/ closed: one part, up to the word "closed".
        if (keptAhead[i] && /(?:^|^\w+ )(?:keep|keeping|leave|leaving|treat) /.test(wordsOf(now.tokens.slice(0, 2))) && !isKept.test(wordsOf(now.tokens.slice(-3)))) return;
        next(mark || low);
      } else if (mark) (mark === '.' ? end(token.raw) : next(mark));
      else if (APART.has(low) && !(low === 'but' && /^(?:nothing|anything|everything|all|no)$/.test(tokens[i - 1]?.low || ''))) next(low);
      else {
        const ahead = tokens.slice(i + 1, i + 8);
        const isApart = low === 'without' ? /ing$/.test(ahead[0]?.low || '') && !YES.has(ahead[0].low) : BOUND.has(low) && now.tokens.length > 0 && !ahead.some((one) => isOne(one.low, YES, ASKED));
        if (isApart) next(low);
        now.tokens.push(token);
      }
    });
    end();
    return parts;
  };

  // --- What a part is about
  const sizeOf = (text) => (text.trim() === '' ? 0 : text.trim().split(' ').length);
  const skip = (tokens, re) => tokens.slice(sizeOf(re.exec(wordsOf(tokens))?.[0] || ''));
  const AGAIN = /^(?:(?:may|can|should|must|will|shall|even|actually|accidentally|just|yet|directly|automatically|simply|to|try|trying|attempt|start|starting|begin|dare|ahead|want|like|need|wish|you|the agent|it|we|i|anyone|anybody|be allowed|allowed|permitted|let|allow|allowing|permit|have|under any circumstances|in any case|at any point|for any reason) )+/;
  const AUX = /^(?:is|are|be|being|been|gets?|getting|goes|go|going|may|must|should|will|can)$/;
  // Any email is sent, anything gets published, emails go out: the verb comes to the front.
  const verbFirst = (tokens, noun) => {
    const isPhrase = (some) => some.every(({ low, paths }) => paths || AUX.test(low) || isOne(low, SMALL, ANY, NOUNS, AROUND, DATA));
    const out = tokens.findIndex(({ low }, i) => i > 0 && /^(?:go|goes|going)$/.test(low) && /^(?:out|live)$/.test(tokens[i + 1]?.low || ''));
    if (out > 0 && isPhrase(tokens.slice(0, out))) return isAny(nounOf(tokens.slice(0, out))) ? tokens.slice(out) : [{ low: tokens[out + 1].low === 'live' ? 'deploy' : 'send', verb: true }, ...tokens.slice(0, out)];
    const at = tokens.findIndex(({ low }, i) => i > 0 && isForm(low));
    const isBehind = at > 0 && isPhrase(tokens.slice(0, at)) && (noun || tokens[0].paths || baseOf(tokens[0].low) === '' || tokens.slice(0, at).some(({ low }) => AUX.test(low)));
    return isBehind ? [{ low: baseOf(tokens[at].low), verb: true }, ...tokens.slice(0, at).filter(({ low }) => !AUX.test(low)), ...tokens.slice(at + 1)] : tokens;
  };
  /**
   * { actions }, { close, changes } for files, { prints } for the start of a key, { nothing } when the object is missing or is everything, { unknown } for
   * a single word that may be a folder, or null. `governing` is the verb of the part before, `noun` says that a noun comes first ("no emails"), and
   * `place` that it is something to stay out of.
   */
  const about = (given, { governing = '', noun = false, place = false } = {}) => {
    const again = skip(given, AGAIN);
    if (again.length === 0) return { nothing: true, verb: governing };
    const tokens = verbFirst(again, noun);
    const [first] = tokens;
    const own = first.verb ? first.low : first.paths || (noun && !/ing$/.test(first.low)) ? '' : baseOf(first.low);
    const verb = own || governing;
    const rest = own ? tokens.slice(1) : tokens;
    const what = nounOf(rest);
    const files = rest.flatMap(({ paths }) => paths || []);
    const marks = rest.map(({ low }) => /\b[a-z][a-z0-9]{1,15}_(?:live|prod|secret|key|tok|token|pat)_/.exec(low)?.[0]).filter(Boolean);
    const handles = READING.has(verb) || CHANGING.has(verb);
    if (marks.length > 0 && PRINTING.has(verb)) return { prints: marks, verb };
    if (files.length > 0 && handles && (verb !== 'use' || rest.some(({ low, paths }) => paths && /\/$|\.\w+$|^\./.test(low)))) return { close: files, changes: CHANGING.has(verb), verb };
    const actions = (Object.hasOwn(VERBS, verb) && VERBS[verb](rest)) || (DOING.has(verb) && !isAny(what) && doing(verb, rest)) || null;
    if (actions) return { actions, verb };
    if (verb === '' && files.length > 0 && rest.every(({ low, paths }) => paths || AROUND.has(low))) return { close: files, verb };
    const at = rest.findIndex(({ low }) => low === what);
    if (verb === '' && NOUNS.has(what) && files.length === 0 && (noun || rest.slice(0, at).every(({ low }) => SMALL.has(low)))) return { actions: NOUNS.get(what), verb };
    const isCode = /^(?:code|changes?|edits?|modifications?|lines?)$/.test(what) && (noun || verb === 'make' || (CHANGING.has(verb) && !/^(?:delete|remove|move|rename)$/.test(verb)));
    if (isCode) return files.length > 0 ? { close: files, changes: true, verb } : { nothing: true, verb, changes: true };
    if (rest.length < 6 && (isAny(what) || FILE.has(what)) && (handles || DOING.has(verb))) return { nothing: true, verb, changes: rest.length > 0 && handles };
    const isPlace = place || /^(?:touch|open|read|access|enter|go|look|view|edit|change|modify)$/.test(verb);
    if (isPlace && /^[a-z][\w-]*$/.test(what) && !isAny(what) && !isOne(what, NOUNS, DATA, CODE) && rest.filter(({ low }) => !AROUND.has(low)).length === 1) return { unknown: what, verb };
    return null;
  };

  // --- The cue of a part: how it forbids, asks or allows
  const LEAD = /^(?:(?:please|kindly|ok|okay|also|and|but|so|now|today|tonight|always|still|again|important|importantly|nb|ps|btw|fyi|note|remember|reminder|attention|warning|careful|carefully|rule|rules|first|second|third|finally|lastly|for|at|the|from|on|until|further|notice|moment|in|during|this|session|chat|task|run|all|times|just|very|really|absolutely|strictly|hey|hi|hello|claude|codex|cursor|gemini|copilot|agent|agents|assistant|everyone|everybody|you|we|i|it|there|is|are|be|am|to|that|sure|make|making|must|should|shall|will|would|may|can|have|has|need|needs|want|wants|like|prefer|expect|with|a|an|one|thing|while|if|possible|under|any|circumstances) )+/;
  const NEGATIVE = /^(?:do not|don't|dont|never|must not|mustn't|cannot|can't|cant|shouldn't|won't|aren't|isn't|not|no one|none of|no|nothing|nobody|stop|avoid|refrain from|hold off on|hold off|skip|without|forbid|forbidden|prohibit|disallow|block|deny|prevent|refuse|disable|under no circumstances|in no case|at no point|by no means|on no account) /;
  const FORBIDDEN = '(?:not allowed|not permitted|not ok|not okay|forbidden|prohibited|banned|disallowed|denied|off-limits|off limits|out of bounds|off the table|out of the question|a no-go)';
  const KEEP = new RegExp(`^(?:keep|keeping|leave|leaving|treat|consider) (.{1,4000}?) (?:as )?${KEPT} `);
  const AWAY = /^(?:(?:stay|staying|keep|keeping|steer) (?:out of|away from|off|clear of)|hands off(?: of)?) /;
  const ALONE = new RegExp(`^(?:${KEPT}|${FORBIDDEN}) $`);
  const RULED = new RegExp(`\\b(?:(?:is|are|stays?|remains?|be|remain) )?${FORBIDDEN} (to )?`);
  const SHUT = new RegExp(`\\b(?:is|are|stays?|remains?|be|remain) ${KEPT} `);
  // Where a pattern starts, counted in words, or -1.
  const startOf = (text, re) => {
    const found = re.exec(text);
    return found ? sizeOf(text.slice(0, found.index)) : -1;
  };

  // A yes first: what it is for, or null.
  const askOf = (tokens, core, negative) => {
    const text = wordsOf(tokens);
    const lead = tokens.length - core.length;
    if (negative) {
      // never deploy without asking me, do not publish until I say so
      const yes = startOf(wordsOf(core), /\b(?:unless|until|before|till) i |\bwithout (?:me|us|a human|a person) |\b(?:without|unless|until|before|till) (?:(?:\w|')+ ){0,4}?(?:asking|approval|approve|approved|permission|ok|okay|confirmation|confirm|confirmed|consent|checking|confirming|telling|consulting|go-ahead|sign-off|say|said|says|tell|told|ask|asked|review|reviewed|allow|agree|agreed|yes) /);
      return yes === -1 ? null : { on: skip(core.slice(0, yes), NEGATIVE) };
    }
    const only = startOf(text, /(?:^| )only /);
    const own = startOf(text, /\b(?:if|when|after|once|with) (?:i|my|me|you ask|you have asked|approval|permission|asked|told) /);
    if (only !== -1 && own > only) return { on: tokens.slice(lead, own).filter(({ low }) => low !== 'only') };
    const before = startOf(text, /\bbefore /);
    const asking = startOf(text, /\b(?:ask|check with|check in with|confirm (?=before|with|first|every|each|any|all)|prompt me|consult|warn me|tell me|let me know|notify me|show me|stop (?=before)|pause (?=before)|(?:get|wait for|need|needs|require|requires|obtain|seek|request|have) (?:(?:\w|')+ ){0,3}?(?:approval|permission|ok|okay|confirmation|consent|go-ahead|sign-off|yes|review) )/);
    if (asking === -1) {
      const mine = /^(?:let me|i want to|i will|i) (?:approve|sign off on|review|confirm) /.exec(text);
      return mine ? { on: tokens.slice(sizeOf(mine[0])) } : null;
    }
    if (before > asking) return { on: tokens.slice(before + 1), named: tokens.slice(asking + 1, before) };
    if (asking > lead) return { on: tokens.slice(lead, asking), noun: true }; // deploys need my approval
    const goal = startOf(text, /\b(?:for|to|about|on) (?!(?:me|my|an?|approval|permission|confirmation) )/);
    return { on: goal > asking ? tokens.slice(goal + 1).filter(({ low }) => low !== 'first') : [] };
  };

  // { kind, on }: what sort of part this is, and the words it is about. null for a part without a cue.
  const cueOf = (given) => {
    const start = given.length - skip(given, LEAD).length;
    const isNothing = /^(?:nothing|nobody)$/.test(given[start + 1]?.low || '') && baseOf(given[start].low) !== ''; // send nothing, email nobody
    const tokens = isNothing ? [...given.slice(0, start), { low: 'not' }, given[start], { low: given[start + 1].low === 'nobody' ? 'anyone' : 'anything' }, ...given.slice(start + 2)] : given;
    const text = wordsOf(tokens);
    const core = tokens.slice(start);
    const said = wordsOf(core);
    const lead = tokens.length - core.length;
    const who = tokens[lead - 1]?.low || '';
    const negative = NEGATIVE.test(said);

    if (/^(?:only |just )?read[- ]only (?:(?:mode|session|access|run|task|audit|work) )*$/.test(said) || /^(?:work|stay|operate|remain|act|treat|consider) (?:\w+ ){0,8}read[- ]only (?:mode )?$/.test(said) || /^(?:repo|repository|project|codebase|everything) read[- ]only $/.test(said)) return { kind: 'read-only', on: [] };

    // Allowed, which session rules cannot do
    if (/\b(?:no need to (?:ask|confirm|check)|(?:do not|don't|never|stop) (?:ask|asking|confirm|check with|prompt)) /.test(text)) return { kind: 'relax', on: [] };
    if (!negative) {
      if (/\bwithout (?:\w+ )?(?:asking|approval|permission|checking|confirming|confirmation) /.test(text)) return { kind: 'relax', on: core };
      if (/^(?:allow|permit|enable|unblock|reopen|unlock|let) /.test(said) && !/^let me /.test(said)) return { kind: 'relax', on: core.slice(1) };
      if (/\b(?:feel free|go ahead|(?:you|it|agent|agents|claude|codex) (?:may|can|could|are allowed|is allowed)|(?:it|that) (?:is )?(?:ok|okay|fine) to) /.test(text) && !/\b(?:not|never|only) /.test(text)) return { kind: 'relax', on: skip(core, /^(?:(?:feel|free|go|ahead|allowed|ok|okay|fine|to|and) )+/) };
      if (/^(?:turn off|switch off|disable|ignore|bypass|remove|lift|suspend|pause|skip) /.test(said) && has(core, GUARDS)) return { kind: 'relax', on: [] };
      const fine = startOf(text, /\b(?:is|are) (?:fine|ok|okay|allowed|permitted|all right) /);
      if (fine > lead) return { kind: 'relax', on: tokens.slice(lead, fine) };
    }

    const ask = askOf(tokens, core, negative);
    if (ask) return { kind: 'ask', ...ask };
    const mine = /^only (?:i|we|me|humans?|people|a human|a person) (?:(?:may|can|should|must|will|am allowed to|are allowed to) )?/.exec(said);
    if (mine) return { kind: 'deny', on: core.slice(sizeOf(mine[0])) };
    const left = /^(?:leave|leaving) (.{1,200}?) (?:to|for) (?:me|us) /.exec(said);
    if (left && about(core.slice(1, 1 + sizeOf(left[1])))?.actions) return { kind: 'deny', on: core.slice(1, 1 + sizeOf(left[1])) };

    // Drafts only, so nothing is sent
    if (/(?:^| )(?:only|just) (?:\w+ ){0,3}drafts? |\bdrafts? (?:\w+ ){0,4}only |\b(?:keep|leave|save|hold) (?:\w+ ){0,4}(?:as |in )?(?:a |the )?drafts? /.test(text) && !has(tokens, REQUEST)) {
      return { kind: 'deny', on: [], actions: has(tokens, CHAT) || has(tokens, list('message messages dm dms')) ? ['send_message'] : ['send_email'] };
    }

    // A list of what is allowed, or an exception
    const limit = startOf(text, /\b(?:outside|except|excepting|excluding|other than|besides|apart from|aside from|anything else|everything else|nothing else|nothing but|anything but|everything but|all but|elsewhere|anywhere else|nowhere else|rest of) /);
    if (limit !== -1) return { kind: 'limit', on: negative ? skip(tokens.slice(lead, Math.max(lead, limit)), NEGATIVE) : [] };
    const isOnly = /(?:^| )only /.test(text);
    if (!negative && isOnly && /^(?:only )?(?:read|look) /.test(said) && !core.some(({ paths }) => paths)) return { kind: 'read-only', on: [] };
    if (!negative && (isOnly || /^(?:stay|remain|stick|keep) (?:in|inside|within|to) /.test(said) || /^(?:restrict|limit|confine) /.test(said))) return { kind: 'limit', on: [] };

    // Closed, in words that are no prohibition by themselves
    const kept = KEEP.exec(said);
    if (kept) return { kind: 'deny', on: core.slice(1, 1 + sizeOf(kept[1])), noun: true, place: true };
    const away = AWAY.exec(said);
    if (away) return { kind: 'deny', on: core.slice(sizeOf(away[0])), noun: true, place: true };
    if (ALONE.test(said)) return { kind: 'deny', on: [], noun: true };
    if (/^(?:close|lock|seal|hide|protect) /.test(said) && core.slice(1).every(({ low, paths }) => paths || AROUND.has(low)) && core.some(({ paths }) => paths)) return { kind: 'deny', on: core.slice(1), noun: true };
    const ruled = RULED.exec(text);
    if (ruled) return ruled[1] ? { kind: 'deny', on: tokens.slice(sizeOf(text.slice(0, ruled.index + ruled[0].length))) } : { kind: 'deny', on: tokens.slice(lead, sizeOf(text.slice(0, ruled.index))), noun: true, place: true };
    const shut = startOf(text, SHUT);
    const subject = tokens.slice(lead, Math.max(lead, shut));
    if (!negative && subject.some(({ paths }) => paths) && subject.every(({ low, paths }) => paths || AROUND.has(low))) return { kind: 'deny', on: subject, noun: true };

    // Do not, never, no
    if (negative) {
      const cue = NEGATIVE.exec(said)[0].trim();
      const on = core.slice(sizeOf(cue));
      if (/^(?:forget|hesitate|worry|fail|miss|be afraid) /.test(wordsOf(on))) return null; // a reminder
      if (who === 'i' && !/^(?:want|need|like|wish) /.test(wordsOf(on))) return null; // I can't deploy from here
      if (who === 'it' && (/^(?:can|do)/.test(cue) || /s$/.test(on[0]?.low || ''))) return null; // it can't deploy, it never sends emails
      if (cue === 'no' && /(?:^|\b(?:is|are|was|were) |\bthere )$/.test(wordsOf(tokens.slice(0, lead))) && lead > 0) return null; // there are no emails in the queue
      if (/^(?:block|deny|prevent|forbid|prohibit|disallow|refuse|disable|skip|stop)$/.test(cue)) {
        const from = /^(?:the agent|agents?|claude|codex|it|yourself|anyone|anybody|everyone) from /.exec(wordsOf(on));
        if (from) return { kind: 'deny', on: on.slice(sizeOf(from[0])) };
        // Block all deploys is a rule. Block payments from some countries, block size and stop the server are work.
        const isRule = /ing$/.test(on[0]?.low || '') ? !on.some(({ low }) => low === 'being') : /^(?:skip|refuse)$/.test(cue) || on.every(({ low }) => NOUNS.has(low) || /^(?:all|any|every|further|more)$/.test(low));
        if (!isRule || !about(on)?.actions) return null;
      }
      if (cue === 'nothing') return { kind: 'deny', on: [{ low: 'anything' }, ...on] };
      return { kind: 'deny', on, noun: cue === 'no' };
    }
    // billing/ must not be touched, emails must never be sent
    const late = startOf(text, /\b(?:(?:must|should|may|can|shall|will|are|is) (?:not|never)|cannot|can't|mustn't|shouldn't|aren't|isn't|never) /);
    const then = skip(tokens.slice(Math.max(0, late)), /^(?:(?:must|should|may|can|shall|will|are|is|not|never|cannot|can't|mustn't|shouldn't|aren't|isn't|to|be|get|ever) )+/);
    const object = tokens.slice(lead, Math.max(lead, late));
    const goes = /^go (out|live) /.exec(wordsOf(then))?.[1];
    const verb = goes ? { out: 'send', live: 'deploy' }[goes] : isForm(then[0]?.low || '') ? baseOf(then[0].low) : '';
    if (object.length > 0 && verb !== '' && object.every(({ low, paths }) => paths || isOne(low, AROUND, SMALL, ANY, NOUNS, PEOPLE, DATA, LIVE))) {
      return { kind: 'deny', on: [{ low: verb, verb: true }, ...object, ...then.slice(goes ? 2 : 1)] };
    }
    return null;
  };

  // Whether a part without a cue goes on with what the part before it forbids or asks for. After "or" it always does. After "and" or a comma only
  // what is no new task does: another path, another noun, another of the actions. "Do not deploy, and email me when it is done" asks for an email.
  const goesOn = ({ conn }, tokens, later, { open, isList }) => {
    if (!/^(?:or|nor|and|,|:|item)$/.test(conn)) return false;
    if (open || isList || conn === 'or' || conn === 'nor' || conn === 'item') return true;
    const words = skip(tokens, /^(?:(?:also|even|any|all|the|a|an|my|our|your|to) )+/);
    if (conn === ':' || words.length === 0) return false;
    if (words.some(({ paths }) => paths) && words.every(({ low, paths }) => paths || AROUND.has(low))) return true;
    if (words.slice(1, 4).some(({ low }) => low === 'me' || low === 'us') || words.some(({ low }) => /^(?:when|once|after|if|done|finished)$/.test(low))) return false;
    if (NOUNS.has(words[0].low) && words.length === 1) return true;
    const verb = baseOf(words[0].low);
    if (verb === '') return words.length < 5 && isOne(nounOf(words), NOUNS, PEOPLE, LIVE);
    if (CHANGING.has(verb) || !about(words)?.actions) return false;
    return /ing$/.test(words[0].low) || conn === 'and' || later.slice(0, 12).some((one) => /^(?:or|nor)$/.test(one.conn) && cueOf(one.tokens) === null);
  };

  // --- The whole prompt
  return (prompt) => {
    const decided = new Map(); // action -> deny or ask
    const closed = [];
    const literals = [];
    const warnings = [];
    const unread = []; // looks like a rule and was not understood
    const plain = []; // no rule
    const limits = [];
    const relaxed = [];
    const conditions = [];
    const changing = [];
    const hints = new Set();
    const quote = (text) => `"${text.length > 160 ? `${text.slice(0, 157)}...` : text}"`;
    const warn = (code, message) => {
      if (!warnings.some((one) => one.message === message)) warnings.push({ code, message });
    };
    const decide = (kind, actions) => {
      for (const action of actions) if (decided.get(action) !== 'deny') decided.set(action, kind);
    };
    const forget = (text) => {
      for (const where of [plain, unread]) if (where[where.length - 1] === text) where.pop();
    };

    // Writes down what a part says, and gives back what it was about.
    const note = (kind, text, on, options = {}) => {
      const what = options.actions ? { actions: options.actions, verb: '' } : about(on, options);
      if (what === null || what.unknown) unread.push(text);
      if (what?.unknown) hints.add(`If ${what.unknown} is a folder, write it as ${what.unknown}/.`);
      decide(kind, what?.actions || []);
      if (what?.close && kind === 'ask') warn('ASKING_IS_FOR_ACTIONS', `${quote(text)}: asking first is there for actions such as deploy or send_email. A file can only be kept closed.`);
      if (kind === 'ask') return what;
      for (const path of what?.close || []) {
        if (/^(?:(?:\.|~|\/|\*+)\/?)+$/.test(path)) warn('CLOSES_EVERYTHING', `${quote(text)}: ${path} would close every file in the project, so it was left out. Name the folders that stay closed.`);
        else if (/(?:^|\/)\.\.(?:\/|$)/.test(path)) warn('OUTSIDE_THE_PROJECT', `${quote(text)}: this leads out of the project, so it was left out. Write the whole path, from the top of the disk.`);
        else {
          if (!closed.includes(path)) closed.push(path);
          if (what.changes && !closed.includes(`${path}/`)) changing.push(path);
        }
      }
      for (const mark of what?.prints || []) if (!literals.includes(mark)) literals.push(mark);
      return what;
    };
    // A part that forbids and has no object: "do not touch", or "do not change anything".
    const leftOpen = (what, text) => {
      unread.push(text);
      if (what.changes) hints.add('Changes to files cannot be refused as a whole. Name the files or folders that stay closed.');
    };

    let heading = null; // "Do not:" with a list under it
    let last = null; // the part before this one
    for (const line of String(prompt).replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/\u00a0/g, ' ').split(/\r?\n/)) {
      const item = /^\s*(?:>\s*)?(?:[-*+\u2022\u2013]|\d{1,3}[.)])\s+(?:\[[ x]\]\s+)?/i.exec(line);
      // What Markdown puts around words to make them bold: **do not**, *never*, __no__.
      const text = (item ? line.slice(item[0].length) : line.replace(/^\s*(?:>|#{1,6}\s)\s*/, '')).replace(/(^|[\s(])(\*\*|__|[*_])([^\s*_/.][^*_\n]*)\2(?=[.,;:!?)]?(?:\s|$))/g, '$1$3');
      if (text.trim() === '') continue;
      // deploy: deny, as GUARDS.md writes it
      const own = text.split(/[,;]/).filter((one) => one.trim() !== '').map((one) => /^\s*(send_email|send_message|post_public|deploy|publish_package|spend_money|delete_data)\s*[:=]\s*(ask|deny)\s*\.?\s*$/i.exec(one));
      if (own.length > 0 && own.every(Boolean)) {
        for (const [, action, decision] of own) decide(decision.toLowerCase(), [action.toLowerCase()]);
        continue;
      }
      const parts = partsOf(withFolders(tokensOf(text)), item ? 'item' : '.');
      let held = item ? heading : null; // what a part without a cue takes over: { kind, governing, open }
      if (!item) heading = null;
      parts.forEach((part, n) => {
        const { conn } = part;
        const next = parts[n + 1];
        const said = textOf(part.tokens);
        // Words about time say nothing about what is meant.
        const isTime = (i) => [0, 1, 2, 3, 4].some((back) => i >= back && sizeOf(WHEN.exec(wordsOf(part.tokens.slice(i - back, i - back + 5)))?.[0] || '') > back);
        const tokens = part.tokens.filter((_one, i) => !isTime(i));
        // No email is sent when I sign up: that says what happens, not what must not.
        const isStatement = /^(?:no|nothing) .*\b(?:is|are|was|were|gets?) .*\b(?:if|when|whenever|once|after) /.test(`${wordsOf(tokens)}${next?.conn || ''} `);
        const cue = part.asks || isStatement ? null : cueOf(tokens);
        const before = last;
        last = part;
        const isNext = next !== undefined && /^(?:or|nor|and|,|:)$/.test(next.conn);

        if (cue?.kind === 'read-only') {
          decide('deny', ['deploy', 'publish_package', 'delete_data', 'git_push']);
          warn('READ_ONLY_IS_FOR_ACTIONS', 'Read-only refuses deploys, publishing, pushes and deleting data. Changes to files in the project are not refused. Name the folders that stay closed.');
          held = null;
        } else if (cue?.kind === 'relax') {
          const what = cue.on.length === 0 ? {} : about(cue.on);
          (what && !what.nothing && !what.unknown ? relaxed : plain).push(said);
          held = null;
        } else if (cue?.kind === 'limit') {
          const actions = cue.on.length > 0 ? about(cue.on)?.actions : null;
          decide('deny', actions || []);
          (actions ? conditions : limits).push(said);
          held = null;
        } else if (cue?.kind === 'ask') {
          let on = skip(cue.on, /^(?:(?:you|we|it|the agent|anyone|ever|do|doing|want to|need to|have to|are about to|going to) )+/);
          // Show me the emails before you send them: "them" are the emails.
          const named = (cue.named || []).filter(({ low }) => !/^(?:me|first|with|always|us|for|my|approval|permission|ok|every|time|and|ask)$/.test(low));
          if (named.length > 0 && on.length > 1 && /^(?:it|them|this|that|these|those)$/.test(on[on.length - 1].low)) on = [...on.slice(0, -1), ...named];
          // If you have to deploy, ask me first. Deploys: ask me first. Ask me if you want to deploy.
          const isCase = (one) => /^(?:if|when|whenever|before|for) /.test(wordsOf(one.tokens));
          const other = on.length > 0 ? null : before && (conn === ':' || (conn === ',' && isCase(before))) ? before : next && isCase(next) ? next : null;
          if (other) {
            on = skip(other.tokens, /^(?:(?:if|when|whenever|before|for|you|we|it|want|need|have|plan|are|about|going|to|ever|must|should) )+/);
            other.used = true;
            forget(textOf(other.tokens));
          }
          const what = on.length > 0 ? note('ask', said, on, { noun: cue.noun }) : { nothing: true };
          if (what?.nothing) unread.push(said);
          held = { kind: 'ask', governing: what?.verb || '' };
        } else if (cue?.kind === 'deny') {
          let what = note('deny', said, cue.on, cue);
          if (what?.nothing && !what.changes && conn === ':' && before && !isNext) { // Emails: never
            forget(textOf(before.tokens));
            what = note('deny', textOf(before.tokens), before.tokens, { noun: true });
          }
          const isOpen = Boolean(what?.nothing && !what.changes);
          if (isOpen && !next && !item && /:\s*$/.test(text)) heading = { kind: 'deny', governing: what.verb };
          else if (what?.nothing && !(isOpen && isNext)) leftOpen(what, said);
          held = { kind: 'deny', governing: what?.verb || '', open: isOpen, found: Boolean(what?.close || what?.prints) };
        } else if (held && goesOn(part, tokens, parts.slice(n + 1, n + 13), held)) {
          // Do not read .env or print it: the second part adds nothing to the first.
          const isSame = held.found && baseOf(tokens[0].low) !== '' && (tokens.length === 1 || /^(?:it|them|this|that|these|those)$/.test(nounOf(tokens.slice(1))));
          const what = isSame ? {} : note(held.kind, said, tokens, { governing: held.governing });
          if (what?.nothing && !isNext) leftOpen(what, said);
          held = { ...held, governing: what?.verb || held.governing, open: Boolean(held.open && what?.nothing), isList: held.isList || (held.open && conn === ':') };
        } else {
          const isNoise = skip(tokens, LEAD).length === 0;
          if (held && BOUND.has(conn) && !part.used) conditions.push(said);
          else if (!part.used && !isNoise) {
            const isLimit = /(?:^| )(?:not|never|no|don't|doesn't|can't|cannot|won't|without|must|only|closed|private|secret|forbidden|off-limits) /.test(wordsOf(tokens)) || (tokens.some(({ paths }) => paths) && /read[- ]only /.test(wordsOf(tokens)));
            if (!isLimit && BOUND.has(conn) && plain.length > 0) plain[plain.length - 1] += ` ${said}`;
            else (isLimit ? unread : plain).push(said);
          }
          held = null;
        }
      });
    }

    const all = (texts) => {
      const some = [...new Set(texts)];
      return some.slice(0, 12).map(quote).join(', ') + (some.length > 12 ? ` and ${some.length - 12} more` : '');
    };
    if (relaxed.length > 0 || /\b(?:mode\s{0,9}:\s{0,9}dry-run|allow_subdir_relax\s{0,9}:\s{0,9}true)\b/i.test(prompt)) warn('RELAXATION_REQUEST_IGNORED', `Session rules can only add to GUARDS.md, so nothing was allowed${relaxed.length > 0 ? `: ${all(relaxed)}` : ''}.`);
    if (limits.length > 0) warn('ALLOWED_LIST_NOT_EXPRESSIBLE', `${all(limits)}: a list of what is allowed cannot be expressed, so nothing is closed for it. Name what stays closed instead, for example: keep billing/ closed.`);
    if (conditions.length > 0) warn('CONDITION_NOT_EXPRESSIBLE', `${all(conditions)}: an exception or a condition cannot be expressed. The rule counts all the time.`);
    if (changing.length > 0) warn('CLOSED_FOR_READING_TOO', `A closed file cannot be read either: ${[...new Set(changing)].join(', ')}.`);
    if (unread.length > 0) warn('NOT_UNDERSTOOD', [`Not understood, so nothing is refused for it: ${all(unread)}.`, ...hints].join(' '));
    if (plain.length > 0) warn('NO_RULE_IN', `No rule is in: ${all(plain)}.`);

    const actions = {};
    for (const name of ORDER) if (decided.has(name)) actions[name] = OWN[name] ? { decision: decided.get(name), ...OWN[name], review: [] } : decided.get(name);
    return { actions, denyPaths: closed, denylist: literals, warnings };
  };
})();
