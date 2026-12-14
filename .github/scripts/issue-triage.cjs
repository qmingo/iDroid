// SPDX-License-Identifier: GPL-3.0-or-later
// Issue triage for .github/workflows/issues.yml. discoverTriage picks the issues, prepareTriage
// writes the snapshot the model reads (in a job whose token can only read), and publishTriage
// checks the model's answer against the live issue and is the only part that writes: one
// comment, one triage:* label, needs-logs, and closing or reopening when the policy allows.
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SIGNATURE = '*iDroid Bot*';
const VERSION = 1;
const MARKER = 'idroid-issue-triage';
const LOGS_REQUEST_MARKER = '<!-- idroid-issue-logs-request -->';
const DEFAULT_MAX_TRIAGES = 10;
const DEFAULT_SWEEP_HOURS = 6;
// A thread the bot has answered this often needs a person, not another round.
const MAX_ROUNDS = 3;
const MAX_COMMENT = 4000;
const MAX_BODY = 20000;
const MAX_COMMENT_CONTEXT = 8000;
const MAX_ATTACHMENTS = 5;
const PROJECT = ['OWNER', 'MEMBER', 'COLLABORATOR'];
const TRACKING = 'other issues were closed as duplicates of it';
const LANGUAGES = ['en', 'zh'];
const CONFIDENCES = ['high', 'medium', 'low'];
const CATEGORIES = [
    'bug', 'needs_info', 'duplicate', 'fixed', 'fixed_on_main', 'unsupported', 'feature_request', 'question', 'invalid',
];
// The categories the bot may close, and how. Closing also needs a high confidence, and the
// category in ISSUE_TRIAGE_CLOSE when that is set.
const CLOSE_REASONS = {
    duplicate: 'DUPLICATE', fixed: 'COMPLETED', invalid: 'NOT_PLANNED',
    unsupported: 'NOT_PLANNED', feature_request: 'NOT_PLANNED', question: 'NOT_PLANNED',
};
// Exactly one of these labels marks the latest triage of an issue.
const TRIAGE_LABELS = {
    bug: { name: 'triage:bug', color: 'd73a4a', description: 'iDroid Bot: a bug report with enough to act on' },
    needs_info: { name: 'triage:needs-info', color: 'fbca04', description: 'iDroid Bot: waiting for logs or details from the reporter' },
    duplicate: { name: 'triage:duplicate', color: 'cfd3d7', description: 'iDroid Bot: the same problem as another issue' },
    fixed: { name: 'triage:fixed', color: '0e8a16', description: 'iDroid Bot: fixed in a release newer than the report' },
    fixed_on_main: { name: 'triage:fixed-on-main', color: 'c2e0c6', description: 'iDroid Bot: fixed on main, waiting for a release' },
    unsupported: { name: 'triage:unsupported', color: 'e4e669', description: 'iDroid Bot: the device is below what iDroid needs' },
    feature_request: { name: 'triage:feature', color: 'a2eeef', description: 'iDroid Bot: an idea or a request, for Discussions' },
    question: { name: 'triage:question', color: 'd876e3', description: 'iDroid Bot: a question, for Discussions' },
    invalid: { name: 'triage:invalid', color: 'e4e669', description: 'iDroid Bot: nothing to act on' },
    error: { name: 'triage:error', color: 'b60205', description: 'iDroid Bot: triage run failed; re-run the workflow' },
};
const TRIAGE_LABEL_NAMES = Object.values(TRIAGE_LABELS).map(label => label.name);
const LOGS_LABEL = { name: 'needs-logs', color: 'FBCA04', description: 'A bug report waiting for its logs' };
// What counts as logs given; the same test as the needs-logs sweep in issues.yml.
const LOGS = /(github\.com\/user-attachments\/files\/|github\.com\/[^/ ]+\/[^/ ]+\/files\/|gist\.github\.com\/|\.zip\b)/i;
const ATTACHMENT = /https:\/\/github\.com\/user-attachments\/files\/\d+\/[^\s)\]>"'`]+/g;
// The issue form's fields (ISSUE_TEMPLATE/bug.yml), as GitHub renders them.
const FIELDS = {
    version: 'App version',
    device: 'Phone, processor, Android version',
    stage: 'Where it goes wrong',
    what: 'What happens',
    logs: 'Logs',
};
const LOGS_REQUEST = `This report has no logs yet, and without them we can hardly tell what went wrong. After the problem, before opening the app again: long-press iDroid's icon → **Settings** → **Share logs**, and drop the ZIP file into a comment here (or edit it into the issue).

Please also read the [known issues](https://github.com/tiann/iDroid/blob/main/KNOWN-ISSUES.md): most stuck first boots are answered there. A report still without logs after a week is closed automatically; it can be reopened with them.`;

function hash(value) {
    return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function isBot(user) {
    return user?.type === 'Bot' || Boolean(user?.login && user.login.endsWith('[bot]'));
}

function botLogins(env) {
    return (env.TRIAGE_BOT_LOGINS || 'github-actions[bot]').split(',').map(login => login.trim()).filter(Boolean);
}

function isOurBot(user, env) {
    return isBot(user) && botLogins(env).includes(user.login);
}

function labelNames(issue) {
    return (issue.labels || []).map(label => typeof label === 'string' ? label : label.name);
}

function clip(text, limit) {
    const value = text ?? '';
    return value.length > limit ? `${value.slice(0, limit)}\n[… ${value.length - limit} more characters]` : value;
}

// The reporter's own words are what a new triage answers; others' comments are context only.
function authorComments(issue, comments) {
    return comments.filter(comment => !isBot(comment.user) && comment.user?.login === issue.user?.login);
}

// The title counts as its author last wrote it (timeline.authorTitle): the author correcting
// it asks for a new triage, a maintainer tidying it does not.
function inputId(issue, comments, title = issue.title) {
    return hash([
        VERSION, title ?? '', issue.body ?? '',
        authorComments(issue, comments).map(comment => [comment.id, comment.body ?? '']),
    ]);
}

// A triage comment is "pending" while the closing it announces has not happened yet; it is
// rewritten as "closed" once it has. A pending one does not count as a published triage: a
// run by hand finishes it, in the same comment.
function marker(id, state = 'done') {
    return `<!-- ${MARKER}:v${VERSION}:${id}${state === 'done' ? '' : `:${state}`} -->`;
}

function triageComments(comments, env) {
    return comments.filter(comment =>
        isOurBot(comment.user, env)
        && (comment.body || '').includes(SIGNATURE)
        && (comment.body || '').includes(`<!-- ${MARKER}:`)
    ).sort((left, right) =>
        Date.parse(right.created_at || 0) - Date.parse(left.created_at || 0) || right.id - left.id
    );
}

function hasTriage(comments, id, env) {
    return triageComments(comments, env).some(comment =>
        comment.body.includes(marker(id)) || comment.body.includes(marker(id, 'closed')));
}

function pendingTriage(comments, id, env) {
    return triageComments(comments, env).find(comment => comment.body.includes(marker(id, 'pending')));
}

function hasLogs(issue, comments) {
    return LOGS.test(issue.body || '') || authorComments(issue, comments).some(comment => LOGS.test(comment.body || ''));
}

function attachments(issue, comments) {
    const texts = [issue.body || '', ...authorComments(issue, comments).map(comment => comment.body || '')];
    const urls = texts.flatMap(text => text.match(ATTACHMENT) || []);
    return [...new Set(urls)].slice(0, MAX_ATTACHMENTS);
}

function parseFields(body) {
    const fields = {};
    for (const [key, heading] of Object.entries(FIELDS)) {
        const escaped = heading.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const match = new RegExp(`^###[ \\t]*${escaped}[ \\t]*$([\\s\\S]*?)(?=^###\\s|(?![\\s\\S]))`, 'm').exec(body || '');
        const value = match ? match[1].trim() : '';
        fields[key] = value && value !== '_No response_' ? clip(value, MAX_COMMENT_CONTEXT) : null;
    }
    return fields;
}

function closedByBot(issue, env) {
    return issue.state === 'closed' && isOurBot(issue.closed_by, env);
}

// The bot (a triage, or the week-without-logs sweep) closed it, and its author wrote since.
function reopenable(issue, comments, env) {
    if (!closedByBot(issue, env)) return false;
    const closedAt = Date.parse(issue.closed_at || 0);
    return authorComments(issue, comments).some(comment => Date.parse(comment.created_at || 0) > closedAt);
}

function skipReason(issue, comments, { skipError = false, env = process.env, timeline } = {}) {
    if (issue.pull_request) return 'it is a pull request';
    if (isBot(issue.user)) return 'a bot opened it';
    if (PROJECT.includes(issue.author_association)) return 'the project opened it';
    if (issue.locked) return 'it is locked';
    const labels = labelNames(issue);
    if (labels.includes('bot-skip')) return 'it has the bot-skip label';
    if (skipError && labels.includes(TRIAGE_LABELS.error.name)) return `it has the ${TRIAGE_LABELS.error.name} label`;
    if (comments.some(comment => !isBot(comment.user) && PROJECT.includes(comment.author_association))) {
        return 'the project has answered in the thread';
    }
    if (timeline?.tracking) return TRACKING;
    if (triageComments(comments, env).length >= MAX_ROUNDS) return `it was triaged ${MAX_ROUNDS} times already`;
    if (issue.state !== 'open') return reopenable(issue, comments, env) ? null : 'it is closed';
    // Only a person can reopen what the bot closed (its author cannot): leave that to them.
    if (timeline?.reopenedByPerson) return 'a person reopened it after the bot closed it';
    return null;
}

function parseNumber(value) {
    if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0 ? value : null;
    if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
        const parsed = Number(value.trim());
        return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
    }
    return null;
}

function parsePositiveInt(value, fallback, label) {
    if (value === undefined || value === null || String(value).trim() === '') return fallback;
    const parsed = parseNumber(String(value));
    if (!parsed) throw new Error(`Invalid ${label}`);
    return parsed;
}

function issueRequest(context, env = process.env) {
    const raw = env.ISSUE_NUMBER !== undefined && String(env.ISSUE_NUMBER).trim() !== ''
        ? env.ISSUE_NUMBER
        : context.payload?.issue?.number;
    const number = parseNumber(typeof raw === 'number' ? raw : String(raw ?? ''));
    if (!number) throw new Error('Invalid issue number');
    return { ...context.repo, issue_number: number };
}

function skip(core, reason) {
    core.info(`Skipping issue triage: ${reason}.`);
    core.setOutput('skip_reason', reason);
    return { skipped: true, reason };
}

async function listComments(github, repo, number) {
    return github.paginate(github.rest.issues.listComments, { ...repo, issue_number: number, per_page: 100 });
}

// GraphQL names a bot without the "[bot]" REST adds to its login.
function sameLogin(left, right) {
    const plain = login => String(login ?? '').replace(/\[bot\]$/, '');
    return Boolean(left) && plain(left) === plain(right);
}

// What only the issue's timeline tells, in one query:
// - tracking: other issues were closed as duplicates of this one. It tracks a problem for
//   all of them, and only a person may decide what happens to it.
// - reopenedByPerson: the last closing was the bot's (a triage, or the week without logs),
//   and someone other than the bot reopened it since.
// - authorTitle: the title as its author last wrote it, through any renaming by others.
async function readTimeline(github, request, issue, env) {
    const data = await github.graphql(`query($owner: String!, $repo: String!, $number: Int!) {
        repository(owner: $owner, name: $repo) {
            issue(number: $number) {
                timelineItems(last: 100, itemTypes: [MARKED_AS_DUPLICATE_EVENT, CLOSED_EVENT, REOPENED_EVENT, RENAMED_TITLE_EVENT]) {
                    nodes {
                        __typename
                        ... on MarkedAsDuplicateEvent { canonical { ... on Issue { number } } }
                        ... on ClosedEvent { actor { login } }
                        ... on ReopenedEvent { actor { login } }
                        ... on RenamedTitleEvent { actor { login } previousTitle currentTitle }
                    }
                }
            }
        }
    }`, { owner: request.owner, repo: request.repo, number: request.issue_number });
    const nodes = data?.repository?.issue?.timelineItems?.nodes ?? [];
    const bot = login => botLogins(env).some(name => sameLogin(name, login));
    let tracking = false;
    let closedByBotLast = false;
    let reopenedByPerson = false;
    let authorTitle = null;
    for (const node of nodes) {
        if (node?.__typename === 'MarkedAsDuplicateEvent') {
            tracking ||= node.canonical?.number === request.issue_number;
        } else if (node?.__typename === 'ClosedEvent') {
            closedByBotLast = bot(node.actor?.login);
            reopenedByPerson = false;
        } else if (node?.__typename === 'ReopenedEvent') {
            reopenedByPerson = closedByBotLast && !bot(node.actor?.login);
        } else if (node?.__typename === 'RenamedTitleEvent') {
            authorTitle ??= node.previousTitle;
            if (sameLogin(node.actor?.login, issue.user?.login)) authorTitle = node.currentTitle;
        }
    }
    return { tracking, reopenedByPerson, authorTitle: authorTitle ?? issue.title };
}

async function loadIssue(github, request, env) {
    const { data: issue } = await github.rest.issues.get(request);
    const comments = await listComments(github, { owner: request.owner, repo: request.repo }, request.issue_number);
    return { issue, comments, timeline: await readTimeline(github, request, issue, env) };
}

function threadId(thread) {
    return inputId(thread.issue, thread.comments, thread.timeline.authorTitle);
}

async function needsTriage(github, repo, issue, env, options = {}) {
    if (issue.pull_request) return { eligible: false, reason: 'it is a pull request' };
    let live = issue;
    // A listing leaves closed_by out; only a closed issue needs it.
    if (live.state !== 'open' && live.closed_by === undefined) {
        ({ data: live } = await github.rest.issues.get({ ...repo, issue_number: issue.number }));
    }
    if (live.state !== 'open' && !closedByBot(live, env)) return { eligible: false, reason: 'it is closed' };
    const comments = await listComments(github, repo, live.number);
    // What the issue and its comments settle is checked before the timeline is asked.
    const early = skipReason(live, comments, { ...options, env });
    if (early) return { eligible: false, reason: early };
    // The sweep answers reporters. An issue it never triaged (one older than the triage, or
    // whose event was missed) is taken up when it is new or its author wrote in the window,
    // not because someone else commented on it.
    if (options.since && !triageComments(comments, env).length
        && Date.parse(live.created_at || 0) < Date.parse(options.since)
        && !authorComments(live, comments).some(comment => Date.parse(comment.created_at || 0) >= Date.parse(options.since))) {
        return { eligible: false, reason: 'nothing new from its author' };
    }
    const timeline = await readTimeline(github, { ...repo, issue_number: live.number }, live, env);
    const reason = skipReason(live, comments, { ...options, env, timeline });
    if (reason) return { eligible: false, reason };
    if (hasTriage(comments, threadId({ issue: live, comments, timeline }), env)) {
        return { eligible: false, reason: 'these inputs have already been triaged' };
    }
    return { eligible: true };
}

async function discoverTriage({ github, context, core, env = process.env, now = Date.now() }) {
    const select = (issues, skipped) => {
        if (!issues.length) core.info('No issue needs triage.');
        core.setOutput('issues', JSON.stringify(issues));
        return { issues, skipped };
    };
    const one = async (number, options) => {
        const { data: issue } = await github.rest.issues.get({ ...context.repo, issue_number: number });
        const check = await needsTriage(github, context.repo, issue, env, options);
        core.info(check.eligible ? `Selected issue #${number} for triage.` : `Skipping issue #${number}: ${check.reason}.`);
        return select(check.eligible ? [number] : [], check.eligible ? [] : [{ number, reason: check.reason }]);
    };

    const raw = env.ISSUE_NUMBER === undefined || env.ISSUE_NUMBER === null ? '' : String(env.ISSUE_NUMBER).trim();
    if (raw) {
        const number = parseNumber(raw);
        if (!number) throw new Error('Invalid issue number');
        return one(number, { skipError: false });
    }

    if (context.eventName === 'issues') {
        const issue = context.payload.issue;
        const number = parseNumber(issue?.number);
        if (!number) throw new Error('Invalid issue number');
        // An edit or a reopening by someone else (a maintainer retitling it) asks nothing new.
        if (context.payload.action !== 'opened' && context.payload.sender?.login !== issue.user?.login) {
            const reason = `${context.payload.action} by someone other than its author`;
            core.info(`Skipping issue #${number}: ${reason}.`);
            return select([], [{ number, reason }]);
        }
        return one(number, { skipError: true });
    }

    const limit = parsePositiveInt(env.MAX_TRIAGES_PER_SWEEP, DEFAULT_MAX_TRIAGES, 'MAX_TRIAGES_PER_SWEEP');
    const hours = parsePositiveInt(env.SWEEP_HOURS, DEFAULT_SWEEP_HOURS, 'SWEEP_HOURS');
    const since = new Date(now - hours * 3600 * 1000).toISOString();
    const issues = await github.paginate(github.rest.issues.listForRepo, {
        ...context.repo,
        state: 'all',
        since,
        sort: 'updated',
        direction: 'desc',
        per_page: 100,
    });
    const selected = [];
    const skipped = [];
    for (const issue of issues) {
        if (issue.pull_request) continue;
        if (selected.length >= limit) {
            core.info(`Reached the sweep's cap (${limit}); the rest wait for the next sweep.`);
            break;
        }
        const check = await needsTriage(github, context.repo, issue, env, { skipError: true, since });
        if (check.eligible) {
            selected.push(issue.number);
            core.info(`Selected issue #${issue.number} for triage.`);
        } else {
            skipped.push({ number: issue.number, reason: check.reason });
        }
    }
    return select(selected, skipped);
}

async function listReleases(github, repo) {
    const { data } = await github.rest.repos.listReleases({ ...repo, per_page: 20 });
    return data.filter(release => !release.draft).map(release => ({
        tag: release.tag_name,
        published_at: release.published_at,
        prerelease: release.prerelease,
        url: release.html_url,
    }));
}

async function prepareTriage({ github, context, core, env = process.env }) {
    core.setOutput('should_triage', 'false');
    const request = issueRequest(context, env);
    const thread = await loadIssue(github, request, env);
    const { issue, comments, timeline } = thread;
    // Another run may have triaged this issue, or failed at it, since the discovery.
    const reason = skipReason(issue, comments, { skipError: env.RETRY_ERROR !== 'true', env, timeline });
    if (reason) return skip(core, reason);
    const id = threadId(thread);
    if (hasTriage(comments, id, env)) return skip(core, 'these inputs have already been triaged');

    // A pending triage of these same inputs is this one's failed attempt, not an earlier answer.
    const earlier = triageComments(comments, env).filter(comment => !comment.body.includes(marker(id, 'pending')));
    const previous = earlier[0];
    const snapshot = {
        version: VERSION,
        repository: `${request.owner}/${request.repo}`,
        input_id: id,
        mode: issue.state !== 'open' ? 'after_close' : earlier.length ? 'follow_up' : 'initial',
        issue: {
            number: issue.number,
            title: issue.title,
            body: clip(issue.body, MAX_BODY),
            author: issue.user?.login ?? '',
            state: issue.state,
            created_at: issue.created_at,
            closed_at: issue.closed_at ?? null,
            labels: labelNames(issue),
            url: issue.html_url,
        },
        fields: parseFields(issue.body),
        has_logs: hasLogs(issue, comments),
        attachments: attachments(issue, comments),
        comments: comments.filter(comment => !isBot(comment.user)).map(comment => ({
            author: comment.user?.login ?? '',
            by_reporter: comment.user?.login === issue.user?.login,
            association: comment.author_association,
            created_at: comment.created_at,
            body: clip(comment.body, MAX_COMMENT_CONTEXT),
        })),
        previous_triage: previous ? { created_at: previous.created_at, body: clip(previous.body, MAX_COMMENT_CONTEXT) } : null,
        releases: await listReleases(github, context.repo),
    };
    const dir = path.join(env.RUNNER_TEMP, 'idroid-issue-triage');
    fs.mkdirSync(dir, { recursive: true });
    const contextPath = path.join(dir, 'context.json');
    fs.writeFileSync(contextPath, JSON.stringify(snapshot, null, 2));
    core.setOutput('dir', dir);
    core.setOutput('context_path', contextPath);
    core.setOutput('should_triage', 'true');
    return snapshot;
}

function requireObject(value, label) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be an object`);
}

function requireText(value, label) {
    if (typeof value !== 'string' || !value.trim()) throw new Error(`${label} must be non-empty text`);
}

function requireTexts(value, label) {
    if (!Array.isArray(value)) throw new Error(`${label} must be an array`);
    value.forEach((item, index) => requireText(item, `${label}[${index}]`));
}

function validateResult(raw, { number, releases }) {
    let result;
    try {
        // One fence around the object is tolerated; anything else around it is not.
        result = JSON.parse(raw.trim().replace(/^```(?:json)?\s*\n([\s\S]*)\n```$/, '$1'));
    } catch {
        throw new Error('The result is not JSON');
    }
    requireObject(result, 'result');
    if (!LANGUAGES.includes(result.language)) throw new Error('language must be en or zh');
    if (!CATEGORIES.includes(result.category)) throw new Error('category is invalid');
    if (!CONFIDENCES.includes(result.confidence)) throw new Error('confidence is invalid');
    requireText(result.summary, 'summary');
    requireTexts(result.evidence, 'evidence');
    requireText(result.comment, 'comment');
    if (result.comment.length > MAX_COMMENT) throw new Error(`comment is longer than ${MAX_COMMENT} characters`);
    if (typeof result.needs_logs !== 'boolean') throw new Error('needs_logs must be true or false');
    if (result.reported_version !== null && typeof result.reported_version !== 'string') {
        throw new Error('reported_version must be text or null');
    }
    if (!Array.isArray(result.references) || result.references.length > 20
        || !result.references.every(reference => Number.isSafeInteger(reference) && reference > 0)) {
        throw new Error('references must be at most 20 issue numbers');
    }
    if (result.category === 'duplicate') {
        if (!Number.isSafeInteger(result.duplicate_of) || result.duplicate_of < 1) throw new Error('duplicate_of must be an issue number');
        if (result.duplicate_of === number) throw new Error('An issue cannot be a duplicate of itself');
    } else if (result.duplicate_of !== null) {
        throw new Error('duplicate_of is only for a duplicate');
    }
    if (result.category === 'fixed') {
        if (!releases.some(release => release.tag === result.fixed_in)) throw new Error('fixed_in must name a published release');
    } else if (result.category === 'fixed_on_main') {
        if (result.fixed_in !== 'main') throw new Error('fixed_in must be main for fixed_on_main');
    } else if (result.fixed_in !== null) {
        throw new Error('fixed_in is only for fixed and fixed_on_main');
    }
    if (CLOSE_REASONS[result.category] && result.confidence === 'high' && !result.evidence.length) {
        throw new Error('A high-confidence answer that closes needs evidence');
    }
    return result;
}

function closableCategories(env) {
    const raw = env.TRIAGE_CLOSE === undefined || env.TRIAGE_CLOSE === null ? '' : String(env.TRIAGE_CLOSE).trim();
    if (!raw) return Object.keys(CLOSE_REASONS);
    if (raw === 'none') return [];
    const categories = raw.split(',').map(category => category.trim()).filter(Boolean);
    for (const category of categories) {
        if (!CLOSE_REASONS[category]) throw new Error(`Invalid ISSUE_TRIAGE_CLOSE category: ${category}`);
    }
    return categories;
}

function parseVersion(value) {
    const match = /^v?(\d+(?:\.\d+)*)$/.exec(String(value ?? '').trim());
    return match ? match[1].split('.').map(Number) : null;
}

function compareVersions(left, right) {
    const a = parseVersion(left);
    const b = parseVersion(right);
    if (!a || !b) return null;
    for (let index = 0; index < Math.max(a.length, b.length); index++) {
        const difference = (a[index] ?? 0) - (b[index] ?? 0);
        if (difference) return Math.sign(difference);
    }
    return 0;
}

function olderThan(reported, release) {
    return compareVersions(reported, release) === -1;
}

// The version the form gives, read the way a person would only where it is unambiguous:
// "0.6", "v0.7.1", "V.0.7.1", "iDroid 0.6". Anything else ("0.71", "0,5", "latest") is null.
function formVersion(body) {
    const text = (parseFields(body).version ?? '').replace(/^idroid\s+/i, '').replace(/^v\.?\s*/i, '');
    return parseVersion(text) ? text : null;
}

// "fixed" closes only what the report itself shows to be older than the release: the form's
// version, readable, older than the fix, and the same as the one the model went by. A model
// that misread the version, or a report that gives none, leaves the issue open.
function fixedForReport(result, issue) {
    const reported = formVersion(issue.body);
    return reported !== null && olderThan(reported, result.fixed_in)
        && compareVersions(reported, result.reported_version) === 0;
}

// What the answer does to the live issue. Everything here is checked again, whatever the
// model said: a medium or low confidence, a category ISSUE_TRIAGE_CLOSE leaves out, a
// duplicate of an issue that is not tracking anything, or a fix the report does not show to
// be newer than its version only comments and labels.
function decide(result, live, target, env) {
    let close = Boolean(CLOSE_REASONS[result.category]) && result.confidence === 'high'
        && closableCategories(env).includes(result.category);
    if (close && result.category === 'duplicate' && !(target.state === 'open' || target.state_reason === 'completed')) {
        close = false;
    }
    if (close && result.category === 'fixed' && !fixedForReport(result, live.issue)) close = false;
    const wasClosed = live.issue.state !== 'open';
    const logs = close || hasLogs(live.issue, live.comments) || !result.needs_logs ? 'remove' : 'add';
    return {
        close: close && !wasClosed,
        keepClosed: close && wasClosed,
        reopen: !close && wasClosed,
        stateReason: CLOSE_REASONS[result.category] ?? null,
        label: TRIAGE_LABELS[result.category].name,
        logs,
    };
}

function sanitize(text, repository) {
    const allowed = `https://github.com/${repository}`;
    return text
        .replaceAll(SIGNATURE, 'iDroid Bot')
        // No raw HTML: no hidden markers, no images loaded from elsewhere.
        .replace(/</g, '&lt;')
        // No notifications: GitHub notifies whoever an @name names.
        .replace(/(^|[^\w`])@(?=[A-Za-z0-9])/g, '$1@\u200b')
        // Links go to this repository only; anything else stays visible but not clickable.
        .replace(/\b(?:https?:\/\/|www\.)[^\s)\]>`]+/g, url => url === allowed || url.startsWith(`${allowed}/`)
            || url.startsWith(`${allowed}#`) ? url : `\`\`${url}\`\``);
}

const TEXT = {
    en: {
        categories: {
            bug: 'bug report', needs_info: 'needs more information', duplicate: 'duplicate', fixed: 'fixed in a release',
            fixed_on_main: 'fixed on main', unsupported: 'device not supported', feature_request: 'feature request',
            question: 'question', invalid: 'nothing to act on',
        },
        confidence: { high: 'high', medium: 'medium', low: 'low' },
        footer: (category, confidence) =>
            `<sub>Automated triage by iDroid Bot: ${category}, ${confidence} confidence. A maintainer may change it.</sub>`,
        verb: kept => kept ? 'This stays closed' : 'Closing',
        close: {
            duplicate: ({ verb, duplicate }) => `${verb} as a duplicate of #${duplicate}, where this is followed; please follow it there. If yours is a different problem, reply here with logs and it will be looked at again.`,
            fixed: ({ verb, release }) => `${verb} as fixed in [${release.tag}](${release.url}). If it still happens on ${release.tag}, reply here with new logs and it will be looked at again.`,
            invalid: ({ verb }) => `${verb}, as there is nothing here to act on yet. If iDroid fails for you, reply here with what happens and the logs, and it will be looked at again.`,
            unsupported: ({ verb, links }) => `${verb}, as this device is below what iDroid needs (see the [known issues](${links.known})). If that is wrong, reply here with the logs and it will be looked at again.`,
            feature_request: ({ verb, links }) => `${verb} here: ideas go to [Discussions](${links.ideas}), as the issue form says.`,
            question: ({ verb, links }) => `${verb} here: questions go to [Discussions](${links.questions}), as the issue form says.`,
        },
    },
    zh: {
        categories: {
            bug: 'bug 报告', needs_info: '需要更多信息', duplicate: '重复', fixed: '已在发布版修复',
            fixed_on_main: '已在 main 修复', unsupported: '设备不支持', feature_request: '功能建议',
            question: '使用问题', invalid: '没有可处理的内容',
        },
        confidence: { high: '高', medium: '中', low: '低' },
        footer: (category, confidence) =>
            `<sub>iDroid Bot 自动分流：${category}，置信度${confidence}。维护者可能会调整这一结论。</sub>`,
        verb: kept => kept ? '继续保持关闭' : '关闭',
        close: {
            duplicate: ({ verb, duplicate }) => `${verb}：与 #${duplicate} 是同一个问题，请在那里跟进。如果你遇到的是不同的问题，请在这里回复并附上日志，会重新评估。`,
            fixed: ({ verb, release }) => `${verb}：已在 [${release.tag}](${release.url}) 修复。如果在 ${release.tag} 上仍然出现，请在这里回复并附上新的日志，会重新评估。`,
            invalid: ({ verb }) => `${verb}：这里还没有可以处理的内容。如果 iDroid 出了问题，请在这里回复具体现象并附上日志，会重新评估。`,
            unsupported: ({ verb, links }) => `${verb}：这台设备达不到 iDroid 的要求（见[已知问题](${links.known})）。如果判断有误，请在这里回复并附上日志，会重新评估。`,
            feature_request: ({ verb, links }) => `${verb}：功能建议请发到 [Discussions](${links.ideas})，issue 表单里也这样说明。`,
            question: ({ verb, links }) => `${verb}：使用问题请发到 [Discussions](${links.questions})，issue 表单里也这样说明。`,
        },
    },
};

// A pending comment goes up before the closing it would announce, so it says nothing of it.
function renderComment(result, decision, { id, repository, releases }, { pending = false } = {}) {
    const text = TEXT[result.language];
    const parts = [sanitize(result.comment.trim(), repository)];
    const closes = !pending && (decision.close || decision.keepClosed);
    if (closes) {
        const release = releases.find(item => item.tag === result.fixed_in);
        parts.push(text.close[result.category]({
            verb: text.verb(decision.keepClosed),
            duplicate: result.duplicate_of,
            release,
            links: {
                known: `https://github.com/${repository}/blob/main/KNOWN-ISSUES.md`,
                ideas: `https://github.com/${repository}/discussions/categories/ideas`,
                questions: `https://github.com/${repository}/discussions/categories/q-a`,
            },
        }));
    }
    parts.push(text.footer(text.categories[result.category], text.confidence[result.confidence]));
    parts.push(`${marker(id, pending ? 'pending' : closes ? 'closed' : 'done')}\n${SIGNATURE}`);
    return parts.join('\n\n');
}

async function ensureLabel(github, request, label) {
    try {
        await github.rest.issues.createLabel({ owner: request.owner, repo: request.repo, ...label });
    } catch (error) {
        if (error.status !== 422) throw error;
    }
}

// Labels are a view of the triage; never fail a published triage over them.
async function syncLabels(github, request, core, issue, { label, logs }) {
    const current = new Set(labelNames(issue));
    try {
        for (const name of TRIAGE_LABEL_NAMES) {
            if (name === label || !current.has(name)) continue;
            try {
                await github.rest.issues.removeLabel({ ...request, name });
            } catch (error) {
                if (error.status !== 404) throw error;
            }
        }
        const add = [];
        if (label && !current.has(label)) {
            await ensureLabel(github, request, Object.values(TRIAGE_LABELS).find(item => item.name === label));
            add.push(label);
        }
        if (logs === 'add' && !current.has(LOGS_LABEL.name)) {
            await ensureLabel(github, request, LOGS_LABEL);
            add.push(LOGS_LABEL.name);
        }
        if (add.length) await github.rest.issues.addLabels({ ...request, labels: add });
        if (logs === 'remove' && current.has(LOGS_LABEL.name)) {
            try {
                await github.rest.issues.removeLabel({ ...request, name: LOGS_LABEL.name });
            } catch (error) {
                if (error.status !== 404) throw error;
            }
        }
    } catch (error) {
        core.warning(`Could not update the triage labels: ${error.message}`);
    }
}

async function closeIssue(github, issue, stateReason, target) {
    await github.graphql(`mutation($issue: ID!, $reason: IssueClosedStateReason!, $duplicate: ID) {
        closeIssue(input: { issueId: $issue, stateReason: $reason, duplicateIssueId: $duplicate }) { issue { number } }
    }`, { issue: issue.node_id, reason: stateReason, duplicate: stateReason === 'DUPLICATE' ? target.node_id : null });
}

async function loadTarget(github, repo, number) {
    let target;
    try {
        ({ data: target } = await github.rest.issues.get({ ...repo, issue_number: number }));
    } catch (error) {
        if (error.status === 404 || error.status === 410) throw new Error(`duplicate_of #${number} does not exist`);
        throw error;
    }
    if (target.pull_request) throw new Error(`duplicate_of #${number} is a pull request`);
    return target;
}

function readSnapshot(request, env) {
    const file = path.join(env.TRIAGE_DIR || '', 'context.json');
    if (!env.TRIAGE_DIR || !fs.existsSync(file)) return null;
    const snapshot = JSON.parse(fs.readFileSync(file, 'utf8'));
    // The model ran beside this file and could have changed it: only the issue's number and
    // the input id are taken from it, and the id is checked against the live issue.
    if (snapshot.version !== VERSION || snapshot.repository !== `${request.owner}/${request.repo}`
        || snapshot.issue?.number !== request.issue_number || typeof snapshot.input_id !== 'string') {
        throw new Error('Invalid or modified triage context');
    }
    return snapshot;
}

// The title the model read counts too: whoever changed it, the answer may rest on the old one.
// (A changed snapshot title only makes the answer stale, never publishes anything.)
function staleReason(live, snapshot, env) {
    return skipReason(live.issue, live.comments, { env, timeline: live.timeline })
        ?? (threadId(live) !== snapshot.input_id || live.issue.title !== snapshot.issue.title
            ? 'the issue changed during triage' : null)
        ?? (hasTriage(live.comments, snapshot.input_id, env) ? 'these inputs have already been triaged' : null);
}

async function publishTriage({ github, context, core, env = process.env }) {
    core.setOutput('published', 'false');
    const request = issueRequest(context, env);
    const snapshot = readSnapshot(request, env);
    if (!snapshot) return skip(core, 'nothing was triaged');
    const live = await loadIssue(github, request, env);
    const reason = staleReason(live, snapshot, env);
    if (reason) return skip(core, reason);

    const resultPath = path.join(env.TRIAGE_DIR, 'result.json');
    const raw = fs.existsSync(resultPath) ? fs.readFileSync(resultPath, 'utf8') : '';
    if (!raw.trim()) throw new Error('The model gave no answer');
    const releases = await listReleases(github, context.repo);
    const result = validateResult(raw, { number: request.issue_number, releases });
    const target = result.category === 'duplicate' ? await loadTarget(github, context.repo, result.duplicate_of) : null;
    const decision = decide(result, live, target, env);
    const parts = { id: snapshot.input_id, repository: `${request.owner}/${request.repo}`, releases };
    const body = renderComment(result, decision, parts);

    // The last freshness check stays next to the writes.
    const latest = await loadIssue(github, request, env);
    const latestReason = staleReason(latest, snapshot, env);
    if (latestReason) return skip(core, latestReason);
    // A pending comment of these inputs is an earlier attempt whose closing failed: it is
    // finished in place rather than answered again.
    const pending = pendingTriage(latest.comments, snapshot.input_id, env);
    const repo = { owner: request.owner, repo: request.repo };
    const write = async (text, existing) => existing
        ? (await github.rest.issues.updateComment({ ...repo, comment_id: existing.id, body: text })).data
        : (await github.rest.issues.createComment({ ...request, body: text })).data;
    if (decision.reopen) await github.rest.issues.update({ ...request, state: 'open' });
    let comment;
    if (decision.close) {
        // The comment announces the closing only once it has happened. If closing fails, the
        // comment stays pending (it says nothing of closing), the run fails and is marked
        // triage:error, and a run by hand finishes it.
        comment = await write(renderComment(result, decision, parts, { pending: true }), pending);
        await syncLabels(github, request, core, latest.issue, decision);
        await closeIssue(github, latest.issue, decision.stateReason, target);
        comment = await write(body, comment);
    } else {
        comment = await write(body, pending);
        await syncLabels(github, request, core, latest.issue, decision);
    }
    core.setOutput('published', 'true');
    core.setOutput('comment_url', comment.html_url);
    const outcome = decision.close ? 'closed' : decision.keepClosed ? 'kept closed' : decision.reopen ? 'reopened' : 'left open';
    core.setOutput('category', result.category);
    core.setOutput('outcome', outcome);
    await core.summary.addRaw(`#${request.issue_number}: ${result.category} (${result.confidence}), ${outcome}\n\n${body}`).write();
    return { comment, decision, result };
}

// Runs only when a triage of these inputs failed. An issue that changed since, or that the
// project has answered, belongs to another run or to a person.
async function markTriageError({ github, context, core, env = process.env }) {
    const request = issueRequest(context, env);
    const live = await loadIssue(github, request, env);
    // A snapshot the model broke must not keep the error label off, or the sweeps retry forever.
    let snapshot = null;
    try {
        snapshot = readSnapshot(request, env);
    } catch (error) {
        core.warning(`Ignoring the triage context: ${error.message}`);
    }
    const reason = skipReason(live.issue, live.comments, { env, timeline: live.timeline })
        ?? (snapshot && threadId(live) !== snapshot.input_id ? 'the issue changed since the failed triage' : null);
    if (reason) return skip(core, reason);
    const ask = live.issue.state === 'open' && !hasLogs(live.issue, live.comments)
        && !live.comments.some(comment => isOurBot(comment.user, env) && (comment.body || '').includes(LOGS_REQUEST_MARKER));
    await syncLabels(github, request, core, live.issue, { label: TRIAGE_LABELS.error.name, logs: ask ? 'add' : 'keep' });
    // Without a triage, a report without logs still gets the request the issue form promises.
    if (ask) {
        await github.rest.issues.createComment({ ...request, body: `${LOGS_REQUEST}\n\n${LOGS_REQUEST_MARKER}\n${SIGNATURE}` });
    }
    return { labeled: TRIAGE_LABELS.error.name, askedForLogs: ask };
}

module.exports = {
    TRIAGE_LABELS, CLOSE_REASONS, inputId, marker, hasTriage, parseFields, attachments, skipReason, olderThan,
    sanitize, validateResult, decide, renderComment, discoverTriage, prepareTriage, publishTriage, markTriageError,
};
