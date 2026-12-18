// Run with Node.js 18+: node --test tests/recovery-phone-setup-page.test.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const pages = new URL('../src/Jellyfin.Plugin.TwoFactorAuth/Pages/', import.meta.url);
const read = name => readFileSync(new URL(name, pages), 'utf8');
const setup = read('setup.html');
// The page answers in French here, so every text below must come from the
// bundle and not from the English fallback in the page.
const french = JSON.parse(read('translations/fr.json'));
const tr = key => {
    assert.equal(typeof french[key], 'string', `fr.json has ${key}`);
    return french[key];
};

// [#374] Run the Setup page's recovery contact code exactly as setup.html
// defines it: its named functions and the state variables of the phone and
// email cards.
function pageFunction(name) {
    const found = setup.match(new RegExp(`\\n( *)(?:async )?function ${name}\\([^)]*\\) \\{[\\s\\S]*?\\n\\1\\}`));
    return found ? found[0].trim() : null;
}
const phoneVariables = setup.match(/\n {8}var (?:phone|tfaPrompt|email)\w+ = [^\n]*;/g);
assert(phoneVariables && phoneVariables.length >= 3, 'setup.html declares the phone card state');
// Only the ids the markup declares exist: like a browser, the stub DOM
// gives null for any other.
const declared = new Set([...setup.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));

const FUNCTIONS = [
    'api', 'escapeHtml', 'mutateWithStepUp', 'tfaPromptForPassword', 'unlinkTelegram',
    'normalizePhone', 'validE164', 'clockText', 'minutesText', 'proofFailureText', 'loadPhone',
    'renderPhone', 'holdPhoneSend', 'refreshPhoneSend', 'phoneSendErrorText', 'sendPhoneCode',
    'confirmPhoneCode', 'removePhone', 'restartRequired', 'restartRequiredText', 'saveEmail',
    'confirmTelegramCode', 'conflictText', 'loadTelegram', 'unlinkTelegramClicked',
    'sendTelegramCode', 'showSavedEmail', 'unexpectedAnswer', 'unexpectedText', 'showsResult',
];
// A function the page lacks fails the tests that call it, and the check
// below, instead of the whole file.
const missing = FUNCTIONS.filter(name => !pageFunction(name));
const pageCode = phoneVariables.join('\n') + '\n' + FUNCTIONS.map(pageFunction).filter(Boolean).join('\n');

// The statement that binds a control, as setup.html writes it: one line
// naming the handler, or a function block closed at the same indentation.
function binding(id, type) {
    const start = new RegExp(`\\n( *)document\\.getElementById\\('${id}'\\)\\.addEventListener\\('${type}', `);
    const at = start.exec(setup);
    if (!at) return null;
    const from = at.index + 1;
    const lineEnd = setup.indexOf('\n', from);
    const line = setup.slice(from, lineEnd);
    if (line.trimEnd().endsWith(');')) return line.trim();
    const close = setup.indexOf(`\n${at[1]}});`, lineEnd);
    return close < 0 ? null : setup.slice(from, close + at[1].length + 4).trim();
}
const BINDINGS = [
    ['btnSaveEmail', 'click'], ['btnSendTelegram', 'click'], ['btnConfirmTelegram', 'click'],
    ['btnUnlinkTelegram', 'click'], ['btnSendPhoneCode', 'click'], ['btnConfirmPhone', 'click'],
    ['btnRemovePhone', 'click'], ['phoneCodeInput', 'keydown'],
];

const PASSWORD_REQUIRED = {status: 403, body: {message: 'Enter your current password to change recovery contacts.', stepUpRequired: true, passwordRequired: true}};
// With the recovery policy on, an account that also has a step-up factor.
const PASSWORD_AND_CODE = {status: 403, body: {message: 'Enter your current password to change recovery contacts.', stepUpRequired: true, passwordRequired: true, twoFactorRequired: true}};
// With the policy off: the usual step-up alone.
const CODE_REQUIRED = {status: 403, body: {message: 'A current authenticator or recovery code is required to modify two-factor settings.', stepUpRequired: true, twoFactorRequired: true}};
const PASSWORD_UNAVAILABLE = {status: 403, body: {message: 'Ask your administrator to change recovery contacts.', stepUpRequired: true, passwordUnavailable: true}};
const CONFLICT = {status: 409, body: {message: 'Your settings changed while saving. Try again.'}};
const RESTART = {status: 403, body: {message: 'Start the change again to confirm it.', restartRequired: true}};
const PHONE_SET = {verified: true, phoneMasked: '\u2022\u2022\u2022\u2022 23', smsEnabled: true};
const NO_PHONE = {verified: false, phoneMasked: '', smsEnabled: true};
const TELEGRAM_LINKED = {botConfigured: true, linked: true, chatIdMasked: '\u2022\u2022\u202242'};
const TELEGRAM_FREE = {botConfigured: true, linked: false, chatIdMasked: ''};

function fakeElement(tag = 'div') {
    const listeners = new Map();
    const parts = new Map();
    const classes = new Set();
    const element = {
        tag, style: {}, textContent: '', innerHTML: '', value: '', disabled: false, removed: false,
        children: [], focused: 0, attributes: {},
        classList: {add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c)},
        setAttribute(name, value) { element.attributes[name] = String(value); },
        appendChild(child) { element.children.push(child); return child; },
        remove() { element.removed = true; },
        focus() { element.focused++; },
        addEventListener(type, handler) {
            if (!listeners.has(type)) listeners.set(type, []);
            listeners.get(type).push(handler);
        },
        fire(type, event = {}) {
            for (const handler of listeners.get(type) || []) handler({target: element, ...event});
        },
        // The prompt reaches its own controls by data-act.
        querySelector(selector) {
            const act = /data-act="(\w+)"/.exec(selector);
            assert(act, `unexpected selector ${selector}`);
            if (!parts.has(act[1])) parts.set(act[1], fakeElement());
            return parts.get(act[1]);
        },
    };
    return element;
}

// answers holds what the server says to each request, in order: a body for
// a 200, or {status, body}. confirmAnswers is what the user picks in the
// styled confirm dialog, codeAnswer what the step-up code prompt gives back
// (null: the user cancelled it).
function page({answers = [], confirmAnswers = [], publicConfig = {passwordRecoveryEnabled: true}, codeAnswer = {code: '123456'}} = {}) {
    const elements = new Map();
    const requests = [];
    const codePrompts = [];
    const confirms = [];
    const logged = [];
    const touched = [];
    const intervals = new Map();
    let refreshes = 0;
    let now = 1_000_000;
    let nextTimer = 1;
    const keyListeners = [];
    const body = fakeElement('body');
    const trap = name => new Proxy({}, {get: () => { touched.push(name); return () => null; }});
    const context = {
        window: {_tfaPublicConfig: publicConfig},
        document: {
            body,
            getElementById(id) {
                if (!declared.has(id)) return null;
                if (!elements.has(id)) elements.set(id, fakeElement());
                return elements.get(id);
            },
            createElement: tag => fakeElement(tag),
            addEventListener: (type, handler) => keyListeners.push(handler),
            removeEventListener: (type, handler) => {
                const at = keyListeners.indexOf(handler);
                if (at >= 0) keyListeners.splice(at, 1);
            },
        },
        apiUrl: path => '/jf/' + path,
        getAuthHeaders: () => ({'Content-Type': 'application/json'}),
        proxyError: () => '',
        _tr: (key, fallback) => (key in french ? french[key] : fallback),
        Date: {now: () => now},
        setTimeout: () => 0,
        setInterval: handler => { const id = nextTimer++; intervals.set(id, handler); return id; },
        clearInterval: id => intervals.delete(id),
        localStorage: trap('localStorage'),
        sessionStorage: trap('sessionStorage'),
        console: new Proxy({}, {get: () => (...args) => logged.push(args)}),
        refreshFactors: async () => { refreshes++; },
        tfaPromptForCode: async opts => { codePrompts.push(opts); return codeAnswer && {...codeAnswer}; },
        tfaConfirm: async opts => { confirms.push(opts); return confirmAnswers.length ? confirmAnswers.shift() : true; },
        fetch: async (url, options) => {
            requests.push({url, method: options.method, body: options.body === undefined ? undefined : JSON.parse(options.body)});
            assert(answers.length, `unexpected request to ${url}`);
            const next = answers.shift();
            const {status, body: answer} = next && typeof next.status === 'number' ? next : {status: 200, body: next};
            return {ok: status >= 200 && status < 300, status, json: async () => answer};
        },
    };
    runInNewContext(pageCode, context);
    const el = id => context.document.getElementById(id);
    return {
        context, requests, codePrompts, confirms, logged, touched, el, intervals,
        get refreshes() { return refreshes; },
        // Runs the page's own statements that bind the contact controls.
        wire() {
            for (const [id, type] of BINDINGS) {
                const statement = binding(id, type);
                assert(statement, `setup.html binds ${type} on #${id}`);
                runInNewContext(statement, context);
            }
        },
        // The password prompt the page has open, if any.
        prompt() {
            const open = body.children.filter(child => !child.removed);
            assert.equal(open.length, 1, 'one password prompt is open');
            const card = open[0].children[0];
            return {
                overlay: open[0], html: card.innerHTML,
                input: card.querySelector('[data-act="password"]'),
                error: card.querySelector('[data-act="err"]'),
                ok: () => card.querySelector('[data-act="ok"]').fire('click'),
                cancel: () => card.querySelector('[data-act="cancel"]').fire('click'),
            };
        },
        advance(seconds) {
            now += seconds * 1000;
            for (const handler of [...intervals.values()]) handler();
        },
    };
}

const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(resolve => setImmediate(resolve)); };
const shown = element => element.style.display !== 'none' && element.style.display !== undefined && element.style.display !== '';

test('a contact change asks for the current password and sends it once, in the body only', async () => {
    const p = page({answers: [PASSWORD_REQUIRED, {removed: true}, NO_PHONE]});
    const done = p.context.removePhone();
    await settle();
    const prompt = p.prompt();
    assert.match(prompt.html, /<input type="password" data-act="password" autocomplete="current-password"/);
    assert.ok(prompt.html.includes(tr('tfa.setup.stepup.password_msg')));
    prompt.input.value = 'correct horse';
    prompt.ok();
    await done;
    assert.equal(p.requests.length, 3);
    assert.deepEqual(p.requests[0], {url: '/jf/TwoFactorAuth/Phone/Remove', method: 'POST', body: {}});
    assert.deepEqual(p.requests[1], {url: '/jf/TwoFactorAuth/Phone/Remove', method: 'POST', body: {CurrentPassword: 'correct horse'}});
    assert.equal(p.requests[2].url, '/jf/TwoFactorAuth/Phone');
    assert.equal(prompt.input.value, '', 'the prompt forgets the password');
    assert.ok(prompt.overlay.removed);
    assert.equal(p.codePrompts.length, 0, 'no code prompt unless the server asks for a factor too');
    assert.equal(p.refreshes, 0);
    assert.ok(!p.requests.some(r => r.url.includes('correct')), 'never in a URL');
    assert.deepEqual(p.touched, []);
    assert.deepEqual(p.logged, []);
    assert.equal(p.el('phoneSuccess').textContent, tr('tfa.setup.phone.removed'));
});

test('a wrong password says so and is not tried again', async () => {
    const p = page({answers: [PASSWORD_REQUIRED, PASSWORD_REQUIRED]});
    const done = p.context.removePhone();
    await settle();
    const prompt = p.prompt();
    prompt.input.value = 'wrong';
    prompt.ok();
    await done;
    assert.equal(p.requests.length, 2);
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.stepup.wrong_password'));
    assert.ok(p.el('phoneError').classList.contains('show'));
});

test('too many password attempts shows the wait the server gives, in minutes', async () => {
    const p = page({answers: [PASSWORD_REQUIRED, {status: 429, body: {message: 'Too many password attempts.', retryAfterSeconds: 90, stepUpRequired: true, passwordRequired: true}}]});
    const done = p.context.removePhone();
    await settle();
    const prompt = p.prompt();
    prompt.input.value = 'again';
    prompt.ok();
    await done;
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.stepup.password_wait').replace('{minutes}', '2'));
});

test('an empty password is refused in the prompt, and cancelling leaves no error', async () => {
    const p = page({answers: [PASSWORD_REQUIRED]});
    const done = p.context.removePhone();
    await settle();
    const prompt = p.prompt();
    prompt.ok();
    assert.equal(prompt.error.textContent, tr('tfa.setup.stepup.password_empty'));
    assert.ok(!prompt.overlay.removed);
    prompt.cancel();
    await done;
    assert.equal(p.requests.length, 1);
    assert.ok(!p.el('phoneError').classList.contains('show'));
});

test('with the policy off, a factor proves the change with a code alone', async () => {
    const p = page({answers: [CODE_REQUIRED, {removed: true}, NO_PHONE]});
    await p.context.removePhone();
    assert.equal(p.codePrompts.length, 1);
    assert.equal(p.refreshes, 1);
    assert.deepEqual(p.requests[1].body, {code: '123456'});
    assert.equal(p.context.document.body.children.length, 0, 'no password prompt');
});

test('Telegram unlinks with a POST whose body carries the proof', async () => {
    const p = page({answers: [PASSWORD_REQUIRED, {linked: false}]});
    const done = p.context.unlinkTelegram();
    await settle();
    const prompt = p.prompt();
    prompt.input.value = 'pw';
    prompt.ok();
    assert.deepEqual(await done, {linked: false});
    assert.deepEqual(p.requests.map(r => [r.method, r.url]), [
        ['POST', '/jf/TwoFactorAuth/Telegram/Unlink'], ['POST', '/jf/TwoFactorAuth/Telegram/Unlink'],
    ]);
    assert.deepEqual(p.requests[1].body, {CurrentPassword: 'pw'});
});

test('a number in the wrong shape is refused before any request', async () => {
    for (const typed of ['4155550123', '+0123456', '+1 415 555 0123 x5', '+', '']) {
        const p = page();
        p.el('phoneInput').value = typed;
        await p.context.sendPhoneCode();
        assert.equal(p.requests.length, 0, typed);
        assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.bad_number'), typed);
    }
});

test('a typed number goes out in E.164 through the step-up helper and opens the code step', async () => {
    const p = page({answers: [{sent: true, expiresInMinutes: 5, resendAfterSeconds: 60}]});
    p.el('phoneInput').value = '+1 (415) 555-0123';
    await p.context.sendPhoneCode();
    assert.deepEqual(p.requests, [{url: '/jf/TwoFactorAuth/Phone/Link', method: 'POST', body: {Phone: '+14155550123'}}]);
    assert.equal(p.el('phoneConfirmRow').style.display, 'flex');
    assert.equal(p.el('phoneSuccess').textContent,
        tr('tfa.setup.phone.code_sent') + ' ' + tr('tfa.setup.phone.code_expires').replace('{minutes}', '5'));
    assert.equal(p.el('btnSendPhoneCode').disabled, true);
    assert.equal(p.el('phoneSendWait').textContent, ' (1:00)');
    p.advance(59);
    assert.equal(p.el('phoneSendWait').textContent, ' (0:01)');
    p.advance(1);
    assert.equal(p.el('btnSendPhoneCode').disabled, false);
    assert.equal(p.el('phoneSendWait').textContent, '');
    assert.equal(p.intervals.size, 0);
});

test('a send limit holds the button for the time the server gives', async () => {
    const p = page({answers: [{status: 429, body: {message: 'Send limit reached.', retryAfterSeconds: 120}}]});
    p.el('phoneInput').value = '+14155550123';
    await p.context.sendPhoneCode();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.send_wait').replace('{minutes}', '2'));
    assert.equal(p.el('btnSendPhoneCode').disabled, true);
    assert.equal(p.el('phoneSendWait').textContent, ' (2:00)');
    assert.equal(p.el('phoneConfirmRow').style.display, undefined, 'no code step');
});

test('a gateway that cannot send gives a neutral failure', async () => {
    const p = page({answers: [{status: 503, body: {message: 'Unable to send a verification code.'}}]});
    p.el('phoneInput').value = '+14155550123';
    await p.context.sendPhoneCode();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.send_failed'));
    assert.equal(p.el('btnSendPhoneCode').disabled, false);
});

test('the code is confirmed with a plain request, then the card reads the server again', async () => {
    const p = page({answers: [{verified: true}, PHONE_SET]});
    p.el('phoneInput').value = '+14155550123';
    p.el('phoneCodeInput').value = '123 456';
    await p.context.confirmPhoneCode();
    assert.deepEqual(p.requests, [
        {url: '/jf/TwoFactorAuth/Phone/Confirm', method: 'POST', body: {Code: '123456'}},
        {url: '/jf/TwoFactorAuth/Phone', method: 'GET', body: undefined},
    ]);
    assert.equal(p.el('phoneInput').value, '');
    assert.equal(p.el('phoneCodeInput').value, '');
    assert.equal(p.el('phoneMasked').textContent, PHONE_SET.phoneMasked);
    assert.equal(p.el('btnRemovePhone').style.display, 'inline-block');
    assert.equal(p.el('phoneSuccess').textContent, tr('tfa.setup.phone.saved'));
});

test('a wrong or short confirmation code says so', async () => {
    const p = page({answers: [{status: 400, body: {message: 'Invalid or expired verification code.'}}]});
    p.el('phoneCodeInput').value = '12345';
    await p.context.confirmPhoneCode();
    assert.equal(p.requests.length, 0);
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.code_format'));
    p.el('phoneCodeInput').value = '654321';
    await p.context.confirmPhoneCode();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.bad_code'));
});

test('the card follows the server: add needs SMS and password recovery, removal never does', async () => {
    const cases = [
        [{verified: true, phoneMasked: '\u2022\u2022\u2022\u2022 23', smsEnabled: false}, {passwordRecoveryEnabled: true}, ['block', 'none', 'inline-block']],
        [{verified: false, phoneMasked: '', smsEnabled: false}, {passwordRecoveryEnabled: true}, ['none', 'none', 'none']],
        [{verified: false, phoneMasked: '', smsEnabled: true}, {passwordRecoveryEnabled: false}, ['none', 'none', 'none']],
        [{verified: false, phoneMasked: '', smsEnabled: true}, {passwordRecoveryEnabled: true}, ['block', 'block', 'none']],
        [PHONE_SET, {passwordRecoveryEnabled: true}, ['block', 'block', 'inline-block']],
    ];
    for (const [answer, publicConfig, [card, add, remove]] of cases) {
        const p = page({answers: [answer], publicConfig});
        await p.context.loadPhone();
        const what = JSON.stringify([answer, publicConfig]);
        assert.equal(p.el('cardPhone').style.display, card, what);
        assert.equal(p.el('phoneLinkRow').style.display, add, what);
        assert.equal(p.el('btnRemovePhone').style.display, remove, what);
        assert.equal(p.el('phoneMasked').textContent, answer.verified ? answer.phoneMasked : tr('tfa.setup.phone.not_set'), what);
    }
    const failing = page({answers: [{status: 404, body: {}}]});
    await failing.context.loadPhone();
    assert.equal(failing.el('cardPhone').style.display, 'none');
});

test('removal asks first and does nothing when declined', async () => {
    const p = page({confirmAnswers: [false]});
    await p.context.removePhone();
    assert.equal(p.confirms.length, 1);
    assert.equal(p.confirms[0].title, tr('tfa.setup.phone.remove_title'));
    assert.equal(p.requests.length, 0);
});

test('the page sends recovery contact changes only through the step-up helpers', () => {
    // A raw request to a gated route would answer 403 with no prompt.
    for (const route of ['TwoFactorAuth/Email', 'TwoFactorAuth/Telegram/Link', 'TwoFactorAuth/Telegram/Unlink', 'TwoFactorAuth/Phone/Link', 'TwoFactorAuth/Phone/Remove']) {
        const calls = setup.split(`'POST', '${route}'`).length - 1;
        const guarded = setup.split(`mutateWithStepUp('POST', '${route}'`).length - 1;
        assert.equal(calls, guarded, route);
        assert.equal(guarded, 1, `${route} is changed from one place`);
    }
    assert.doesNotMatch(setup, /mutateWithStepUpUrl\('DELETE', 'TwoFactorAuth\/Telegram'/);
});

test('an account whose password the plugin cannot check gets the reason, with no prompt', async () => {
    const p = page({answers: [PASSWORD_UNAVAILABLE]});
    await p.context.removePhone();
    assert.equal(p.requests.length, 1);
    assert.equal(p.codePrompts.length, 0);
    assert.equal(p.context.document.body.children.length, 0, 'no password prompt');
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.stepup.password_unavailable'));

    const t = page({answers: [PASSWORD_UNAVAILABLE]});
    await assert.rejects(t.context.unlinkTelegram(), error => error.status === 403 && error.body.passwordUnavailable === true);
    assert.equal(t.codePrompts.length, 0);
    assert.equal(t.context.document.body.children.length, 0);
});

test('a phone confirmation that has to start again closes the code step and keeps the number', async () => {
    const p = page({answers: [RESTART]});
    p.el('phoneInput').value = '+14155550123';
    p.el('phoneConfirmRow').style.display = 'flex';
    p.el('phoneCodeInput').value = '123456';
    await p.context.confirmPhoneCode();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.contact.restart_required'));
    assert.equal(p.el('phoneConfirmRow').style.display, 'none');
    assert.equal(p.el('phoneCodeInput').value, '');
    assert.equal(p.el('phoneInput').value, '+14155550123');
    assert.equal(p.el('btnSendPhoneCode').disabled, false);
});

test('a Telegram confirmation that has to start again closes the code step', async () => {
    const p = page({answers: [RESTART]});
    p.el('telegramChatInput').value = '4242';
    p.el('telegramConfirmRow').style.display = 'flex';
    p.el('telegramCodeInput').value = '123456';
    await p.context.confirmTelegramCode();
    assert.deepEqual(p.requests[0], {url: '/jf/TwoFactorAuth/Telegram/Confirm', method: 'POST', body: {code: '123456'}});
    assert.equal(p.el('telegramError').textContent, tr('tfa.setup.contact.restart_required'));
    assert.equal(p.el('telegramConfirmRow').style.display, 'none');
    assert.equal(p.el('telegramCodeInput').value, '');
    assert.equal(p.el('telegramChatInput').value, '4242');
});

test('an email save that raced another change shows what is saved now, apart from the draft', async () => {
    const p = page({answers: [CONFLICT, {email: 'current@example.org'}]});
    p.el('emailInput').value = 'me@example.org';
    await p.context.saveEmail();
    assert.deepEqual(p.requests, [
        {url: '/jf/TwoFactorAuth/Email', method: 'POST', body: {email: 'me@example.org'}},
        {url: '/jf/TwoFactorAuth/Email', method: 'GET', body: undefined},
    ]);
    assert.equal(p.el('emailError').textContent, tr('tfa.setup.contact.save_conflict'));
    assert.ok(p.el('emailError').classList.contains('show'));
    assert.equal(p.el('emailInput').value, 'me@example.org', 'the draft stays for review');
    assert.equal(p.el('emailCurrent').textContent, tr('tfa.setup.contact.email_current').replace('{email}', 'current@example.org'));
    assert.equal(p.el('emailCurrent').style.display, 'block');
    assert.ok(!p.el('emailReadError').classList.contains('show'), 'a read that worked raises no alert');
    assert.ok(!p.el('emailSuccess').classList.contains('show'));
});

test('after an email conflict the saved address is a status, and a failed read an alert', async () => {
    // The saved address, even when none is saved, goes to the status line.
    const none = page({answers: [CONFLICT, {email: ''}]});
    none.el('emailInput').value = 'me@example.org';
    await none.context.saveEmail();
    assert.equal(none.el('emailCurrent').textContent, tr('tfa.setup.contact.email_current_none'));
    assert.equal(none.el('emailCurrent').style.display, 'block');
    assert.ok(!none.el('emailReadError').classList.contains('show'));
    assert.equal(none.el('emailReadError').textContent, '');

    // A read that fails goes to the alert, and the status line stays hidden.
    for (const answer of [{status: 500, body: {}}, {}, {email: null}]) {
        const p = page({answers: [CONFLICT, answer]});
        p.el('emailInput').value = 'me@example.org';
        await p.context.saveEmail();
        const label = JSON.stringify(answer);
        assert.equal(p.el('emailReadError').textContent, tr('tfa.setup.contact.email_read_failed'), label);
        assert.ok(p.el('emailReadError').classList.contains('show'), label);
        assert.equal(p.el('emailCurrent').style.display, 'none', label);
        assert.equal(p.el('emailCurrent').textContent, '', label);
        assert.equal(p.el('emailError').textContent, tr('tfa.setup.contact.save_conflict'));
    }
});

test('a new email attempt hides the saved address or the alert it showed, and a success shows neither', async () => {
    const p = page({answers: [CONFLICT, {email: 'current@example.org'}, {message: 'Saved.'}]});
    p.el('emailInput').value = 'me@example.org';
    await p.context.saveEmail();
    assert.equal(p.el('emailCurrent').style.display, 'block');
    await p.context.saveEmail();
    assert.equal(p.el('emailCurrent').style.display, 'none');
    assert.equal(p.el('emailSuccess').textContent, tr('tfa.setup.email.saved'));

    const failed = page({answers: [CONFLICT, {status: 500, body: {}}, {message: 'Saved.'}]});
    failed.el('emailInput').value = 'me@example.org';
    await failed.context.saveEmail();
    assert.ok(failed.el('emailReadError').classList.contains('show'));
    await failed.context.saveEmail();
    assert.ok(!failed.el('emailReadError').classList.contains('show'));
    assert.equal(failed.el('emailReadError').textContent, '');
    assert.equal(failed.el('emailSuccess').textContent, tr('tfa.setup.email.saved'));
});

test('email Save stays off until the read after a conflict is over, so a late read cannot follow a newer save', async () => {
    const p = page({answers: [CONFLICT, {email: 'first@example.test'}, {message: 'Saved.'}]});
    p.wire();
    // The read after the conflict waits until the test lets it through.
    const original = p.context.fetch;
    let release;
    const held = new Promise(resolve => { release = resolve; });
    p.context.fetch = async (url, options) => {
        const answer = await original(url, options);
        if (options.method === 'GET') await held;
        return answer;
    };
    p.el('emailInput').value = 'second@example.test';
    p.el('btnSaveEmail').fire('click');
    await settle();
    assert.deepEqual(p.requests.map(r => r.method), ['POST', 'GET']);
    assert.equal(p.el('btnSaveEmail').disabled, true, 'Save is off while the read is on its way');
    p.el('btnSaveEmail').fire('click');
    await settle();
    assert.deepEqual(p.requests.map(r => r.method), ['POST', 'GET'], 'a second click sends nothing');
    release();
    await settle();
    assert.equal(p.el('btnSaveEmail').disabled, false);
    assert.equal(p.el('emailCurrent').textContent, tr('tfa.setup.contact.email_current').replace('{email}', 'first@example.test'));
    assert.ok(!p.el('emailSuccess').classList.contains('show'));
    // A click once the read is over is a new save, and nothing older follows it.
    p.el('btnSaveEmail').fire('click');
    await settle();
    assert.deepEqual(p.requests.map(r => r.method), ['POST', 'GET', 'POST']);
    assert.equal(p.el('emailSuccess').textContent, tr('tfa.setup.email.saved'));
    assert.equal(p.el('emailCurrent').style.display, 'none');
});

test('a cancelled step-up prompt gives email Save back', async () => {
    const p = page({answers: [CODE_REQUIRED, {message: 'Saved.'}], codeAnswer: null});
    p.wire();
    p.el('emailInput').value = 'me@example.org';
    p.el('btnSaveEmail').fire('click');
    await settle();
    assert.equal(p.codePrompts.length, 1);
    assert.equal(p.el('btnSaveEmail').disabled, false);
    p.el('btnSaveEmail').fire('click');
    await settle();
    assert.deepEqual(p.requests.map(r => r.method), ['POST', 'POST'], 'the next click saves again');
    assert.equal(p.el('emailSuccess').textContent, tr('tfa.setup.email.saved'));
});

test('a contact change that also needs a factor asks for the password, then the code, and sends both in one retry', async () => {
    const p = page({answers: [PASSWORD_AND_CODE, {removed: true}, NO_PHONE]});
    const done = p.context.removePhone();
    await settle();
    assert.equal(p.codePrompts.length, 0, 'the password comes first');
    const prompt = p.prompt();
    prompt.input.value = 'correct horse';
    prompt.ok();
    await done;
    assert.equal(p.codePrompts.length, 1);
    assert.equal(p.refreshes, 1);
    assert.deepEqual(p.requests.map(r => r.url), ['/jf/TwoFactorAuth/Phone/Remove', '/jf/TwoFactorAuth/Phone/Remove', '/jf/TwoFactorAuth/Phone']);
    assert.deepEqual(p.requests[1].body, {CurrentPassword: 'correct horse', code: '123456'});
    assert.equal(prompt.input.value, '');
    assert.deepEqual(p.logged, []);
    assert.equal(p.el('phoneSuccess').textContent, tr('tfa.setup.phone.removed'));
});

test('cancelling the code prompt after the password sends nothing more', async () => {
    const p = page({answers: [PASSWORD_AND_CODE], codeAnswer: null});
    const done = p.context.removePhone();
    await settle();
    const prompt = p.prompt();
    prompt.input.value = 'correct horse';
    prompt.ok();
    await done;
    assert.equal(p.codePrompts.length, 1);
    assert.equal(p.requests.length, 1);
    assert.equal(prompt.input.value, '');
    assert.ok(!p.el('phoneError').classList.contains('show'));
});

test('a refused combined retry is not tried again and says which proof failed', async () => {
    for (const [answer, key] of [[PASSWORD_AND_CODE, 'tfa.setup.stepup.wrong_password'], [CODE_REQUIRED, 'tfa.setup.stepup.wrong_code']]) {
        const p = page({answers: [PASSWORD_AND_CODE, answer]});
        const done = p.context.removePhone();
        await settle();
        const prompt = p.prompt();
        prompt.input.value = 'pw';
        prompt.ok();
        await done;
        assert.equal(p.requests.length, 2, key);
        assert.equal(p.el('phoneError').textContent, tr(key));
    }
});

test('the email change proves itself with the current password through the same helper', async () => {
    const p = page({answers: [PASSWORD_REQUIRED, {message: 'Saved.'}]});
    p.el('emailInput').value = 'me@example.org';
    const done = p.context.saveEmail();
    await settle();
    const prompt = p.prompt();
    prompt.input.value = 'pw';
    prompt.ok();
    await done;
    assert.deepEqual(p.requests.map(r => r.body), [{email: 'me@example.org'}, {email: 'me@example.org', CurrentPassword: 'pw'}]);
    assert.equal(p.el('emailSuccess').textContent, tr('tfa.setup.email.saved'));
});

test('a phone removal that raced another change says so and shows what is saved now', async () => {
    const p = page({answers: [CONFLICT, PHONE_SET]});
    await p.context.removePhone();
    assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Phone/Remove'], ['GET', '/jf/TwoFactorAuth/Phone']]);
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.contact.save_conflict'));
    assert.ok(p.el('phoneError').classList.contains('show'));
    assert.equal(p.el('phoneMasked').textContent, PHONE_SET.phoneMasked);
    assert.ok(!p.el('phoneSuccess').classList.contains('show'));
});

test('a Telegram unlink that raced another change says so and reloads the card', async () => {
    const p = page({answers: [CONFLICT, {botConfigured: true, linked: true, chatIdMasked: '\u2022\u2022\u202242'}]});
    await p.context.unlinkTelegramClicked();
    await settle();
    assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Telegram/Unlink'], ['GET', '/jf/TwoFactorAuth/Telegram']]);
    assert.equal(p.el('telegramError').textContent, tr('tfa.setup.contact.save_conflict'));
    assert.ok(p.el('telegramError').classList.contains('show'));
    assert.equal(p.el('telegramLinkedId').textContent, '\u2022\u2022\u202242');
    assert.ok(!p.el('telegramSuccess').classList.contains('show'));
});

test('an account whose password the plugin cannot check is told to ask the administrator, with no prompt', async () => {
    const p = page({answers: [PASSWORD_UNAVAILABLE]});
    await p.context.unlinkTelegramClicked();
    assert.equal(p.requests.length, 1);
    assert.equal(p.codePrompts.length, 0);
    assert.equal(p.context.document.body.children.length, 0);
    assert.equal(p.el('telegramError').textContent, tr('tfa.setup.stepup.password_unavailable'));
    assert.notEqual(tr('tfa.setup.stepup.password_unavailable'), PASSWORD_UNAVAILABLE.body.message);
});

test('every function the tests run is defined by the page', () => {
    assert.deepEqual(missing, []);
});

test('an email save answered 2xx without its message is a failure that shows what is saved', async () => {
    for (const answer of [{}, {message: ''}, {status: 204, body: undefined}]) {
        const p = page({answers: [answer, {email: 'current@example.org'}]});
        p.el('emailInput').value = 'me@example.org';
        await p.context.saveEmail();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Email'], ['GET', '/jf/TwoFactorAuth/Email']], what);
        assert.equal(p.el('emailError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('emailSuccess').classList.contains('show'));
        assert.equal(p.el('emailCurrent').textContent, tr('tfa.setup.contact.email_current').replace('{email}', 'current@example.org'));
        assert.equal(p.el('emailInput').value, 'me@example.org');
    }
});

test('a Telegram link, confirmation or unlink answered 2xx without its field is a failure that reloads the card', async () => {
    for (const answer of [{}, {sent: false}, {sent: 'true'}]) {
        const p = page({answers: [answer, TELEGRAM_FREE]});
        p.el('telegramChatInput').value = '4242';
        await p.context.sendTelegramCode();
        await settle();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Telegram/Link'], ['GET', '/jf/TwoFactorAuth/Telegram']], what);
        assert.equal(p.el('telegramError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('telegramSuccess').classList.contains('show'));
        assert.equal(p.el('telegramConfirmRow').style.display, 'none', 'no code step without a sent code');
    }
    for (const answer of [{}, {linked: false}, {linked: 'true'}]) {
        const p = page({answers: [answer, TELEGRAM_FREE]});
        p.el('telegramCodeInput').value = '123456';
        await p.context.confirmTelegramCode();
        await settle();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Telegram/Confirm'], ['GET', '/jf/TwoFactorAuth/Telegram']], what);
        assert.equal(p.el('telegramError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('telegramSuccess').classList.contains('show'));
        assert.equal(p.el('telegramLinkRow').style.display, 'block');
    }
    for (const answer of [{}, {linked: true}]) {
        const p = page({answers: [answer, TELEGRAM_LINKED]});
        await p.context.unlinkTelegramClicked();
        await settle();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Telegram/Unlink'], ['GET', '/jf/TwoFactorAuth/Telegram']], what);
        assert.equal(p.el('telegramError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('telegramSuccess').classList.contains('show'));
        assert.equal(p.el('telegramLinkedId').textContent, TELEGRAM_LINKED.chatIdMasked);
    }
});

test('a phone send, confirmation or removal answered 2xx without its field is a failure that reloads the card', async () => {
    for (const answer of [{}, {sent: false}, {status: 204, body: undefined}]) {
        const p = page({answers: [answer, NO_PHONE]});
        p.el('phoneInput').value = '+14155550123';
        await p.context.sendPhoneCode();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Phone/Link'], ['GET', '/jf/TwoFactorAuth/Phone']], what);
        assert.equal(p.el('phoneError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('phoneSuccess').classList.contains('show'));
        assert.equal(p.el('phoneConfirmRow').style.display, 'none', 'no code step without a sent code');
        assert.equal(p.el('btnSendPhoneCode').disabled, false, 'no wait without a sent code');
    }
    for (const answer of [{}, {verified: false}]) {
        const p = page({answers: [answer, NO_PHONE]});
        p.el('phoneCodeInput').value = '012345';
        await p.context.confirmPhoneCode();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Phone/Confirm'], ['GET', '/jf/TwoFactorAuth/Phone']], what);
        assert.equal(p.el('phoneError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('phoneSuccess').classList.contains('show'));
        assert.equal(p.el('phoneMasked').textContent, tr('tfa.setup.phone.not_set'));
        assert.equal(p.el('phoneCodeInput').value, '');
    }
    for (const answer of [{}, {removed: false}]) {
        const p = page({answers: [answer, PHONE_SET]});
        await p.context.removePhone();
        const what = JSON.stringify(answer);
        assert.deepEqual(p.requests.map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Phone/Remove'], ['GET', '/jf/TwoFactorAuth/Phone']], what);
        assert.equal(p.el('phoneError').textContent, tr('tfa.setup.contact.unexpected'), what);
        assert.ok(!p.el('phoneSuccess').classList.contains('show'));
        assert.equal(p.el('phoneMasked').textContent, PHONE_SET.phoneMasked);
    }
});

test('the phone card stays while it shows a result, even with nothing else left to show', async () => {
    const removed = page({answers: [{removed: true}, {...NO_PHONE, smsEnabled: false}]});
    await removed.context.removePhone();
    assert.equal(removed.el('cardPhone').style.display, 'block');
    assert.ok(removed.el('phoneSuccess').classList.contains('show'));
    assert.equal(removed.el('phoneSuccess').textContent, tr('tfa.setup.phone.removed'));

    const raced = page({answers: [CONFLICT, {...NO_PHONE, smsEnabled: false}]});
    await raced.context.removePhone();
    assert.equal(raced.el('cardPhone').style.display, 'block');
    assert.ok(raced.el('phoneError').classList.contains('show'));

    // The card is in view when its Remove button is used.
    const unread = page({answers: [{removed: true}, {status: 500, body: {}}]});
    unread.el('cardPhone').style.display = 'block';
    await unread.context.removePhone();
    assert.equal(unread.el('cardPhone').style.display, 'block', 'a failed reload keeps the result too');
    assert.ok(unread.el('phoneSuccess').classList.contains('show'));

    const quiet = page({answers: [{...NO_PHONE, smsEnabled: false}]});
    await quiet.context.loadPhone();
    assert.equal(quiet.el('cardPhone').style.display, 'none', 'with no result to show the card follows the server');
});

test('a linked Telegram chat stays visible with its unlink when the bot is gone; only linking a new one hides', async () => {
    const orphan = page({answers: [{botConfigured: false, linked: true, chatIdMasked: '\u2022\u2022\u202242'}]});
    await orphan.context.loadTelegram();
    await settle();
    assert.equal(orphan.el('cardTelegram').style.display, 'block');
    assert.equal(orphan.el('telegramLinkedRow').style.display, 'block');
    assert.equal(orphan.el('telegramLinkedId').textContent, '\u2022\u2022\u202242');
    assert.equal(orphan.el('telegramLinkRow').style.display, 'none', 'linking a new chat needs the bot');

    const none = page({answers: [{botConfigured: false, linked: false, chatIdMasked: ''}]});
    await none.context.loadTelegram();
    await settle();
    assert.equal(none.el('cardTelegram').style.display, 'none');

    const free = page({answers: [TELEGRAM_FREE]});
    await free.context.loadTelegram();
    await settle();
    assert.equal(free.el('cardTelegram').style.display, 'block');
    assert.equal(free.el('telegramLinkRow').style.display, 'block');
    assert.equal(free.el('telegramLinkedRow').style.display, 'none');

    const gone = page({answers: [{linked: false}, {botConfigured: false, linked: false, chatIdMasked: ''}]});
    await gone.context.unlinkTelegramClicked();
    await settle();
    assert.equal(gone.el('cardTelegram').style.display, 'block', 'the unlink result stays in view');
    assert.equal(gone.el('telegramSuccess').textContent, tr('tfa.setup.telegram.unlinked'));
});

test('the new phone fields carry translated labels and their results are announced', () => {
    for (const id of ['phoneInput', 'phoneCodeInput']) {
        const label = new RegExp(`<label for="${id}"[^>]*data-i18n-key="(tfa\\.setup\\.phone\\.[a-z_]+)"[^>]*>([^<]+)</label>`).exec(setup);
        assert(label, `#${id} has a label`);
        assert.equal(typeof french[label[1]], 'string', `${label[1]} is translated`);
    }
    assert.match(setup, /<input type="tel" id="phoneInput"[^>]*aria-describedby="phoneFormatHint"/);
    assert.match(setup, /id="phoneFormatHint"[^>]*data-i18n-key="tfa\.setup\.phone\.format_hint"/);
    assert.match(setup, /<div class="alert success" id="phoneSuccess" role="status"><\/div>/);
    assert.match(setup, /<div class="alert error" id="phoneError" role="alert"><\/div>/);
    assert.match(setup, /id="emailCurrent"[^>]*role="status"/);
    assert.match(setup, /<div class="alert error" id="emailReadError" role="alert"><\/div>/);
    // The card's own result boxes keep the markup they had before #374.
    assert.match(setup, /<div class="alert success" id="emailSuccess"><\/div>/);
    assert.match(setup, /<div class="alert error" id="emailError"><\/div>/);
});

test('the password prompt names its dialog and its field, and announces its error', async () => {
    const p = page({answers: [PASSWORD_REQUIRED]});
    const done = p.context.removePhone();
    await settle();
    const prompt = p.prompt();
    const title = /<h3 id="([^"]+)"/.exec(prompt.html);
    const label = /<label for="([^"]+)"/.exec(prompt.html);
    const input = /<input type="password" data-act="password" autocomplete="current-password" id="([^"]+)"/.exec(prompt.html);
    assert(title && label && input, prompt.html);
    assert.equal(label[1], input[1], 'the label names the password field');
    assert.equal(prompt.overlay.attributes.role, 'dialog');
    assert.equal(prompt.overlay.attributes['aria-labelledby'], title[1]);
    assert.match(prompt.html, /<div data-act="err" role="alert"/);
    prompt.cancel();
    await done;

    const second = page({answers: [PASSWORD_REQUIRED, PASSWORD_REQUIRED]});
    const first = second.context.removePhone();
    await settle();
    const one = second.prompt();
    one.cancel();
    await first;
    const again = second.context.removePhone();
    await settle();
    const two = second.prompt();
    assert.notEqual(/<h3 id="([^"]+)"/.exec(two.html)[1], /<h3 id="([^"]+)"/.exec(one.html)[1], 'each prompt has its own ids');
    two.cancel();
    await again;
});

test('each recovery contact control runs its own handler, bound on an element the markup declares', async () => {
    const p = page({answers: [{message: 'Saved.'}, {status: 400, body: {}}, {linked: false}, TELEGRAM_FREE], confirmAnswers: [false]});
    p.wire();
    p.el('emailInput').value = 'me@example.org';
    p.el('btnSaveEmail').fire('click');
    await settle();
    assert.deepEqual(p.requests.at(-1), {url: '/jf/TwoFactorAuth/Email', method: 'POST', body: {email: 'me@example.org'}});
    p.el('btnSendTelegram').fire('click');
    await settle();
    assert.equal(p.el('telegramError').textContent, tr('tfa.setup.telegram.need_id'));
    p.el('telegramCodeInput').value = '123456';
    p.el('btnConfirmTelegram').fire('click');
    await settle();
    assert.deepEqual(p.requests.at(-1), {url: '/jf/TwoFactorAuth/Telegram/Confirm', method: 'POST', body: {code: '123456'}});
    p.el('btnUnlinkTelegram').fire('click');
    await settle();
    assert.deepEqual(p.requests.slice(-2).map(r => [r.method, r.url]), [['POST', '/jf/TwoFactorAuth/Telegram/Unlink'], ['GET', '/jf/TwoFactorAuth/Telegram']]);
    p.el('btnSendPhoneCode').fire('click');
    await settle();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.bad_number'));
    p.el('btnConfirmPhone').fire('click');
    await settle();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.code_format'));
    p.el('phoneError').textContent = '';
    p.el('phoneCodeInput').fire('keydown', {key: 'Enter'});
    await settle();
    assert.equal(p.el('phoneError').textContent, tr('tfa.setup.phone.code_format'), 'Enter in the code field confirms');
    p.el('btnRemovePhone').fire('click');
    await settle();
    assert.equal(p.confirms.length, 1, 'removal asks first');
    assert.equal(p.requests.length, 4);
});

test('a password and a one-time step-up token go out together in one retry', async () => {
    const p = page({answers: [PASSWORD_AND_CODE, {sent: true, expiresInMinutes: 5, resendAfterSeconds: 60}], codeAnswer: {stepUpToken: 'one-time-token'}});
    p.el('phoneInput').value = '+14155550123';
    const done = p.context.sendPhoneCode();
    await settle();
    const prompt = p.prompt();
    prompt.input.value = 'correct horse';
    prompt.ok();
    await done;
    assert.deepEqual(p.requests, [
        {url: '/jf/TwoFactorAuth/Phone/Link', method: 'POST', body: {Phone: '+14155550123'}},
        {url: '/jf/TwoFactorAuth/Phone/Link', method: 'POST', body: {Phone: '+14155550123', CurrentPassword: 'correct horse', stepUpToken: 'one-time-token'}},
    ]);
    assert.equal(p.el('phoneConfirmRow').style.display, 'flex');
    assert.equal(prompt.input.value, '');
});
