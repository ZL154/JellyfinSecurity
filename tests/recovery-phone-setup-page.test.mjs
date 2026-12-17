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
// defines it: its named functions and the phone card's state variables.
function pageFunction(name) {
    const found = setup.match(new RegExp(`\\n( *)(?:async )?function ${name}\\([^)]*\\) \\{[\\s\\S]*?\\n\\1\\}`));
    assert(found, `setup.html must define ${name}`);
    return found[0].trim();
}
const phoneVariables = setup.match(/\n {8}var phone\w+ = [^\n]*;/g);
assert(phoneVariables && phoneVariables.length >= 3, 'setup.html declares the phone card state');

const FUNCTIONS = [
    'api', 'escapeHtml', 'mutateWithStepUp', 'tfaPromptForPassword', 'unlinkTelegram',
    'normalizePhone', 'validE164', 'clockText', 'minutesText', 'proofFailureText', 'loadPhone',
    'renderPhone', 'holdPhoneSend', 'refreshPhoneSend', 'phoneSendErrorText', 'sendPhoneCode',
    'confirmPhoneCode', 'removePhone', 'restartRequired', 'restartRequiredText', 'saveEmail',
    'confirmTelegramCode', 'conflictText', 'loadTelegram', 'unlinkTelegramClicked',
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

function fakeElement(tag = 'div') {
    const listeners = new Map();
    const parts = new Map();
    const classes = new Set();
    const element = {
        tag, style: {}, textContent: '', innerHTML: '', value: '', disabled: false, removed: false,
        children: [], focused: 0,
        classList: {add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c)},
        setAttribute() {},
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
    runInNewContext(phoneVariables.join('\n') + '\n' + FUNCTIONS.map(pageFunction).join('\n'), context);
    const el = id => context.document.getElementById(id);
    return {
        context, requests, codePrompts, confirms, logged, touched, el, intervals,
        get refreshes() { return refreshes; },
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

test('an email save that raced another change says so and keeps the address', async () => {
    const p = page({answers: [{status: 409, body: {message: 'Your settings changed while saving. Try again.'}}]});
    p.el('emailInput').value = 'me@example.org';
    await p.context.saveEmail();
    assert.deepEqual(p.requests, [{url: '/jf/TwoFactorAuth/Email', method: 'POST', body: {email: 'me@example.org'}}]);
    assert.equal(p.el('emailError').textContent, tr('tfa.setup.contact.save_conflict'));
    assert.equal(p.el('emailInput').value, 'me@example.org');
    assert.ok(!p.el('emailSuccess').classList.contains('show'));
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
    const p = page({answers: [PASSWORD_REQUIRED, {}]});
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
