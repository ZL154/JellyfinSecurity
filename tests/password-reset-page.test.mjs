// Run with Node.js 18+: node --test tests/password-reset-page.test.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {afterEach, test} from 'node:test';
import {runInNewContext} from 'node:vm';

// [#318] Runs the reset page's own script against a stub DOM, fetch and
// tfa-i18n, with the French bundle arriving when the test says so.
// [#374] The fetch stub answers each PasswordReset action from its own queue,
// and a fake clock drives the resend waits. Each action has one route and
// one verb, as the controller declares them, and a POST carries JSON: any
// other call fails the test, even one the page catches and words as a
// network error.
const pages = new URL('../src/Jellyfin.Plugin.TwoFactorAuth/Pages/', import.meta.url);
const html = readFileSync(new URL('password-reset.html', pages), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const french = JSON.parse(readFileSync(new URL('translations/fr.json', pages), 'utf8'));
// The elements the markup starts hidden, as a browser would show them.
const hiddenAtStart = [...html.matchAll(/\bid="([^"]+)" style="display:none;"/g)].map(m => m[1]);
// Only the ids the markup declares exist: like a browser, the stub DOM
// gives null for any other, so a handler bound to a missing element fails.
const declared = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));

const NO_STEP = {valid: true, secondChannelRequired: false, sms: false, telegram: false, totp: false};
const STEP = {valid: true, secondChannelRequired: true, sms: true, telegram: true, totp: true};
const EXPIRED = {valid: false, secondChannelRequired: false, sms: false, telegram: false, totp: false};
const PROOF = 'opaque-completion-proof';

const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(resolve => setImmediate(resolve)); };

// Calls that matched no route, verb and body type, or found no answer left.
const strays = [];
afterEach(() => {
    assert.deepEqual(strays.splice(0), [], 'every call goes to its route with its verb');
});

function page({validate = [NO_STEP], answers = {}, search = '?token=abc123&lang=fr'} = {}) {
    const elements = new Map();
    const el = id => {
        if (!declared.has(id)) return null;
        if (!elements.has(id)) {
            elements.set(id, {
                id, style: {}, className: '', textContent: '', value: '', disabled: false, handlers: {},
                addEventListener(type, fn) { this.handlers[type] = fn; },
                focus() {},
            });
        }
        return elements.get(id);
    };
    for (const id of hiddenAtStart) el(id).style.display = 'none';

    // An answer is a body for a 200, {status, body} for anything else,
    // 'network' for a request that never gets an answer, or a promise of one
    // of those, for an answer that arrives when the test says.
    const queues = {Validate: [...validate]};
    for (const [action, list] of Object.entries(answers)) queues[action] = [...list];
    // The token as the page reads it from the link.
    const found = /[?&]token=([^&]+)/.exec(search);
    const token = found ? decodeURIComponent(found[1].replace(/\+/g, ' ')) : '';
    const routes = new Map([
        [`GET ${ROUTE}Validate?token=${encodeURIComponent(token)}`, 'Validate'],
        ...['SendSms', 'SendTelegram', 'Verify', 'Complete'].map(action => [`POST ${ROUTE}${action}`, action]),
    ]);
    const requests = [];
    const respond = answer => {
        if (answer && typeof answer.then === 'function') return answer.then(respond);
        if (answer === 'network') return Promise.reject(new TypeError('Failed to fetch'));
        const {status, body} = 'status' in answer ? answer : {status: 200, body: answer};
        return Promise.resolve({
            ok: status >= 200 && status < 300, status,
            json: () => body === undefined ? Promise.reject(new SyntaxError('not JSON')) : Promise.resolve(structuredClone(body)),
        });
    };

    let now = 1_700_000_000_000;
    const intervals = new Map();
    let nextInterval = 1;
    const touched = [];
    const trap = name => new Proxy({}, {get: (_, key) => { touched.push(`${name}.${String(key)}`); return () => null; }});
    const logged = [];
    let loaded = false;
    let translationsIn;
    const ready = new Promise(resolve => { translationsIn = resolve; });
    const location = {search};
    const context = {
        window: {
            location,
            // Like tfa-i18n, tr gives the English fallback until the bundle is in.
            tfaI18n: {ready, tr: (key, fallback) => (loaded && key in french ? french[key] : fallback)},
            localStorage: trap('localStorage'), sessionStorage: trap('sessionStorage'),
        },
        document: {getElementById: el},
        fetch: (url, init = {}) => {
            const method = init.method || 'GET';
            const call = `${method} ${url}`;
            const action = routes.get(call);
            if (!action || (method === 'POST' && (init.headers || {})['Content-Type'] !== 'application/json')) {
                strays.push(call);
                throw new Error(`unexpected call ${call}`);
            }
            requests.push({action, url, method, body: init.body === undefined ? undefined : JSON.parse(init.body)});
            const queue = queues[action];
            if (!queue || !queue.length) {
                strays.push(`${call} (no answer left)`);
                throw new Error(`unexpected request ${action}`);
            }
            return respond(queue.shift());
        },
        Date: {now: () => now},
        setInterval: fn => { intervals.set(nextInterval, fn); return nextInterval++; },
        clearInterval: id => { intervals.delete(id); },
        localStorage: trap('localStorage'), sessionStorage: trap('sessionStorage'),
        console: new Proxy({}, {get: (_, name) => (...args) => { logged.push([name, ...args]); }}),
        Promise,
    };
    runInNewContext(script, context);
    const p = {
        el, requests, touched, logged, location, intervals,
        // What tfa-i18n does once the bundle is in: keyed elements get their text.
        translate: () => { loaded = true; el('subtitle').textContent = french['tfa.pwreset.subtitle']; translationsIn(); },
        settle,
        shown: id => el(id).style.display !== 'none',
        click: async id => { el(id).handlers.click(); await settle(); },
        advance: async seconds => { now += seconds * 1000; for (const fn of [...intervals.values()]) fn(); await settle(); },
        // Time that passes with no tick, as in a tab in the background.
        skip: seconds => { now += seconds * 1000; },
        submit: async (p1, p2) => {
            el('pw1').value = p1; el('pw2').value = p2;
            el('submit').handlers.click();
            await new Promise(resolve => setTimeout(resolve, 0));
        },
        sent: action => requests.filter(r => r.action === action),
        // Every call as method and route, in order.
        calls: () => requests.map(r => `${r.method} ${r.url}`),
    };
    return p;
}

const ROUTE = '../TwoFactorAuth/PasswordReset/';
const MESSAGE = {message: 'Your password has been reset. You can now sign in.'};
const SENT = {sent: true, expiresInMinutes: 5, resendAfterSeconds: 60};

// An answer given when the test says.
function heldAnswer() {
    let release;
    const answer = new Promise(resolve => { release = resolve; });
    return {answer, release};
}

async function openPage(options) {
    const p = page(options);
    p.translate();
    await p.settle();
    return p;
}

test('a link that expired while the form was open fails in the page language', async () => {
    const p = page({validate: [NO_STEP, EXPIRED], answers: {Complete: [{status: 400, body: {}}]}});
    p.translate();
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.sent('Validate').length, 2, 'the link is checked again');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_invalid_link']);
    assert.equal(p.el('msg').className, 'msg err');
    assert.equal(p.shown('form'), false);
    assert.equal(p.el('submit').disabled, false);
});

test('any other server failure checks the link again and shows the page own failure text', async () => {
    const p = page({validate: [NO_STEP, NO_STEP], answers: {Complete: [{status: 503, body: {}}]}});
    p.translate();
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.sent('Validate').length, 2, 'the outcome is unclear, so the link is checked again');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_failed']);
    assert.equal(p.shown('form'), true, 'a link that needs no check gets the form back');
    assert.equal(p.el('submit').disabled, false);
});

test('a message raised before the translations arrive is shown translated', async () => {
    const p = page();
    await p.submit('nouveau-mdp', 'autre-mdp');
    assert.equal(p.el('msg').textContent, '');
    p.translate();
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_mismatch']);
});

test('success stays clean when the translations arrive after it', async () => {
    const p = page({answers: {Complete: [MESSAGE]}});
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    p.translate();
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.success']);
    assert.equal(p.el('msg').className, 'msg ok');
    assert.equal(p.el('form').style.display, 'none');
    assert.equal(p.el('subtitle').style.display, 'none');
});

test('a link without the second step shows the form only once Validate answers', async () => {
    const p = page();
    assert.equal(p.shown('form'), false, 'hidden while the link is being checked');
    assert.equal(p.shown('checking'), true);
    p.translate();
    await p.settle();
    assert.equal(p.shown('form'), true);
    assert.equal(p.shown('verify'), false);
    assert.equal(p.shown('checking'), false);
    assert.deepEqual(p.requests.map(r => r.url), ['../TwoFactorAuth/PasswordReset/Validate?token=abc123']);
});

test('a link that needs the second step hides the form and offers SMS, Telegram and the app in that order', async () => {
    const p = await openPage({validate: [STEP]});
    assert.equal(p.shown('form'), false);
    assert.equal(p.shown('verify'), true);
    assert.equal(p.shown('methods'), true);
    assert.equal(p.shown('codeStep'), false);
    for (const id of ['sendSms', 'sendTelegram', 'useTotp']) assert.equal(p.shown(id), true, id);
    const at = id => html.indexOf(`id="${id}"`);
    assert(at('sendSms') < at('sendTelegram') && at('sendTelegram') < at('useTotp'), 'SMS, then Telegram, then the app');
    const steps = html.slice(at('verify'), at('form'));
    assert.doesNotMatch(steps, /mail/i, 'email is never offered as the second method');
});

test('only the methods the link offers are shown', async () => {
    const p = await openPage({validate: [{...STEP, sms: false, totp: false}]});
    assert.equal(p.shown('sendSms'), false);
    assert.equal(p.shown('sendTelegram'), true);
    assert.equal(p.shown('useTotp'), false);
    assert.equal(p.shown('otherMethod'), false, 'nothing else to switch to');
});

test('a required step with no usable method asks the user to contact the administrator', async () => {
    const p = await openPage({validate: [{...STEP, sms: false, telegram: false, totp: false}]});
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.no_method']);
    assert.equal(p.el('msg').className, 'msg err');
    assert.equal(p.shown('form'), false);
    assert.equal(p.shown('verify'), false);
});

test('a reloaded page asks for a code again, whatever an older server says about the link', async () => {
    const p = await openPage({validate: [{...STEP, secondChannelPassed: true}]});
    assert.equal(p.shown('form'), false);
    assert.equal(p.shown('methods'), true);
});

test('a Validate that fails never reveals the form', async () => {
    for (const answer of [{status: 500, body: {}}, {status: 403, body: undefined}, 'network', {status: 200, body: undefined}]) {
        const p = await openPage({validate: [answer]});
        assert.equal(p.shown('form'), false, JSON.stringify(answer));
        assert.equal(p.shown('verify'), false);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_check_failed']);
    }
});

test('an expired link says so and offers nothing', async () => {
    const p = await openPage({validate: [EXPIRED]});
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_invalid_link']);
    assert.equal(p.shown('form'), false);
    assert.equal(p.shown('verify'), false);
});

test('a link without a token says so without asking the server', async () => {
    const p = await openPage({search: '?lang=fr'});
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_missing_token']);
    assert.equal(p.requests.length, 0);
    assert.equal(p.shown('form'), false);
});

test('the intro that points at the methods hides with them on the code step', () => {
    // The harness knows elements by id only; the intro has none, so where it
    // sits in the markup is what decides whether the code step shows it.
    const list = /<div id="methods">([\s\S]*?)<\/div>/.exec(html)[1];
    assert.match(list, /data-i18n-key="tfa\.pwreset\.verify_intro"/);
    assert.equal(html.split('"tfa.pwreset.verify_intro"').length, 2, 'one intro only');
});

test('a sent code opens the code entry and starts the shared wait from resendAfterSeconds', async () => {
    const p = await openPage({validate: [STEP], answers: {SendSms: [{sent: true, expiresInMinutes: 5, resendAfterSeconds: 60}]}});
    await p.click('sendSms');
    assert.deepEqual(p.sent('SendSms')[0].body, {Token: 'abc123'});
    assert.equal(p.shown('codeStep'), true);
    assert.equal(p.shown('methods'), false);
    assert.equal(p.el('codeLabel').textContent,
        french['tfa.pwreset.code_sent_sms'] + ' ' + french['tfa.pwreset.code_expires'].split('{minutes}').join('5'));
    assert.equal(p.el('resend').disabled, true);
    assert.equal(p.el('resendWait').textContent, '(1:00)');
    assert.equal(p.el('sendTelegram').disabled, true, 'SMS and Telegram share the wait');
    assert.equal(p.el('sendTelegramWait').textContent, '(1:00)');
    await p.advance(59);
    assert.equal(p.el('resendWait').textContent, '(0:01)');
    await p.advance(1);
    assert.equal(p.el('resend').disabled, false);
    assert.equal(p.el('resendWait').textContent, '');
    assert.equal(p.intervals.size, 0, 'the clock stops once nothing waits');
});

test('a 429 waits retryAfterSeconds for that method only', async () => {
    const p = await openPage({validate: [STEP], answers: {SendSms: [{status: 429, body: {sent: false, message: 'Send limit reached.', retryAfterSeconds: 90}}]}});
    await p.click('sendSms');
    assert.equal(p.el('sendSms').disabled, true);
    assert.equal(p.el('sendSmsWait').textContent, '(1:30)');
    assert.equal(p.el('sendTelegram').disabled, false, 'another method stays usable');
    assert.equal(p.el('useTotp').disabled, false);
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_wait']);
    assert.equal(p.shown('codeStep'), false);
    await p.advance(90);
    assert.equal(p.el('sendSms').disabled, false);
    assert.equal(p.el('sendSmsWait').textContent, '');
});

test('a long wait reads in hours, and a 429 without a time still says no more codes now', async () => {
    const p = await openPage({validate: [STEP], answers: {
        SendSms: [{status: 429, body: {sent: false, retryAfterSeconds: 7200}}],
        SendTelegram: [{status: 429, body: {sent: false}}],
    }});
    await p.click('sendSms');
    assert.equal(p.el('sendSmsWait').textContent, '(2:00:00)');
    await p.click('sendTelegram');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_limited']);
    assert.equal(p.el('sendTelegram').disabled, false);
});

test('a send the server cannot deliver gives a neutral message', async () => {
    const p = await openPage({validate: [STEP], answers: {SendTelegram: [{status: 503, body: {sent: false, message: 'Unable to send a verification code.'}}]}});
    await p.click('sendTelegram');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_failed']);
    assert.equal(p.shown('codeStep'), false);
    assert.equal(p.el('sendTelegram').disabled, false);
});

test('a refused send checks the link again and drops a method that no longer applies', async () => {
    const p = await openPage({validate: [STEP, {...STEP, sms: false}], answers: {SendSms: [{status: 400, body: {sent: false, message: 'Invalid link or method.'}}]}});
    await p.click('sendSms');
    assert.equal(p.sent('Validate').length, 2);
    assert.equal(p.shown('sendSms'), false);
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_unavailable']);
});

test('a malformed code is refused before any request', async () => {
    const p = await openPage({validate: [STEP]});
    await p.click('useTotp');
    for (const typed of ['12a456', '12345', '1234567', '']) {
        p.el('code').value = typed;
        await p.click('verifyCode');
        assert.equal(p.sent('Verify').length, 0, typed);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.code_format'], typed);
    }
});

test('a verified code shows the form, and Complete carries the proof held in memory only', async () => {
    const p = await openPage({validate: [STEP], answers: {
        Verify: [{verified: true, completionToken: PROOF}],
        Complete: [MESSAGE],
    }});
    await p.click('useTotp');
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_totp']);
    assert.equal(p.shown('resend'), false, 'an app code is never sent');
    p.el('code').value = '123 456';
    await p.click('verifyCode');
    assert.deepEqual(p.sent('Verify')[0].body, {Token: 'abc123', Method: 'totp', Code: '123456'});
    assert.equal(p.shown('form'), true);
    assert.equal(p.shown('verify'), false);
    assert.equal(p.el('code').value, '', 'the code leaves the page');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.verified']);
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.deepEqual(p.sent('Complete')[0].body, {Token: 'abc123', NewPassword: 'nouveau-mdp', CompletionToken: PROOF});
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.success']);
    assert.deepEqual(p.touched, [], 'nothing goes to storage');
    assert.deepEqual(p.logged, [], 'nothing goes to the console');
    assert.equal(p.location.search, '?token=abc123&lang=fr');
    assert.deepEqual(Object.keys(p.location), ['search'], 'the URL is left alone');
    for (const el of ['msg', 'codeLabel', 'code', 'pw1', 'pw2', 'subtitle'].map(p.el)) {
        assert(!String(el.textContent).includes(PROOF) && !String(el.value).includes(PROOF), `${el.id} never shows the proof`);
    }
    assert(p.requests.every(r => !r.url.includes(PROOF)), 'the proof never travels in a URL');
});

test('a Verify that answers without the completion authorization keeps the form closed', async () => {
    for (const answer of [{verified: true}, {verified: true, completionToken: ''}, {verified: 'true', completionToken: PROOF}, {status: 200, body: undefined}]) {
        const p = await openPage({validate: [STEP], answers: {SendSms: [{sent: true, expiresInMinutes: 5, resendAfterSeconds: 60}], Verify: [answer]}});
        await p.click('sendSms');
        p.el('code').value = '654321';
        await p.click('verifyCode');
        assert.equal(p.sent('Verify')[0].body.Method, 'sms');
        assert.equal(p.shown('form'), false, JSON.stringify(answer));
        assert.equal(p.shown('codeStep'), true, 'the user stays on the code entry');
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_unexpected']);
        assert.equal(p.el('msg').className, 'msg err');
        assert.equal(p.el('verifyCode').disabled, false);
    }
});

test('after a 400 on Verify a link still valid means the code was wrong', async () => {
    const p = await openPage({validate: [STEP, STEP], answers: {Verify: [{status: 400, body: {message: 'Invalid or expired code or link.'}}]}});
    await p.click('useTotp');
    p.el('code').value = '000000';
    await p.click('verifyCode');
    assert.equal(p.sent('Validate').length, 2, 'the link is checked again');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.code_wrong']);
    assert.equal(p.shown('codeStep'), true, 'the user can type the code again');
    assert.equal(p.shown('form'), false);
});

test('after a 400 on Verify an expired link says the link expired', async () => {
    const p = await openPage({validate: [STEP, EXPIRED], answers: {Verify: [{status: 400, body: {}}]}});
    await p.click('useTotp');
    p.el('code').value = '000000';
    await p.click('verifyCode');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_invalid_link']);
    assert.equal(p.shown('verify'), false);
    assert.equal(p.shown('form'), false);
});

test('another method takes the user back to the list', async () => {
    const p = await openPage({validate: [STEP]});
    await p.click('useTotp');
    assert.equal(p.shown('otherMethod'), true);
    await p.click('otherMethod');
    assert.equal(p.shown('methods'), true);
    assert.equal(p.shown('codeStep'), false);
});

test('a proof that no longer holds sends the user back to the second step, and the new proof is the one sent', async () => {
    const p = await openPage({validate: [STEP, STEP], answers: {
        Verify: [{verified: true, completionToken: PROOF}, {verified: true, completionToken: 'second-proof'}],
        Complete: [{status: 400, body: {message: 'This reset link is invalid or has expired. Please request a new one.'}}, MESSAGE],
    }});
    await p.click('useTotp');
    p.el('code').value = '123456';
    await p.click('verifyCode');
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.sent('Complete')[0].body.CompletionToken, PROOF);
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.verify_again']);
    assert.equal(p.shown('form'), false, 'the form waits for a new check');
    assert.equal(p.shown('verify'), true);
    p.el('code').value = '654321';
    await p.click('verifyCode');
    assert.equal(p.shown('form'), true);
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.deepEqual(p.sent('Complete')[1].body, {Token: 'abc123', NewPassword: 'nouveau-mdp', CompletionToken: 'second-proof'});
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.success']);
});

test('a proof refused by Complete is never sent again', async () => {
    // The policy went off between Verify and Complete: the form comes back,
    // and the next try goes out without the spent proof.
    const p = await openPage({validate: [STEP, NO_STEP], answers: {
        Verify: [{verified: true, completionToken: PROOF}],
        Complete: [{status: 400, body: {}}, MESSAGE],
    }});
    await p.click('useTotp');
    p.el('code').value = '123456';
    await p.click('verifyCode');
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_failed']);
    assert.equal(p.shown('form'), true);
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.deepEqual(p.sent('Complete')[1].body, {Token: 'abc123', NewPassword: 'nouveau-mdp'});
});

test('a Validate answer without every flag as a boolean is a failed check', async () => {
    for (const answer of [{valid: true}, {...STEP, secondChannelRequired: 'true'}, {...NO_STEP, totp: null}, {...EXPIRED, valid: 'false'}]) {
        const p = await openPage({validate: [answer]});
        assert.equal(p.shown('form'), false, JSON.stringify(answer));
        assert.equal(p.shown('verify'), false);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_check_failed']);
    }
});

test('a send answered 2xx without sent: true stays on the list and says the answer was not understood', async () => {
    for (const answer of [{status: 200, body: undefined}, {}, {sent: 'true', resendAfterSeconds: 60}, {status: 204, body: undefined}]) {
        const p = await openPage({validate: [STEP], answers: {SendSms: [answer]}});
        await p.click('sendSms');
        assert.equal(p.shown('codeStep'), false, JSON.stringify(answer));
        assert.equal(p.shown('methods'), true);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_unexpected']);
        assert.equal(p.el('msg').className, 'msg err');
        assert.equal(p.el('sendSms').disabled, false, 'nothing proves a wait started');
        assert.equal(p.shown('backToCode'), false, 'no code is known to be on its way');
    }
});

test('a Complete answered 2xx without its message is not taken for a reset', async () => {
    for (const answer of [{status: 200, body: undefined}, {}, {message: ''}, {status: 204, body: undefined}]) {
        const p = await openPage({validate: [NO_STEP, NO_STEP], answers: {Complete: [answer]}});
        await p.submit('nouveau-mdp', 'nouveau-mdp');
        await p.settle();
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_unexpected'], JSON.stringify(answer));
        assert.equal(p.el('msg').className, 'msg err');
        assert.equal(p.sent('Validate').length, 2, 'the link is checked again');
        assert.equal(p.shown('form'), true);
        assert.equal(p.shown('subtitle'), true);
        assert.equal(p.el('submit').disabled, false);
    }
});

test('another method keeps a way back to the code already sent, without sending another', async () => {
    const p = await openPage({validate: [{...STEP, totp: false}, {...STEP, totp: false}], answers: {
        SendSms: [SENT],
        Verify: [{verified: true, completionToken: PROOF}],
    }});
    assert.equal(p.shown('backToCode'), false, 'nothing sent yet');
    await p.click('sendSms');
    await p.click('otherMethod');
    assert.equal(p.shown('methods'), true);
    assert.equal(p.el('sendSms').disabled, true, 'the shared wait blocks both sends');
    assert.equal(p.el('sendTelegram').disabled, true);
    assert.equal(p.shown('backToCode'), true);
    assert.equal(p.el('backToCode').disabled, false, 'the wait never blocks the way back');
    await p.click('backToCode');
    assert.equal(p.shown('codeStep'), true);
    assert.equal(p.shown('methods'), false);
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_sms']);
    assert.equal(p.el('code').value, '');
    assert.equal(p.sent('SendSms').length, 1, 'no new code is sent');
    assert.equal(p.sent('Validate').length, 2, 'the link is checked first');
    assert.equal(p.el('resendWait').textContent, '(1:00)');
    p.el('code').value = '246810';
    await p.click('verifyCode');
    assert.deepEqual(p.sent('Verify')[0].body, {Token: 'abc123', Method: 'sms', Code: '246810'});
    assert.equal(p.shown('form'), true);
});

test('the way back outlasts the last code the link may send', async () => {
    const p = await openPage({validate: [{...STEP, totp: false}, {...STEP, totp: false}], answers: {
        SendSms: [SENT, {status: 429, body: {sent: false, message: 'Send limit reached.', retryAfterSeconds: 840}}],
    }});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.advance(60);
    await p.click('sendSms');
    assert.equal(p.el('sendSmsWait').textContent, '(14:00)');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_wait']);
    assert.equal(p.shown('backToCode'), true, 'a refused send leaves the earlier code in place');
    await p.click('backToCode');
    assert.equal(p.shown('codeStep'), true);
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_sms']);
    assert.equal(p.sent('SendSms').length, 2);
});

test('the way back goes once the code is replaced, its method is lost or it was used', async () => {
    // Replaced: the Telegram code takes the place of the SMS one.
    let p = await openPage({validate: [STEP, STEP], answers: {SendSms: [SENT], SendTelegram: [SENT]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.advance(60);
    await p.click('sendTelegram');
    await p.click('otherMethod');
    await p.click('backToCode');
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_telegram']);

    // Lost: the link stopped offering SMS.
    p = await openPage({validate: [STEP, {...STEP, sms: false}], answers: {SendSms: [SENT], SendTelegram: [{status: 400, body: {sent: false, message: 'Invalid link or method.'}}]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.advance(60);
    await p.click('sendTelegram');
    assert.equal(p.sent('Validate').length, 2);
    assert.equal(p.shown('backToCode'), false);

    // Used: after a verification nothing leads back to the spent code.
    p = await openPage({validate: [STEP, STEP], answers: {
        SendSms: [SENT], Verify: [{verified: true, completionToken: PROOF}], Complete: [{status: 400, body: {}}],
    }});
    await p.click('sendSms');
    p.el('code').value = '123456';
    await p.click('verifyCode');
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.verify_again']);
    assert.equal(p.shown('methods'), true, 'the next check starts from the list');
    assert.equal(p.shown('codeStep'), false);
    assert.equal(p.shown('backToCode'), false);
});

test('a send the server answers with sent: false keeps the way back to the code delivered last, and that code still verifies', async () => {
    // [label, the action that fails, its answer, the message it shows]
    const failures = [
        ['the daily limit of the number', 'SendSms', {status: 429, body: {sent: false, message: 'Send limit reached.', retryAfterSeconds: 86340}}, 'send_wait'],
        ['a limit on the other channel', 'SendTelegram', {status: 429, body: {sent: false}}, 'send_limited'],
        ['a delivery failure', 'SendSms', {status: 503, body: {sent: false, message: 'Unable to send a verification code.'}}, 'send_failed'],
        ['recovery unavailable', 'SendTelegram', {status: 503, body: {sent: false, message: 'Password recovery is unavailable.'}}, 'send_failed'],
    ];
    for (const [label, action, failure, key] of failures) {
        const answers = {SendSms: [SENT], SendTelegram: [], Verify: [{verified: true, completionToken: PROOF}]};
        answers[action].push(failure);
        const p = await openPage({validate: [STEP, STEP], answers});
        await p.click('sendSms');
        await p.click('otherMethod');
        await p.advance(60);
        await p.click(action === 'SendSms' ? 'sendSms' : 'sendTelegram');
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.' + key], label);
        assert.equal(p.shown('backToCode'), true, `${label}: the code delivered last still holds`);
        await p.click('backToCode');
        assert.equal(p.shown('codeStep'), true, label);
        assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_sms'], label);
        p.el('code').value = '123456';
        await p.click('verifyCode');
        assert.deepEqual(p.sent('Verify').map(r => r.body), [{Token: 'abc123', Method: 'sms', Code: '123456'}], label);
        assert.equal(p.shown('form'), true, `${label}: the first code verifies`);
        assert.equal(p.sent('SendSms').length + p.sent('SendTelegram').length, 2, `${label}: no third send`);
    }
});

// [#374] Only sent: false says that no code went out. Any other failure may
// hide a code that did, and replaced the one sent before.
const UNCONFIRMED = [
    ['a proxy error page', {status: 502, body: undefined}],
    ['a lost answer', 'network'],
    ['an older server\'s delivery failure', {status: 503, body: {message: 'Unable to send a verification code.'}}],
    ['a limit without sent: false', {status: 429, body: {retryAfterSeconds: 90}}],
    ['a refusal without sent: false', {status: 400, body: {}}],
];

// Ported from the short review of the sixth round (R4): a Telegram answer
// lost on its way back left the page on the list, the SMS code offered as
// if it still held, though the Telegram code may have replaced it.
for (const [label, failure] of UNCONFIRMED) {
    test(`after an SMS delivery, ${label} for Telegram opens the Telegram entry with a note`, async () => {
        const p = await openPage({validate: [STEP], answers: {
            SendSms: [SENT], SendTelegram: [failure], Verify: [{verified: true, completionToken: PROOF}],
        }});
        await p.click('sendSms');
        await p.click('otherMethod');
        await p.advance(60);
        await p.click('sendTelegram');
        assert.equal(p.shown('codeStep'), true, 'the entry of the method just tried');
        assert.equal(p.shown('methods'), false);
        assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_unconfirmed']);
        assert.equal(p.el('msg').textContent, '', 'no error: the code may be on its way');
        assert.equal(p.el('verifyCode').disabled, false);
        p.el('code').value = '123456';
        await p.click('verifyCode');
        assert.deepEqual(p.sent('Verify').map(r => r.body), [{Token: 'abc123', Method: 'telegram', Code: '123456'}]);
        assert.equal(p.shown('form'), true);
        assert.equal(p.sent('SendSms').length + p.sent('SendTelegram').length, 2, 'no third send');
    });
}

test('an answer without sent: false keeps the way back to the code delivered before, and that code still verifies', async () => {
    for (const [label, failure] of UNCONFIRMED) {
        const p = await openPage({validate: [STEP, STEP], answers: {
            SendSms: [SENT], SendTelegram: [failure], Verify: [{verified: true, completionToken: PROOF}],
        }});
        await p.click('sendSms');
        await p.click('otherMethod');
        await p.advance(60);
        await p.click('sendTelegram');
        await p.click('otherMethod');
        assert.equal(p.shown('backToCode'), true, label);
        await p.click('backToCode');
        assert.equal(p.shown('codeStep'), true, label);
        assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_sms'], label);
        p.el('code').value = '123456';
        await p.click('verifyCode');
        assert.deepEqual(p.sent('Verify').map(r => r.body), [{Token: 'abc123', Method: 'sms', Code: '123456'}], label);
        assert.equal(p.shown('form'), true, label);
    }
});

test('an answer without sent: false leaves the end of the way back where the delivered code put it', async () => {
    for (const [label, failure] of UNCONFIRMED) {
        const p = await openPage({validate: [STEP], answers: {SendSms: [SENT], SendTelegram: [failure]}});
        await p.click('sendSms');
        await p.click('otherMethod');
        await p.advance(60);
        await p.click('sendTelegram');
        await p.click('otherMethod');
        // The SMS code went out at 0:00 for 5 minutes: the way back ends at 4:45.
        await p.advance(224);
        assert.equal(p.shown('backToCode'), true, label);
        await p.advance(1);
        assert.equal(p.shown('backToCode'), false, label);
    }
});

test('an answer without sent: false to the first send opens its entry with the note, and the list offers no way back', async () => {
    for (const [label, failure] of UNCONFIRMED) {
        const p = await openPage({validate: [STEP], answers: {SendSms: [failure]}});
        await p.click('sendSms');
        assert.equal(p.shown('codeStep'), true, label);
        assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_unconfirmed'], label);
        assert.equal(p.el('resend').disabled, false, `${label}: nothing proves a wait started`);
        await p.click('otherMethod');
        assert.equal(p.shown('backToCode'), false, `${label}: no code is known to be on its way`);
        assert.equal(p.el('sendSms').disabled, false, label);
    }
});

test('the way back ends a little before the code it leads to expires', async () => {
    const p = await openPage({validate: [STEP], answers: {SendSms: [SENT]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    // The code lasts 5 minutes, and the way back ends 15 seconds sooner.
    await p.advance(284);
    assert.equal(p.shown('backToCode'), true);
    assert.equal(p.intervals.size, 1, 'the clock runs while the list shows the way back');
    await p.advance(1);
    assert.equal(p.shown('backToCode'), false);
    assert.equal(p.intervals.size, 0, 'then the clock stops');
    // Past the code's lifetime nothing brings it back.
    await p.advance(16);
    assert.equal(p.shown('backToCode'), false);
    assert.equal(p.sent('SendSms').length, 1);
});

test('a click on the way back once its code expired opens nothing, even when the clock had stopped', async () => {
    const p = await openPage({validate: [STEP], answers: {SendSms: [SENT]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.advance(60);
    assert.equal(p.shown('backToCode'), true);
    // A tab in the background: time passes, and no tick runs.
    p.skip(300);
    assert.equal(p.shown('backToCode'), true, 'nothing ticked to hide it');
    await p.click('backToCode');
    assert.equal(p.shown('codeStep'), false, 'the stale entry does not open');
    assert.equal(p.shown('methods'), true);
    assert.equal(p.shown('backToCode'), false);
    assert.equal(p.intervals.size, 0);
    assert.equal(p.requests.length, 2, 'and nothing is sent');
});

test('a new delivery replaces the way back with its own method and lifetime', async () => {
    const p = await openPage({validate: [STEP, STEP], answers: {SendSms: [SENT], SendTelegram: [{...SENT, expiresInMinutes: 10}]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.advance(60);
    await p.click('sendTelegram');
    await p.click('otherMethod');
    // Past the SMS code's lifetime, inside the Telegram code's.
    await p.advance(300);
    assert.equal(p.shown('backToCode'), true);
    await p.click('backToCode');
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_telegram']);
    await p.click('otherMethod');
    // Sent at 1:00 for 10 minutes: the way back ends at 10:45.
    await p.advance(284);
    assert.equal(p.shown('backToCode'), true);
    await p.advance(1);
    assert.equal(p.shown('backToCode'), false);
});

test('a delivery that does not say how long its code lasts leaves no way back', async () => {
    const p = await openPage({validate: [STEP], answers: {SendSms: [{sent: true, resendAfterSeconds: 60}]}});
    await p.click('sendSms');
    assert.equal(p.shown('codeStep'), true);
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_sms']);
    await p.click('otherMethod');
    assert.equal(p.shown('backToCode'), false);
});

test('the way back ends at expiresInSeconds less the margin when the code ends sooner than its minutes say', async () => {
    // A code of 5 minutes on a link with 2 minutes left.
    const p = await openPage({validate: [STEP], answers: {SendSms: [{...SENT, expiresInSeconds: 120}]}});
    await p.click('sendSms');
    assert.equal(p.el('codeLabel').textContent,
        french['tfa.pwreset.code_sent_sms'] + ' ' + french['tfa.pwreset.code_expires'].split('{minutes}').join('5'),
        'the label keeps the minutes of the code');
    await p.click('otherMethod');
    await p.advance(104);
    assert.equal(p.shown('backToCode'), true);
    await p.advance(1);
    assert.equal(p.shown('backToCode'), false, 'gone 15 seconds before the 120');
    assert.equal(p.intervals.size, 0);
});

test('the way back counts from the moment the request left, so an answer that comes late does not move its end', async () => {
    // The second answer is an older server's, with the minutes only.
    for (const answer of [{...SENT, expiresInSeconds: 300}, SENT]) {
        const label = JSON.stringify(answer);
        const late = heldAnswer();
        const p = await openPage({validate: [STEP], answers: {SendSms: [late.answer]}});
        await p.click('sendSms');
        await p.advance(21);
        late.release(answer);
        await p.settle();
        assert.equal(p.shown('codeStep'), true, label);
        await p.click('otherMethod');
        // 300 seconds less 15 from the click, the 21 the answer took included.
        await p.advance(263);
        assert.equal(p.shown('backToCode'), true, label);
        await p.advance(1);
        assert.equal(p.shown('backToCode'), false, label);
    }
});

test('a delivery that leaves no time for the way back opens its entry and offers no way back', async () => {
    for (const seconds of [0, 10, -5]) {
        const p = await openPage({validate: [STEP], answers: {SendSms: [{...SENT, expiresInSeconds: seconds}]}});
        await p.click('sendSms');
        assert.equal(p.shown('codeStep'), true, String(seconds));
        await p.click('otherMethod');
        assert.equal(p.shown('backToCode'), false, String(seconds));
    }
});

test('a click on the way back checks the link before it opens the entry, and nothing else starts meanwhile', async () => {
    const check = heldAnswer();
    const p = await openPage({validate: [STEP, check.answer], answers: {SendSms: [SENT]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.click('backToCode');
    assert.equal(p.sent('Validate').length, 2);
    assert.equal(p.shown('codeStep'), false, 'not before the link is checked');
    assert.equal(p.el('useTotp').disabled, true, 'nothing else starts meanwhile');
    assert.equal(p.el('backToCode').disabled, true);
    check.release(STEP);
    await p.settle();
    assert.equal(p.shown('codeStep'), true);
    assert.equal(p.el('codeLabel').textContent, french['tfa.pwreset.code_sent_sms']);
    assert.equal(p.el('verifyCode').disabled, false);
    assert.equal(p.sent('SendSms').length, 1);
});

test('a click on the way back opens nothing once the link no longer offers its method', async () => {
    const p = await openPage({validate: [STEP, {...STEP, sms: false}], answers: {SendSms: [SENT]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.click('backToCode');
    assert.equal(p.sent('Validate').length, 2);
    assert.equal(p.shown('codeStep'), false);
    assert.equal(p.shown('methods'), true);
    assert.equal(p.shown('sendSms'), false);
    assert.equal(p.shown('backToCode'), false, 'the way back leaves with its method');
    assert.equal(p.el('useTotp').disabled, false);
});

test('a click on the way back whose link check gets no answer keeps the entry closed and says so', async () => {
    for (const failure of ['network', {status: 503, body: {}}]) {
        const label = JSON.stringify(failure);
        const p = await openPage({validate: [STEP, failure], answers: {SendSms: [SENT]}});
        await p.click('sendSms');
        await p.click('otherMethod');
        await p.click('backToCode');
        assert.equal(p.sent('Validate').length, 2, label);
        assert.equal(p.shown('verify'), false, label);
        assert.equal(p.shown('codeStep'), false, `${label}: the entry stays closed`);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_check_failed'], label);
    }
});

test('a click on the way back once the link needs no second check shows the password form alone', async () => {
    const p = await openPage({validate: [STEP, {...STEP, secondChannelRequired: false}], answers: {SendSms: [SENT]}});
    await p.click('sendSms');
    await p.click('otherMethod');
    await p.click('backToCode');
    assert.equal(p.sent('Validate').length, 2);
    assert.equal(p.shown('form'), true);
    assert.equal(p.shown('verify'), false);
    assert.equal(p.shown('codeStep'), false, 'the entry stays closed');
});

// Ported from the short review of the sixth round (R3): near the end of the
// link the way back led to a code the server would refuse.
for (const [button, action] of [['sendSms', 'SendSms'], ['sendTelegram', 'SendTelegram']]) {
    test(`near the end of the link, a click on the way back after ${action} finds the link expired and opens nothing`, async () => {
        // An older server's answer: 5 minutes, though the link has one left.
        const p = await openPage({validate: [STEP, EXPIRED], answers: {[action]: [SENT]}});
        await p.advance(1740);
        await p.click(button);
        await p.click('otherMethod');
        await p.advance(60);
        assert.equal(p.shown('backToCode'), true, 'the minutes alone still allow it');
        await p.click('backToCode');
        assert.equal(p.sent('Validate').length, 2, 'the click checks the link');
        assert.equal(p.shown('codeStep'), false);
        assert.equal(p.shown('verify'), false);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_invalid_link']);
        assert.equal(p.sent('Verify').length, 0);
    });
}

test('an unclear Complete never sends the proof again and asks for a new check', async () => {
    for (const failure of ['network', {status: 503, body: {}}, {status: 502, body: undefined}, {status: 200, body: undefined}]) {
        const p = await openPage({validate: [STEP, STEP], answers: {
            Verify: [{verified: true, completionToken: PROOF}, {verified: true, completionToken: 'second-proof'}],
            Complete: [failure, MESSAGE],
        }});
        await p.click('useTotp');
        p.el('code').value = '123456';
        await p.click('verifyCode');
        await p.submit('nouveau-mdp', 'nouveau-mdp');
        await p.settle();
        const label = JSON.stringify(failure);
        assert.equal(p.sent('Validate').length, 2, `${label}: the link is checked again`);
        assert.equal(p.shown('form'), false, `${label}: the form waits for a new check`);
        assert.equal(p.shown('verify'), true);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.verify_again']);
        p.el('code').value = '654321';
        await p.click('verifyCode');
        await p.submit('nouveau-mdp', 'nouveau-mdp');
        await p.settle();
        assert.deepEqual(p.sent('Complete').map(r => r.body.CompletionToken), [PROOF, 'second-proof'], label);
        assert.equal(p.el('msg').textContent, french['tfa.pwreset.success']);
    }
});

test('after an unclear Complete a link that needs no check gets the form back, and the retry carries no proof', async () => {
    const p = await openPage({validate: [STEP, NO_STEP], answers: {
        Verify: [{verified: true, completionToken: PROOF}],
        Complete: ['network', MESSAGE],
    }});
    await p.click('useTotp');
    p.el('code').value = '123456';
    await p.click('verifyCode');
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_network']);
    assert.equal(p.shown('form'), true);
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.deepEqual(p.sent('Complete')[1].body, {Token: 'abc123', NewPassword: 'nouveau-mdp'});
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.success']);
});

test('neither password field keeps the new password once the request is built', async () => {
    for (const [validate, complete] of [[[NO_STEP], MESSAGE], [[NO_STEP, EXPIRED], {status: 400, body: {}}], [[NO_STEP, NO_STEP], 'network']]) {
        const p = await openPage({validate, answers: {Complete: [complete]}});
        p.el('pw1').value = 'nouveau-mdp';
        p.el('pw2').value = 'nouveau-mdp';
        p.el('submit').handlers.click();
        assert.deepEqual([p.el('pw1').value, p.el('pw2').value], ['', ''], `${JSON.stringify(complete)}: emptied as the request is built`);
        assert.equal(p.sent('Complete')[0].body.NewPassword, 'nouveau-mdp');
        await p.settle();
        assert.deepEqual([p.el('pw1').value, p.el('pw2').value], ['', '']);
    }
});

test('a typo in the new password keeps both fields for correction', async () => {
    const p = await openPage();
    await p.submit('nouveau-mdp', 'nouveau-mdx');
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_mismatch']);
    assert.deepEqual([p.el('pw1').value, p.el('pw2').value], ['nouveau-mdp', 'nouveau-mdx']);
    assert.equal(p.sent('Complete').length, 0);
});

test('a Telegram reset runs to the end with the right method and route on every call', async () => {
    const p = await openPage({validate: [STEP], answers: {
        SendTelegram: [SENT],
        Verify: [{verified: true, completionToken: PROOF}],
        Complete: [MESSAGE],
    }});
    await p.click('sendTelegram');
    assert.equal(p.el('codeLabel').textContent,
        french['tfa.pwreset.code_sent_telegram'] + ' ' + french['tfa.pwreset.code_expires'].split('{minutes}').join('5'));
    p.el('code').value = '135790';
    await p.click('verifyCode');
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.deepEqual(p.calls(), [
        `GET ${ROUTE}Validate?token=abc123`,
        `POST ${ROUTE}SendTelegram`,
        `POST ${ROUTE}Verify`,
        `POST ${ROUTE}Complete`,
    ]);
    assert.deepEqual(p.requests.map(r => r.body), [
        undefined,
        {Token: 'abc123'},
        {Token: 'abc123', Method: 'telegram', Code: '135790'},
        {Token: 'abc123', NewPassword: 'nouveau-mdp', CompletionToken: PROOF},
    ]);
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.success']);
    assert.equal(p.el('msg').className, 'msg ok');
});

test('every element the script reaches exists in the markup', () => {
    const named = [...script.matchAll(/byId\('([^']+)'\)/g)].map(m => m[1]);
    assert(named.length >= 20, `the check saw ${named.length} names`);
    for (const id of named) assert(declared.has(id), `#${id} is not in the markup`);
});
