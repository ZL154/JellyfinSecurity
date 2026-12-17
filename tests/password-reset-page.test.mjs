// Run with Node.js 18+: node --test tests/password-reset-page.test.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

// [#318] Runs the reset page's own script against a stub DOM, fetch and
// tfa-i18n, with the French bundle arriving when the test says so.
// [#374] The fetch stub answers each PasswordReset action from its own queue,
// and a fake clock drives the resend waits.
const pages = new URL('../src/Jellyfin.Plugin.TwoFactorAuth/Pages/', import.meta.url);
const html = readFileSync(new URL('password-reset.html', pages), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const french = JSON.parse(readFileSync(new URL('translations/fr.json', pages), 'utf8'));
// The elements the markup starts hidden, as a browser would show them.
const hiddenAtStart = [...html.matchAll(/\bid="([^"]+)" style="display:none;"/g)].map(m => m[1]);

const NO_STEP = {valid: true, secondChannelRequired: false, sms: false, telegram: false, totp: false};
const STEP = {valid: true, secondChannelRequired: true, sms: true, telegram: true, totp: true};
const EXPIRED = {valid: false, secondChannelRequired: false, sms: false, telegram: false, totp: false};
const PROOF = 'opaque-completion-proof';

const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(resolve => setImmediate(resolve)); };

function page({validate = [NO_STEP], answers = {}, search = '?token=abc123&lang=fr'} = {}) {
    const elements = new Map();
    const el = id => {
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

    // An answer is a body for a 200, {status, body} for anything else, or
    // 'network' for a request that never gets an answer.
    const queues = {Validate: [...validate]};
    for (const [action, list] of Object.entries(answers)) queues[action] = [...list];
    const requests = [];
    const respond = answer => {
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
            const action = /PasswordReset\/(\w+)/.exec(url)[1];
            requests.push({action, url, method: init.method || 'GET', body: init.body === undefined ? undefined : JSON.parse(init.body)});
            const queue = queues[action];
            if (!queue || !queue.length) throw new Error(`unexpected request ${action}`);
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
        submit: async (p1, p2) => {
            el('pw1').value = p1; el('pw2').value = p2;
            el('submit').handlers.click();
            await new Promise(resolve => setTimeout(resolve, 0));
        },
        sent: action => requests.filter(r => r.action === action),
    };
    return p;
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

test('any other server failure shows the page own failure text', async () => {
    const p = page({answers: {Complete: [{status: 503, body: {}}]}});
    p.translate();
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.error_failed']);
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
    const p = page({answers: {Complete: [{}]}});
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
    const p = await openPage({validate: [STEP], answers: {SendSms: [{status: 429, body: {message: 'Send limit reached.', retryAfterSeconds: 90}}]}});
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
        SendSms: [{status: 429, body: {retryAfterSeconds: 7200}}],
        SendTelegram: [{status: 429, body: {}}],
    }});
    await p.click('sendSms');
    assert.equal(p.el('sendSmsWait').textContent, '(2:00:00)');
    await p.click('sendTelegram');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_limited']);
    assert.equal(p.el('sendTelegram').disabled, false);
});

test('a send the server cannot deliver gives a neutral message', async () => {
    const p = await openPage({validate: [STEP], answers: {SendTelegram: [{status: 503, body: {message: 'Unable to send a verification code.'}}]}});
    await p.click('sendTelegram');
    assert.equal(p.el('msg').textContent, french['tfa.pwreset.send_failed']);
    assert.equal(p.shown('codeStep'), false);
    assert.equal(p.el('sendTelegram').disabled, false);
});

test('a refused send checks the link again and drops a method that no longer applies', async () => {
    const p = await openPage({validate: [STEP, {...STEP, sms: false}], answers: {SendSms: [{status: 400, body: {}}]}});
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
        Complete: [{message: 'Your password has been reset. You can now sign in.'}],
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

test('a server without a completion token still completes after the code', async () => {
    const p = await openPage({validate: [STEP], answers: {SendSms: [{sent: true, expiresInMinutes: 5, resendAfterSeconds: 60}], Verify: [{verified: true}], Complete: [{}]}});
    await p.click('sendSms');
    p.el('code').value = '654321';
    await p.click('verifyCode');
    assert.equal(p.sent('Verify')[0].body.Method, 'sms');
    await p.submit('nouveau-mdp', 'nouveau-mdp');
    await p.settle();
    assert.deepEqual(p.sent('Complete')[0].body, {Token: 'abc123', NewPassword: 'nouveau-mdp'});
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
        Complete: [{status: 400, body: {message: 'This reset link is invalid or has expired. Please request a new one.'}}, {}],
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
        Complete: [{status: 400, body: {}}, {}],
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
