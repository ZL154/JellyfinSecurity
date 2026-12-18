// Run with Node.js 18+: node --test tests/recovery-sms-admin-page.test.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const pages = new URL('../src/Jellyfin.Plugin.TwoFactorAuth/Pages/', import.meta.url);
const read = name => readFileSync(new URL(name, pages), 'utf8');
const adminScript = read('admin-script.js');
const adminHtml = read('admin.html');
const en = JSON.parse(read('translations/en.json'));
const pt = JSON.parse(read('translations/pt.json'));

const SERVER = 'https://jf.test';
const PLUGIN_ID = '94879a0c-da24-4eb1-aa06-f28b4b9333b1';
const CONFIG = `Plugins/${PLUGIN_ID}/Configuration`;
const SMS_TEST = 'TwoFactorAuth/Sms/Test';
const VERIFY = 'TwoFactorAuth/StepUp/Verify';
const PROOF_REQUIRED = {message: 'Step-up verification required.', stepUpRequired: true};
const UID = 'b3f1f3f0c2d94bd0a6a1e8a3f37a0d11';
const SUMMARY = `TwoFactorAuth/Users/${UID}/Summary`;
const PHONE = `TwoFactorAuth/Users/${UID}/Phone`;
const DUPLICATE = 'SMS gateway header names must be unique.';
const REENTER = 'The SMS gateway address changed. Enter the header values again.';
const SMS_OFF = 'SMS gateway disabled. Review its address and credentials before enabling it.';
const S = 'tfa.admin.settings.';

const SMS_CONFIG = {
    PasswordRecoverySecondChannel: 'WhenAvailable',
    RecoveryCodeTtlMinutes: 7,
    RecoveryResendSeconds: 90,
    SmsGatewayEnabled: true,
    SmsGatewayUrl: 'https://sms.example.test/send',
    SmsGatewayMethod: 'POST',
    SmsGatewayContentType: 'application/json',
    SmsGatewayHeaders: ['Authorization: (saved)', 'X-Account: (saved)'],
    SmsGatewayBodyTemplate: '{"to":"{phone}","text":"{message}"}',
    SmsMessageTemplate: '{server} code {code}, {minutes} min',
    SmsPerPhonePerDay: 4,
    SmsGlobalPerDay: 40,
    SmsPerResetToken: 2,
    AllowPrivateNotificationTargets: false,
};

const settle = async () => { for (let i = 0; i < 50; i++) await new Promise(resolve => setImmediate(resolve)); };

// The elements this branch added to admin.html (every id in it that the
// page at 8c4ab27 lacks): a cached page from before it has none of them.
const NEW_IDS = [
    'btnTestSms', 'cfgPasswordRecoverySecondChannel', 'cfgRecoveryCodeTtlMinutes', 'cfgRecoveryResendSeconds',
    'cfgSmsGatewayBodyTemplate', 'cfgSmsGatewayContentType', 'cfgSmsGatewayEnabled', 'cfgSmsGatewayHeaders',
    'cfgSmsGatewayMethod', 'cfgSmsGatewayUrl', 'cfgSmsGlobalPerDay', 'cfgSmsMessageTemplate', 'cfgSmsPerPhonePerDay',
    'cfgSmsPerResetToken', 'cfgSmsTestPhone', 'smsContentTypes', 'smsGetWarning', 'smsSaveError', 'smsTestResult',
];

// The configuration as the server hands it to the page
// (ConfigSecrets.Redact): each SMS header value reads "(saved)", and a line
// without a name and a value is left out.
const masked = config => {
    const copy = structuredClone(config);
    if (Array.isArray(copy.SmsGatewayHeaders)) {
        copy.SmsGatewayHeaders = copy.SmsGatewayHeaders.flatMap(line => {
            const at = String(line).indexOf(':');
            const name = at > 0 ? line.slice(0, at).trim() : '';
            const value = at > 0 ? line.slice(at + 1).trim() : '';
            return name && value ? [`${name}: (saved)`] : [];
        });
    }
    return copy;
};

// [#374] The whole admin script, loaded as the dashboard runs it, over a
// stand-in DOM and server (the same approach as
// passkeys-disabled-admin-page.test.mjs). Every element the script looks up
// exists and keeps what the script writes, except the ids in missing.
// routes answers a request by "METHOD path": a list answers in order, a
// function gets the body and the server, and may answer later through a
// promise. Configuration and hardening saves
// without a route succeed (a configuration save is stored); any other
// request without a route fails the test. A configuration read comes back
// masked as the server sends it; onRead sees each read by its count first,
// and the reads counted in readFails fail. Timers never run on their own: a
// test runs one from timers.
function adminPage({config = {}, routes = {}, language, confirmAnswer = true, missing = [], readFails = [], onRead} = {}) {
    const elements = new Map();
    const toggles = [];
    const absent = new Set(missing.map(id => '#' + id));
    const make = key => {
        const listeners = {};
        const classes = new Set();
        let html = '';
        const el = {
            key, style: {}, dataset: {}, value: '', checked: false, disabled: false, textContent: '', htmlWrites: [],
            get innerHTML() { return html; },
            set innerHTML(value) { html = String(value); el.htmlWrites.push(html); },
            classList: {add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c), toggle() {}},
            addEventListener(type, fn) { (listeners[type] ??= []).push(fn); },
            removeEventListener() {},
            querySelector: selector => element(selector),
            querySelectorAll: selector => (lists[selector] ? lists[selector]() : []),
            setAttribute() {}, getAttribute: () => null, removeAttribute() {},
            appendChild() {}, remove() {}, focus() {}, closest: () => null,
            fire: (type, event) => Promise.all((listeners[type] || []).map(fn => fn.call(el, event || {target: el, preventDefault() {}}))),
        };
        return el;
    };
    const element = key => {
        if (absent.has(key)) return null;
        if (!elements.has(key)) elements.set(key, make(key));
        return elements.get(key);
    };
    const tab = name => {
        const t = element('tab:' + name);
        t.dataset.tab = name;
        return t;
    };
    // Each users render wires a new details link, as a new row would get.
    const lists = {
        '.tfa-tab': () => [tab('settings'), tab('users')],
        '.tfa-row-toggle': () => {
            const t = make('toggle');
            t.dataset.uid = UID;
            toggles.push(t);
            return [t];
        },
    };

    let stored = structuredClone(config);
    const server = {get stored() { return stored; }, set stored(value) { stored = value; }};
    const reads = {config: 0};
    const requests = [];
    // Reads and requests in the order they happened.
    const events = [];
    const timers = [];
    const alerts = [];
    const confirms = [];
    const answer = (status, body) => ({
        ok: status >= 200 && status < 300, status,
        headers: {get: name => name.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null},
        json: async () => structuredClone(body),
        text: async () => JSON.stringify(body),
        clone: () => answer(status, body),
    });
    const context = {
        console,
        setTimeout: (fn, ms) => { timers.push({fn, ms}); return timers.length; },
        clearTimeout(id) { if (timers[id - 1]) timers[id - 1].cleared = true; },
        confirm: message => { confirms.push(message); return confirmAnswer; },
        alert: message => { alerts.push(String(message)); },
        document: {
            querySelector: selector => element(selector),
            querySelectorAll: () => [],
            getElementById: id => element('#' + id),
            addEventListener() {},
            createElement: tag => make('new:' + tag),
            head: element('head'), body: element('body'),
        },
        ApiClient: {
            accessToken: () => 'test-token',
            serverAddress: () => SERVER,
            getUrl: path => `${SERVER}/${path}`,
            getPluginConfiguration: async id => {
                assert.equal(id, PLUGIN_ID);
                reads.config++;
                events.push('READ');
                if (onRead) onRead(reads.config);
                if (readFails.includes(reads.config)) throw new Error('read failed');
                return masked(stored);
            },
        },
        fetch: async (url, init = {}) => {
            const method = init.method || 'GET';
            const body = init.body === undefined ? undefined : JSON.parse(init.body);
            const path = String(url).startsWith(SERVER + '/') ? String(url).slice(SERVER.length + 1) : String(url);
            // Whether the session header and the JSON type went along, never
            // the header's value.
            const headers = init.headers || {};
            requests.push({path, method, body, hasAuth: !!headers.Authorization, json: headers['Content-Type'] === 'application/json'});
            if (path !== 'TwoFactorAuth/MyStatus') events.push(`${method} ${path}`);
            const route = routes[`${method} ${path}`];
            let next;
            if (typeof route === 'function') next = await route(body, server);
            else if (Array.isArray(route)) {
                next = route.shift();
                assert(next, `no answer left for ${method} ${path}`);
            } else if (path === CONFIG && method === 'POST') next = {status: 200};
            else if (path === 'TwoFactorAuth/MyStatus') next = {status: 200, body: {PasskeyCount: 0}};
            else if (path === VERIFY && method === 'POST') next = {status: 200, body: {}};
            else if (path === 'TwoFactorAuth/Admin/HardeningConfig' && method === 'POST') next = {status: 200, body: {}};
            else throw new Error(`unexpected request ${method} ${path}`);
            if (path === CONFIG && method === 'POST' && next.status === 200) stored = structuredClone(body);
            return answer(next.status, next.body ?? {});
        },
    };
    context.window = context;
    if (language) {
        const bundle = JSON.parse(read(`translations/${language}.json`));
        context.tfaI18n = {tr: (key, fallback) => bundle[key] ?? fallback, proxyErrorMessage: () => ''};
    }
    runInNewContext(adminScript, context);
    // Every string the page's globals reach, functions and Node's console
    // aside.
    const globalText = () => {
        const seen = new WeakSet([context.console]);
        const found = [];
        const walk = value => {
            if (typeof value === 'string') { found.push(value); return; }
            if (!value || typeof value !== 'object' || seen.has(value)) return;
            seen.add(value);
            for (const key of Object.keys(value)) walk(value[key]);
        };
        walk(context);
        return found.join('\n');
    };
    return {
        el: element, make, requests, reads, alerts, confirms, toggles, events, timers, globalText,
        get stored() { return stored; },
        paths: () => requests.filter(r => r.path !== 'TwoFactorAuth/MyStatus').map(r => `${r.method} ${r.path}`),
        calls: (method, path) => requests.filter(r => r.method === method && r.path === path),
        async openSettings() { await tab('settings').fire('click'); await settle(); },
        async openUsers() { await tab('users').fire('click'); await settle(); },
        async click(selector) { await element(selector).fire('click'); await settle(); },
        async proveStepUp() {
            element('#tfa-stepup-code').value = '123456';
            await element('#tfa-stepup-submit').fire('click');
            await settle();
        },
    };
}

const BOXES = {
    policy: '#cfgPasswordRecoverySecondChannel',
    ttl: '#cfgRecoveryCodeTtlMinutes',
    resend: '#cfgRecoveryResendSeconds',
    url: '#cfgSmsGatewayUrl',
    method: '#cfgSmsGatewayMethod',
    type: '#cfgSmsGatewayContentType',
    headers: '#cfgSmsGatewayHeaders',
    body: '#cfgSmsGatewayBodyTemplate',
    message: '#cfgSmsMessageTemplate',
    perPhone: '#cfgSmsPerPhonePerDay',
    global: '#cfgSmsGlobalPerDay',
    perLink: '#cfgSmsPerResetToken',
};
const shown = p => Object.fromEntries(Object.entries(BOXES).map(([name, id]) => [name, String(p.el(id).value)]));

test('the settings load into the recovery and SMS boxes, saved header values as markers', async () => {
    const p = adminPage({config: SMS_CONFIG});
    await p.openSettings();
    assert.deepEqual(shown(p), {
        policy: 'WhenAvailable', ttl: '7', resend: '90',
        url: 'https://sms.example.test/send', method: 'POST', type: 'application/json',
        headers: 'Authorization: (saved)\nX-Account: (saved)',
        body: '{"to":"{phone}","text":"{message}"}', message: '{server} code {code}, {minutes} min',
        perPhone: '4', global: '40', perLink: '2',
    });
    assert.equal(p.el('#cfgSmsGatewayEnabled').checked, true);
    assert.equal(p.el('#smsGetWarning').style.display, 'none');
    assert.equal(p.el('#smsSaveError').style.display, 'none');
});

test('a configuration without the new settings shows their defaults, and an unknown policy shows Off', async () => {
    for (const config of [{}, {PasswordRecoverySecondChannel: 'Sometimes', SmsGatewayMethod: 'PUT'}]) {
        const p = adminPage({config});
        await p.openSettings();
        const boxes = shown(p);
        assert.equal(boxes.policy, 'Off', JSON.stringify(config));
        assert.deepEqual([boxes.ttl, boxes.resend, boxes.method, boxes.type], ['5', '60', 'POST', 'application/json']);
        assert.deepEqual([boxes.perPhone, boxes.global, boxes.perLink], ['5', '100', '3']);
        assert.equal(boxes.headers, '');
        assert.equal(p.el('#cfgSmsGatewayEnabled').checked, false);
    }
});

test('GET shows its warning, on load and when the method changes', async () => {
    const p = adminPage({config: {...SMS_CONFIG, SmsGatewayMethod: 'GET'}});
    await p.openSettings();
    assert.equal(p.el('#smsGetWarning').style.display, '');
    p.el(BOXES.method).value = 'POST';
    await p.el(BOXES.method).fire('change');
    assert.equal(p.el('#smsGetWarning').style.display, 'none');
    p.el(BOXES.method).value = 'GET';
    await p.el(BOXES.method).fire('change');
    assert.equal(p.el('#smsGetWarning').style.display, '');
});

test('Save sends every box, numbers kept in range and saved header lines as they are', async () => {
    const p = adminPage({config: SMS_CONFIG});
    await p.openSettings();
    const set = (name, value) => { p.el(BOXES[name]).value = value; };
    set('policy', 'Required');
    set('ttl', '45');
    set('resend', '0');
    set('url', '  https://sms.example.test/v2  ');
    set('method', 'GET');
    set('type', ' application/x-www-form-urlencoded ');
    set('headers', 'Authorization: (saved)\n\n  X-New: abc  \n');
    set('body', ' to={phone}&text={message} ');
    set('message', ' {code} is your code ');
    set('perPhone', '-3');
    set('global', '250');
    set('perLink', 'many');
    p.el('#cfgAllowPrivateNotifTargets').checked = true;
    await p.click('#btnSaveSettings');
    assert.equal(p.calls('POST', CONFIG).length, 1);
    const saved = p.calls('POST', CONFIG)[0].body;
    assert.deepEqual({
        PasswordRecoverySecondChannel: saved.PasswordRecoverySecondChannel,
        RecoveryCodeTtlMinutes: saved.RecoveryCodeTtlMinutes,
        RecoveryResendSeconds: saved.RecoveryResendSeconds,
        SmsGatewayEnabled: saved.SmsGatewayEnabled,
        SmsGatewayUrl: saved.SmsGatewayUrl,
        SmsGatewayMethod: saved.SmsGatewayMethod,
        SmsGatewayContentType: saved.SmsGatewayContentType,
        SmsGatewayHeaders: saved.SmsGatewayHeaders,
        SmsGatewayBodyTemplate: saved.SmsGatewayBodyTemplate,
        SmsMessageTemplate: saved.SmsMessageTemplate,
        SmsPerPhonePerDay: saved.SmsPerPhonePerDay,
        SmsGlobalPerDay: saved.SmsGlobalPerDay,
        SmsPerResetToken: saved.SmsPerResetToken,
        AllowPrivateNotificationTargets: saved.AllowPrivateNotificationTargets,
    }, {
        PasswordRecoverySecondChannel: 'Required',
        RecoveryCodeTtlMinutes: 30,
        RecoveryResendSeconds: 1,
        SmsGatewayEnabled: true,
        SmsGatewayUrl: 'https://sms.example.test/v2',
        SmsGatewayMethod: 'GET',
        SmsGatewayContentType: 'application/x-www-form-urlencoded',
        SmsGatewayHeaders: ['Authorization: (saved)', 'X-New: abc'],
        SmsGatewayBodyTemplate: 'to={phone}&text={message}',
        SmsMessageTemplate: '{code} is your code',
        SmsPerPhonePerDay: 0,
        SmsGlobalPerDay: 250,
        SmsPerResetToken: 2,
        AllowPrivateNotificationTargets: true,
    });
    assert.equal(p.el('#saveStatus').textContent, '✓ Saved');
});

for (const [message, key] of [[DUPLICATE, S + 'sms_headers_unique'], [REENTER, S + 'sms_headers_reenter']]) {
    test(`a save refused with "${message}" says why next to the SMS settings, in the page language`, async () => {
        const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {[`POST ${CONFIG}`]: [{status: 400, body: {message}}, {status: 200}]}});
        await p.openSettings();
        await p.click('#btnSaveSettings');
        const box = p.el('#smsSaveError');
        assert.equal(box.textContent, pt[key]);
        assert.notEqual(pt[key], en[key]);
        assert.equal(box.style.display, '');
        assert.deepEqual(box.htmlWrites, [], 'the reason is text, never markup');
        assert.equal(p.el('#saveStatus').textContent, '✗ ' + pt[key]);
        assert.equal(p.reads.config, 2, 'the form is not read back over what the admin typed');
        await p.click('#btnSaveSettings');
        assert.equal(box.style.display, 'none', 'the next save takes the reason away');
        assert.equal(box.textContent, '');
    });
}

test('any other refused save keeps the old status line and no SMS reason', async () => {
    for (const body of [{message: 'Something else.'}, {}]) {
        const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${CONFIG}`]: [{status: 400, body}]}});
        await p.openSettings();
        await p.click('#btnSaveSettings');
        assert.equal(p.el('#saveStatus').textContent, '✗ Save failed (HTTP 400)');
        assert.equal(p.el('#smsSaveError').style.display, 'none');
    }
});

test('Send test SMS saves the SMS boxes first, then sends the number through the step-up helper', async () => {
    const p = adminPage({
        config: SMS_CONFIG,
        routes: {[`POST ${SMS_TEST}`]: [{status: 403, body: PROOF_REQUIRED}, {status: 200, body: {sent: true, statusCode: 202, error: null}}]},
    });
    await p.openSettings();
    p.el(BOXES.url).value = 'https://sms.example.test/new';
    p.el(BOXES.policy).value = 'Required';
    p.el('#cfgSmsTestPhone').value = '+1 (415) 555-0123';
    await p.click('#btnTestSms');
    assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true, 'the step-up prompt is open');
    await p.proveStepUp();
    assert.deepEqual(p.paths(), [`POST ${CONFIG}`, `POST ${SMS_TEST}`, `POST ${VERIFY}`, `POST ${SMS_TEST}`]);
    // The test saves the gateway boxes and nothing else: not the policy on
    // screen, not the private-address switch, which keeps its saved value.
    assert.deepEqual(p.calls('POST', CONFIG)[0].body, {...SMS_CONFIG, SmsGatewayUrl: 'https://sms.example.test/new'});
    for (const sent of p.calls('POST', SMS_TEST)) assert.deepEqual(sent.body, {Phone: '+14155550123'});
    for (const sent of p.requests) assert.equal(sent.hasAuth, true, `${sent.method} ${sent.path} carries the session`);
    assert.equal(p.el('#smsTestResult').textContent, '✓ ' + en[S + 'sms_test_sent'] + ' (HTTP 202)');
    assert.equal(p.el('#smsTestResult').style.color, '#4caf50');
});

test('the test result shows only the gateway status and a reason in the page language', async () => {
    const cases = [
        [502, {sent: false, statusCode: 401, error: 'Gateway rejected the request.'}, pt[S + 'sms_test_rejected'] + ' (HTTP 401)'],
        [502, {sent: false, statusCode: null, error: 'Gateway unavailable or timed out.'}, pt[S + 'sms_test_unreachable']],
        [502, {sent: false, error: 'Check the SMS gateway settings.'}, pt[S + 'sms_test_settings']],
        [502, {sent: false, statusCode: 500, error: 'Bearer s3cret was refused'}, pt[S + 'sms_test_failed'] + ' (HTTP 500)'],
        [502, {sent: false}, pt[S + 'sms_test_failed']],
        [400, {message: 'Enter an E.164 phone number.'}, pt[S + 'sms_test_need_phone']],
        [429, {message: 'Daily SMS limit reached.'}, pt[S + 'sms_test_limit']],
        [503, {message: 'SMS is unavailable.'}, pt[S + 'sms_test_off']],
        [500, {message: 'Object reference not set.'}, pt[S + 'sms_test_failed'] + ' (HTTP 500)'],
        [200, {sent: false}, pt[S + 'sms_test_failed'] + ' (HTTP 200)'],
    ];
    for (const [status, body, text] of cases) {
        const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {[`POST ${SMS_TEST}`]: [{status, body}]}});
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        await p.click('#btnTestSms');
        const result = p.el('#smsTestResult');
        assert.equal(result.textContent, '✗ ' + text, JSON.stringify({status, body}));
        assert.equal(result.style.color, '#f44336');
        for (const server of [body.error, body.message].filter(Boolean)) {
            assert(!result.textContent.includes(server), `the server text "${server}" stays off the page`);
        }
    }
});

test('a cancelled step-up prompt sends nothing more and says step-up was not satisfied', async () => {
    const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [{status: 403, body: PROOF_REQUIRED}]}});
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    await p.click('#tfa-stepup-cancel');
    assert.deepEqual(p.paths(), [`POST ${CONFIG}`, `POST ${SMS_TEST}`]);
    assert.equal(p.el('#smsTestResult').textContent, '✗ ' + en['tfa.admin.common.error']);
});

test('a number that is not E.164 is refused before anything is saved or sent', async () => {
    for (const phone of ['', '12345', '+0123456', '+1 415 555 0123 ext 9', '+1234567890123456']) {
        const p = adminPage({config: SMS_CONFIG});
        p.el('#cfgSmsTestPhone').value = phone;
        await p.click('#btnTestSms');
        assert.deepEqual(p.requests, [], JSON.stringify(phone));
        assert.equal(p.reads.config, 0);
        assert.equal(p.el('#smsTestResult').textContent, '✗ ' + en[S + 'sms_test_need_phone']);
    }
});

test('a refused save stops the test and says why', async () => {
    const cases = [
        [{status: 400, body: {message: DUPLICATE}}, en[S + 'sms_headers_unique'], ''],
        [{status: 400, body: {message: REENTER}}, en[S + 'sms_headers_reenter'], ''],
        [{status: 500, body: {}}, 'Save failed: HTTP 500', 'none'],
    ];
    for (const [refusal, text, box] of cases) {
        const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${CONFIG}`]: [refusal]}});
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        await p.click('#btnTestSms');
        assert.equal(p.calls('POST', SMS_TEST).length, 0, 'nothing is tested with unsaved settings');
        assert.equal(p.el('#smsTestResult').textContent, '✗ ' + text);
        assert.equal(p.el('#smsSaveError').style.display, box);
    }
});

test('a step-up prompt during the test pre-save writes the gateway boxes over the settings read after the proof', async () => {
    const config = {...SMS_CONFIG, PasswordRecoverySecondChannel: 'Off', UserEmails: [{UserId: UID, Email: 'old@example.test'}]};
    const p = adminPage({config, routes: {
        [`POST ${CONFIG}`]: [{status: 403, body: PROOF_REQUIRED}, {status: 200}],
        [`POST ${SMS_TEST}`]: [{status: 200, body: {sent: true, statusCode: 202}}],
    }});
    await p.openSettings();
    p.el(BOXES.url).value = 'https://sms.example.test/new';
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true, 'the step-up prompt is open');
    // While the prompt is open the user changes the address and another
    // admin turns the second check on.
    p.stored.UserEmails[0].Email = 'current@example.test';
    p.stored.PasswordRecoverySecondChannel = 'Required';
    const meanwhile = structuredClone(p.stored);
    await p.proveStepUp();
    // The settings tab reads once, the pre-save once, the prompt once for the
    // factors it offers (loadStepUpFactors), and the pre-save again after the
    // proof, right before its POST.
    assert.deepEqual(p.events, ['READ', 'READ', `POST ${CONFIG}`, 'READ', `POST ${VERIFY}`, 'READ', `POST ${CONFIG}`, `POST ${SMS_TEST}`]);
    assert.deepEqual(p.calls('POST', CONFIG)[1].body, {...meanwhile, SmsGatewayUrl: 'https://sms.example.test/new'},
        'the body sent after the proof is built from the settings as they are then');
    for (const sent of p.requests) assert.equal(sent.hasAuth, true, `${sent.method} ${sent.path} carries the session`);
    assert.deepEqual(p.stored, {...meanwhile, SmsGatewayUrl: 'https://sms.example.test/new'});
    assert.equal(p.el('#smsTestResult').textContent, '✓ ' + en[S + 'sms_test_sent'] + ' (HTTP 202)');
});

// ConfigSecrets.ValidateSmsHeaders: a "(saved)" header value cannot follow
// the gateway to another origin.
const origin = url => { const u = new URL(url); return `${u.protocol}//${u.hostname}:${u.port}`; };
const headerRule = (body, server) => {
    const keeps = (body.SmsGatewayHeaders || []).some(line => /:\s*\(saved\)$/.test(line));
    return keeps && origin(body.SmsGatewayUrl) !== origin(server.stored.SmsGatewayUrl)
        ? {status: 400, body: {message: REENTER}}
        : {status: 200};
};

for (const button of ['#btnSaveSettings', '#btnTestSms']) {
    test(`after ${button} saves a typed header value, the box shows what the server saved, so a new address needs the value again`, async () => {
        const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {
            [`POST ${CONFIG}`]: headerRule,
            [`POST ${SMS_TEST}`]: [{status: 200, body: {sent: true, statusCode: 202}}],
        }});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el(BOXES.headers).value = 'Authorization: (saved)\nX-Example: sample\nBroken';
        await p.click(button);
        assert.deepEqual(p.calls('POST', CONFIG)[0].body.SmsGatewayHeaders, ['Authorization: (saved)', 'X-Example: sample', 'Broken']);
        assert.equal(p.el(BOXES.headers).value, 'Authorization: (saved)\nX-Example: (saved)', 'the typed value left the box');
        assert(!p.globalText().includes('sample'), 'and no global keeps it');
        const after = p.events.indexOf(`POST ${CONFIG}`);
        assert.equal(p.events[after + 1], 'READ', 'read back right after the save, before anything else');
        if (button === '#btnTestSms') assert.deepEqual(p.events.slice(after + 2), [`POST ${SMS_TEST}`]);
        // The address changes afterwards: the server refuses the saved value
        // there, and the typed one is no longer on the page to go along.
        p.el(BOXES.url).value = 'https://other.example.test/';
        await p.click('#btnSaveSettings');
        const later = p.calls('POST', CONFIG).at(-1).body;
        assert.deepEqual(later.SmsGatewayHeaders, ['Authorization: (saved)', 'X-Example: (saved)']);
        assert(!JSON.stringify(later).includes('sample'));
        assert.equal(p.el('#smsSaveError').textContent, pt[S + 'sms_headers_reenter']);
    });
}

test('a save that carried no typed header value reads nothing back', async () => {
    const p = adminPage({config: SMS_CONFIG});
    await p.openSettings();
    await p.click('#btnSaveSettings');
    assert.equal(p.reads.config, 2);
    assert.equal(p.el(BOXES.headers).value, 'Authorization: (saved)\nX-Account: (saved)');
});

// [#374] Whether the SMS header box and the two buttons that save it are
// held, as they are while a save started by either button is on its way.
const lockOf = p => ({
    box: p.el(BOXES.headers).readOnly === true,
    save: p.el('#btnSaveSettings').disabled === true,
    test: p.el('#btnTestSms').disabled === true,
});
const LOCKED = {box: true, save: true, test: true};
const OPEN = {box: false, save: false, test: false};
const ACCEPTED = {status: 200, body: {sent: true, statusCode: 202}};

for (const button of ['#btnSaveSettings', '#btnTestSms']) {
    test(`while a save from ${button} is on its way, its step-up prompt included, the header box is read-only and both buttons are off`, async () => {
        // What the box and the buttons were at each read and request after
        // the click.
        const seen = [];
        let saves = 0;
        let p;
        p = adminPage({config: SMS_CONFIG, onRead: count => { if (count > 1) seen.push(['READ', lockOf(p)]); }, routes: {
            [`POST ${CONFIG}`]: () => {
                seen.push(['POST', lockOf(p)]);
                return ++saves === 1 ? {status: 403, body: PROOF_REQUIRED} : {status: 200};
            },
            [`POST ${SMS_TEST}`]: () => { seen.push(['TEST', lockOf(p)]); return ACCEPTED; },
        }});
        await p.openSettings();
        assert.deepEqual(lockOf(p), OPEN);
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el(BOXES.headers).value = 'Authorization: (saved)\nX-Example: sample';
        await p.click(button);
        assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true, 'the step-up prompt is open');
        assert.deepEqual(lockOf(p), LOCKED, 'held while the prompt is open');
        // A click on either button starts nothing meanwhile, so it never
        // reaches the prompt: Save Settings then Send test SMS, and the
        // reverse, leave it as the admin typed it.
        p.el('#tfa-stepup-code').value = '12';
        const before = p.paths().length;
        await p.click('#btnSaveSettings');
        await p.click('#btnTestSms');
        assert.equal(p.paths().length, before, 'no second save starts');
        assert.equal(p.el('#tfa-stepup-code').value, '12', 'the open prompt keeps what was typed');
        await p.proveStepUp();
        // Save: its read, the refused POST, the prompt's read, the replay
        // and the read back. The test also reads again after the proof and
        // then sends the message.
        assert.deepEqual(seen.map(([what]) => what), button === '#btnTestSms'
            ? ['READ', 'POST', 'READ', 'READ', 'POST', 'READ', 'TEST']
            : ['READ', 'POST', 'READ', 'POST', 'READ']);
        for (const [what, lock] of seen) assert.deepEqual(lock, LOCKED, `held at ${what}`);
        assert.equal(p.el(BOXES.headers).value, 'Authorization: (saved)\nX-Example: (saved)');
        assert.deepEqual(lockOf(p), OPEN, 'the box and the buttons come back once the save is over');
    });

    test(`once a save from ${button} is accepted the box holds only the markers of what it sent, so no typed value follows the gateway elsewhere`, async () => {
        let saves = 0;
        let p;
        p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {
            [`POST ${CONFIG}`]: (body, server) => {
                // The box changes under the first save. The admin cannot type
                // into it then; this stands for any other script writing it.
                if (++saves === 1) p.el(BOXES.headers).value += '\nX-New: extra';
                return headerRule(body, server);
            },
            [`POST ${SMS_TEST}`]: [ACCEPTED],
        }});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el(BOXES.headers).value = 'X-Test: dummy:only';
        await p.click(button);
        assert.deepEqual(p.calls('POST', CONFIG)[0].body.SmsGatewayHeaders, ['X-Test: dummy:only']);
        assert.equal(p.el(BOXES.headers).value, 'X-Test: (saved)', 'the marker of the line it sent, whatever the box showed');
        assert(!p.globalText().includes('dummy:only'), 'and no global keeps the value');
        // The gateway moves to another origin. The saved value cannot follow
        // it there, and the page holds no typed copy to send along.
        p.el(BOXES.url).value = 'https://other.example.test/path';
        await p.click('#btnTestSms');
        const later = p.calls('POST', CONFIG).at(-1).body;
        assert.deepEqual(later.SmsGatewayHeaders, ['X-Test: (saved)']);
        assert(!JSON.stringify(later).includes('dummy:only'));
        assert.equal(p.stored.SmsGatewayUrl, SMS_CONFIG.SmsGatewayUrl, 'the server keeps the old address');
        assert.equal(p.el('#smsSaveError').textContent, pt[S + 'sms_headers_reenter']);
        assert.equal(p.calls('POST', SMS_TEST).length, button === '#btnTestSms' ? 1 : 0, 'nothing is tested with the refused address');
    });

    test(`a save from ${button} that is refused, fails or loses its prompt gives the box back with the typed lines, editable`, async () => {
        const typed = 'Authorization: (saved)\nX-Example: sample';
        const endings = [
            ['refused', {[`POST ${CONFIG}`]: [{status: 400, body: {message: DUPLICATE}}]}, en[S + 'sms_headers_unique']],
            ['failed', {[`POST ${CONFIG}`]: () => { throw new TypeError('Failed to fetch'); }}, en['tfa.admin.common.save_failed'] + ': Failed to fetch'],
            ['cancelled', {[`POST ${CONFIG}`]: [{status: 403, body: PROOF_REQUIRED}]}, null],
        ];
        for (const [ending, routes, text] of endings) {
            const p = adminPage({config: SMS_CONFIG, routes});
            await p.openSettings();
            p.el('#cfgSmsTestPhone').value = '+14155550123';
            p.el(BOXES.headers).value = typed;
            await p.click(button);
            if (ending === 'cancelled') {
                assert.deepEqual(lockOf(p), LOCKED, 'held while the prompt is open');
                await p.click('#tfa-stepup-cancel');
            }
            assert.equal(p.el(BOXES.headers).value, typed, `${ending}: the server kept nothing, so the typed lines stay`);
            assert.deepEqual(lockOf(p), OPEN, `${ending}: the box and the buttons come back`);
            assert.equal(p.calls('POST', SMS_TEST).length, 0, ending);
            const status = p.el(button === '#btnTestSms' ? '#smsTestResult' : '#saveStatus').textContent;
            if (text) assert.equal(status, '✗ ' + text, ending);
            else assert(status.startsWith('✗ '), `${ending}: ${status}`);
        }
    });

    test(`when the read after a save from ${button} fails, the box keeps the markers made for what it sent`, async () => {
        const p = adminPage({config: SMS_CONFIG, readFails: [3], routes: {[`POST ${SMS_TEST}`]: [ACCEPTED]}});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el(BOXES.headers).value = 'Authorization: (saved)\n X-Example : sample \nBroken\nX-Empty:';
        await p.click(button);
        assert.equal(p.reads.config, 3);
        assert.equal(p.el(BOXES.headers).value, 'Authorization: (saved)\nX-Example: (saved)');
        assert.deepEqual(lockOf(p), OPEN);
        if (button === '#btnTestSms') assert.equal(p.el('#smsTestResult').textContent, '✓ ' + en[S + 'sms_test_sent'] + ' (HTTP 202)');
        else assert.equal(p.el('#saveStatus').textContent, '✓ Saved');
    });

    test(`an edit made once a save from ${button} is over is a new one: it stays typed until the next save`, async () => {
        const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [ACCEPTED]}});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el(BOXES.headers).value = 'X-Example: sample';
        await p.click(button);
        assert.equal(p.el(BOXES.headers).value, 'X-Example: (saved)');
        p.el(BOXES.headers).value = 'X-Example: newer';
        // Whatever the page still has scheduled leaves the edit alone.
        for (const timer of p.timers.filter(t => !t.cleared)) timer.fn();
        await settle();
        assert.equal(p.el(BOXES.headers).value, 'X-Example: newer');
        await p.click('#btnSaveSettings');
        assert.deepEqual(p.calls('POST', CONFIG).at(-1).body.SmsGatewayHeaders, ['X-Example: newer']);
        assert.equal(p.el(BOXES.headers).value, 'X-Example: (saved)');
    });
}

// [#374] One step-up prompt at a time. The SMTP test saves the settings
// through the same prompt, and nothing holds it back while a save from Save
// Settings or Send test SMS is on its way. A request that asks for a proof
// while the prompt is open is cancelled at once, and the prompt stays as it
// is for the request that opened it, which goes on after the proof.
const DENIED = {status: 403, body: PROOF_REQUIRED};
const SMTP_TEST = 'TwoFactorAuth/TestSmtp';
const EMAIL_CODE = 'TwoFactorAuth/StepUp/UserEmailSend';
// What the prompt shows.
const promptOf = p => ({
    open: p.el('#tfa-stepup-overlay').classList.contains('active'),
    code: p.el('#tfa-stepup-code').value,
    error: p.el('#tfa-stepup-error').textContent,
    status: p.el('#tfa-stepup-status').textContent,
    emailOff: p.el('#tfa-stepup-email').disabled,
});
// The prompt of an admin midway through it: a code asked for by email, a
// submit with nothing typed, then the first digits.
const MIDWAY = {
    open: true, code: '12', error: 'Enter a code.',
    status: 'Code sent. Check your email and enter the code above.', emailOff: true,
};
async function fillMidway(p) {
    await p.click('#tfa-stepup-email');
    await p.click('#tfa-stepup-submit');
    p.el('#tfa-stepup-code').value = '12';
    assert.deepEqual(promptOf(p), MIDWAY);
}
// An answer given when the test says.
function heldAnswer() {
    let release;
    const answer = new Promise(resolve => { release = resolve; });
    return {answer, release};
}
// The status line of each button after a save that lost its prompt.
const CANCELLED_TEXT = {
    '#btnSaveSettings': ['#saveStatus', '✗ Save failed (HTTP 403)'],
    '#btnTestSms': ['#smsTestResult', '✗ Save failed: Step-up verification required.'],
};

for (const button of ['#btnSaveSettings', '#btnTestSms']) {
    test(`a proof the SMTP test asks for while the prompt of ${button} is open is cancelled at once, and ${button} goes on after the proof`, async () => {
        const smtp = heldAnswer();
        let saves = 0;
        const p = adminPage({config: SMS_CONFIG, routes: {
            // The SMTP test saves first and is answered last.
            [`POST ${CONFIG}`]: () => (++saves === 1 ? smtp.answer : saves === 2 ? DENIED : {status: 200}),
            [`POST ${EMAIL_CODE}`]: [{status: 200, body: {}}],
            [`POST ${SMS_TEST}`]: [ACCEPTED],
        }});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el('#cfgSmtpTestTo').value = 'admin@example.test';
        p.el(BOXES.headers).value = 'X-Example: sample';
        await p.click('#btnTestSmtp');
        await p.click(button);
        await fillMidway(p);
        smtp.release(DENIED);
        await settle();
        assert.equal(p.el('#smtpTestResult').textContent, '✗ Step-up verification required.', 'the SMTP test ends at once, as after a cancel');
        assert.deepEqual(promptOf(p), MIDWAY, 'the prompt keeps its code, its error and its status');
        assert.deepEqual(lockOf(p), LOCKED, `${button} still waits for its proof`);
        await p.proveStepUp();
        assert.deepEqual(p.calls('POST', VERIFY).map(c => c.body), [{Code: '123456'}]);
        if (button === '#btnTestSms') {
            assert.equal(p.el('#smsTestResult').textContent, '✓ ' + en[S + 'sms_test_sent'] + ' (HTTP 202)');
        } else {
            assert.equal(p.el('#saveStatus').textContent, '✓ Saved');
        }
        assert.equal(p.el(BOXES.headers).value, 'X-Example: (saved)');
        assert.deepEqual(lockOf(p), OPEN);
        assert.equal(p.calls('POST', CONFIG).length, 3, 'the SMTP save once, then the refused save and its replay');
        assert.equal(p.calls('POST', SMTP_TEST).length, 0, 'no mail goes out without its proof');
    });

    test(`while the prompt of the SMTP test is open, a proof ${button} asks for is cancelled at once and gives the box and the buttons back`, async () => {
        const own = heldAnswer();
        let saves = 0;
        const p = adminPage({config: SMS_CONFIG, routes: {
            // The save of the button goes first and is answered last.
            [`POST ${CONFIG}`]: () => (++saves === 1 ? own.answer : saves === 2 ? DENIED : {status: 200}),
            [`POST ${EMAIL_CODE}`]: [{status: 200, body: {}}],
            [`POST ${SMTP_TEST}`]: [{status: 200, body: {message: 'Test email sent.'}}],
        }});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el('#cfgSmtpTestTo').value = 'admin@example.test';
        p.el(BOXES.headers).value = 'X-Example: sample';
        await p.click(button);
        assert.deepEqual(lockOf(p), LOCKED);
        await p.click('#btnTestSmtp');
        await fillMidway(p);
        own.release(DENIED);
        await settle();
        assert.deepEqual(lockOf(p), OPEN, `${button} ends at once`);
        const [line, text] = CANCELLED_TEXT[button];
        assert.equal(p.el(line).textContent, text);
        assert.equal(p.el(BOXES.headers).value, 'X-Example: sample', 'nothing was saved, so the typed lines stay');
        assert.deepEqual(promptOf(p), MIDWAY, 'the prompt keeps its code, its error and its status');
        await p.proveStepUp();
        assert.equal(p.el('#smtpTestResult').textContent, '✓ Test email sent.', 'the SMTP test goes on after the proof');
        assert.deepEqual(p.calls('POST', SMTP_TEST).map(c => c.body), [{toAddress: 'admin@example.test'}]);
        assert.deepEqual(p.calls('POST', VERIFY).map(c => c.body), [{Code: '123456'}]);
        assert.equal(p.calls('POST', SMS_TEST).length, 0);
        assert.equal(p.calls('POST', 'TwoFactorAuth/Admin/HardeningConfig').length, 0);
    });

    // Ported from the short review of the sixth round (R2), where the box and
    // both buttons stayed held for good.
    test(`the SMTP test asking for a proof while the prompt of ${button} is open leaves nothing held once that prompt is cancelled`, async () => {
        const smtp = heldAnswer();
        let saves = 0;
        const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${CONFIG}`]: () => (++saves === 1 ? smtp.answer : DENIED)}});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        p.el('#cfgSmtpTestTo').value = 'test@example.test';
        p.el(BOXES.headers).value = 'X-Example: synthetic';
        await p.click('#btnTestSmtp');
        assert.equal(p.calls('POST', CONFIG).length, 1);
        assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), false);
        await p.click(button);
        assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true);
        smtp.release(DENIED);
        await settle();
        assert.equal(p.calls('POST', CONFIG).length, 2);
        assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true);
        assert(p.el('#smtpTestResult').textContent.startsWith('✗'), 'the SMTP test has ended');
        await p.click('#tfa-stepup-cancel');
        assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), false);
        assert.deepEqual(lockOf(p), OPEN);
        assert.equal(p.el(BOXES.headers).value, 'X-Example: synthetic');
        await p.click('#btnSaveSettings');
        assert.equal(p.calls('POST', CONFIG).length, 3, 'a new save starts');
    });
}

test('a test that stops because the private-address switch differs gives the box and the buttons back', async () => {
    const p = adminPage({config: {...SMS_CONFIG, AllowPrivateNotificationTargets: true}});
    await p.openSettings();
    p.stored.AllowPrivateNotificationTargets = false;
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    p.el(BOXES.headers).value = 'X-Example: sample';
    await p.click('#btnTestSms');
    assert.deepEqual(p.paths(), []);
    assert.equal(p.el('#smsTestResult').textContent, '✗ ' + en[S + 'sms_test_private_unsaved']);
    assert.equal(p.el(BOXES.headers).value, 'X-Example: sample');
    assert.deepEqual(lockOf(p), OPEN);
});

test('a Save whose hardening request gets no answer says the settings went through and gives the box and the buttons back', async () => {
    const p = adminPage({config: SMS_CONFIG, language: 'en', routes: {
        'POST TwoFactorAuth/Admin/HardeningConfig': () => { throw new TypeError('Failed to fetch'); },
    }});
    await p.openSettings();
    p.el(BOXES.headers).value = 'X-Example: sample';
    await p.click('#btnSaveSettings');
    assert.equal(p.calls('POST', 'TwoFactorAuth/Admin/HardeningConfig').length, 1);
    assert.equal(p.el('#saveStatus').textContent, '✓ ' + en[S + 'saved_with_hardening_error']);
    assert.equal(p.el(BOXES.headers).value, 'X-Example: (saved)');
    assert.deepEqual(lockOf(p), OPEN);
});

test('the read after a save replaces the markers only while the box still shows them', async () => {
    let p;
    // The settings load again while the read is on its way, as opening the
    // tab once more does.
    p = adminPage({config: SMS_CONFIG, onRead: count => { if (count === 3) p.el(BOXES.headers).value = 'X-Other: (saved)'; }});
    await p.openSettings();
    p.el(BOXES.headers).value = 'X-Example: sample';
    await p.click('#btnSaveSettings');
    assert.equal(p.reads.config, 3);
    assert.equal(p.el(BOXES.headers).value, 'X-Other: (saved)');
});

test('the test keeps the saved private-address setting, and a different box on screen waits for Save Settings', async () => {
    const p = adminPage({config: {...SMS_CONFIG, AllowPrivateNotificationTargets: true}, language: 'pt', routes: {
        [`POST ${SMS_TEST}`]: [{status: 200, body: {sent: true, statusCode: 202}}],
    }});
    await p.openSettings();
    assert.equal(p.el('#cfgAllowPrivateNotifTargets').checked, true);
    // Another tab saved the switch off; this page still shows it on.
    p.stored.AllowPrivateNotificationTargets = false;
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    assert.deepEqual(p.paths(), [], 'nothing is saved or sent');
    assert.equal(p.stored.AllowPrivateNotificationTargets, false);
    assert.equal(p.el('#smsTestResult').textContent, '✗ ' + pt[S + 'sms_test_private_unsaved']);
    assert.notEqual(pt[S + 'sms_test_private_unsaved'], en[S + 'sms_test_private_unsaved']);
    // Once the box matches what is saved, the test goes ahead and leaves the
    // setting alone.
    p.el('#cfgAllowPrivateNotifTargets').checked = false;
    await p.click('#btnTestSms');
    assert.deepEqual(p.paths(), [`POST ${CONFIG}`, `POST ${SMS_TEST}`]);
    assert.equal(p.calls('POST', CONFIG)[0].body.AllowPrivateNotificationTargets, false);
    assert.equal(p.el('#smsTestResult').textContent, '✓ ' + pt[S + 'sms_test_sent'] + ' (HTTP 202)');
});

test('a private-address switch saved elsewhere while the step-up prompt is open stops the test after the proof', async () => {
    const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {[`POST ${CONFIG}`]: [{status: 403, body: PROOF_REQUIRED}]}});
    await p.openSettings();
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    p.el(BOXES.headers).value = 'X-Example: sample';
    await p.click('#btnTestSms');
    assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true);
    // The box matched the first read; another tab saves the switch on
    // before the proof.
    p.stored.AllowPrivateNotificationTargets = true;
    await p.proveStepUp();
    assert.deepEqual(p.paths(), [`POST ${CONFIG}`, `POST ${VERIFY}`], 'nothing is saved again or tested');
    assert.equal(p.stored.AllowPrivateNotificationTargets, true, 'the switch stays as saved');
    assert.equal(p.el('#smsTestResult').textContent, '✗ ' + pt[S + 'sms_test_private_unsaved']);
    assert.equal(p.el(BOXES.headers).value, 'X-Example: sample', 'nothing was saved, so the typed lines stay');
    assert.deepEqual(lockOf(p), OPEN);
});

test('the hardening save carries the step-up window as the number saved, and nothing of the configuration', async () => {
    const p = adminPage({config: {...SMS_CONFIG, StepUpWindowSeconds: 600}});
    await p.openSettings();
    p.el(BOXES.headers).value = 'X-Example: sample';
    await p.click('#btnSaveSettings');
    const hardening = p.calls('POST', 'TwoFactorAuth/Admin/HardeningConfig');
    assert.equal(hardening.length, 1);
    assert.deepEqual(Object.keys(hardening[0].body).sort(),
        ['AllowIndefiniteTrust', 'RequireTwoFactorToDisable', 'StepUpLevel', 'StepUpWindowSeconds']);
    assert.equal(hardening[0].body.StepUpWindowSeconds, 600);
    assert(!JSON.stringify(hardening[0].body).includes('sample'), 'no typed header value rides along');
});

test('when the read after a save fails, a header value with colons of its own still becomes its marker', async () => {
    const p = adminPage({config: SMS_CONFIG, readFails: [3]});
    await p.openSettings();
    p.el(BOXES.headers).value = 'X-Test: :a\nX-Url: https://example.test:8443/path\n : blank\nBare\nEmpty:';
    await p.click('#btnSaveSettings');
    assert.equal(p.reads.config, 3);
    assert.equal(p.el(BOXES.headers).value, 'X-Test: (saved)\nX-Url: (saved)');
});

test('a cached admin page without the recovery and SMS boxes still loads, and Save keeps their saved values', async () => {
    const config = {...SMS_CONFIG, PasswordRecoverySecondChannel: 'Required', SmsGatewayHeaders: ['Authorization: (saved)']};
    const p = adminPage({config, missing: NEW_IDS});
    await p.openSettings();
    await p.click('#btnSaveSettings');
    assert.equal(p.calls('POST', CONFIG).length, 1);
    const saved = p.calls('POST', CONFIG)[0].body;
    for (const key of Object.keys(SMS_CONFIG).filter(k => k !== 'AllowPrivateNotificationTargets')) {
        assert.deepEqual(saved[key], config[key], key);
    }
    assert.equal(p.reads.config, 2, 'no header box, nothing to read back');
    assert.equal(p.el('#saveStatus').textContent, '✓ Saved');
});

test('a test refused over an SMS limit says how long to wait and holds the button for that number and those limits', async () => {
    const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {
        [`POST ${SMS_TEST}`]: [{status: 429, body: {message: 'Send limit reached.', retryAfterSeconds: 7170}}],
    }});
    await p.openSettings();
    const phone = p.el('#cfgSmsTestPhone');
    const button = p.el('#btnTestSms');
    phone.value = '+14155550123';
    await p.click('#btnTestSms');
    assert.equal(p.el('#smsTestResult').textContent, '✗ ' + pt[S + 'sms_test_wait'].replace('{minutes}', '120'));
    assert.equal(button.disabled, true);
    // A held click sends nothing, and reads nothing either.
    const reads = p.reads.config;
    await p.click('#btnTestSms');
    assert.equal(p.calls('POST', SMS_TEST).length, 1);
    assert.equal(p.reads.config, reads, 'a held click reads nothing');
    // Another number may still fit its own daily limit: the server decides.
    phone.value = '+14155550199';
    await phone.fire('input');
    assert.equal(button.disabled, false);
    phone.value = '+1 (415) 555-0123';
    await phone.fire('input');
    assert.equal(button.disabled, true, 'the same number, written another way');
    // So may a changed limit.
    for (const box of [BOXES.perPhone, BOXES.global]) {
        p.el(box).value = '9';
        await p.el(box).fire('input');
        assert.equal(button.disabled, false, box);
        p.el(box).value = box === BOXES.perPhone ? '4' : '40';
        await p.el(box).fire('input');
        assert.equal(button.disabled, true, box);
    }
    // The wait ends when the server said.
    const timer = p.timers.find(t => t.ms === 7170 * 1000 && !t.cleared);
    assert(timer, 'a timer ends the wait');
    timer.fn();
    assert.equal(button.disabled, false);
});

test('each refused number keeps its own wait: refusing another number frees none, and each wait ends on its own', async () => {
    const limit = seconds => ({status: 429, body: {message: 'Send limit reached.', retryAfterSeconds: seconds}});
    const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [limit(300), limit(600)]}});
    await p.openSettings();
    const phone = p.el('#cfgSmsTestPhone');
    const button = p.el('#btnTestSms');
    const dial = async number => { phone.value = number; await phone.fire('input'); };
    const type = async (box, value) => { p.el(box).value = value; await p.el(box).fire('input'); };
    // A, then B, are refused; back on A, its wait is still on.
    for (const number of ['+14155550123', '+14155550199']) {
        await dial(number);
        assert.equal(button.disabled, false, number);
        await p.click('#btnTestSms');
        assert.equal(button.disabled, true, number);
    }
    await dial('+14155550123');
    assert.equal(button.disabled, true, 'the first wait is still on');
    await p.click('#btnTestSms');
    assert.equal(p.calls('POST', SMS_TEST).length, 2, 'a held number sends nothing');
    // A limit compares as the next save would send it.
    await type(BOXES.perPhone, '4.0');
    assert.equal(button.disabled, true, 'the same limit, written another way');
    await type(BOXES.global, ' 40 ');
    assert.equal(button.disabled, true, 'the same limit, with spaces');
    await type(BOXES.perPhone, '');
    assert.equal(button.disabled, true, 'a box without a whole number keeps the saved limit, as the next save would');
    await type(BOXES.perPhone, '4');
    assert.equal(button.disabled, true);
    // Each wait ends on its own, and only its own number is free then.
    const waits = p.timers.filter(t => !t.cleared && (t.ms === 300 * 1000 || t.ms === 600 * 1000));
    assert.deepEqual(waits.map(t => t.ms), [300 * 1000, 600 * 1000]);
    waits[0].fn();
    assert.equal(button.disabled, false, 'the first number is free once its wait ends');
    await dial('+14155550199');
    assert.equal(button.disabled, true, 'the second wait is still on');
    waits[1].fn();
    assert.equal(button.disabled, false);
});

const REFUSED_FOR_NOW = {status: 429, body: {message: 'Send limit reached.', retryAfterSeconds: 300}};

// Ported from the short review of the sixth round (R5): an emptied limit box
// read as no limit at all, so the button let the refused test through again,
// with the same saved limits.
test('a limit box without a whole number compares as the saved limit the next save keeps', async () => {
    const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [REFUSED_FOR_NOW]}});
    await p.openSettings();
    const button = p.el('#btnTestSms');
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    assert.equal(button.disabled, true);
    for (const [box, saved] of [[BOXES.perPhone, '4'], [BOXES.global, '40']]) {
        for (const typed of ['', '12abc', '0.5']) {
            p.el(box).value = typed;
            await p.el(box).fire('input');
            assert.equal(button.disabled, true, `${box} ${JSON.stringify(typed)}`);
            await p.click('#btnTestSms');
        }
        p.el(box).value = saved;
        await p.el(box).fire('input');
    }
    assert.equal(p.calls('POST', SMS_TEST).length, 1, 'the refused test is not sent again');
    assert.deepEqual(p.calls('POST', CONFIG).map(x => [x.body.SmsPerPhonePerDay, x.body.SmsGlobalPerDay]), [[4, 40]]);
});

test('a test refused at limits it saved holds an emptied box at those limits', async () => {
    const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [REFUSED_FOR_NOW]}});
    await p.openSettings();
    const button = p.el('#btnTestSms');
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    p.el(BOXES.perPhone).value = '9';
    await p.click('#btnTestSms');
    assert.deepEqual(p.calls('POST', CONFIG).map(x => x.body.SmsPerPhonePerDay), [9]);
    assert.equal(button.disabled, true);
    p.el(BOXES.perPhone).value = '';
    await p.el(BOXES.perPhone).fire('input');
    assert.equal(button.disabled, true, 'the next save keeps the 9 this test saved');
    await p.click('#btnTestSms');
    assert.equal(p.calls('POST', SMS_TEST).length, 1);
});

test('an emptied limit box compares as the limit the last accepted Save Settings sent', async () => {
    const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [REFUSED_FOR_NOW]}});
    await p.openSettings();
    const button = p.el('#btnTestSms');
    const type = async (box, value) => { p.el(box).value = value; await p.el(box).fire('input'); };
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    assert.equal(button.disabled, true, 'refused at 4 and 40');
    await type(BOXES.perPhone, '9');
    await p.click('#btnSaveSettings');
    assert.equal(p.stored.SmsPerPhonePerDay, 9);
    await type(BOXES.perPhone, '');
    assert.equal(button.disabled, false, 'the next save keeps 9, which no refusal holds');
    await type(BOXES.perPhone, '4');
    assert.equal(button.disabled, true);
});

test('a test whose read finds the limits of a refused test stops before its save', async () => {
    let server;
    const p = adminPage({config: SMS_CONFIG, routes: {
        [`POST ${SMS_TEST}`]: [REFUSED_FOR_NOW],
        [`POST ${CONFIG}`]: (body, current) => { server = current; return {status: 200}; },
    }});
    await p.openSettings();
    const button = p.el('#btnTestSms');
    const result = p.el('#smsTestResult');
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    p.el(BOXES.perPhone).value = '9';
    await p.click('#btnSaveSettings');
    // Another admin puts the refused limit back, and this page cannot know.
    server.stored = {...server.stored, SmsPerPhonePerDay: 4};
    p.el(BOXES.perPhone).value = '';
    await p.el(BOXES.perPhone).fire('input');
    assert.equal(button.disabled, false, 'as far as the page knows, the next save keeps 9');
    const before = {text: result.textContent, color: result.style.color};
    assert.match(before.text, /^✗ /);
    await p.click('#btnTestSms');
    assert.equal(p.calls('POST', CONFIG).length, 2, 'no save');
    assert.equal(p.calls('POST', SMS_TEST).length, 1, 'no test');
    assert.deepEqual({text: result.textContent, color: result.style.color}, before, 'the line is as it was');
    assert.equal(button.disabled, true, 'held, now that the page read 4');
    assert.equal(p.el('#btnSaveSettings').disabled, false);
    assert.equal(p.el(BOXES.headers).readOnly, false);
});

test('a test held at its limits goes out once a limit box is raised', async () => {
    const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${SMS_TEST}`]: [REFUSED_FOR_NOW, ACCEPTED]}});
    await p.openSettings();
    const button = p.el('#btnTestSms');
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    assert.equal(button.disabled, true, 'refused at 4 and 40');
    p.el(BOXES.perPhone).value = '9';
    await p.el(BOXES.perPhone).fire('input');
    assert.equal(button.disabled, false);
    await p.click('#btnTestSms');
    assert.deepEqual(p.calls('POST', CONFIG).map(x => x.body.SmsPerPhonePerDay), [4, 9]);
    assert.equal(p.calls('POST', SMS_TEST).length, 2, 'the test goes out at the raised limit');
});

test('settings read again bring the saved limits an emptied box compares as', async () => {
    let server;
    const p = adminPage({config: SMS_CONFIG, routes: {
        [`POST ${SMS_TEST}`]: [REFUSED_FOR_NOW],
        [`POST ${CONFIG}`]: (body, current) => { server = current; return {status: 200}; },
    }});
    await p.openSettings();
    const button = p.el('#btnTestSms');
    const type = async (box, value) => { p.el(box).value = value; await p.el(box).fire('input'); };
    p.el('#cfgSmsTestPhone').value = '+14155550123';
    await p.click('#btnTestSms');
    assert.equal(button.disabled, true, 'refused at 4 and 40');
    // Another admin raises the limit, and the settings are opened again.
    server.stored = {...server.stored, SmsPerPhonePerDay: 9};
    await p.openSettings();
    assert.equal(String(p.el(BOXES.perPhone).value), '9');
    assert.equal(button.disabled, false);
    await type(BOXES.perPhone, '');
    assert.equal(button.disabled, false, 'the next save keeps the 9 the page read, which no refusal holds');
    await type(BOXES.perPhone, '4');
    assert.equal(button.disabled, true, 'the refusal still holds its own limits');
});

test('a limit without a wait keeps the plain text and the button, and a limit set to 0 says so', async () => {
    for (const [config, body, key] of [
        [SMS_CONFIG, {message: 'Send limit reached.'}, 'sms_test_limit'],
        [SMS_CONFIG, {message: 'Send limit reached.', retryAfterSeconds: 0}, 'sms_test_limit'],
        [{...SMS_CONFIG, SmsPerPhonePerDay: 0}, {message: 'Send limit reached.', retryAfterSeconds: 86400}, 'sms_test_limit_zero'],
        [{...SMS_CONFIG, SmsGlobalPerDay: 0}, {message: 'Send limit reached.', retryAfterSeconds: 86400}, 'sms_test_limit_zero'],
    ]) {
        const p = adminPage({config, language: 'pt', routes: {[`POST ${SMS_TEST}`]: [{status: 429, body}]}});
        await p.openSettings();
        p.el('#cfgSmsTestPhone').value = '+14155550123';
        await p.click('#btnTestSms');
        assert.equal(p.el('#smsTestResult').textContent, '✗ ' + pt[S + key], JSON.stringify(body));
        assert.equal(p.el('#btnTestSms').disabled, false);
    }
});

test('a number box keeps its saved value unless it holds a whole number', async () => {
    // [typed, saved per-phone limit (saved 4, at least 0), saved lifetime (saved 7, 1 to 30)]
    const cases = [
        ['0.9', 4, 7], ['1e2', 100, 30], ['12abc', 4, 7], ['2147483648', 4, 7], ['', 4, 7],
        [' 7 ', 7, 7], ['0x10', 4, 7], ['Infinity', 4, 7], ['-1', 0, 1], ['3.0', 3, 3],
    ];
    for (const [typed, perPhone, ttl] of cases) {
        const p = adminPage({config: SMS_CONFIG});
        await p.openSettings();
        p.el(BOXES.perPhone).value = typed;
        p.el(BOXES.ttl).value = typed;
        await p.click('#btnSaveSettings');
        const saved = p.calls('POST', CONFIG)[0].body;
        assert.equal(saved.SmsPerPhonePerDay, perPhone, JSON.stringify(typed));
        assert.equal(saved.RecoveryCodeTtlMinutes, ttl, JSON.stringify(typed));
    }
});

// Opens the users tab and the details of the one user, as a click would.
async function openDetails(p) {
    await p.openUsers();
    const details = p.el(`.tfa-user-details[data-uid="${UID}"]`);
    details.style.display = 'none';
    const content = p.el('.tfa-details-content');
    content.dataset.loaded = '0';
    await p.toggles.at(-1).fire('click');
    await settle();
    return content;
}

function removeButton(p, content) {
    const button = p.make('remove-phone');
    button.classList.add('tfa-remove-phone');
    button.dataset.uid = UID;
    button.closest = selector => (selector === '.tfa-details-content' ? content : null);
    return button;
}

async function clickRemove(p, button) {
    await p.el('#panel-users').fire('click', {target: button, preventDefault() {}});
    await settle();
}

const USERS = [{userId: UID, username: 'alice'}];

test('the user details show the masked phone as text, and Remove phone asks, removes through step-up, then reloads', async () => {
    const p = adminPage({routes: {
        'GET TwoFactorAuth/Users': [{status: 200, body: USERS}],
        [`GET ${SUMMARY}`]: [{status: 200, body: {phoneMasked: '+1 •••• <b>23</b>'}}, {status: 200, body: {phoneMasked: null}}],
        [`DELETE ${PHONE}`]: [{status: 403, body: PROOF_REQUIRED}, {status: 200, body: {removed: true}}],
    }});
    const content = await openDetails(p);
    assert(content.innerHTML.includes('<strong>' + en['tfa.admin.users.detail_phone'] + '</strong>'));
    assert(content.innerHTML.includes('+1 •••• &lt;b&gt;23&lt;/b&gt;'), 'the masked number is escaped');
    assert(content.innerHTML.includes(`tfa-remove-phone" data-uid="${UID}"`));
    const button = removeButton(p, content);
    await clickRemove(p, button);
    assert.deepEqual(p.confirms, [en['tfa.admin.users.confirm_remove_phone']]);
    assert.equal(button.disabled, true, 'one removal at a time');
    await p.proveStepUp();
    assert.deepEqual(p.paths().slice(-4), [`DELETE ${PHONE}`, `POST ${VERIFY}`, `DELETE ${PHONE}`, `GET ${SUMMARY}`]);
    assert(!content.innerHTML.includes('tfa-remove-phone'), 'the reloaded details have no phone to remove');
    assert(content.innerHTML.includes('<div class="muted">' + en['tfa.admin.common.none'] + '</div>'));
    assert.deepEqual(p.alerts, []);
});

test('declining the confirmation removes nothing', async () => {
    const p = adminPage({confirmAnswer: false, routes: {
        'GET TwoFactorAuth/Users': [{status: 200, body: USERS}],
        [`GET ${SUMMARY}`]: [{status: 200, body: {phoneMasked: '+1 •••• 23'}}],
    }});
    const content = await openDetails(p);
    const button = removeButton(p, content);
    await clickRemove(p, button);
    assert.equal(p.confirms.length, 1);
    assert.equal(p.calls('DELETE', PHONE).length, 0);
    assert.equal(button.disabled, false);
});

test('a failed removal says why and lets the admin try again', async () => {
    const p = adminPage({routes: {
        'GET TwoFactorAuth/Users': [{status: 200, body: USERS}],
        [`GET ${SUMMARY}`]: [{status: 200, body: {phoneMasked: '+1 •••• 23'}}],
        [`DELETE ${PHONE}`]: [{status: 404, body: {message: 'Unknown user.'}}],
    }});
    const content = await openDetails(p);
    const before = content.innerHTML;
    const button = removeButton(p, content);
    await clickRemove(p, button);
    assert.deepEqual(p.alerts, [en['tfa.admin.users.remove_phone_failed'] + '\nUnknown user.']);
    assert.equal(button.disabled, false);
    assert.equal(content.innerHTML, before, 'the details stay as they were');
    assert.equal(p.calls('GET', SUMMARY).length, 1);
});

test('a user without a phone shows none and no remove button', async () => {
    for (const summary of [{}, {phoneMasked: null}, {phoneMasked: ''}]) {
        const p = adminPage({routes: {
            'GET TwoFactorAuth/Users': [{status: 200, body: USERS}],
            [`GET ${SUMMARY}`]: [{status: 200, body: summary}],
        }});
        const content = await openDetails(p);
        assert(content.innerHTML.includes('<strong>' + en['tfa.admin.users.detail_phone'] + '</strong><div class="muted">'), JSON.stringify(summary));
        assert(!content.innerHTML.includes('tfa-remove-phone'));
    }
});

test('an import names the SMS gateway it left off in the page language and reloads the settings', async () => {
    const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {
        'POST TwoFactorAuth/Config/Import': (body, server) => {
            assert.equal(body.envelope, '{"version":1}');
            server.stored = {...server.stored, SmsGatewayEnabled: false, SmsGatewayUrl: 'https://imported.example.test/'};
            return {status: 200, body: {ok: true, warnings: [SMS_OFF, 'Other <warning>']}};
        },
    }});
    await p.openSettings();
    assert.equal(p.el('#cfgSmsGatewayEnabled').checked, true);
    p.el('#importEnvelope').value = '{"version":1}';
    await p.click('#btnImportConfig');
    const result = p.el('#importResult').innerHTML;
    assert(result.includes('<li>' + pt['tfa.admin.import_sms_disabled'] + '</li>'));
    assert(!result.includes(SMS_OFF), 'the known warning reads in the page language');
    assert(result.includes('<li>Other &lt;warning&gt;</li>'), 'any other warning stays as the server wrote it, escaped');
    assert.equal(p.reads.config, 2, 'the settings are read again after the import');
    assert.equal(p.el('#cfgSmsGatewayEnabled').checked, false, 'a Save now cannot turn the imported gateway back on');
    assert.equal(p.el(BOXES.url).value, 'https://imported.example.test/');
});

const IMPORT = 'TwoFactorAuth/Config/Import';

test('an import carries the session, follows the step-up prompt, and leaves no passphrase behind', async () => {
    let calls = 0;
    const p = adminPage({config: SMS_CONFIG, language: 'pt', routes: {
        [`POST ${IMPORT}`]: (body, server) => {
            calls++;
            assert.deepEqual(body, {envelope: '{"version":1}', passphrase: 'correct horse'});
            if (calls === 1) return {status: 403, body: PROOF_REQUIRED};
            server.stored = {...server.stored, SmsGatewayEnabled: false};
            return {status: 200, body: {ok: true, warnings: [SMS_OFF]}};
        },
    }});
    await p.openSettings();
    const before = p.paths().length;
    p.el('#importEnvelope').value = '{"version":1}';
    p.el('#importPassphrase').value = 'correct horse';
    // The import handler waits for the prompt this test answers, so the
    // click is not awaited until then.
    const clicked = p.el('#btnImportConfig').fire('click');
    await settle();
    assert.equal(p.el('#importPassphrase').value, '', 'the passphrase leaves the box once the request is built');
    assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true, 'the 403 opens the step-up prompt');
    await p.proveStepUp();
    await clicked;
    await settle();
    assert.deepEqual(p.paths().slice(before), [`POST ${IMPORT}`, `POST ${VERIFY}`, `POST ${IMPORT}`]);
    for (const sent of p.calls('POST', IMPORT)) {
        assert.equal(sent.hasAuth, true, 'the session header goes with the import, and with its replay');
        assert.equal(sent.json, true);
    }
    // The result box itself is the status region (admin.html); only a
    // failure inside it is an alert.
    const result = p.el('#importResult').innerHTML;
    assert(result.startsWith('<span style="color:#5cb85c">' + pt['tfa.admin.import_applied'] + '</span>'), result);
    assert(!result.includes('role="alert"'));
    assert(result.includes('<li>' + pt['tfa.admin.import_sms_disabled'] + '</li>'));
    // The tab, the prompt's own read of the factors it offers, and the
    // settings again after the import.
    assert.equal(p.reads.config, 3, 'the settings are read again after the import');
    assert.equal(p.el('#cfgSmsGatewayEnabled').checked, false);
});

test('a refused or failed import is announced as an alert and leaves no passphrase behind', async () => {
    for (const route of [[{status: 400, body: {message: 'Wrong passphrase.'}}], () => { throw new Error('offline'); }]) {
        const p = adminPage({config: SMS_CONFIG, routes: {[`POST ${IMPORT}`]: route}});
        await p.openSettings();
        p.el('#importEnvelope').value = '{"version":1}';
        p.el('#importPassphrase').value = 'wrong horse';
        await p.click('#btnImportConfig');
        assert.equal(p.el('#importPassphrase').value, '');
        const result = p.el('#importResult').innerHTML;
        assert(result.startsWith('<span role="alert" '), result);
        assert.equal(p.reads.config, 1, 'nothing changed, nothing to read again');
    }
    // Nothing pasted: nothing is sent, and the passphrase stays for the next try.
    const p = adminPage({config: SMS_CONFIG});
    p.el('#importPassphrase').value = 'correct horse';
    await p.click('#btnImportConfig');
    assert.deepEqual(p.paths(), []);
    assert.equal(p.el('#importPassphrase').value, 'correct horse');
});

test('the second check and the SMS gateway sit right after the password recovery switch', () => {
    const at = marker => {
        const index = adminHtml.indexOf(marker);
        assert(index > 0, `admin.html must hold ${marker}`);
        return index;
    };
    const order = [
        'id="cfgHideBuiltInForgotPassword"',
        'id="cfgPasswordRecoverySecondChannel"',
        'id="cfgRecoveryCodeTtlMinutes"',
        'id="cfgSmsGatewayEnabled"',
        'id="smsGetWarning"',
        'id="cfgSmsGatewayHeaders"',
        'id="smsSaveError"',
        'id="btnTestSms"',
        '<!-- [v2.5.14] (issue #100, Re4mstr): OIDC onboarding password policy. -->',
    ].map(at);
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
    for (const value of ['Off', 'WhenAvailable', 'Required']) assert(adminHtml.includes(`<option value="${value}" data-i18n-key="${S}recovery_second_`));
    assert.match(adminHtml, /<textarea id="cfgSmsGatewayHeaders" class="tfa-input"/);
    assert.match(adminHtml, /<div class="tfa-note warn" id="smsGetWarning" style="display:none;/);
    assert.match(adminHtml, /<div class="tfa-note warn" id="smsSaveError" role="alert" style="display:none;/);
    // [#374] The import result is a live region, so its outcome is read out.
    assert.match(adminHtml, /<div id="importResult" role="status" /);
});

test('the gated SMS and phone routes are only called through the step-up helper', () => {
    for (const route of ["'TwoFactorAuth/Sms/Test'", "'/Phone'"]) {
        const uses = adminScript.split(route).length - 1;
        assert.equal(uses, 1, `${route} is called from one place`);
    }
    assert.match(adminScript, /return stepUpFetch\('TwoFactorAuth\/Sms\/Test', \{/);
    assert.match(adminScript, /return apiDelete\('TwoFactorAuth\/Users\/' \+ encodeURIComponent\(uid\) \+ '\/Phone'\)/);
});
