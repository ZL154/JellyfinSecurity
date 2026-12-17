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

// [#374] The whole admin script, loaded as the dashboard runs it, over a
// stand-in DOM and server (the same approach as
// passkeys-disabled-admin-page.test.mjs). Every element the script looks up
// exists and keeps what the script writes. routes answers a request by
// "METHOD path": a list answers in order, a function gets the body and the
// server. Configuration and hardening saves without a route succeed (a
// configuration save is stored); any other request without a route fails
// the test.
function adminPage({config = {}, routes = {}, language, confirmAnswer = true} = {}) {
    const elements = new Map();
    const toggles = [];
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
        setTimeout: () => 0,
        clearTimeout() {},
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
                return structuredClone(stored);
            },
        },
        fetch: async (url, init = {}) => {
            const method = init.method || 'GET';
            const body = init.body === undefined ? undefined : JSON.parse(init.body);
            const path = String(url).startsWith(SERVER + '/') ? String(url).slice(SERVER.length + 1) : String(url);
            requests.push({path, method, body});
            const route = routes[`${method} ${path}`];
            let next;
            if (typeof route === 'function') next = route(body, server);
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
    return {
        el: element, make, requests, reads, alerts, confirms, toggles,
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
    p.el('#cfgAllowPrivateNotifTargets').checked = true;
    p.el('#cfgSmsTestPhone').value = '+1 (415) 555-0123';
    await p.click('#btnTestSms');
    assert.equal(p.el('#tfa-stepup-overlay').classList.contains('active'), true, 'the step-up prompt is open');
    await p.proveStepUp();
    assert.deepEqual(p.paths(), [`POST ${CONFIG}`, `POST ${SMS_TEST}`, `POST ${VERIFY}`, `POST ${SMS_TEST}`]);
    const saved = p.calls('POST', CONFIG)[0].body;
    assert.equal(saved.SmsGatewayUrl, 'https://sms.example.test/new');
    assert.equal(saved.AllowPrivateNotificationTargets, true, 'the gateway is tested with the private-address switch on screen');
    assert.equal(saved.PasswordRecoverySecondChannel, 'WhenAvailable', 'the test saves the gateway, not the policy');
    for (const sent of p.calls('POST', SMS_TEST)) assert.deepEqual(sent.body, {Phone: '+14155550123'});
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
});

test('the gated SMS and phone routes are only called through the step-up helper', () => {
    for (const route of ["'TwoFactorAuth/Sms/Test'", "'/Phone'"]) {
        const uses = adminScript.split(route).length - 1;
        assert.equal(uses, 1, `${route} is called from one place`);
    }
    assert.match(adminScript, /return stepUpFetch\('TwoFactorAuth\/Sms\/Test', \{/);
    assert.match(adminScript, /return apiDelete\('TwoFactorAuth\/Users\/' \+ encodeURIComponent\(uid\) \+ '\/Phone'\)/);
});
