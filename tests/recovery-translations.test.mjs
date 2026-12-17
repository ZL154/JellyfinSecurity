// Run with Node.js 18+: node --test tests/recovery-translations.test.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

// [#374] The strings of the password recovery second channel: the reset
// page, the phone card on the Setup page, and the admin settings, user
// details and import result. Each page keeps its English text as the
// fallback, and each bundle carries every key.
const pages = new URL('../src/Jellyfin.Plugin.TwoFactorAuth/Pages/', import.meta.url);
const read = name => readFileSync(new URL(name, pages), 'utf8');
const LANGUAGES = ['de', 'en', 'es', 'fr', 'it', 'ja', 'pl', 'pt', 'zh'];
const bundleText = Object.fromEntries(LANGUAGES.map(lang => [lang, read(`translations/${lang}.json`)]));
const bundles = Object.fromEntries(LANGUAGES.map(lang => [lang, JSON.parse(bundleText[lang])]));
const en = bundles.en;

const AREAS = [
    {name: 'reset page', files: ['password-reset.html'], keys: /^tfa\.pwreset\./},
    {
        name: 'Setup page',
        files: ['setup.html'],
        keys: /^tfa\.setup\.(phone\.|telegram\.recovery_private$|stepup\.(password_|wrong_password$)|contact\.)/,
    },
    {
        name: 'admin page',
        files: ['admin.html', 'admin-script.js'],
        keys: /^tfa\.admin\.(settings\.(lbl_recovery_|recovery_|opt_sms_|lbl_sms_|sms_|btn_test_sms)|import_sms_disabled$|users\.(detail_phone|remove_phone|confirm_remove_phone))/,
    },
];

const decode = text => text
    .replace(/&quot;/g, '"').replace(/&#39;/g, '\'').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&nbsp;/g, '\u00a0').replace(/&amp;/g, '&');

// Every English text a page gives a key: the fallback of _tr, showErr,
// showOk and _trWithData, the text of a data-i18n-key element, and the
// attribute a data-i18n-placeholder or data-i18n-aria-label replaces.
function fallbacks(text) {
    const found = new Map();
    const add = (key, value) => {
        if (!found.has(key)) found.set(key, new Set());
        found.get(key).add(value);
    };
    for (const m of text.matchAll(/(?:_tr|showErr|showOk|_trWithData)\('(tfa\.[a-z_.]+)',\s*'((?:[^'\\]|\\.)*)'/g)) add(m[1], m[2].replace(/\\'/g, '\''));
    for (const m of text.matchAll(/data-i18n-key="(tfa\.[a-z_.]+)"[^>]*>([^<]*)</g)) {
        const value = decode(m[2]).trim();
        if (value) add(m[1], value);
    }
    for (const m of text.matchAll(/data-i18n-placeholder="(tfa\.[a-z_.]+)"[^>]*?placeholder="([^"]*)"/g)) add(m[1], decode(m[2]));
    for (const m of text.matchAll(/aria-label="([^"]*)"[^>]*data-i18n-aria-label="(tfa\.[a-z_.]+)"/g)) add(m[2], decode(m[1]));
    return found;
}

const placeholders = text => (text.match(/\{[a-z]+\}/g) || []).sort();
const DASH = /[\u2012-\u2015]/;

test('all nine bundles carry the same keys, each once', () => {
    const keys = Object.keys(en).sort();
    for (const lang of LANGUAGES) {
        assert.deepEqual(Object.keys(bundles[lang]).sort(), keys, `${lang}.json keys differ from en.json`);
        const lines = bundleText[lang].split('\n').filter(line => /^ {2}"/.test(line));
        assert.equal(lines.length, keys.length, `${lang}.json holds a key twice`);
    }
});

for (const area of AREAS) {
    test(`every ${area.name} string is in all nine bundles, translated, with the page's English`, () => {
        const text = area.files.map(read).join('\n');
        const found = fallbacks(text);
        const used = [...new Set([...text.matchAll(/['"](tfa\.[a-z_.]+)['"]/g)].map(m => m[1]))].filter(key => area.keys.test(key));
        assert(used.length > 0, `the ${area.name} uses no key of its area`);
        for (const key of used) {
            assert(found.has(key), `${key}: the page carries no English fallback`);
            for (const value of found.get(key)) assert.equal(en[key], value, `${key}: en.json must hold the page's English text`);
            for (const lang of LANGUAGES) {
                const value = bundles[lang][key];
                assert.equal(typeof value, 'string', `${lang}.json has no ${key}`);
                assert.notEqual(value.trim(), '', `${lang}.json has an empty ${key}`);
                assert(!DASH.test(value), `${lang}.json: ${key} holds a dash`);
                assert.deepEqual(placeholders(value), placeholders(en[key]), `${lang}.json: ${key} placeholders differ from English`);
                if (lang !== 'en') assert.notEqual(value, en[key], `${lang}.json copies the English ${key}`);
            }
        }
        for (const key of Object.keys(en).filter(key => area.keys.test(key))) {
            assert(used.includes(key), `${key} is in en.json but the ${area.name} never uses it`);
        }
    });
}

test('the SMS gateway address help names the private-address switch and its section as each language labels them', () => {
    for (const lang of LANGUAGES) {
        const help = bundles[lang]['tfa.admin.settings.sms_url_help'];
        assert(help.includes(bundles[lang]['tfa.admin.settings.opt_allow_private_notif']), `${lang}: the switch is named as the page labels it`);
        assert(help.includes(bundles[lang]['tfa.admin.settings.push_heading']), `${lang}: the section is named as the page labels it`);
    }
});

// [#374] The middle policy asks for the code from what a user has enrolled,
// whether or not a code can reach them now (PasswordResetService), and the
// help explains that option by the name the select shows.
test('the second check help names the enrollment option as each language labels it', () => {
    for (const lang of LANGUAGES) {
        const option = bundles[lang]['tfa.admin.settings.recovery_second_when_available'];
        const name = option.split(/[:：]/)[0].trim();
        assert(name.length > 0 && name.length < option.length, `${lang}: the option starts with its name`);
        assert(bundles[lang]['tfa.admin.settings.recovery_second_help'].includes(name), `${lang}: the help names "${name}"`);
    }
});

test('the private-address notice of the SMS test names the switch, its section and the Save button as each language labels them', () => {
    for (const lang of LANGUAGES) {
        const notice = bundles[lang]['tfa.admin.settings.sms_test_private_unsaved'];
        for (const key of ['opt_allow_private_notif', 'push_heading', 'btn_save']) {
            assert(notice.includes(bundles[lang]['tfa.admin.settings.' + key]), `${lang}: ${key}`);
        }
    }
});
