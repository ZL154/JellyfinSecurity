            (function() {
                var pluginId = '94879a0c-da24-4eb1-aa06-f28b4b9333b1';
                var page = document.querySelector('#TwoFactorAuth');

                // v2.5.0: defensive translation shim — uses the shared helper
                // when available, otherwise returns the literal English fallback.
                // Keeps dynamic textContent / innerHTML assignments translatable
                // without crashing if tfa-i18n.js failed to load.
                function _tr(k, f) {
                    return (window.tfaI18n && window.tfaI18n.tr) ? window.tfaI18n.tr(k, f) : f;
                }

                // v2.5.0: translate-with-interpolation helper. Used by the
                // dashboard Score-breakdown card so factor.NextAction strings
                // like "Enroll the remaining {count} user(s) in 2FA." get the
                // {count} placeholder replaced from factor.NextActionData. The
                // server stamps both NextAction (English literal w/ number
                // already baked in) AND NextActionKey + NextActionData so the
                // frontend can re-localize without losing the count.
                function _trWithData(key, fallback, data) {
                    var s = _tr(key, fallback);
                    if (s == null) return fallback;
                    if (data && typeof data === 'object') {
                        Object.keys(data).forEach(function(k) {
                            // Escape the placeholder name — keys are
                            // server-controlled today but cheap to harden.
                            var safe = String(k).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                            s = s.replace(new RegExp('\\{' + safe + '\\}', 'g'), data[k]);
                        });
                    }
                    return s;
                }

                // v2.5.0 i18n: the shared helper at /TwoFactorAuth/tfa-i18n.js
                // (loaded from <head>) exposes window.tfaI18n.{tr, applyTranslations,
                // loadTranslations, renderLanguagePicker, getEffectiveLanguage} and
                // auto-runs loadTranslations() on DOMContentLoaded, which walks all
                // [data-i18n-key] / [data-i18n-placeholder] elements on the page.
                // The admin tab labels and headings carry data-i18n-key attributes
                // and are translated automatically — no per-call wiring needed.
                //
                // _initAdminLangPicker mounts the user-level language picker into
                // the Settings tab. We retry on a short delay if the helper hasn't
                // finished parsing yet (race on slow first paint).
                function _initAdminLangPicker() {
                    if (!(window.tfaI18n && window.tfaI18n.renderLanguagePicker)) {
                        setTimeout(_initAdminLangPicker, 100);
                        return;
                    }
                    var host = document.getElementById('adminLangPickerHost');
                    if (host && !host.firstChild) {
                        // v2.5.3: pass onChange so the dynamic Overview content
                        // (factor labels, posture top-action prose, KPI sub-text,
                        // role-enrollment labels) re-renders in the newly-picked
                        // language. tfa-i18n's applyTranslations() only refreshes
                        // [data-i18n-key] elements, which the dynamic containers
                        // intentionally no longer carry — so without this, the
                        // static chrome (tabs, headings) switches but the
                        // breakdown cards keep the previous language.
                        window.tfaI18n.renderLanguagePicker(host, {
                            onChange: function() {
                                if (typeof renderOverview === 'function') renderOverview();
                            }
                        });
                    }
                }

                function getHeaders() {
                    var headers = { 'Content-Type': 'application/json' };
                    var token = ApiClient && ApiClient.accessToken ? ApiClient.accessToken() : '';
                    if (token) {
                        headers['Authorization'] = 'MediaBrowser Token="' + token + '"';
                    }
                    return headers;
                }
                // [#198] The helpers go through stepUpFetch so a route the server
                // gates behind step-up (403 + stepUpRequired) opens the code prompt
                // instead of failing silently. stepUpFetch returns every other
                // response untouched, so the r.ok checks below still apply.
                function apiGet(path) {
                    return stepUpFetch(path, { headers: getHeaders() }).then(function(r) { return r.ok ? r.json() : Promise.reject(r); });
                }
                function apiPost(path, body) {
                    return stepUpFetch(path, { method: 'POST', headers: getHeaders(), body: body ? JSON.stringify(body) : undefined }).then(function(r) { return r.ok ? r.json().catch(function(){return{};}) : Promise.reject(r); });
                }
                function apiDelete(path) {
                    return stepUpFetch(path, { method: 'DELETE', headers: getHeaders() }).then(function(r) { return r.ok ? r.json().catch(function(){return{};}) : Promise.reject(r); });
                }
                // [#320] Names a reverse proxy's error page standing in for the
                // plugin's answer, '' otherwise (see tfa-i18n.js).
                function proxyError(r) {
                    try { return window.tfaI18n.proxyErrorMessage(r) || ''; } catch (e) { return ''; }
                }
                // [#198] The reason behind a failed call: the server's own message
                // when the body carries one, otherwise the HTTP status, so the
                // admin sees why instead of a bare "Save failed".
                function failureMessage(err) {
                    if (!err || typeof err.clone !== 'function') {
                        return Promise.resolve(err && err.message ? String(err.message) : '');
                    }
                    var fallback = proxyError(err) || ('HTTP ' + err.status);
                    return err.clone().json().then(function(body) {
                        return (body && body.message) ? String(body.message) : fallback;
                    }).catch(function() { return fallback; });
                }
                // [v2.5.21] (#156/#149) The old downloadGet() helper was removed.
                // Its only caller was the per-user Export button, which needs to
                // go through stepUpFetch (the endpoint is step-up gated) and to
                // report failures — its bare Promise.reject(Response) with no
                // .catch was also one of the "Uncaught (in promise)" console
                // errors reported in #149.
                function escapeHtml(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function(c) { return { '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]; }); }
                // [#194] WebAuthn transport helpers, same as the Setup page.
                function b64uToBytes(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var b = atob(s); var a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a.buffer; }
                function bytesToB64u(buf) { var b = new Uint8Array(buf); var s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }

                // ---- v2.5.0: STEP-UP PROMPT MODAL ----
                // [#194] promptStepUpProof opens the modal and returns a Promise
                // that resolves with { code } (a TOTP, recovery or emailed code),
                // { stepUpToken } (a passkey assertion, verified by the same
                // endpoints the Setup page uses) or null on cancel. The passkey
                // and email buttons appear only when the account has that factor.
                var _stepUpResolve = null;
                var stepUpOverlay = document.getElementById('tfa-stepup-overlay');
                var stepUpCodeInput = document.getElementById('tfa-stepup-code');
                var stepUpErrorEl = document.getElementById('tfa-stepup-error');
                var stepUpStatusEl = document.getElementById('tfa-stepup-status');
                var stepUpPasskeyBtn = document.getElementById('tfa-stepup-passkey');
                var stepUpEmailBtn = document.getElementById('tfa-stepup-email');
                var _stepUpFactorsPromise = null;

                // Read once: the saved passkeys from MyStatus, and from the plugin
                // configuration whether email codes and passkeys are allowed. A
                // failed read hides the email button. [#345] A saved passkey is
                // offered only while the server allows passkeys: a configuration
                // without the field allows them, and a failed configuration read
                // leaves it to the saved count, since the server refuses a
                // passkey while they are off anyway. A Settings save that
                // succeeds drops this cache, so the next prompt reads again.
                function loadStepUpFactors() {
                    if (_stepUpFactorsPromise) return _stepUpFactorsPromise;
                    var passkeys = apiGet('TwoFactorAuth/MyStatus')
                        .then(function(s) { return (s && (s.passkeyCount || s.PasskeyCount)) || 0; })
                        .catch(function() { return 0; });
                    var config = (window.ApiClient && typeof ApiClient.getPluginConfiguration === 'function')
                        ? ApiClient.getPluginConfiguration(pluginId).catch(function() { return null; })
                        : Promise.resolve(null);
                    _stepUpFactorsPromise = Promise.all([passkeys, config]).then(function(r) {
                        var c = r[1];
                        return {
                            passkey: r[0] > 0 && !(c && c.PasskeysEnabled === false),
                            email: !!(c && c.EmailOtpEnabled),
                        };
                    });
                    return _stepUpFactorsPromise;
                }

                function promptStepUpProof() {
                    return new Promise(function(resolve) {
                        // [#374] One request at a time: one that asks while
                        // the prompt is open is cancelled at once, and the
                        // prompt stays as it is for the request that opened
                        // it. Taking its place would leave that one waiting
                        // for good.
                        if (_stepUpResolve) { resolve(null); return; }
                        _stepUpResolve = resolve;
                        stepUpErrorEl.textContent = '';
                        stepUpStatusEl.textContent = '';
                        stepUpCodeInput.value = '';
                        stepUpPasskeyBtn.style.display = 'none';
                        stepUpEmailBtn.style.display = 'none';
                        stepUpEmailBtn.disabled = false;
                        stepUpEmailBtn.textContent = _tr('tfa.admin.modal.send_email', 'Send code by email');
                        loadStepUpFactors().then(function(f) {
                            stepUpPasskeyBtn.style.display = f.passkey ? '' : 'none';
                            stepUpEmailBtn.style.display = f.email ? '' : 'none';
                        });
                        stepUpOverlay.classList.add('active');
                        // Focus the code input on next tick so animation completes
                        setTimeout(function() { stepUpCodeInput.focus(); }, 50);
                    });
                }
                function resolveStepUp(proof) {
                    if (!_stepUpResolve) return;
                    var cb = _stepUpResolve;
                    _stepUpResolve = null;
                    stepUpOverlay.classList.remove('active');
                    cb(proof);
                }
                function closeStepUpModal() {
                    stepUpOverlay.classList.remove('active');
                    stepUpErrorEl.textContent = '';
                    stepUpStatusEl.textContent = '';
                    stepUpCodeInput.value = '';
                    if (_stepUpResolve) { _stepUpResolve(null); _stepUpResolve = null; }
                }
                function showStepUpError(msg) {
                    stepUpErrorEl.textContent = msg;
                }

                document.getElementById('tfa-stepup-cancel').addEventListener('click', closeStepUpModal);
                document.getElementById('tfa-stepup-submit').addEventListener('click', function() {
                    var code = stepUpCodeInput.value.trim();
                    if (!code) { showStepUpError(_tr('tfa.admin.modal.err_enter_code', 'Enter a code.')); return; }
                    resolveStepUp({ code: code });
                });
                // Passkey: assertion through the self-service step-up endpoints,
                // which mint a single-use token that StepUp/Verify consumes.
                stepUpPasskeyBtn.addEventListener('click', function() {
                    if (!window.isSecureContext || !window.PublicKeyCredential) {
                        showStepUpError(_tr('tfa.admin.modal.err_https', 'Passkeys require HTTPS. Reload this page via your HTTPS URL and try again.'));
                        return;
                    }
                    stepUpErrorEl.textContent = '';
                    stepUpPasskeyBtn.disabled = true;
                    apiPost('TwoFactorAuth/StepUp/UserPasskeyBegin').then(function(begin) {
                        var pkOpts = begin.options;
                        pkOpts.challenge = b64uToBytes(pkOpts.challenge);
                        if (pkOpts.allowCredentials) pkOpts.allowCredentials.forEach(function(c) { c.id = b64uToBytes(c.id); });
                        return navigator.credentials.get({ publicKey: pkOpts }).then(function(assertion) {
                            var response = {
                                id: assertion.id,
                                rawId: bytesToB64u(assertion.rawId),
                                type: assertion.type,
                                response: {
                                    clientDataJSON: bytesToB64u(assertion.response.clientDataJSON),
                                    authenticatorData: bytesToB64u(assertion.response.authenticatorData),
                                    signature: bytesToB64u(assertion.response.signature),
                                    userHandle: assertion.response.userHandle ? bytesToB64u(assertion.response.userHandle) : null,
                                },
                                extensions: assertion.getClientExtensionResults ? assertion.getClientExtensionResults() : {},
                            };
                            return apiPost('TwoFactorAuth/StepUp/UserPasskeyVerify', { nonce: begin.nonce, response: JSON.stringify(response) });
                        });
                    }).then(function(verify) {
                        if (verify && verify.stepUpToken) { resolveStepUp({ stepUpToken: verify.stepUpToken }); }
                        else { showStepUpError(_tr('tfa.admin.modal.passkey_failed', 'Passkey verification failed.')); }
                    }).catch(function(e) {
                        showStepUpError((e && e.message) || proxyError(e) || _tr('tfa.admin.modal.passkey_failed', 'Passkey verification failed.'));
                    }).then(function() { stepUpPasskeyBtn.disabled = false; });
                });
                // Email: the server sends a single-use step-up code to the
                // account's address; the user types it in the code field.
                stepUpEmailBtn.addEventListener('click', function() {
                    stepUpErrorEl.textContent = '';
                    stepUpEmailBtn.disabled = true;
                    stepUpStatusEl.textContent = _tr('tfa.admin.modal.email_sending', 'Sending...');
                    fetch(ApiClient.serverAddress() + '/TwoFactorAuth/StepUp/UserEmailSend', { method: 'POST', headers: getHeaders() }).then(function(r) {
                        if (r.ok) {
                            stepUpStatusEl.textContent = _tr('tfa.admin.modal.email_sent', 'Code sent. Check your email and enter the code above.');
                            stepUpCodeInput.focus();
                            return;
                        }
                        return r.json().catch(function() { return null; }).then(function(b) {
                            stepUpEmailBtn.disabled = false;
                            stepUpStatusEl.textContent = '';
                            showStepUpError((b && b.message) || proxyError(r) || _tr('tfa.admin.modal.email_failed', 'Failed to send the email. Check SMTP and your account email.'));
                        });
                    }).catch(function() {
                        stepUpEmailBtn.disabled = false;
                        stepUpStatusEl.textContent = '';
                        showStepUpError(_tr('tfa.admin.modal.email_failed', 'Failed to send the email. Check SMTP and your account email.'));
                    });
                });
                stepUpCodeInput.addEventListener('keydown', function(e) {
                    if (e.key === 'Enter') { document.getElementById('tfa-stepup-submit').click(); }
                    if (e.key === 'Escape') { closeStepUpModal(); }
                });
                stepUpOverlay.addEventListener('click', function(e) {
                    if (e.target === stepUpOverlay) closeStepUpModal();
                });
                document.addEventListener('keydown', function(e) {
                    if (e.key === 'Escape' && stepUpOverlay.classList.contains('active')) closeStepUpModal();
                });

                // v2.5.0: step-up-aware fetch wrapper. When the server returns
                // 403 + { stepUpRequired:true } or { twoFactorRequired:true },
                // prompt for a fresh 2FA code, POST it to StepUp/Verify, then
                // transparently replay the original request once.
                // Retry loop: a wrong code shows an inline error and re-prompts
                // rather than leaving the modal stuck non-functional. A 429 from
                // the server (rate-limit hit) shows a distinct message and stops
                // retrying, returning the original 403 to the caller.
                // [#374] rebuild, when given, is called after the proof and
                // resolves with the init to send in place of the original, so
                // a body built before the prompt is not replayed over changes
                // made while it was open.
                function stepUpFetch(input, init, rebuild) {
                    var fullInput = (typeof input === 'string' && input.indexOf('http') !== 0)
                        ? ApiClient.serverAddress() + '/' + input
                        : input;
                    var fullInit = init || {};
                    if (!fullInit.headers) fullInit.headers = getHeaders();
                    return fetch(fullInput, fullInit).then(function(resp) {
                        if (resp.status !== 403) return resp;
                        return resp.clone().json().catch(function() { return null; }).then(function(body) {
                            if (!body || (!body.stepUpRequired && !body.twoFactorRequired)) return resp;

                            // Retry loop — keeps the modal open until the user enters a
                            // correct code, cancels, or hits the server rate limit.
                            function tryVerify() {
                                return promptStepUpProof().then(function(proof) {
                                    if (!proof) return resp; // user cancelled: surface the original 403
                                    // [#194] a passkey assertion hands over a token, everything else a code
                                    var body = proof.stepUpToken ? { StepUpToken: proof.stepUpToken } : { Code: proof.code };
                                    return fetch(ApiClient.serverAddress() + '/TwoFactorAuth/StepUp/Verify', {
                                        method: 'POST',
                                        headers: getHeaders(),
                                        body: JSON.stringify(body),
                                    }).then(function(verifyResp) {
                                        if (verifyResp.ok) {
                                            // Verified — modal already closed by submit handler;
                                            // replay the original request once, or the one
                                            // rebuild makes.
                                            if (!rebuild) return fetch(fullInput, fullInit);
                                            return Promise.resolve(rebuild()).then(function(next) {
                                                if (!next.headers) next.headers = getHeaders();
                                                return fetch(fullInput, next);
                                            });
                                        }
                                        // [#320] A proxy's page in place of the plugin's answer says
                                        // nothing about the code: stop asking and hand the page to
                                        // the caller, which names the proxy.
                                        if (proxyError(verifyResp)) {
                                            closeStepUpModal();
                                            return verifyResp;
                                        }
                                        if (verifyResp.status === 429) {
                                            // Rate limit hit — show distinct message, stop retrying.
                                            closeStepUpModal();
                                            showStepUpError(_tr('tfa.admin.modal.err_too_many', 'Too many attempts. Try again later.'));
                                            return resp;
                                        }
                                        // Wrong code: prompt again, then say why (reopening the
                                        // prompt clears its error line).
                                        var again = tryVerify();
                                        showStepUpError(_tr('tfa.admin.modal.err_invalid_code', 'Invalid code.'));
                                        return again;
                                    });
                                });
                            }
                            return tryVerify();
                        });
                    });
                }

                page.querySelectorAll('.tfa-tab').forEach(function(tab) {
                    tab.addEventListener('click', function() {
                        page.querySelectorAll('.tfa-tab').forEach(function(t) { t.classList.remove('active'); });
                        page.querySelectorAll('.tfa-panel').forEach(function(p) { p.classList.remove('active'); });
                        tab.classList.add('active');
                        page.querySelector('#panel-' + tab.dataset.tab).classList.add('active');
                        if (tab.dataset.tab === 'users') loadUsers();
                        if (tab.dataset.tab === 'devices') loadAllDevices();
                        if (tab.dataset.tab === 'pairings') loadPairings();
                        if (tab.dataset.tab === 'audit') loadAudit();
                        if (tab.dataset.tab === 'settings') loadSettings();
                        if (tab.dataset.tab === 'overview') renderOverview();
                        if (tab.dataset.tab === 'diagnostics') { /* run on click */ }
                        if (tab.dataset.tab === 'trips') loadTrips();
                        if (tab.dataset.tab === 'sso') loadSso();
                        if (tab.dataset.tab === 'bans') loadBans();
                    });
                });

                // ---- v1.4: STATS / OVERVIEW ----
                function loadStats() {
                    var box = page.querySelector('#statsBody');
                    box.textContent = 'Loading…';
                    apiGet('TwoFactorAuth/Stats').then(function(s) {
                        var stat = function(label, val, hint) {
                            return '<div class="tfa-stat"><div class="tfa-stat-val">' + val + '</div><div class="tfa-stat-lbl">' + escapeHtml(label) + '</div>' + (hint ? '<div class="tfa-stat-hint">' + escapeHtml(hint) + '</div>' : '') + '</div>';
                        };
                        var html = stat('Users enrolled', (s.enrolledCount || s.EnrolledCount) + ' / ' + (s.totalUsers || s.TotalUsers), (s.enrolledPercent || s.EnrolledPercent) + '%')
                            + stat('Recent enrollments (7d)', (s.recentEnrollments7d || s.RecentEnrollments7d))
                            + stat('Successful logins (24h)', (s.successfulLogins24h || s.SuccessfulLogins24h))
                            + stat('Failed verifies (24h)', (s.failedVerifies24h || s.FailedVerifies24h))
                            + stat('Lockouts (24h)', (s.lockouts24h || s.Lockouts24h));
                        var behind = s.usersBehindDeadline || s.UsersBehindDeadline || [];
                        if (behind.length) {
                            html += '<div class="tfa-stat tfa-stat-warn"><div class="tfa-stat-val">' + behind.length + '</div><div class="tfa-stat-lbl">Past enrollment deadline</div><div class="tfa-stat-hint">' + behind.map(function(u){return escapeHtml(u.username || u.Username);}).slice(0,5).join(', ') + (behind.length > 5 ? '…' : '') + '</div></div>';
                        }
                        box.innerHTML = html;
                    }).catch(function() { box.textContent = 'Failed to load stats.'; });
                }

                // ---- v2.5.0 Phase 2: DASHBOARD OVERVIEW ----
                // _currentRange tracks the active auth-activity chart window.
                // Values: '1w', '1m', '1y' — passed as ?range= to the
                // overview endpoint. The range selector buttons toggle this.
                // 1m is the default since most admins care about the last
                // month of activity at a glance.
                var _currentRange = '1m';

                async function renderOverview() {
                    try {
                        // v2.5.3: defensively strip data-i18n-key from the dynamic
                        // containers BEFORE we write to them. admin.html ships these
                        // with data-i18n-key="tfa.admin.common.loading" so the
                        // initial "Loading…" placeholder localizes. After we
                        // populate them with cards/bars, any subsequent
                        // applyTranslations() sweep (e.g., the bundle finishing its
                        // async load AFTER our innerHTML write, or the user changing
                        // language) would re-walk [data-i18n-key] nodes and
                        // overwrite their content back to the translated "Loading…"
                        // — which is exactly the bug seen in non-English locales.
                        ['factorsGrid', 'enrollmentBars'].forEach(function(id) {
                            var el = document.getElementById(id);
                            if (el && el.hasAttribute('data-i18n-key')) {
                                el.removeAttribute('data-i18n-key');
                            }
                        });
                        const data = await apiGet('TwoFactorAuth/Dashboard/Overview?range=' + encodeURIComponent(_currentRange));

                        // Posture banner
                        const score = data.score.total || 0;
                        const possible = data.score.possible || 100;
                        const grade = data.score.grade || 'F';
                        document.getElementById('postureScore').textContent = score;
                        document.getElementById('postureGrade').textContent = grade;
                        const ring = document.getElementById('postureRingFg');
                        const circumference = 2 * Math.PI * 40; // r=40
                        ring.setAttribute('stroke-dasharray', circumference.toFixed(1));
                        ring.setAttribute('stroke-dashoffset', (circumference * (1 - score / possible)).toFixed(1));
                        ring.classList.remove('warn', 'bad');
                        if (score < 50) ring.classList.add('bad');
                        else if (score < 80) ring.classList.add('warn');

                        // Posture summary: top "next action" or congratulations
                        // v2.5.0: resolve the localized next-action via the key + data
                        // pair so the Top-action banner reads in the user's language
                        // instead of falling through to the English literal.
                        const gaps = data.score.factors.filter(f => f.nextAction);
                        // [#258] With a factor left out of the total, "all factors"
                        // would also claim the one that is not counted.
                        const anyNotCounted = data.score.factors.some(f => f.status === 'na');
                        document.getElementById('postureSummary').textContent = gaps.length === 0 && anyNotCounted
                            ? _tr('tfa.admin.posture_all_counted_full', 'All counted factors at full credit. Well done.')
                            : gaps.length === 0
                            ? _tr('tfa.admin.posture_all_full', 'All factors at full credit — well done.')
                            : `${_tr('tfa.admin.posture_top_action', 'Top action:')} ${_trWithData(gaps[0].nextActionKey, gaps[0].nextAction, gaps[0].nextActionData)} (+${gaps[0].possible - gaps[0].earned} pts)`;

                        // KPI strip
                        document.getElementById('kpiEnrolled').textContent = data.kpis.enrolledUsers ?? '–';
                        document.getElementById('kpiEnrolledSub').textContent = `${_tr('tfa.admin.overview.kpi_of', 'of')} ${data.kpis.totalUsers ?? '–'} ${_tr('tfa.admin.overview.kpi_users', 'users')}`;
                        document.getElementById('kpiSessions').textContent = data.kpis.activeSessions ?? '–';
                        document.getElementById('kpiBans').textContent = data.kpis.bannedIps ?? '–';
                        document.getElementById('kpiAudit').textContent = data.kpis.auditEntries ?? '–';
                        document.getElementById('kpiAuditSub').textContent = data.kpis.auditChainBroken === 0
                            ? _tr('tfa.admin.kpi_audit_chain_ok', 'chain ok') : `${data.kpis.auditChainBroken} ${_tr('tfa.admin.kpi_audit_chain_broken', 'broken')}`;

                        // Factor grid
                        // v2.5.0: each factor row uses f.labelKey + f.nextActionKey + f.nextActionData
                        // so the breakdown card localizes alongside the rest of the admin UI.
                        // English literals on f.label / f.nextAction stay as the fallback when
                        // a key is missing from the active bundle.
                        const factorsEl = document.getElementById('factorsGrid');
                        factorsEl.innerHTML = (data.score.factors || []).map(f => {
                            const pct = f.possible > 0 ? Math.round(100 * f.earned / f.possible) : 0;
                            const label = _tr(f.labelKey, f.label);
                            const action = f.nextAction ? _trWithData(f.nextActionKey, f.nextAction, f.nextActionData) : null;
                            // [#258] A factor left out of the total ("na") says
                            // why, where "0 / 0" and an empty bar would be.
                            const notCounted = f.status === 'na';
                            return `<div class="tfa-factor ${f.status}">
                                <div class="tfa-factor-head">
                                    <div class="tfa-factor-label">${escapeHtml(label)}</div>
                                    ${notCounted ? '' : `<div class="tfa-factor-pts">${f.earned} / ${f.possible}</div>`}
                                </div>
                                ${notCounted
                                    ? `<div class="tfa-factor-note">${escapeHtml(_tr(f.noteKey, f.note || ''))}</div>`
                                    : `<div class="tfa-factor-bar"><div class="tfa-factor-bar-fill" style="width:${pct}%"></div></div>`}
                                ${action ? `<div class="tfa-factor-action">&rarr; ${escapeHtml(action)}</div>` : ''}
                            </div>`;
                        }).join('');

                        // Auth-activity chart — stacked area: success (green), failed (orange), locked (red)
                        // v2.5.0: heading reflects the active range.
                        var headingEl = document.getElementById('authChartHeading');
                        if (headingEl) {
                            var hKey = _currentRange === '1y'
                                ? 'tfa.admin.chart.heading_1y'
                                : (_currentRange === '1w' ? 'tfa.admin.chart.heading_1w' : 'tfa.admin.chart.heading_1m');
                            var hFallback = _currentRange === '1y'
                                ? 'Auth activity (last year)'
                                : (_currentRange === '1w' ? 'Auth activity (last week)' : 'Auth activity (last month)');
                            headingEl.textContent = _tr(hKey, hFallback);
                        }
                        renderAuthChart(data.timeSeries || []);

                        // Enrollment by role bars
                        const r = data.enrollmentByRole || {};
                        const adminsPct = r.adminsTotal > 0 ? Math.round(100 * r.adminsEnrolled / r.adminsTotal) : 0;
                        const regularPct = r.regularTotal > 0 ? Math.round(100 * r.regularEnrolled / r.regularTotal) : 0;
                        document.getElementById('enrollmentBars').innerHTML = `
                            <div style="margin-bottom:10px;">
                                <div style="display:flex;justify-content:space-between;font-size:12px;color:#bbb;margin-bottom:4px;"><span>${escapeHtml(_tr('tfa.admin.overview.role_admins', 'Admins'))}</span><span>${r.adminsEnrolled || 0} / ${r.adminsTotal || 0} (${adminsPct}%)</span></div>
                                <div class="tfa-factor-bar"><div class="tfa-factor-bar-fill" style="width:${adminsPct}%;background:${adminsPct === 100 ? '#5cb85c' : '#f0ad4e'}"></div></div>
                            </div>
                            <div>
                                <div style="display:flex;justify-content:space-between;font-size:12px;color:#bbb;margin-bottom:4px;"><span>${escapeHtml(_tr('tfa.admin.overview.role_regular', 'Regular users'))}</span><span>${r.regularEnrolled || 0} / ${r.regularTotal || 0} (${regularPct}%)</span></div>
                                <div class="tfa-factor-bar"><div class="tfa-factor-bar-fill" style="width:${regularPct}%;background:#00a4dc"></div></div>
                            </div>`;

                        // Ban table
                        const bansBody = document.getElementById('overviewBansBody');
                        const bans = data.bans || [];
                        bansBody.innerHTML = bans.length === 0
                            ? `<tr><td colspan="5" class="tfa-empty">${escapeHtml(_tr('tfa.admin.no_active_bans', 'No active bans'))}</td></tr>`
                            : bans.map(b => `<tr>
                                <td>${escapeHtml(b.ip)}</td>
                                <td>${escapeHtml(b.source)}</td>
                                <td>${b.failureCount}</td>
                                <td>${new Date(b.bannedAt).toLocaleString()}</td>
                                <td>${new Date(b.expiresAt).toLocaleString()}</td>
                            </tr>`).join('');
                    } catch (err) {
                        console.error('renderOverview failed', err);
                        document.getElementById('postureSummary').textContent = _tr('tfa.admin.overview.load_failed', 'Failed to load dashboard. Check the server log.');
                    }
                }

                function renderAuthChart(series) {
                    const svg = document.getElementById('authChart');
                    const tooltip = document.getElementById('authChartTooltip');
                    svg.innerHTML = '';
                    if (tooltip) tooltip.style.display = 'none';
                    if (series.length === 0) {
                        svg.innerHTML = '<text x="300" y="70" text-anchor="middle" fill="#666" font-size="12">' + escapeHtml(_tr('tfa.admin.overview.no_chart_data', 'No data in the last 30 days')) + '</text>';
                        return;
                    }
                    const W = 600, H = 140, padL = 30, padR = 10, padT = 10, padB = 20;
                    const max = Math.max(1, ...series.map(s => (s.success + s.failed + s.locked)));
                    const xStep = (W - padL - padR) / Math.max(1, series.length - 1);
                    const yScale = (v) => H - padB - ((H - padT - padB) * v / max);
                    const layers = ['success', 'failed', 'locked'];
                    const colors = { success: '#5cb85c', failed: '#f0ad4e', locked: '#d9534f' };
                    let baseline = series.map(() => 0);
                    let svgInner = '';
                    for (const layer of layers) {
                        let points = [];
                        let bottomPoints = [];
                        series.forEach((s, i) => {
                            const val = s[layer] || 0;
                            const x = padL + i * xStep;
                            const yTop = yScale(baseline[i] + val);
                            const yBot = yScale(baseline[i]);
                            points.push(`${x},${yTop}`);
                            bottomPoints.push(`${x},${yBot}`);
                            baseline[i] += val;
                        });
                        const poly = points.concat(bottomPoints.reverse()).join(' ');
                        svgInner += `<polygon points="${poly}" fill="${colors[layer]}" fill-opacity="0.55" stroke="${colors[layer]}" stroke-width="1" />`;
                    }
                    // v2.5.0: light horizontal gridlines at 25/50/75% of max
                    // so the chart isn't visually flat between 0 and the top
                    // value. Drawn UNDER the polygons (svgInner ordering) so
                    // they read as faint background grid.
                    [0.25, 0.5, 0.75].forEach(frac => {
                        const v = Math.round(max * frac);
                        const y = yScale(v);
                        svgInner = `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#2a2a2a" stroke-width="1" stroke-dasharray="2,3" />` +
                                   `<text x="${padL - 4}" y="${y + 3}" text-anchor="end" fill="#666" font-size="9">${v}</text>` +
                                   svgInner;
                    });
                    // Y axis baseline
                    svgInner += `<line x1="${padL}" y1="${H - padB}" x2="${W - padR}" y2="${H - padB}" stroke="#444" stroke-width="1" />`;
                    svgInner += `<text x="${padL - 4}" y="${padT + 8}" text-anchor="end" fill="#888" font-size="10">${max}</text>`;
                    svgInner += `<text x="${padL - 4}" y="${H - padB}" text-anchor="end" fill="#888" font-size="10">0</text>`;
                    // v2.5.0: x-axis date labels — show first, middle, last
                    // bucket so the user knows what date range they're seeing.
                    if (series.length >= 2) {
                        const indices = series.length >= 4
                            ? [0, Math.floor(series.length / 2), series.length - 1]
                            : [0, series.length - 1];
                        indices.forEach(i => {
                            const x = padL + i * xStep;
                            // For monthly buckets (yyyy-MM) show as-is; for daily (yyyy-MM-dd) show MM-dd.
                            const lbl = series[i].date.length === 7
                                ? series[i].date
                                : series[i].date.substring(5);
                            const anchor = i === 0 ? 'start' : (i === series.length - 1 ? 'end' : 'middle');
                            svgInner += `<text x="${x}" y="${H - 6}" text-anchor="${anchor}" fill="#888" font-size="9">${escapeHtml(lbl)}</text>`;
                        });
                    }

                    // v2.5.0: filled data-point markers at the top of the
                    // stacked totals so each day/month is a visible dot.
                    series.forEach((s, i) => {
                        const total = (s.success || 0) + (s.failed || 0) + (s.locked || 0);
                        const x = padL + i * xStep;
                        const y = yScale(total);
                        svgInner += `<circle class="tfa-chart-point" cx="${x}" cy="${y}" r="3" fill="#fff" stroke="#00a4dc" stroke-width="1" data-idx="${i}" />`;
                    });

                    // v2.5.0: invisible hit-target rects, one per data point.
                    // Wider than the marker so hover is forgiving on dense series.
                    const hitW = Math.max(xStep, 8);
                    series.forEach((s, i) => {
                        const x = padL + i * xStep - hitW / 2;
                        svgInner += `<rect class="tfa-chart-hit" x="${x}" y="${padT}" width="${hitW}" height="${H - padT - padB}" fill="transparent" data-idx="${i}" />`;
                    });

                    svg.innerHTML = svgInner;

                    // v2.5.0: hover wiring — populate + position the tooltip
                    // relative to the chart card on each rect's mouseover.
                    if (tooltip) {
                        const card = svg.closest('.tfa-chart-card');
                        const lblSuccess = _tr('tfa.admin.chart.successful', 'Successful');
                        const lblFailed = _tr('tfa.admin.chart.failed', 'Failed');
                        const lblLocked = _tr('tfa.admin.chart.locked', 'Locked-out');
                        const showTip = function(idx, evt) {
                            const s = series[idx];
                            if (!s) return;
                            tooltip.innerHTML =
                                '<div class="tt-date">' + escapeHtml(s.date) + '</div>' +
                                '<div class="tt-row tt-success"><span>' + escapeHtml(lblSuccess) + '</span><span>' + (s.success || 0) + '</span></div>' +
                                '<div class="tt-row tt-failed"><span>' + escapeHtml(lblFailed) + '</span><span>' + (s.failed || 0) + '</span></div>' +
                                '<div class="tt-row tt-locked"><span>' + escapeHtml(lblLocked) + '</span><span>' + (s.locked || 0) + '</span></div>';
                            tooltip.style.display = 'block';
                            if (card) {
                                const cardRect = card.getBoundingClientRect();
                                let left = evt.clientX - cardRect.left + 12;
                                let top = evt.clientY - cardRect.top + 12;
                                // keep inside card horizontally
                                const tw = tooltip.offsetWidth || 160;
                                if (left + tw > cardRect.width) left = cardRect.width - tw - 4;
                                if (left < 0) left = 0;
                                tooltip.style.left = left + 'px';
                                tooltip.style.top = top + 'px';
                            }
                        };
                        const hideTip = function() { tooltip.style.display = 'none'; };
                        Array.prototype.forEach.call(svg.querySelectorAll('.tfa-chart-hit'), function(rect) {
                            const idx = parseInt(rect.getAttribute('data-idx'), 10);
                            rect.addEventListener('mouseover', function(e) { showTip(idx, e); });
                            rect.addEventListener('mousemove', function(e) { showTip(idx, e); });
                            rect.addEventListener('mouseout', hideTip);
                        });
                    }
                }

                // v2.5.0: auth-activity chart range buttons. Click handlers
                // swap the active class, update _currentRange, and re-fetch
                // the dashboard overview so the chart redraws with the new
                // window. Buttons are inside the Overview panel, so they
                // exist at IIFE-parse time.
                var rangeContainer = document.getElementById('authChartRange');
                if (rangeContainer) {
                    rangeContainer.addEventListener('click', function(e) {
                        var btn = e.target.closest('.tfa-range-btn');
                        if (!btn) return;
                        var r = btn.getAttribute('data-range');
                        if (!r || r === _currentRange) return;
                        _currentRange = r;
                        Array.prototype.forEach.call(rangeContainer.querySelectorAll('.tfa-range-btn'), function(b) {
                            b.classList.toggle('active', b === btn);
                        });
                        renderOverview();
                    });
                }

                // ---- v1.4: DIAGNOSTICS ----
                page.querySelector('#diagRun').addEventListener('click', function() {
                    var box = page.querySelector('#diagResults');
                    box.innerHTML = escapeHtml(_tr('tfa.admin.diagnostics.running', 'Running…'));
                    apiGet('TwoFactorAuth/Diagnostics').then(function(rows) {
                        if (!rows || !rows.length) { box.innerHTML = '<em>' + escapeHtml(_tr('tfa.admin.diagnostics.no_checks', 'No checks ran.')) + '</em>'; return; }
                        box.innerHTML = '<table class="tfa-table"><thead><tr><th>' + escapeHtml(_tr('tfa.admin.diagnostics.col_check', 'Check')) + '</th><th>' + escapeHtml(_tr('tfa.admin.diagnostics.col_status', 'Status')) + '</th><th>' + escapeHtml(_tr('tfa.admin.diagnostics.col_detail', 'Detail')) + '</th></tr></thead><tbody>' +
                            rows.map(function(r) {
                                var s = (r.status || r.Status || '').toLowerCase();
                                var cls = s === 'ok' ? 'on' : (s === 'warn' ? 'warn' : 'locked');
                                return '<tr><td>' + escapeHtml(r.label || r.Label) + '</td><td><span class="tfa-badge ' + cls + '">' + (r.status || r.Status) + '</span></td><td style="font-size:12px;color:#aaa;">' + escapeHtml(r.detail || r.Detail) + '</td></tr>';
                            }).join('') + '</tbody></table>';
                    }).catch(function() { box.innerHTML = '<span style="color:#f44336;">' + escapeHtml(_tr('tfa.admin.diagnostics.failed', 'Failed to run diagnostics.')) + '</span>'; });
                });

                // ---- v2.5.0: REBUILD AUDIT CHAIN ----
                // Gated by the destructive-tier step-up policy server-side.
                // We use stepUpFetch so a 401-with-stepup-challenge body
                // pops the verification modal and retries automatically.
                var rebuildBtn = page.querySelector('#rebuildChainBtn');
                if (rebuildBtn) {
                    rebuildBtn.addEventListener('click', function() {
                        var msg = _tr('tfa.admin.audit.rebuild_confirm',
                            'Rebuild the audit hash chain from current data? This clears the broken-chain warning but ERASES evidence of any tampering. Continue?');
                        if (!confirm(msg)) return;
                        var out = page.querySelector('#rebuildChainResult');
                        out.style.color = '#888';
                        out.textContent = _tr('tfa.admin.common.saving', 'Saving…');
                        stepUpFetch('TwoFactorAuth/Admin/RebuildAuditChain', {
                            method: 'POST',
                            headers: getHeaders()
                        }).then(function(r) {
                            if (!r || (!r.ok && r.status !== 200)) {
                                out.style.color = '#f44336';
                                out.textContent = '✗ ' + _tr('tfa.admin.common.save_failed', 'Save failed');
                                return;
                            }
                            return r.json().catch(function() { return { rebuilt: 0 }; }).then(function(body) {
                                out.style.color = '#4caf50';
                                var tpl = _tr('tfa.admin.audit.rebuild_success', 'Rebuilt N audit entries.');
                                // Backwards-compatible substitution: prefer
                                // {count} if the translator switched to a
                                // placeholder, otherwise fall back to "N".
                                out.textContent = '✓ ' + tpl.replace('{count}', body.rebuilt || 0).replace('N', body.rebuilt || 0);
                                // Re-run diagnostics so the broken-chain row
                                // updates to "ok" without a manual refresh.
                                var diagBtn = page.querySelector('#diagRun');
                                if (diagBtn) diagBtn.click();
                                // Re-render the Overview so the score factor
                                // also reflects the cleared warning.
                                if (typeof renderOverview === 'function') renderOverview();
                            });
                        }).catch(function() {
                            out.style.color = '#f44336';
                            out.textContent = '✗ ' + _tr('tfa.admin.common.save_failed', 'Save failed');
                        });
                    });
                }

                // ---- v1.4: RATE LIMIT TRIPS ----
                function loadTrips() {
                    apiGet('TwoFactorAuth/RateLimitTrips').then(function(rows) {
                        var body = page.querySelector('#tripsBody');
                        if (!rows || !rows.length) { body.innerHTML = '<tr><td colspan="5" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.trips.empty', 'No trips since startup')) + '</td></tr>'; return; }
                        body.innerHTML = rows.slice().reverse().map(function(t) {
                            var d = new Date(t.at || t.At).toLocaleString();
                            return '<tr><td style="font-size:12px;">' + d + '</td><td style="font-family:monospace;font-size:12px;">' + escapeHtml(t.key || t.Key) + '</td><td>' + (t.limit || t.Limit) + '</td><td>' + (t.windowSeconds || t.WindowSeconds) + '</td><td>' + (t.retryAfterSeconds || t.RetryAfterSeconds) + '</td></tr>';
                        }).join('');
                    }).catch(function() { page.querySelector('#tripsBody').innerHTML = '<tr><td colspan="5" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.common.failed_to_load', 'Failed to load')) + '</td></tr>'; });
                }
                page.querySelector('#tripsRefresh').addEventListener('click', loadTrips);

                // ---- USERS ----
                var allUsersData = [];
                function loadUsers() {
                    apiGet('TwoFactorAuth/Users').then(function(users) {
                        allUsersData = users || [];
                        renderUsers();
                    }).catch(function() {
                        page.querySelector('#usersBody').innerHTML = '<tr><td colspan="7" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.users.load_failed', 'Failed to load users')) + '</td></tr>';
                    });
                }
                function renderUsers() {
                    var body = page.querySelector('#usersBody');
                    if (!allUsersData.length) { body.innerHTML = '<tr><td colspan="7" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.users.no_data', 'No user data yet')) + '</td></tr>'; return; }
                    // Render immediately with emails empty, then fill in async.
                    // Avoids blank table if plugin config can't be fetched.
                    var emails = {};
                    renderUsersRow(emails);
                    ApiClient.getPluginConfiguration(pluginId).then(function(config) {
                        (config.UserEmails || []).forEach(function(e) { emails[(e.UserId || e.userId || '').toLowerCase()] = e.Email || e.email || ''; });
                        renderUsersRow(emails);
                    }).catch(function(err) { console.warn('[2FA] getPluginConfiguration failed:', err); });
                }
                function renderUsersRow(emails) {
                    var body = page.querySelector('#usersBody');
                    var q = (page.querySelector('#usersFilter').value || '').toLowerCase();
                    var rows = allUsersData.filter(function(u) {
                        if (!q) return true;
                        return (u.username || u.Username || '').toLowerCase().indexOf(q) >= 0;
                    });
                    if (!rows.length) { body.innerHTML = '<tr><td colspan="7" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.users.no_match', 'No users match')) + '</td></tr>'; return; }
                    var tDetails = _tr('tfa.admin.users.details', '▸ details');
                    var tPasskeys = _tr('tfa.admin.users.tip_passkeys', 'Passkeys');
                    var tTotp = _tr('tfa.admin.users.tip_totp', 'TOTP');
                    var tTotpOff = _tr('tfa.admin.users.tip_totp_off', 'TOTP off');
                    var tRcLeft = _tr('tfa.admin.users.tip_rc_left', 'Recovery codes left');
                    var tNoRc = _tr('tfa.admin.users.tip_no_rc', 'No recovery codes');
                    var tLocked = _tr('tfa.admin.users.status_locked', 'Locked');
                    var tOk = _tr('tfa.admin.common.ok', 'OK');
                    var tDisable = _tr('tfa.admin.users.btn_disable', 'Disable');
                    var tEnable = _tr('tfa.admin.users.btn_enable', 'Enable');
                    var tForceLogout = _tr('tfa.admin.users.btn_force_logout', 'Force logout');
                    var tRevokeAll = _tr('tfa.admin.users.btn_revoke_all', 'Revoke all');
                    var tExport = _tr('tfa.admin.users.btn_export', 'Export');
                    var tUnknown = _tr('tfa.admin.users.unknown', 'Unknown');
                    var tClickDetails = _tr('tfa.admin.users.click_to_load', 'Click ▸ details to load');
                    body.innerHTML = rows.map(function(u) {
                        var uid = u.userId || u.UserId;
                        var uidPlain = String(uid).replace(/-/g,'');
                        var totp = u.totpEnabled || u.TotpEnabled;
                        var passkeyCount = u.passkeyCount || u.PasskeyCount || 0;
                        var locked = u.isLockedOut || u.IsLockedOut;
                        var devices = u.trustedDeviceCount || u.TrustedDeviceCount || 0;
                        var recoveryRemaining = u.recoveryCodesRemaining || u.RecoveryCodesRemaining || 0;
                        var email = emails[uidPlain.toLowerCase()] || '';
                        // Consolidated 2FA cell — TOTP + passkeys + recovery in one column
                        var twoFa = '';
                        twoFa += totp ? '<span class="tfa-badge on" title="' + escapeHtml(tTotp) + '">TOTP</span> ' : '<span class="tfa-badge off" title="' + escapeHtml(tTotpOff) + '">TOTP</span> ';
                        if (passkeyCount > 0) twoFa += '<span class="tfa-badge on" title="' + escapeHtml(tPasskeys) + '">🔑×' + passkeyCount + '</span> ';
                        twoFa += recoveryRemaining > 0
                            ? '<span class="tfa-badge on" title="' + escapeHtml(tRcLeft) + '">RC×' + recoveryRemaining + '</span>'
                            : '<span class="tfa-badge warn" title="' + escapeHtml(tNoRc) + '">no RC</span>';
                        return '<tr class="tfa-user-row" data-uid="' + uid + '">' +
                            '<td><input type="checkbox" class="tfa-user-select" data-uid="' + uid + '" /></td>' +
                            '<td><strong>' + escapeHtml(u.username || u.Username || tUnknown) + '</strong> ' +
                              '<a href="#" class="tfa-row-toggle" data-uid="' + uid + '" style="font-size:11px;color:#888;text-decoration:none;margin-left:4px;">' + escapeHtml(tDetails) + '</a></td>' +
                            '<td>' + twoFa + '</td>' +
                            '<td>' + devices + '</td>' +
                            '<td><input type="email" class="tfa-input tfa-email" data-uid="' + uidPlain + '" value="' + escapeHtml(email) + '" placeholder="user@example.com" style="width:200px;" /></td>' +
                            '<td>' + (locked ? '<span class="tfa-badge locked">' + escapeHtml(tLocked) + '</span>' : '<span class="tfa-badge on">' + escapeHtml(tOk) + '</span>') + '</td>' +
                            '<td style="white-space:nowrap;">' +
                              '<button class="tfa-btn tfa-btn-primary tfa-toggle" data-id="' + uid + '" data-next="' + !totp + '">' + escapeHtml(totp ? tDisable : tEnable) + '</button> ' +
                              '<button class="tfa-btn tfa-btn-danger tfa-force-logout" data-id="' + uid + '">' + escapeHtml(tForceLogout) + '</button> ' +
                              '<button class="tfa-btn tfa-revoke-all" data-id="' + uid + '">' + escapeHtml(tRevokeAll) + '</button> ' +
                              '<button class="tfa-btn tfa-export-user" data-id="' + uid + '">' + escapeHtml(tExport) + '</button> ' +
                              '<button class="tfa-btn tfa-require-pw-setup" data-id="' + uid + '">' + escapeHtml(_tr('tfa.admin.users.require_pw_setup', 'Require password setup')) + '</button>' +
                            '</td>' +
                            '</tr>' +
                            // Hidden details row — populated lazily on first toggle
                            '<tr class="tfa-user-details" data-uid="' + uid + '" style="display:none;">' +
                              '<td colspan="7" style="background:rgba(0,0,0,0.25);padding:14px;font-size:12px;">' +
                                '<div class="tfa-details-content" data-loaded="0">' + escapeHtml(tClickDetails) + '</div>' +
                              '</td>' +
                            '</tr>';
                    }).join('');
                    body.querySelectorAll('.tfa-force-logout').forEach(function(b) {
                        b.addEventListener('click', function() {
                            if (!confirm(_tr('tfa.admin.users.confirm_force_logout', 'Force-logout this user? All their Jellyfin sessions are terminated and trust state is cleared.'))) return;
                            apiPost('TwoFactorAuth/Users/' + b.dataset.id + '/ForceLogout').then(function(r) {
                                alert(_tr('tfa.admin.users.terminated_prefix', 'Terminated') + ' ' + (r.sessionsTerminated || 0) + ' ' + _tr('tfa.admin.users.sessions_suffix', 'sessions.'));
                                loadUsers();
                            });
                        });
                    });
                    body.querySelectorAll('.tfa-revoke-all').forEach(function(b) {
                        b.addEventListener('click', function() {
                            if (!confirm(_tr('tfa.admin.users.confirm_revoke_all', 'Revoke EVERY trusted browser, paired device, registered device id and app password for this user? They will need to re-do 2FA on every client.'))) return;
                            // v2.5.0: route through stepUpFetch so destructive bulk actions
                            // can be gated by the server's StepUpLevel setting.
                            // First call uses stepUpFetch; remaining two use plain apiPost
                            // since step-up token is valid for the window after first verify.
                            stepUpFetch('TwoFactorAuth/Admin/Bulk', {
                                method: 'POST',
                                headers: getHeaders(),
                                body: JSON.stringify({ action: 'revoke_paired_devices', userIds: [b.dataset.id] }),
                            }).then(function(r) {
                                if (!r.ok) return Promise.reject(r);
                                return Promise.all([
                                    apiPost('TwoFactorAuth/Admin/Bulk', { action: 'revoke_trusted_browsers', userIds: [b.dataset.id] }),
                                    apiPost('TwoFactorAuth/Admin/Bulk', { action: 'force_logout', userIds: [b.dataset.id] }),
                                ]);
                            }).then(function() { alert(_tr('tfa.admin.users.revoked', 'Revoked.')); loadUsers(); })
                              .catch(function() { /* step-up cancelled or server error — silently ignore */ });
                        });
                    });
                    body.querySelectorAll('.tfa-export-user').forEach(function(b) {
                        b.addEventListener('click', function() {
                            // [v2.5.21] (#156) The per-user export IS step-up
                            // gated (ExportWithSecrets) — that gate is correct
                            // here, unlike on the details panel. But the plain
                            // downloadGet() never prompted for the step-up code
                            // and had no .catch, so on a step-up-enabled server
                            // this button did nothing at all and left an
                            // unhandled promise rejection in the console. Route
                            // it through stepUpFetch so the admin is actually
                            // asked, and report failures.
                            var path = 'TwoFactorAuth/Users/' + encodeURIComponent(b.dataset.id) + '/Export';
                            stepUpFetch(path, { headers: getHeaders() }).then(function(r) {
                                if (!r.ok) return Promise.reject(r);
                                var cd = r.headers.get('Content-Disposition') || '';
                                var m = /filename="?([^";]+)"?/i.exec(cd);
                                var filename = m ? m[1] : ('2fa-export-' + b.dataset.id + '.json');
                                return r.blob().then(function(blob) {
                                    var url = URL.createObjectURL(blob);
                                    var a = document.createElement('a');
                                    a.href = url;
                                    a.download = filename;
                                    document.body.appendChild(a);
                                    a.click();
                                    setTimeout(function() { URL.revokeObjectURL(url); a.remove(); }, 1000);
                                });
                            }).catch(function() {
                                alert(_tr('tfa.admin.users.export_failed', 'Export failed — step-up was cancelled or the server rejected the request.'));
                            });
                        });
                    });
                    // (#104) Re-arm MustSetPassword so the user is routed to
                    // /TwoFactorAuth/SetPassword on next OIDC login.
                    body.querySelectorAll('.tfa-require-pw-setup').forEach(function(b) {
                        b.addEventListener('click', function() {
                            if (!confirm(_tr('tfa.admin.users.confirm_require_pw_setup', 'Flag this user to set a new local Jellyfin password on their next OIDC login? Their existing password remains valid until they complete setup.'))) return;
                            apiPost('TwoFactorAuth/Users/' + b.dataset.id + '/RequirePasswordSetup').then(function() {
                                alert(_tr('tfa.admin.users.require_pw_setup_done', 'Done. The user will be prompted to set a new password on their next sign-in.'));
                            }).catch(function(err) {
                                failureMessage(err).then(function(why) {
                                    alert(_tr('tfa.admin.common.error', 'An error occurred. Check that step-up is satisfied.') + (why ? '\n' + why : ''));
                                });
                            });
                        });
                    });
                    wireUsersRowExtras();
                    body.querySelectorAll('.tfa-row-toggle').forEach(function(t) {
                        t.addEventListener('click', function(e) {
                            e.preventDefault();
                            var uid = t.dataset.uid;
                            var det = body.querySelector('.tfa-user-details[data-uid="' + uid + '"]');
                            if (!det) return;
                            var open = det.style.display !== 'none';
                            det.style.display = open ? 'none' : 'table-row';
                            t.textContent = open ? _tr('tfa.admin.users.details', '▸ details') : _tr('tfa.admin.users.hide', '▾ hide');
                            if (!open) {
                                var content = det.querySelector('.tfa-details-content');
                                if (content && content.dataset.loaded === '0') loadUserSummary(uid, content);
                            }
                        });
                    });
                }

                // [v2.5.21] (#156, MilesTEG1) Read the non-sensitive Summary
                // endpoint, not Export. Export is step-up gated
                // (ExportWithSecrets), so on any server with StepUpLevel >=
                // Destructive this plain fetch always came back 403 and every
                // details row read "Failed to load details".
                // [#374] Also reads the row again after its phone is removed.
                function loadUserSummary(uid, content) {
                    content.dataset.loaded = '1';
                    content.innerHTML = escapeHtml(_tr('tfa.admin.common.loading', 'Loading…'));
                    return apiGet('TwoFactorAuth/Users/' + uid + '/Summary').then(function(exp) {
                        var trusted = (exp.devices && exp.devices.trusted) || [];
                        var paired = (exp.devices && exp.devices.paired) || [];
                        var passkeys = (exp.twoFactor && exp.twoFactor.passkeys) || [];
                        var apps = (exp.twoFactor && exp.twoFactor.appPasswords) || [];
                        content.innerHTML =
                            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;">' +
                              renderDetailList(_tr('tfa.admin.users.detail_trusted', 'Trusted browsers') + ' (' + trusted.length + ')', trusted, function(d) { return escapeHtml(d.deviceName) + ' <span class="muted">' + new Date(d.lastUsedAt).toLocaleDateString() + '</span>'; }) +
                              renderDetailList(_tr('tfa.admin.users.detail_paired', 'Paired devices') + ' (' + paired.length + ')', paired, function(d) { return escapeHtml(d.deviceName) + ' <span class="muted">' + escapeHtml(d.appName || '') + '</span>'; }) +
                              renderDetailList(_tr('tfa.admin.users.detail_passkeys', 'Passkeys') + ' (' + passkeys.length + ')', passkeys, function(d) { return escapeHtml(d.label || _tr('tfa.admin.users.passkey_default', 'Passkey')) + ' <span class="muted">' + new Date(d.createdAt).toLocaleDateString() + '</span>'; }) +
                              renderDetailList(_tr('tfa.admin.users.detail_app_pw', 'App passwords') + ' (' + apps.length + ')', apps, function(d) { return escapeHtml(d.label) + ' <span class="muted">' + new Date(d.createdAt).toLocaleDateString() + '</span>'; }) +
                              renderRecoveryPhone(uid, typeof exp.phoneMasked === 'string' ? exp.phoneMasked : '') +
                            '</div>';
                    }).catch(function() {
                        // Re-arm so collapsing and re-expanding
                        // retries instead of caching the error.
                        content.dataset.loaded = '0';
                        content.innerHTML = escapeHtml(_tr('tfa.admin.users.details_failed', 'Failed to load details.'));
                    });
                }

                // [#374] The verified phone password recovery can text, masked
                // by the server, with a way to remove it.
                function renderRecoveryPhone(uid, masked) {
                    var html = '<div><strong>' + escapeHtml(_tr('tfa.admin.users.detail_phone', 'Recovery phone')) + '</strong>';
                    if (!masked) return html + '<div class="muted">' + escapeHtml(_tr('tfa.admin.common.none', 'none')) + '</div></div>';
                    return html + '<div>' + escapeHtml(masked) + '</div>' +
                        '<button type="button" class="tfa-btn tfa-btn-danger tfa-remove-phone" data-uid="' + escapeHtml(uid) + '" style="margin-top:6px;padding:4px 10px;font-size:12px;">' +
                        escapeHtml(_tr('tfa.admin.users.remove_phone', 'Remove phone')) + '</button></div>';
                }

                // Asks first, removes through the step-up helper, then reads the
                // user's details again.
                function removeUserPhone(btn) {
                    var uid = btn.dataset.uid;
                    if (!uid) return Promise.resolve();
                    if (!confirm(_tr('tfa.admin.users.confirm_remove_phone', 'Remove this user\'s recovery phone? Password resets will stop sending codes to it.'))) return Promise.resolve();
                    var content = btn.closest('.tfa-details-content');
                    btn.disabled = true;
                    return apiDelete('TwoFactorAuth/Users/' + encodeURIComponent(uid) + '/Phone').then(function() {
                        if (content) return loadUserSummary(uid, content);
                    }).catch(function(err) {
                        btn.disabled = false;
                        return failureMessage(err).then(function(why) {
                            alert(_tr('tfa.admin.users.remove_phone_failed', 'The phone could not be removed.') + (why ? '\n' + why : ''));
                        });
                    });
                }

                // Collapsible list helper for the details row — caps visible
                // entries at 3 by default with an "expand" link if more exist.
                function renderDetailList(title, items, fmt) {
                    if (!items.length) return '<div><strong>' + escapeHtml(title) + '</strong><div class="muted">' + escapeHtml(_tr('tfa.admin.common.none', 'none')) + '</div></div>';
                    var head = '<div><strong>' + escapeHtml(title) + '</strong>';
                    var visible = items.slice(0, 3).map(fmt);
                    var hidden = items.slice(3).map(fmt);
                    var html = head;
                    visible.forEach(function(v) { html += '<div>' + v + '</div>'; });
                    if (hidden.length) {
                        var moreId = 'more_' + Math.random().toString(36).slice(2, 8);
                        html += '<div id="' + moreId + '" style="display:none;">';
                        hidden.forEach(function(v) { html += '<div>' + v + '</div>'; });
                        html += '</div>';
                        html += '<a href="#" class="tfa-detail-more" data-target="' + moreId + '" style="font-size:11px;color:#00a4dc;text-decoration:none;">+ ' + hidden.length + ' ' + escapeHtml(_tr('tfa.admin.common.more', 'more')) + '</a>';
                    }
                    html += '</div>';
                    return html;
                }
                // Wire expand links — delegate via panel root since details rows
                // populate lazily.
                page.querySelector('#panel-users').addEventListener('click', function(e) {
                    var t = e.target;
                    if (!t.classList || !t.classList.contains('tfa-detail-more')) return;
                    e.preventDefault();
                    var box = document.getElementById(t.dataset.target);
                    if (!box) return;
                    var open = box.style.display !== 'none';
                    box.style.display = open ? 'none' : 'block';
                    var n = box.querySelectorAll('div').length;
                    t.textContent = open ? ('+ ' + n + ' ' + _tr('tfa.admin.common.more', 'more')) : ('− ' + _tr('tfa.admin.common.collapse', 'collapse'));
                });
                // [#374] Remove phone buttons arrive with the details rows.
                page.querySelector('#panel-users').addEventListener('click', function(e) {
                    var t = e.target;
                    if (!t.classList || !t.classList.contains('tfa-remove-phone') || t.disabled) return;
                    e.preventDefault();
                    removeUserPhone(t);
                });
                // Original handlers (toggle + email blur) — these were originally
                // inside renderUsersRow; restored here as inline finishers.
                function wireUsersRowExtras() {
                    var body = page.querySelector('#usersBody');
                    body.querySelectorAll('.tfa-toggle').forEach(function(btn) {
                        btn.addEventListener('click', function() {
                            apiPost('TwoFactorAuth/Users/' + btn.dataset.id + '/Toggle', { enabled: btn.dataset.next === 'true' }).then(loadUsers).catch(function(err) {
                                failureMessage(err).then(function(why) {
                                    alert(_tr('tfa.admin.common.error', 'An error occurred. Check that step-up is satisfied.') + (why ? '\n' + why : ''));
                                });
                            });
                        });
                    });
                    // [#263] Save on change, through stepUpFetch like Save
                    // Settings (#57). This used to save on every blur through
                    // ApiClient.updatePluginConfiguration, which turned the
                    // step-up filter's 403 into an unhandled rejection: with
                    // step-up covering config changes, the edit was dropped with
                    // nothing on screen. On change, tabbing through the column
                    // neither rewrites the configuration nor opens the code
                    // prompt. A refused save shows the server's reason and puts
                    // the saved address back.
                    body.querySelectorAll('.tfa-email').forEach(function(input) {
                        input.addEventListener('change', function() {
                            var uid = input.dataset.uid;
                            var saved = input.defaultValue;
                            ApiClient.getPluginConfiguration(pluginId).then(function(cfg) {
                                cfg.UserEmails = (cfg.UserEmails || []).filter(function(e) { return ((e.UserId || e.userId || '').toLowerCase() !== uid.toLowerCase()); });
                                var v = input.value.trim();
                                if (v) cfg.UserEmails.push({ UserId: uid, Email: v });
                                return stepUpFetch('Plugins/' + pluginId + '/Configuration', {
                                    method: 'POST',
                                    body: JSON.stringify(cfg),
                                });
                            }).then(function(r) {
                                if (!r.ok) return Promise.reject(r);
                                input.value = input.value.trim();
                                input.defaultValue = input.value;
                            }).catch(function(err) {
                                input.value = saved;
                                failureMessage(err).then(function(why) {
                                    alert(_tr('tfa.admin.common.save_failed', 'Save failed') + (why ? ': ' + why : ''));
                                });
                            });
                        });
                    });
                }

                // ---- TRUSTED DEVICES (all users, grouped, collapsible) ----
                function loadAllDevices() {
                    apiGet('TwoFactorAuth/AllTrustedDevices').then(function(rows) {
                        var body = page.querySelector('#devicesBody');
                        if (!rows || !rows.length) { body.innerHTML = '<tr><td colspan="6" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.devices.empty', 'No trusted devices')) + '</td></tr>'; return; }
                        // Group by user — long unbroken lists are unreadable.
                        var byUser = {};
                        rows.forEach(function(r) {
                            var uid = r.userId || r.UserId;
                            (byUser[uid] = byUser[uid] || { user: r.username || r.Username, devices: [] }).devices.push(r);
                        });
                        var groupHtml = '';
                        Object.keys(byUser).forEach(function(uid) {
                            var g = byUser[uid];
                            var first = g.devices.slice(0, 3);
                            var rest = g.devices.slice(3);
                            var devRow = function(r) {
                                var added = new Date(r.createdAt || r.CreatedAt);
                                var last = new Date(r.lastUsedAt || r.LastUsedAt);
                                var expires = new Date(added.getTime() + 30*24*3600*1000);
                                return '<tr>' +
                                    '<td style="padding-left:20px;">' + escapeHtml(r.deviceName || r.DeviceName) + '</td>' +
                                    '<td>' + added.toLocaleDateString() + '</td>' +
                                    '<td>' + last.toLocaleString() + '</td>' +
                                    '<td>' + expires.toLocaleDateString() + '</td>' +
                                    '<td><button class="tfa-btn tfa-btn-danger tfa-revoke-dev" data-uid="' + uid + '" data-id="' + (r.id || r.Id) + '">' + escapeHtml(_tr('tfa.admin.devices.btn_revoke', 'Revoke')) + '</button></td>' +
                                    '</tr>';
                            };
                            var groupId = 'g_' + String(uid).replace(/-/g,'');
                            groupHtml += '<tr class="tfa-dev-group-row" style="background:rgba(0,164,220,0.08);">' +
                                '<td colspan="5" style="font-weight:700;">' + escapeHtml(g.user) +
                                ' <span class="muted" style="font-weight:normal;font-size:12px;">(' + g.devices.length + ')</span> ' +
                                '<button class="tfa-btn tfa-btn-danger tfa-revoke-user-all" data-uid="' + uid + '" style="margin-left:8px;font-size:11px;padding:2px 8px;">' + escapeHtml(_tr('tfa.admin.devices.btn_revoke_all_for_user', 'Revoke all for user')) + '</button></td></tr>';
                            first.forEach(function(r) { groupHtml += devRow(r); });
                            if (rest.length) {
                                groupHtml += '<tr class="tfa-dev-more-toggle-row"><td colspan="5" style="padding-left:20px;"><a href="#" class="tfa-dev-expand" data-target="' + groupId + '" style="color:#00a4dc;font-size:12px;">+ ' + rest.length + ' ' + escapeHtml(_tr('tfa.admin.common.more', 'more')) + '</a></td></tr>';
                                groupHtml += '<tbody id="' + groupId + '" style="display:none;">';
                                rest.forEach(function(r) { groupHtml += devRow(r); });
                                groupHtml += '</tbody>';
                            }
                        });
                        body.innerHTML = groupHtml;
                        body.querySelectorAll('.tfa-revoke-dev').forEach(function(b) {
                            b.addEventListener('click', function() {
                                if (!confirm(_tr('tfa.admin.devices.confirm_revoke_device', 'Revoke this device?'))) return;
                                apiDelete('TwoFactorAuth/Users/' + b.dataset.uid + '/Devices/' + b.dataset.id).then(loadAllDevices);
                            });
                        });
                        body.querySelectorAll('.tfa-revoke-user-all').forEach(function(b) {
                            b.addEventListener('click', function() {
                                if (!confirm(_tr('tfa.admin.devices.confirm_revoke_all', 'Revoke EVERY trusted browser for this user?'))) return;
                                // v2.5.0: stepUpFetch so the server can enforce a step-up gate.
                                stepUpFetch('TwoFactorAuth/Admin/Bulk', {
                                    method: 'POST',
                                    headers: getHeaders(),
                                    body: JSON.stringify({ action: 'revoke_trusted_browsers', userIds: [b.dataset.uid] }),
                                }).then(function(r) { if (r.ok) loadAllDevices(); });
                            });
                        });
                        body.querySelectorAll('.tfa-dev-expand').forEach(function(a) {
                            a.addEventListener('click', function(e) {
                                e.preventDefault();
                                var box = document.getElementById(a.dataset.target);
                                if (!box) return;
                                var open = box.style.display !== 'none';
                                box.style.display = open ? 'none' : '';
                                var collapseText = '− ' + _tr('tfa.admin.common.collapse', 'collapse');
                                a.textContent = open ? a.textContent.replace(collapseText, '+ ' + box.children.length + ' ' + _tr('tfa.admin.common.more', 'more')) : collapseText;
                            });
                        });
                    }).catch(function() {
                        page.querySelector('#devicesBody').innerHTML = '<tr><td colspan="6" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.common.failed_to_load', 'Failed to load')) + '</td></tr>';
                    });
                }

                // ---- PAIRINGS ----
                function loadPairings() {
                    apiGet('TwoFactorAuth/Pairings').then(function(pairings) {
                        var body = page.querySelector('#pairingsBody');
                        if (!pairings || !pairings.length) { body.innerHTML = '<tr><td colspan="5" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.pairings.empty', 'No pending pairings')) + '</td></tr>'; return; }
                        var tApprove = _tr('tfa.admin.pairings.btn_approve', 'Approve');
                        var tDeny = _tr('tfa.admin.pairings.btn_deny', 'Deny');
                        body.innerHTML = pairings.map(function(p) {
                            var code = p.code || p.Code;
                            var exp = new Date(p.expiresAt || p.ExpiresAt).toLocaleTimeString();
                            return '<tr><td>' + escapeHtml(p.username || p.Username) + '</td><td>' + escapeHtml(p.deviceName || p.DeviceName) + '</td><td style="font-family:monospace;font-weight:700;letter-spacing:2px;">' + code + '</td><td>' + exp + '</td>' +
                                '<td><button class="tfa-btn tfa-btn-success tfa-approve" data-code="' + code + '">' + escapeHtml(tApprove) + '</button> <button class="tfa-btn tfa-btn-danger tfa-deny" data-code="' + code + '">' + escapeHtml(tDeny) + '</button></td></tr>';
                        }).join('');
                        body.querySelectorAll('.tfa-approve').forEach(function(b) { b.addEventListener('click', function() { apiPost('TwoFactorAuth/Pairings/' + b.dataset.code + '/Approve').then(loadPairings); }); });
                        body.querySelectorAll('.tfa-deny').forEach(function(b) { b.addEventListener('click', function() { apiPost('TwoFactorAuth/Pairings/' + b.dataset.code + '/Deny').then(loadPairings); }); });
                    }).catch(function() { page.querySelector('#pairingsBody').innerHTML = '<tr><td colspan="5" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.common.failed_to_load', 'Failed to load')) + '</td></tr>'; });
                }

                // ---- AUDIT ----
                var allAudit = [];
                var auditPage = 0;
                var AUDIT_PAGE_SIZE = 50;
                var AUDIT_SORT_STORAGE_KEY = 'jellyfin-security-audit-sort';
                var auditSortOrder = 'desc';
                try {
                    auditSortOrder = localStorage.getItem(AUDIT_SORT_STORAGE_KEY) === 'asc' ? 'asc' : 'desc';
                } catch (e) {}
                page.querySelector('#auditSortOrder').value = auditSortOrder;
                function auditTimestamp(entry) {
                    var value = entry.timestamp || entry.Timestamp || '';
                    var parsed = Date.parse(value);
                    return isNaN(parsed) ? 0 : parsed;
                }
                function orderedAudit(entries) {
                    var direction = auditSortOrder === 'asc' ? 1 : -1;
                    return entries.slice().sort(function(a, b) {
                        return direction * (auditTimestamp(a) - auditTimestamp(b));
                    });
                }
                function loadAudit() {
                    apiGet('TwoFactorAuth/AuditLog?limit=1000').then(function(entries) {
                        allAudit = entries || [];
                        auditPage = 0;
                        renderAudit();
                    }).catch(function() { page.querySelector('#auditBody').innerHTML = '<tr><td colspan="6" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.common.failed_to_load', 'Failed to load')) + '</td></tr>'; });
                }
                function renderAudit() {
                    var q = page.querySelector('#auditFilter').value.toLowerCase();
                    var matches = q ? allAudit.filter(function(e) { return JSON.stringify(e).toLowerCase().indexOf(q) >= 0; }) : allAudit;
                    var filtered = orderedAudit(matches);
                    var totalPages = Math.max(1, Math.ceil(filtered.length / AUDIT_PAGE_SIZE));
                    if (auditPage >= totalPages) auditPage = totalPages - 1;
                    var slice = filtered.slice(auditPage * AUDIT_PAGE_SIZE, (auditPage + 1) * AUDIT_PAGE_SIZE);
                    var body = page.querySelector('#auditBody');
                    if (!slice.length) { body.innerHTML = '<tr><td colspan="6" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.audit.no_matches', 'No matching entries')) + '</td></tr>'; }
                    else {
                        var resultColors = { 'Success':'on','Failed':'locked','Bypassed':'on','Locked':'locked','ChallengeIssued':'off' };
                        var resultNames = ['Success','Failed','Bypassed','Locked','ChallengeIssued'];
                        body.innerHTML = slice.map(function(e) {
                            var t = new Date(e.timestamp || e.Timestamp).toLocaleString();
                            var r = e.result !== undefined ? e.result : e.Result;
                            var rName = typeof r === 'number' ? (resultNames[r] || r) : r;
                            return '<tr><td style="font-size:12px;">' + t + '</td><td>' + escapeHtml(e.username || e.Username) + '</td><td style="font-family:monospace;font-size:12px;">' + escapeHtml(e.remoteIp || e.RemoteIp) + '</td><td>' + escapeHtml(e.deviceName || e.DeviceName) + '</td><td><span class="tfa-badge ' + (resultColors[rName] || 'off') + '">' + rName + '</span></td><td>' + escapeHtml(e.method || e.Method) + '</td></tr>';
                        }).join('');
                    }
                    page.querySelector('#auditPageInfo').textContent = _tr('tfa.admin.audit.page', 'Page') + ' ' + (auditPage + 1) + ' ' + _tr('tfa.admin.audit.of', 'of') + ' ' + totalPages + ' (' + filtered.length + ' ' + _tr('tfa.admin.audit.entries', 'entries') + ')';
                    page.querySelector('#auditPrev').disabled = auditPage === 0;
                    page.querySelector('#auditNext').disabled = auditPage >= totalPages - 1;
                }
                page.querySelector('#auditFilter').addEventListener('input', function() { auditPage = 0; renderAudit(); });
                page.querySelector('#auditSortOrder').addEventListener('change', function(ev) {
                    auditSortOrder = ev.target.value === 'asc' ? 'asc' : 'desc';
                    auditPage = 0;
                    try { localStorage.setItem(AUDIT_SORT_STORAGE_KEY, auditSortOrder); } catch (e) {}
                    renderAudit();
                });
                // v1.4: users filter + bulk
                page.querySelector('#usersFilter').addEventListener('input', function() { renderUsers(); });
                page.querySelector('#usersSelectAll').addEventListener('change', function(ev) {
                    page.querySelectorAll('.tfa-user-select').forEach(function(c) { c.checked = ev.target.checked; });
                });
                page.querySelector('#usersBulkApply').addEventListener('click', function() {
                    var action = page.querySelector('#usersBulkAction').value;
                    if (!action) { alert(_tr('tfa.admin.users.alert_pick_action', 'Pick a bulk action first.')); return; }
                    var ids = Array.prototype.slice.call(page.querySelectorAll('.tfa-user-select:checked')).map(function(c){return c.dataset.uid;});
                    if (!ids.length) { alert(_tr('tfa.admin.users.alert_select_user', 'Select at least one user.')); return; }
                    if (!confirm(_tr('tfa.admin.users.confirm_apply_prefix', 'Apply') + ' "' + action + '" ' + _tr('tfa.admin.users.confirm_apply_middle', 'to') + ' ' + ids.length + ' ' + _tr('tfa.admin.users.confirm_apply_suffix', 'user(s)?'))) return;
                    // v2.5.0: route through stepUpFetch so the server can enforce a
                    // step-up gate on destructive actions (e.g. reset_2fa).
                    stepUpFetch('TwoFactorAuth/Admin/Bulk', {
                        method: 'POST',
                        headers: getHeaders(),
                        body: JSON.stringify({ action: action, userIds: ids }),
                    }).then(function(r) {
                        if (!r.ok) { r.json().catch(function(){return{};}).then(function(b){ alert(_tr('tfa.admin.users.action_failed', 'Action failed:') + ' ' + (b.message || proxyError(r) || r.status)); }); return; }
                        return r.json().catch(function(){return{};}).then(function(r) {
                            alert(_tr('tfa.admin.users.processed_prefix', 'Processed') + ' ' + (r.processed || 0) + ' ' + _tr('tfa.admin.users.processed_suffix', 'user(s).'));
                            loadUsers();
                        });
                    });
                });
                // v1.4: audit CSV export
                page.querySelector('#auditExportCsv').addEventListener('click', function() {
                    if (!allAudit.length) { alert(_tr('tfa.admin.audit.nothing_to_export', 'Nothing to export.')); return; }
                    var rows = [['Time','User','IP','DeviceId','DeviceName','Result','Method','Details']];
                    orderedAudit(allAudit).forEach(function(e) {
                        rows.push([
                            (e.timestamp || e.Timestamp || ''),
                            (e.username || e.Username || ''),
                            (e.remoteIp || e.RemoteIp || ''),
                            (e.deviceId || e.DeviceId || ''),
                            (e.deviceName || e.DeviceName || ''),
                            String(e.result === undefined ? e.Result : e.result),
                            (e.method || e.Method || ''),
                            (e.details || e.Details || ''),
                        ]);
                    });
                    // SECURITY [v2.5.9] (audit medium): neutralize CSV formula
                    // injection. username / deviceName / details are attacker-
                    // influenced; a cell beginning = + - @ (or tab/CR) executes
                    // as a formula in Excel/LibreOffice. Prefix those with a
                    // single quote before the normal quote-escaping.
                    var csv = rows.map(function(r) { return r.map(function(v) { var s = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) { s = "'" + s; } if (/[",\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"'; return s; }).join(','); }).join('\n');
                    var blob = new Blob([csv], { type: 'text/csv' });
                    var a = document.createElement('a');
                    a.href = URL.createObjectURL(blob);
                    a.download = 'jellyfin-2fa-audit.csv';
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                });
                // [#259] The SMTP boxes, read in one place: Save Settings and both
                // test buttons write them, so a test sends with what the admin
                // typed rather than the last-saved values.
                function applySmtpFields(c) {
                    c.SmtpHost = page.querySelector('#cfgSmtpHost').value.trim();
                    c.SmtpPort = parseInt(page.querySelector('#cfgSmtpPort').value) || 587;
                    c.SmtpUseSsl = page.querySelector('#cfgSmtpSsl').checked;
                    c.SmtpUsername = page.querySelector('#cfgSmtpUser').value;
                    c.SmtpPassword = page.querySelector('#cfgSmtpPass').value;
                    c.SmtpFromAddress = page.querySelector('#cfgSmtpFrom').value.trim();
                    c.SmtpFromName = page.querySelector('#cfgSmtpFromName').value.trim();
                }
                // [#259] Writes the plugin configuration the way Save Settings has
                // since #57: through stepUpFetch, so a server whose step-up level
                // covers config changes asks for a code. Jellyfin's own
                // ApiClient.updatePluginConfiguration does not know the 403 +
                // stepUpRequired answer and just fails. Resolves with the
                // response, cancelled prompt included; callers check r.ok.
                // [#374] reread, when given, resolves with the configuration
                // to send after a step-up prompt, read again then.
                function savePluginConfig(c, reread) {
                    return stepUpFetch('Plugins/' + pluginId + '/Configuration', {
                        method: 'POST',
                        body: JSON.stringify(c),
                    }, reread && function() {
                        return reread().then(function(fresh) {
                            return { method: 'POST', body: JSON.stringify(fresh) };
                        });
                    });
                }
                // [#345] A save that would turn passkeys off while some users
                // rely on a passkey for their second factor is refused with 409
                // and those users. The page names them in the admin's language, as
                // text, never as markup; a 409 without them shows the server's
                // message. Resolves with '' for any other answer, which keeps the
                // usual status line.
                function refusedSaveText(r) {
                    if (r.status !== 409 || proxyError(r)) return Promise.resolve('');
                    return r.json().catch(function() { return null; }).then(function(body) {
                        var names = ((body && Array.isArray(body.users)) ? body.users : [])
                            .map(function(u) { return u && u.name ? String(u.name) : ''; })
                            .filter(Boolean)
                            .join(', ');
                        if (names) {
                            return _tr('tfa.admin.settings.passkeys_off_refused', 'Nothing was saved. These users rely on a passkey for their second factor: {users}. Have them add an authenticator app while passkeys still work, or use "Reset 2FA (full wipe)" in the Users tab.')
                                .split('{users}').join(names);
                        }
                        return (body && body.message) ? String(body.message) : '';
                    });
                }
                // [#374] The second check before a password reset and the SMS
                // gateway that can carry its code. A cached older admin.html has
                // none of these boxes: then every saved value stays as it is.
                var RECOVERY_POLICIES = ['Off', 'WhenAvailable', 'Required'];
                // A whole number from a box, or fallback when the box is missing
                // or does not hold one. The whole text counts: "0.9", "12abc"
                // or a number past the 32-bit range keeps the saved value
                // instead of being cut to the digits in front.
                function intField(selector, fallback) {
                    var el = page.querySelector(selector);
                    var text = el ? String(el.value).trim() : '';
                    if (!/^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i.test(text)) return fallback;
                    var n = Number(text);
                    return Number.isInteger(n) && Math.abs(n) <= 2147483647 ? n : fallback;
                }
                function countOr(value, fallback) {
                    return typeof value === 'number' ? value : fallback;
                }
                function loadRecoveryFields(c) {
                    var setValue = function(selector, value) { var el = page.querySelector(selector); if (el) el.value = value; };
                    setValue('#cfgPasswordRecoverySecondChannel', RECOVERY_POLICIES.indexOf(c.PasswordRecoverySecondChannel) >= 0 ? c.PasswordRecoverySecondChannel : 'Off');
                    setValue('#cfgRecoveryCodeTtlMinutes', countOr(c.RecoveryCodeTtlMinutes, 5));
                    setValue('#cfgRecoveryResendSeconds', countOr(c.RecoveryResendSeconds, 60));
                    var enabledEl = page.querySelector('#cfgSmsGatewayEnabled');
                    if (enabledEl) enabledEl.checked = c.SmsGatewayEnabled === true;
                    setValue('#cfgSmsGatewayUrl', c.SmsGatewayUrl || '');
                    setValue('#cfgSmsGatewayMethod', c.SmsGatewayMethod === 'GET' ? 'GET' : 'POST');
                    setValue('#cfgSmsGatewayContentType', c.SmsGatewayContentType || 'application/json');
                    // Values come back as "Name: (saved)" and go back the same
                    // way; the server keeps the stored value behind each marker.
                    setValue('#cfgSmsGatewayHeaders', (c.SmsGatewayHeaders || []).join('\n'));
                    setValue('#cfgSmsGatewayBodyTemplate', c.SmsGatewayBodyTemplate || '');
                    setValue('#cfgSmsMessageTemplate', c.SmsMessageTemplate || '');
                    setValue('#cfgSmsPerPhonePerDay', countOr(c.SmsPerPhonePerDay, 5));
                    setValue('#cfgSmsGlobalPerDay', countOr(c.SmsGlobalPerDay, 100));
                    setValue('#cfgSmsPerResetToken', countOr(c.SmsPerResetToken, 3));
                    showSmsSaveError('');
                    syncSmsGetWarning();
                    noteSmsLimits(c);
                    syncSmsTestButton();
                }
                // Save Settings writes all of it; Send test SMS only the gateway.
                function applyRecoveryFields(c) {
                    var policyEl = page.querySelector('#cfgPasswordRecoverySecondChannel');
                    if (policyEl && RECOVERY_POLICIES.indexOf(policyEl.value) >= 0) c.PasswordRecoverySecondChannel = policyEl.value;
                    c.RecoveryCodeTtlMinutes = Math.max(1, Math.min(30, intField('#cfgRecoveryCodeTtlMinutes', countOr(c.RecoveryCodeTtlMinutes, 5))));
                    c.RecoveryResendSeconds = Math.max(1, Math.min(1800, intField('#cfgRecoveryResendSeconds', countOr(c.RecoveryResendSeconds, 60))));
                    applySmsFields(c);
                }
                function applySmsFields(c) {
                    var enabledEl = page.querySelector('#cfgSmsGatewayEnabled');
                    if (!enabledEl) return;
                    c.SmsGatewayEnabled = enabledEl.checked;
                    c.SmsGatewayUrl = page.querySelector('#cfgSmsGatewayUrl').value.trim();
                    c.SmsGatewayMethod = page.querySelector('#cfgSmsGatewayMethod').value === 'GET' ? 'GET' : 'POST';
                    c.SmsGatewayContentType = page.querySelector('#cfgSmsGatewayContentType').value.trim();
                    c.SmsGatewayHeaders = smsHeaderLines(page.querySelector('#cfgSmsGatewayHeaders').value);
                    c.SmsGatewayBodyTemplate = page.querySelector('#cfgSmsGatewayBodyTemplate').value.trim();
                    c.SmsMessageTemplate = page.querySelector('#cfgSmsMessageTemplate').value.trim();
                    // c was just read from the server: its limits are the saved ones.
                    noteSmsLimits(c);
                    c.SmsPerPhonePerDay = Math.max(0, intField('#cfgSmsPerPhonePerDay', countOr(c.SmsPerPhonePerDay, 5)));
                    c.SmsGlobalPerDay = Math.max(0, intField('#cfgSmsGlobalPerDay', countOr(c.SmsGlobalPerDay, 100)));
                    c.SmsPerResetToken = Math.max(0, intField('#cfgSmsPerResetToken', countOr(c.SmsPerResetToken, 3)));
                    // The gateway address passes the private-target rule of the
                    // notification channels, but that switch is theirs: only
                    // Save Settings writes it, and Send test SMS checks that the
                    // box matches the saved value instead.
                }
                function syncSmsGetWarning() {
                    var methodEl = page.querySelector('#cfgSmsGatewayMethod');
                    var warning = page.querySelector('#smsGetWarning');
                    if (methodEl && warning) warning.style.display = methodEl.value === 'GET' ? '' : 'none';
                }
                function showSmsSaveError(text) {
                    var box = page.querySelector('#smsSaveError');
                    if (!box) return;
                    box.textContent = text;
                    box.style.display = text ? '' : 'none';
                }
                // A save refused over the SMS headers: the reason goes next to
                // the SMS settings, in the admin's language. Resolves with that
                // text, or with '' for any other answer.
                function smsSaveErrorText(r) {
                    if (!r || r.status !== 400 || typeof r.clone !== 'function' || proxyError(r)) return Promise.resolve('');
                    return r.clone().json().catch(function() { return null; }).then(function(body) {
                        var message = body && typeof body.message === 'string' ? body.message : '';
                        var text = '';
                        if (message === 'SMS gateway header names must be unique.') {
                            text = _tr('tfa.admin.settings.sms_headers_unique', 'Two SMS gateway headers have the same name. Keep one line per header name, then save again.');
                        } else if (message === 'The SMS gateway address changed. Enter the header values again.') {
                            text = _tr('tfa.admin.settings.sms_headers_reenter', 'The SMS gateway address changed, so its saved header values cannot follow. Type each header value again, or remove those headers, then save again.');
                        }
                        showSmsSaveError(text);
                        return text;
                    });
                }
                // The header lines a box holds, as a save sends them.
                function smsHeaderLines(text) {
                    return String(text).split('\n').map(function(s) { return s.trim(); }).filter(Boolean);
                }
                // [#374] Typed SMS header values leave the page once a save
                // carrying them is accepted. The box shows the "(saved)"
                // markers again, so moving the gateway to another address
                // needs the values typed again: the server refuses a marker
                // that would follow it there. The box is read-only while the
                // save is on its way (setSmsSaving). Once the server accepts
                // it, the box gets the markers of the lines that were sent,
                // the way the server masks them, with no look at what it shows
                // by then; the server's own list replaces them only while the
                // box still shows just those markers. A refused save leaves
                // the box as the admin typed it, to be corrected.
                function smsHeaderParts(line) {
                    var at = line.indexOf(':');
                    var name = at > 0 ? line.slice(0, at).trim() : '';
                    var value = at > 0 ? line.slice(at + 1).trim() : '';
                    return name && value ? { name: name, value: value } : null;
                }
                function refreshSmsHeaders(sent) {
                    var box = page.querySelector('#cfgSmsGatewayHeaders');
                    var lines = sent || [];
                    var typed = lines.some(function(line) {
                        var parts = smsHeaderParts(line);
                        return !parts || parts.value !== '(saved)';
                    });
                    if (!box || !typed) return Promise.resolve();
                    // A line without a name and a value is never sent, and the
                    // server leaves it out too.
                    var masked = lines.map(smsHeaderParts).filter(Boolean)
                        .map(function(parts) { return parts.name + ': (saved)'; }).join('\n');
                    box.value = masked;
                    return ApiClient.getPluginConfiguration(pluginId).then(function(c) {
                        if (c && Array.isArray(c.SmsGatewayHeaders) && box.value === masked) box.value = c.SmsGatewayHeaders.join('\n');
                    }, function() {
                        // The markers made here stay: they are what the server
                        // would send back.
                    });
                }
                // [#374] Save Settings and Send test SMS both save the header
                // box. From the click until the flow is over (its step-up
                // prompt, the read after the proof and the test itself
                // included), the box is read-only and both buttons are off,
                // and every ending gives them back.
                var smsSaving = false;
                function setSmsSaving(on) {
                    smsSaving = on;
                    var box = page.querySelector('#cfgSmsGatewayHeaders');
                    if (box) box.readOnly = on;
                    var save = page.querySelector('#btnSaveSettings');
                    if (save) save.disabled = on;
                    syncSmsTestButton();
                }
                // [#374] A test refused over an SMS limit waits as long as the
                // server says, while the number and the two daily limits the
                // next save would send are those it was refused with: another
                // number may still fit its own limit and a changed limit may
                // let it through, so the server decides those. Each refusal
                // keeps its own wait, for its number (written any way) and
                // the limits the save before it sent, and only the end of
                // that wait takes it away.
                var smsTestHolds = [];
                // [#374] The two daily limits as this page last read them from
                // the server or saved them: a limit box without a whole
                // number keeps the saved value on the next save
                // (applySmsFields). Unknown before the first read.
                var smsSavedLimits = { perPhone: NaN, global: NaN };
                function noteSmsLimits(c) {
                    smsSavedLimits = {
                        perPhone: Math.max(0, countOr(c.SmsPerPhonePerDay, 5)),
                        global: Math.max(0, countOr(c.SmsGlobalPerDay, 100)),
                    };
                }
                function smsTestPhone() {
                    var el = page.querySelector('#cfgSmsTestPhone');
                    return String((el && el.value) || '').replace(/[\s().-]/g, '');
                }
                // The limit the next test would save from a box, as
                // applySmsFields reads it: saved stands in for a box without a
                // whole number.
                function smsTestLimit(selector, saved) {
                    return Math.max(0, intField(selector, saved));
                }
                function smsTestHeldFor(phone, perPhone, global) {
                    return smsTestHolds.some(function(hold) {
                        return hold.phone === phone && hold.perPhone === perPhone && hold.global === global;
                    });
                }
                function smsTestHeld() {
                    return smsTestHeldFor(smsTestPhone(),
                        smsTestLimit('#cfgSmsPerPhonePerDay', smsSavedLimits.perPhone),
                        smsTestLimit('#cfgSmsGlobalPerDay', smsSavedLimits.global));
                }
                function syncSmsTestButton() {
                    var button = page.querySelector('#btnTestSms');
                    if (button) button.disabled = smsSaving || smsTestHeld();
                }
                function holdSmsTest(phone, perPhone, global, seconds) {
                    var hold = { phone: phone, perPhone: perPhone, global: global };
                    setTimeout(function() {
                        smsTestHolds = smsTestHolds.filter(function(other) { return other !== hold; });
                        syncSmsTestButton();
                    }, Math.min(seconds * 1000, 2147483647));
                    smsTestHolds.push(hold);
                    syncSmsTestButton();
                }
                // What a Send test SMS answer means. Only the gateway's own HTTP
                // status is shown next to a reason in the admin's language;
                // the server's text and the message never are. zeroLimit says
                // a daily limit was saved as 0, which refuses every message.
                function smsTestText(r, b, zeroLimit) {
                    var replaced = proxyError(r);
                    if (replaced) return replaced;
                    b = b || {};
                    var gateway = typeof b.statusCode === 'number' ? ' (HTTP ' + b.statusCode + ')' : '';
                    if (r.ok && b.sent === true) return _tr('tfa.admin.settings.sms_test_sent', 'The gateway accepted the test message.') + gateway;
                    if (r.status === 502 && b.error === 'Gateway rejected the request.') {
                        return _tr('tfa.admin.settings.sms_test_rejected', 'The gateway refused the request.') + gateway;
                    }
                    if (r.status === 502 && b.error === 'Gateway unavailable or timed out.') {
                        return _tr('tfa.admin.settings.sms_test_unreachable', 'The gateway could not be reached or did not answer within 10 seconds.');
                    }
                    if (r.status === 502 && b.error === 'Check the SMS gateway settings.') {
                        return _tr('tfa.admin.settings.sms_test_settings', 'These settings cannot send a message. Check the address (and whether private addresses are allowed), the method, the content type, the templates and the headers.');
                    }
                    if (r.status === 400) return _tr('tfa.admin.settings.sms_test_need_phone', 'Enter the phone number in international format, like +14155550123.');
                    if (r.status === 429) {
                        var wait = Number(b.retryAfterSeconds);
                        if (zeroLimit) return _tr('tfa.admin.settings.sms_test_limit_zero', 'An SMS limit is set to 0, which stops every message. Raise it, then send the test again.');
                        if (wait > 0) {
                            return _tr('tfa.admin.settings.sms_test_wait', 'An SMS limit is reached. Try again in {minutes} min.')
                                .split('{minutes}').join(String(Math.max(1, Math.ceil(wait / 60))));
                        }
                        return _tr('tfa.admin.settings.sms_test_limit', 'An SMS limit is reached. Try again later.');
                    }
                    if (r.status === 503) return _tr('tfa.admin.settings.sms_test_off', 'The SMS gateway is off. Turn it on, then send the test again.');
                    if (r.status === 403) return _tr('tfa.admin.common.error', 'An error occurred. Check that step-up is satisfied.');
                    // A 502 is the gateway's answer: its status, if it gave one.
                    // Anything else is the plugin's own.
                    return _tr('tfa.admin.settings.sms_test_failed', 'The test message was not sent.')
                        + (r.status === 502 ? gateway : ' (HTTP ' + r.status + ')');
                }
                // v1.4: notification test — auto-save the form first because users
                // get confused when the test button uses last-saved settings
                // instead of what they just typed in.
                // [v2.5.21] (#143, keinezeit8) Tests EVERY configured channel, not
                // just the webhook. Previously this refused to do anything without
                // a Webhook URL, and only persisted the webhook fields before
                // testing — so an ntfy-only or Gotify-only setup could not be
                // tested at all, and edits to the ntfy boxes were ignored.
                page.querySelector('#btnTestWebhook').addEventListener('click', function() {
                    var out = page.querySelector('#webhookTestResult');
                    var ntfyUrl = page.querySelector('#cfgNtfyUrl').value.trim();
                    var ntfyTopic = page.querySelector('#cfgNtfyTopic').value.trim();
                    var gotifyUrl = page.querySelector('#cfgGotifyUrl').value.trim();
                    var gotifyToken = page.querySelector('#cfgGotifyToken').value.trim();
                    var webhookUrl = page.querySelector('#cfgWebhookUrl').value.trim();
                    // [#259] Telegram and the alert emails are channels too. The
                    // Telegram boxes are looked up defensively: a cached older
                    // admin.html does not have them.
                    var telegramTokenEl = page.querySelector('#cfgTelegramToken');
                    var telegramChatEl = page.querySelector('#cfgTelegramChat');
                    var telegramToken = telegramTokenEl ? telegramTokenEl.value.trim() : '';
                    var telegramChat = telegramChatEl ? telegramChatEl.value.trim() : '';
                    var alertEmails = page.querySelector('#cfgEmails').value
                        .split('\n').map(function(s){return s.trim();}).filter(Boolean);
                    if (!(ntfyUrl && ntfyTopic) && !(gotifyUrl && gotifyToken) && !webhookUrl
                        && !(telegramToken && telegramChat) && alertEmails.length === 0) {
                        out.style.color = '#f44336';
                        out.textContent = '✗ ' + _tr('tfa.admin.settings.notify_need_channel', 'Configure ntfy, Gotify, Telegram, an alert email or a webhook first.');
                        return;
                    }
                    out.style.color = '#888'; out.textContent = _tr('tfa.admin.settings.saving_sending', 'Saving + sending…');
                    // Persist every notification field so the server-side dispatch
                    // uses exactly what the admin sees in the input boxes.
                    ApiClient.getPluginConfiguration(pluginId).then(function(c) {
                        c.NtfyUrl = ntfyUrl;
                        c.NtfyTopic = ntfyTopic;
                        c.NtfyToken = page.querySelector('#cfgNtfyToken').value.trim();
                        c.NtfyUsername = page.querySelector('#cfgNtfyUsername').value.trim();
                        c.NtfyPassword = page.querySelector('#cfgNtfyPassword').value;
                        c.GotifyUrl = gotifyUrl;
                        c.GotifyAppToken = gotifyToken;
                        if (telegramTokenEl) c.TelegramBotToken = telegramToken;
                        if (telegramChatEl) c.TelegramChatId = telegramChat;
                        c.NotifyEmailAddresses = alertEmails;
                        // [#259] The alert emails go out over the SMTP settings,
                        // so the test uses the ones on screen too.
                        applySmtpFields(c);
                        c.WebhookUrl = webhookUrl;
                        c.WebhookSecret = page.querySelector('#cfgWebhookSecret').value.trim();
                        c.WebhookHeaders = page.querySelector('#cfgWebhookHeaders').value
                            .split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.AllowPrivateNotificationTargets = page.querySelector('#cfgAllowPrivateNotifTargets').checked;
                        return savePluginConfig(c);
                    }).then(function(r) {
                        // A refused save (cancelled step-up or any other status)
                        // ends the test here: it would run on the old settings.
                        if (!r.ok) return Promise.reject(r);
                        return apiPost('TwoFactorAuth/Admin/WebhookTest');
                    }).then(function(r) {
                        // Partial success is a real outcome now (e.g. webhook
                        // delivered, ntfy rejected on an ACL) — colour it amber
                        // rather than claiming everything worked.
                        out.style.color = (r && r.ok === false) ? '#ff9800' : '#4caf50';
                        out.textContent = ((r && r.ok === false) ? '⚠ ' : '✓ ')
                            + ((r && r.message) || _tr('tfa.admin.common.sent', 'Sent'));
                    }).catch(function(e) {
                        out.style.color = '#f44336';
                        // The server returns a specific message for "nothing
                        // configured" and for rate limiting; show it when present.
                        var shown = _tr('tfa.admin.settings.webhook_failed', 'Failed (check server log).');
                        if (e && typeof e.json === 'function') {
                            e.json().then(function(b) {
                                if (b && b.message) out.textContent = '✗ ' + b.message;
                            }).catch(function() { /* keep the generic message */ });
                        }
                        out.textContent = '✗ ' + shown;
                    });
                });
                page.querySelector('#auditPrev').addEventListener('click', function() { if (auditPage > 0) { auditPage--; renderAudit(); } });
                page.querySelector('#auditNext').addEventListener('click', function() { auditPage++; renderAudit(); });

                // ---- SETTINGS ----
                function loadSettings() {
                    ApiClient.getPluginConfiguration(pluginId).then(function(c) {
                        page.querySelector('#cfgEnabled').checked = !!c.Enabled;
                        // v2.4: EnforcementScope dropdown. Legacy RequireForAllUsers=true
                        // upgrades to scope=All. Default Optional for new configs.
                        var scope = c.EnforcementScope || (c.RequireForAllUsers ? 'All' : 'Optional');
                        page.querySelector('#cfgEnforceScope').value = scope;
                        page.querySelector('#cfgHibpEnabled').checked = !!c.HibpEnabled;
                        page.querySelector('#cfgEmailOtp').checked = !!c.EmailOtpEnabled;
                        // [#345] Defensive lookup, as for #cfgPairSecondScreen. A
                        // configuration without the field allows passkeys.
                        var passkeysEl = page.querySelector('#cfgPasskeysEnabled');
                        if (passkeysEl) passkeysEl.checked = c.PasskeysEnabled !== false;
                        // [#313] Defensive lookups, as for #cfgPairSecondScreen.
                        var sendCodeEl = page.querySelector('#cfgSendSignInCodeToApps');
                        if (sendCodeEl) sendCodeEl.checked = c.SendSignInCodeToApps === true;
                        var codeAloneEl = page.querySelector('#cfgAcceptSignInCodeAlone');
                        if (codeAloneEl) codeAloneEl.checked = c.AcceptSignInCodeAlone === true;
                        page.querySelector('#cfgLanBypass').checked = !!c.LanBypassEnabled;
                        page.querySelector('#cfgLanCidrs').value = (c.LanBypassCidrs || []).join('\n');
                        page.querySelector('#cfgTrustFwd').checked = !!c.TrustForwardedFor;
                        page.querySelector('#cfgProxyCidrs').value = (c.TrustedProxyCidrs || []).join('\n');
                        // [#298] Sign-in through a trusted proxy (off by default;
                        // skipping the plugin's 2FA defaults on, like OIDC).
                        page.querySelector('#cfgHeaderSignIn').checked = c.HeaderSignInEnabled === true;
                        page.querySelector('#cfgHeaderUser').value = c.HeaderSignInUserHeader || '';
                        page.querySelector('#cfgHeaderProxyCidrs').value = (c.HeaderSignInProxyCidrs || []).join('\n');
                        page.querySelector('#cfgHeaderEmailDomains').value = c.HeaderSignInEmailDomains || '';
                        page.querySelector('#cfgHeaderGroups').value = c.HeaderSignInGroupsHeader || '';
                        page.querySelector('#cfgHeaderAllowedGroups').value = c.HeaderSignInAllowedGroups || '';
                        page.querySelector('#cfgHeaderBypass2fa').checked = c.HeaderSignInBypassPluginTwoFa !== false;
                        page.querySelector('#cfgHeaderAllowAdmins').checked = c.HeaderSignInAllowAdmins === true;
                        page.querySelector('#cfgMaxFail').value = c.MaxFailedAttempts || 5;
                        page.querySelector('#cfgLockoutMin').value = c.LockoutDurationMinutes || 15;
                        // [v2.5.10] (#55) admin lockout exemption (default true).
                        page.querySelector('#cfgExemptAdminLockout').checked = c.ExemptAdministratorsFromLockout !== false;
                        // [v2.5.10] (#68) block empty-password sign-in (default false).
                        page.querySelector('#cfgBlockEmptyPassword').checked = c.BlockEmptyPasswordLogin === true;
                        // [v2.5.11] (#69) disable password login + escape hatches.
                        var disPwEl = page.querySelector('#cfgDisablePasswordLogin');
                        if (disPwEl) {
                            disPwEl.checked = c.DisablePasswordLogin === true;
                            page.querySelector('#cfgAllowAdminPasswordLogin').checked = c.AllowAdminPasswordLogin !== false;
                            page.querySelector('#cfgAllowPasswordLoginOnLan').checked = c.AllowPasswordLoginOnLan !== false;
                            page.querySelector('#cfgPasswordExemptCidrs').value = (c.PasswordLoginExemptCidrs || []).join('\n');
                            // [#248] app passwords while password sign-in is off (default false).
                            var apPwOffEl = page.querySelector('#cfgAllowAppPasswordsWhenPasswordLoginDisabled');
                            if (apPwOffEl) apPwOffEl.checked = c.AllowAppPasswordsWhenPasswordLoginDisabled === true;
                            var escRow = page.querySelector('#cfgPwLoginEscapeRow');
                            var syncEsc = function () { if (escRow) escRow.style.display = disPwEl.checked ? '' : 'none'; };
                            syncEsc();
                            if (!disPwEl.__tfaBound) { disPwEl.addEventListener('change', syncEsc); disPwEl.__tfaBound = true; }
                        }
                        // [v2.5.11] (#71) email password recovery.
                        var enRec = page.querySelector('#cfgEnablePasswordRecovery');
                        if (enRec) enRec.checked = c.EnablePasswordRecovery === true;
                        // [v2.5.12] (#80) hide-built-in-forgot sub-option (default on).
                        var hideFp = page.querySelector('#cfgHideBuiltInForgotPassword');
                        if (hideFp) hideFp.checked = c.HideBuiltInForgotPassword !== false;
                        // [#374] The second check and the SMS gateway.
                        loadRecoveryFields(c);
                        // [v2.5.16] (#79) place injected login links below Quick Connect (opt-in).
                        var lbqc = page.querySelector('#cfgLoginLinksBelowQuickConnect');
                        if (lbqc) lbqc.checked = c.LoginLinksBelowQuickConnect === true;
                        // [#348] the server's Branding CSS on the plugin's own pages (opt-in).
                        var applyBrandingCssEl = page.querySelector('#cfgApplyBrandingCss');
                        if (applyBrandingCssEl) applyBrandingCssEl.checked = c.ApplyBrandingCss === true;
                        // [v2.5.14] (#100) OIDC onboarding password policy.
                        var obLen = page.querySelector('#cfgOnboardingPwMinLen');
                        if (obLen) obLen.value = c.OnboardingPasswordMinLength || 16;
                        var obUp = page.querySelector('#cfgOnboardingPwUpper');
                        if (obUp) obUp.checked = c.OnboardingPasswordRequireUppercase === true;
                        var obLow = page.querySelector('#cfgOnboardingPwLower');
                        if (obLow) obLow.checked = c.OnboardingPasswordRequireLowercase === true;
                        var obDig = page.querySelector('#cfgOnboardingPwDigit');
                        if (obDig) obDig.checked = c.OnboardingPasswordRequireDigit === true;
                        var obSym = page.querySelector('#cfgOnboardingPwSymbol');
                        if (obSym) obSym.checked = c.OnboardingPasswordRequireSymbol === true;
                        page.querySelector('#cfgAuditMax').value = c.AuditLogMaxEntries || 1000;
                        page.querySelector('#cfgSmtpHost').value = c.SmtpHost || '';
                        page.querySelector('#cfgSmtpPort').value = c.SmtpPort || 587;
                        page.querySelector('#cfgSmtpSsl').checked = c.SmtpUseSsl !== false;
                        page.querySelector('#cfgSmtpUser').value = c.SmtpUsername || '';
                        page.querySelector('#cfgSmtpPass').value = c.SmtpPassword || '';
                        page.querySelector('#cfgSmtpFrom').value = c.SmtpFromAddress || '';
                        page.querySelector('#cfgSmtpFromName').value = c.SmtpFromName || '';
                        page.querySelector('#cfgNtfyUrl').value = c.NtfyUrl || '';
                        page.querySelector('#cfgNtfyTopic').value = c.NtfyTopic || '';
                        page.querySelector('#cfgNtfyToken').value = c.NtfyToken || '';
                        page.querySelector('#cfgNtfyUsername').value = c.NtfyUsername || '';
                        page.querySelector('#cfgNtfyPassword').value = c.NtfyPassword || '';
                        page.querySelector('#cfgGotifyUrl').value = c.GotifyUrl || '';
                        page.querySelector('#cfgGotifyToken').value = c.GotifyAppToken || '';
                        // [#259] Defensive lookups, as for #cfgPairSecondScreen
                        // below: a cached older admin.html has no Telegram boxes.
                        var telegramTokenLoadEl = page.querySelector('#cfgTelegramToken');
                        if (telegramTokenLoadEl) telegramTokenLoadEl.value = c.TelegramBotToken || '';
                        var telegramChatLoadEl = page.querySelector('#cfgTelegramChat');
                        if (telegramChatLoadEl) telegramChatLoadEl.value = c.TelegramChatId || '';
                        page.querySelector('#cfgEmails').value = (c.NotifyEmailAddresses || []).join('\n');
                        page.querySelector('#cfgIssuer').value = c.TotpIssuerName || 'Jellyfin';
                        // [#312] Defensive lookup, as for #cfgPairSecondScreen.
                        var codeAfterPwEl = page.querySelector('#cfgAcceptCodeAfterPassword');
                        if (codeAfterPwEl) codeAfterPwEl.checked = c.AcceptCodeAfterPassword === true;
                        // v1.4 fields
                        page.querySelector('#cfgWebhookUrl').value = c.WebhookUrl || '';
                        page.querySelector('#cfgWebhookSecret').value = c.WebhookSecret || '';
                        page.querySelector('#cfgWebhookHeaders').value = (c.WebhookHeaders || []).join('\n');
                        page.querySelector('#cfgAllowPrivateNotifTargets').checked = !!c.AllowPrivateNotificationTargets;
                        page.querySelector('#cfgGeoAsn').value = c.GeoIpAsnDbPath || '';
                        page.querySelector('#cfgGeoCountry').value = c.GeoIpCountryDbPath || '';
                        // [#258] Defensive lookups, as for #cfgPairSecondScreen
                        // below: a cached older admin.html has neither box.
                        var suspiciousEl = page.querySelector('#cfgSuspiciousEnabled');
                        if (suspiciousEl) suspiciousEl.checked = c.SuspiciousLoginEnabled !== false;
                        var geoExternalEl = page.querySelector('#cfgGeoExternal');
                        if (geoExternalEl) geoExternalEl.checked = c.GeoProtectionHandledExternally === true;
                        page.querySelector('#cfgPublicBaseUrl').value = c.PublicBaseUrl || '';
                        page.querySelector('#cfgRpId').value = c.WebAuthnRpId || '';
                        page.querySelector('#cfgRpOrigins').value = (c.WebAuthnOrigins || []).join('\n');
                        page.querySelector('#cfgPreVerify').value = c.PreVerifyWindowSeconds || 120;
                        page.querySelector('#cfgTrustTtl').value = c.TrustCookieTtlDays || 30;
                        // [#216] Defensive lookup: the page HTML is cached
                        // separately from this script, so a browser that still
                        // has the older admin.html must not break the whole
                        // settings load on a missing element.
                        var pairEl = page.querySelector('#cfgPairSecondScreen');
                        if (pairEl) pairEl.checked = !!c.PairDeviceOnSecondScreenApproval;
                        page.querySelector('#cfgMaxSess').value = c.DefaultMaxConcurrentSessions || 0;
                        page.querySelector('#cfgDeadline').value = c.EnrollmentDeadline ? String(c.EnrollmentDeadline).slice(0,10) : '';
                        page.querySelector('#cfgHairpin').checked = !!c.NatHairpinSelfIpBypass;
                        // v2.0
                        page.querySelector('#cfgBanEnabled').checked = c.IpBanEnabled !== false;
                        page.querySelector('#cfgBanThreshold').value = c.IpBanFailureThreshold || 10;
                        page.querySelector('#cfgBanWindow').value = c.IpBanFailureWindowMinutes || 10;
                        page.querySelector('#cfgBanDuration').value = c.IpBanDurationHours || 24;
                        page.querySelector('#cfgBanExempt').value = (c.IpBanExemptCidrs || []).join('\n');
                        page.querySelector('#cfgTravelEnabled').checked = c.ImpossibleTravelEnabled !== false;
                        page.querySelector('#cfgTravelKmh').value = c.ImpossibleTravelMaxKmh || 900;
                        page.querySelector('#cfgGeoCity').value = c.GeoIpCityDbPath || '';
                        // [#351] Automatic GeoIP updates. While they are on the
                        // plugin reads the databases it downloads, so the three
                        // path fields are greyed out; they keep their values for
                        // when the box goes off again. Defensive lookup, as for
                        // #cfgSuspiciousEnabled.
                        var geoAutoEl = page.querySelector('#cfgGeoAutoUpdate');
                        if (geoAutoEl) {
                            geoAutoEl.checked = c.GeoIpAutoUpdate === true;
                            var syncGeoPaths = function () {
                                ['#cfgGeoAsn', '#cfgGeoCountry', '#cfgGeoCity'].forEach(function (sel) {
                                    var input = page.querySelector(sel);
                                    if (input) input.disabled = geoAutoEl.checked;
                                });
                            };
                            syncGeoPaths();
                            if (!geoAutoEl.__tfaBound) { geoAutoEl.addEventListener('change', syncGeoPaths); geoAutoEl.__tfaBound = true; }
                        }
                        // v2.5.0 hardening fields
                        page.querySelector('#cfgRequire2faToDisable').checked = !!c.RequireTwoFactorToDisable;
                        // [v2.5.8] (bug found during #57 smoke test): Jellyfin's
                        // JsonStringEnumConverter serialises StepUpLevel by
                        // enum name ("Off" / "Destructive" / "AllConfigChanges"
                        // / "Everything"). Earlier code expected an int and the
                        // dropdown option values were "0" / "1" / "2" / "3" —
                        // setting .value to a name found no matching option, so
                        // the select went blank. On save, parseInt("") -> NaN
                        // -> default 0 -> server silently reset StepUpLevel
                        // back to Off every save, which is also why subsequent
                        // settings toggles weren't gated. Now strings on both
                        // ends; matches the option values in admin.html.
                        page.querySelector('#cfgStepUpLevel').value = (c.StepUpLevel != null && c.StepUpLevel !== '') ? c.StepUpLevel : 'Off';
                        var indefEl = page.querySelector('#cfgAllowIndefiniteTrust');
                        if (indefEl) indefEl.checked = !!c.AllowIndefiniteTrust;
                        // [v2.5.7] (issue #48 feature, Gaarindor): per-button login-page visibility.
                        var hideTwoFaEl = page.querySelector('#cfgHideBuiltInTwoFactorButton');
                        if (hideTwoFaEl) hideTwoFaEl.checked = !!c.HideBuiltInTwoFactorButton;
                        var hidePasskeyEl = page.querySelector('#cfgHideBuiltInPasskeyButton');
                        if (hidePasskeyEl) hidePasskeyEl.checked = !!c.HideBuiltInPasskeyButton;
                        // [#247] OIDC-only account page.
                        var hideSetupSsoEl = page.querySelector('#cfgHideTwoFactorSetupForSsoUsers');
                        if (hideSetupSsoEl) hideSetupSsoEl.checked = !!c.HideTwoFactorSetupForSsoUsers;
                        // [v2.5.6] (round-5 fix D): tri-state hardened-security
                        // control. Default to "Forced" when the server didn't
                        // emit the property (older config XML).
                        var ssSel = page.querySelector('#cfgSelfServiceStepUp');
                        if (ssSel) ssSel.value = c.SelfServiceStepUpMode || 'Forced';

                        // [v2.5.6] (round-5f): the "Force for all users"
                        // shortcut button + its wiring were removed by user
                        // request — the dropdown above is the single source
                        // of truth for the SelfServiceStepUpMode setting.
                        // v2.5.0 Localization: server-wide default language
                        var dlSel = page.querySelector('#cfgDefaultLanguage');
                        if (dlSel) dlSel.value = c.DefaultLanguage || 'en';
                    });
                }

                // v2.5.0: server-wide DefaultLanguage save handler. Posts the
                // chosen code to /TwoFactorAuth/Admin/DefaultLanguage which
                // validates against the supported-language allowlist before
                // persisting. The pre-login pages read the new value via
                // /TwoFactorAuth/public-config on next load.
                var saveDefLangBtn = page.querySelector('#btnSaveDefaultLang');
                if (saveDefLangBtn) {
                    saveDefLangBtn.addEventListener('click', function() {
                        var sel = page.querySelector('#cfgDefaultLanguage');
                        var status = page.querySelector('#defaultLangStatus');
                        if (!sel || !status) return;
                        var lang = sel.value || 'en';
                        status.style.color = '#888';
                        status.textContent = _tr('tfa.admin.common.saving', 'Saving…');
                        // The endpoint is step-up gated (ConfigChange), so it goes
                        // through stepUpFetch like the other settings writes.
                        stepUpFetch(ApiClient.serverAddress() + '/TwoFactorAuth/Admin/DefaultLanguage', {
                            method: 'POST',
                            headers: getHeaders(),
                            body: JSON.stringify({ defaultLanguage: lang })
                        }).then(function(r) {
                            if (r.ok) {
                                status.style.color = '#4caf50';
                                status.textContent = '✓ ' + _tr('tfa.admin.settings.saved', 'Saved');
                                setTimeout(function() { status.style.color = ''; status.textContent = ''; }, 3500);
                                return;
                            }
                            return failureMessage(r).then(function(why) {
                                status.style.color = '#f44336';
                                status.textContent = '✗ ' + _tr('tfa.admin.common.save_failed', 'Save failed') + (why ? ': ' + why : '');
                                setTimeout(function() { status.style.color = ''; status.textContent = ''; }, 3500);
                            });
                        }).catch(function() {
                            status.style.color = '#f44336';
                            status.textContent = '✗ ' + _tr('tfa.admin.common.save_failed', 'Save failed');
                        });
                    });
                }
                page.querySelector('#btnTestSmtp').addEventListener('click', function() {
                    var to = page.querySelector('#cfgSmtpTestTo').value.trim();
                    var out = page.querySelector('#smtpTestResult');
                    if (!to) { out.style.color = '#f44336'; out.textContent = _tr('tfa.admin.settings.smtp_need_email', 'Enter an email address.'); return; }
                    out.style.color = '#888'; out.textContent = _tr('tfa.admin.settings.saving_sending', 'Saving + sending…');
                    // [#259] The server sends the test with the saved settings, so
                    // save the SMTP boxes first, as the notification test does.
                    // Before, a test run ahead of Save Settings used the last-saved
                    // values (or none) and only said to check the server log.
                    ApiClient.getPluginConfiguration(pluginId).then(function(c) {
                        applySmtpFields(c);
                        return savePluginConfig(c);
                    }).then(function(r) {
                        if (!r.ok) return Promise.reject(r);
                        return apiPost('TwoFactorAuth/TestSmtp', { toAddress: to });
                    }).then(function(r) {
                        out.style.color = '#4caf50'; out.textContent = '✓ ' + (r.message || _tr('tfa.admin.common.sent', 'Sent'));
                    }).catch(function(r) {
                        out.style.color = '#f44336';
                        var sendFailed = _tr('tfa.admin.settings.smtp_send_failed', 'Send failed');
                        if (r && r.json) { r.json().then(function(b) { out.textContent = '✗ ' + (b.message || sendFailed); }).catch(function(){ out.textContent = '✗ ' + sendFailed; }); }
                        else { out.textContent = '✗ ' + sendFailed; }
                    });
                });
                // [#374] The server sends the test with the saved settings, so the
                // SMS boxes are saved first, as for the other tests. They go
                // onto the configuration as read right before the POST, read
                // again after a step-up prompt. The private-address switch
                // belongs to the notification settings: the test keeps its
                // saved value and asks for Save Settings when the box differs.
                // The header box and both save buttons are held from the save
                // to the end of the test (setSmsSaving).
                // A cached admin.html from before #374 has no such button.
                var testSmsButton = page.querySelector('#btnTestSms');
                if (testSmsButton) testSmsButton.addEventListener('click', function() {
                    var out = page.querySelector('#smsTestResult');
                    if (smsSaving || smsTestHeld()) return;
                    var phone = smsTestPhone();
                    if (!/^[+][1-9][0-9]{1,14}$/.test(phone)) {
                        out.style.color = '#f44336';
                        out.textContent = '✗ ' + _tr('tfa.admin.settings.sms_test_need_phone', 'Enter the phone number in international format, like +14155550123.');
                        return;
                    }
                    // What the last body built carried: its header lines, until
                    // they are masked again, and the two daily limits.
                    var sent = null;
                    function withSmsFields() {
                        return ApiClient.getPluginConfiguration(pluginId).then(function(c) {
                            var privateEl = page.querySelector('#cfgAllowPrivateNotifTargets');
                            if (privateEl && privateEl.checked !== (c.AllowPrivateNotificationTargets === true)) {
                                var unsaved = new Error('The private-address switch differs from the saved setting.');
                                unsaved.privateUnsaved = true;
                                throw unsaved;
                            }
                            applySmsFields(c);
                            sent = { headers: c.SmsGatewayHeaders, perPhone: c.SmsPerPhonePerDay, global: c.SmsGlobalPerDay };
                            // [#374] The limits read now may be those of a
                            // refused test after all: then nothing is saved.
                            if (smsTestHeldFor(phone, sent.perPhone, sent.global)) {
                                var held = new Error('A refused test still waits for these limits.');
                                held.smsTestHeld = true;
                                throw held;
                            }
                            return c;
                        });
                    }
                    var before = { color: out.style.color, text: out.textContent };
                    out.style.color = '#888'; out.textContent = _tr('tfa.admin.settings.saving_sending', 'Saving + sending…');
                    showSmsSaveError('');
                    setSmsSaving(true);
                    withSmsFields().then(function(c) {
                        return savePluginConfig(c, withSmsFields);
                    }).then(function(r) {
                        if (!r.ok) return Promise.reject(r);
                        noteSmsLimits({ SmsPerPhonePerDay: sent.perPhone, SmsGlobalPerDay: sent.global });
                        return refreshSmsHeaders(sent.headers).then(function() {
                            sent.headers = null;
                            return stepUpFetch('TwoFactorAuth/Sms/Test', {
                                method: 'POST',
                                headers: getHeaders(),
                                body: JSON.stringify({ Phone: phone }),
                            });
                        }).then(function(t) {
                            return t.clone().json().catch(function() { return null; }).then(function(b) {
                                var accepted = t.ok && !!b && b.sent === true;
                                var zeroLimit = sent.perPhone === 0 || sent.global === 0;
                                out.style.color = accepted ? '#4caf50' : '#f44336';
                                out.textContent = (accepted ? '✓ ' : '✗ ') + smsTestText(t, b, zeroLimit);
                                var wait = Number((b || {}).retryAfterSeconds);
                                if (t.status === 429 && wait > 0 && !zeroLimit) holdSmsTest(phone, sent.perPhone, sent.global, wait);
                            });
                        }, function() {
                            out.style.color = '#f44336';
                            out.textContent = '✗ ' + _tr('tfa.admin.settings.sms_test_failed', 'The test message was not sent.');
                        });
                    }).catch(function(r) {
                        if (r && r.privateUnsaved) {
                            out.style.color = '#f44336';
                            out.textContent = '✗ ' + _tr('tfa.admin.settings.sms_test_private_unsaved', '"Allow notifications to private/LAN addresses" under Push Notifications differs from the saved setting. Save it with "Save Settings" first, then send the test again.');
                            return;
                        }
                        // Held, as a click on the held button would have been:
                        // the line goes back to what it said.
                        if (r && r.smsTestHeld) {
                            out.style.color = before.color;
                            out.textContent = before.text;
                            return;
                        }
                        // The save was refused: nothing was tested.
                        return smsSaveErrorText(r).then(function(known) {
                            return known || failureMessage(r).then(function(why) {
                                return _tr('tfa.admin.common.save_failed', 'Save failed') + (why ? ': ' + why : '');
                            });
                        }).then(function(text) {
                            out.style.color = '#f44336';
                            out.textContent = '✗ ' + text;
                        });
                    }).finally(function() {
                        setSmsSaving(false);
                    });
                });
                ['#cfgSmsTestPhone', '#cfgSmsPerPhonePerDay', '#cfgSmsGlobalPerDay'].forEach(function(selector) {
                    var el = page.querySelector(selector);
                    if (el) el.addEventListener('input', syncSmsTestButton);
                });
                var smsMethodEl = page.querySelector('#cfgSmsGatewayMethod');
                if (smsMethodEl) smsMethodEl.addEventListener('change', syncSmsGetWarning);
                page.querySelector('#btnSaveSettings').addEventListener('click', function() {
                    // [#374] One save at a time, with the SMS header box held
                    // until this one is over (setSmsSaving).
                    if (smsSaving) return;
                    // [#345] A refusal shown by an earlier Save goes away now.
                    var refusalBox = page.querySelector('#saveRefusal');
                    if (refusalBox) { refusalBox.textContent = ''; refusalBox.style.display = 'none'; }
                    showSmsSaveError('');
                    setSmsSaving(true);
                    ApiClient.getPluginConfiguration(pluginId).then(function(c) {
                        c.Enabled = page.querySelector('#cfgEnabled').checked;
                        // v2.4: write EnforcementScope + keep legacy RequireForAllUsers
                        // synced so a downgrade to v2.3 still honors the "All" intent.
                        var scopeVal = page.querySelector('#cfgEnforceScope').value || 'Optional';
                        c.EnforcementScope = scopeVal;
                        c.RequireForAllUsers = (scopeVal === 'All');
                        c.HibpEnabled = page.querySelector('#cfgHibpEnabled').checked;
                        c.EmailOtpEnabled = page.querySelector('#cfgEmailOtp').checked;
                        var passkeysSaveEl = page.querySelector('#cfgPasskeysEnabled');
                        c.PasskeysEnabled = passkeysSaveEl ? passkeysSaveEl.checked : (c.PasskeysEnabled !== false);
                        var sendCodeSaveEl = page.querySelector('#cfgSendSignInCodeToApps');
                        c.SendSignInCodeToApps = sendCodeSaveEl ? sendCodeSaveEl.checked : (c.SendSignInCodeToApps === true);
                        var codeAloneSaveEl = page.querySelector('#cfgAcceptSignInCodeAlone');
                        c.AcceptSignInCodeAlone = codeAloneSaveEl ? codeAloneSaveEl.checked : (c.AcceptSignInCodeAlone === true);
                        c.LanBypassEnabled = page.querySelector('#cfgLanBypass').checked;
                        c.LanBypassCidrs = page.querySelector('#cfgLanCidrs').value.split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.TrustForwardedFor = page.querySelector('#cfgTrustFwd').checked;
                        c.TrustedProxyCidrs = page.querySelector('#cfgProxyCidrs').value.split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        // [#298] Sign-in through a trusted proxy.
                        c.HeaderSignInEnabled = page.querySelector('#cfgHeaderSignIn').checked;
                        c.HeaderSignInUserHeader = page.querySelector('#cfgHeaderUser').value.trim();
                        c.HeaderSignInProxyCidrs = page.querySelector('#cfgHeaderProxyCidrs').value.split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.HeaderSignInEmailDomains = page.querySelector('#cfgHeaderEmailDomains').value.trim();
                        c.HeaderSignInGroupsHeader = page.querySelector('#cfgHeaderGroups').value.trim();
                        c.HeaderSignInAllowedGroups = page.querySelector('#cfgHeaderAllowedGroups').value.trim();
                        c.HeaderSignInBypassPluginTwoFa = page.querySelector('#cfgHeaderBypass2fa').checked;
                        c.HeaderSignInAllowAdmins = page.querySelector('#cfgHeaderAllowAdmins').checked;
                        c.MaxFailedAttempts = parseInt(page.querySelector('#cfgMaxFail').value) || 5;
                        c.LockoutDurationMinutes = parseInt(page.querySelector('#cfgLockoutMin').value) || 15;
                        // [v2.5.10] (#55) admin lockout exemption.
                        c.ExemptAdministratorsFromLockout = page.querySelector('#cfgExemptAdminLockout').checked;
                        // [v2.5.10] (#68) block empty-password sign-in.
                        c.BlockEmptyPasswordLogin = page.querySelector('#cfgBlockEmptyPassword').checked;
                        // [v2.5.11] (#69) disable password login + escape hatches.
                        if (page.querySelector('#cfgDisablePasswordLogin')) {
                            c.DisablePasswordLogin = page.querySelector('#cfgDisablePasswordLogin').checked;
                            c.AllowAdminPasswordLogin = page.querySelector('#cfgAllowAdminPasswordLogin').checked;
                            c.AllowPasswordLoginOnLan = page.querySelector('#cfgAllowPasswordLoginOnLan').checked;
                            c.PasswordLoginExemptCidrs = page.querySelector('#cfgPasswordExemptCidrs').value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
                            // [#248]
                            var apPwOffSaveEl = page.querySelector('#cfgAllowAppPasswordsWhenPasswordLoginDisabled');
                            c.AllowAppPasswordsWhenPasswordLoginDisabled = apPwOffSaveEl ? apPwOffSaveEl.checked : false;
                        }
                        // [v2.5.11] (#71) email password recovery.
                        if (page.querySelector('#cfgEnablePasswordRecovery')) {
                            c.EnablePasswordRecovery = page.querySelector('#cfgEnablePasswordRecovery').checked;
                        }
                        if (page.querySelector('#cfgHideBuiltInForgotPassword')) {
                            c.HideBuiltInForgotPassword = page.querySelector('#cfgHideBuiltInForgotPassword').checked;
                        }
                        // [#374] The second check and the SMS gateway.
                        applyRecoveryFields(c);
                        // [v2.5.16] (#79) links-below-Quick-Connect opt-in.
                        if (page.querySelector('#cfgLoginLinksBelowQuickConnect')) {
                            c.LoginLinksBelowQuickConnect = page.querySelector('#cfgLoginLinksBelowQuickConnect').checked;
                        }
                        // [#348] An older cached admin.html without the box keeps the saved value.
                        var applyBrandingCssSaveEl = page.querySelector('#cfgApplyBrandingCss');
                        if (applyBrandingCssSaveEl) c.ApplyBrandingCss = applyBrandingCssSaveEl.checked;
                        // [v2.5.14] (#100) OIDC onboarding password policy.
                        if (page.querySelector('#cfgOnboardingPwMinLen')) {
                            var obLenV = parseInt(page.querySelector('#cfgOnboardingPwMinLen').value, 10);
                            if (isNaN(obLenV) || obLenV < 1) obLenV = 16;
                            if (obLenV > 256) obLenV = 256;
                            c.OnboardingPasswordMinLength = obLenV;
                            c.OnboardingPasswordRequireUppercase = (page.querySelector('#cfgOnboardingPwUpper') || {}).checked === true;
                            c.OnboardingPasswordRequireLowercase = (page.querySelector('#cfgOnboardingPwLower') || {}).checked === true;
                            c.OnboardingPasswordRequireDigit = (page.querySelector('#cfgOnboardingPwDigit') || {}).checked === true;
                            c.OnboardingPasswordRequireSymbol = (page.querySelector('#cfgOnboardingPwSymbol') || {}).checked === true;
                        }
                        c.AuditLogMaxEntries = parseInt(page.querySelector('#cfgAuditMax').value) || 1000;
                        applySmtpFields(c);
                        c.NtfyUrl = page.querySelector('#cfgNtfyUrl').value.trim();
                        c.NtfyTopic = page.querySelector('#cfgNtfyTopic').value.trim();
                        // [v2.5.21] (#143) ntfy auth. Password is NOT trimmed —
                        // leading/trailing whitespace can be significant.
                        c.NtfyToken = page.querySelector('#cfgNtfyToken').value.trim();
                        c.NtfyUsername = page.querySelector('#cfgNtfyUsername').value.trim();
                        c.NtfyPassword = page.querySelector('#cfgNtfyPassword').value;
                        c.GotifyUrl = page.querySelector('#cfgGotifyUrl').value.trim();
                        c.GotifyAppToken = page.querySelector('#cfgGotifyToken').value.trim();
                        var telegramTokenSaveEl = page.querySelector('#cfgTelegramToken');
                        if (telegramTokenSaveEl) c.TelegramBotToken = telegramTokenSaveEl.value.trim();
                        var telegramChatSaveEl = page.querySelector('#cfgTelegramChat');
                        if (telegramChatSaveEl) c.TelegramChatId = telegramChatSaveEl.value.trim();
                        c.NotifyEmailAddresses = page.querySelector('#cfgEmails').value.split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.TotpIssuerName = page.querySelector('#cfgIssuer').value.trim() || 'Jellyfin';
                        var codeAfterPwSaveEl = page.querySelector('#cfgAcceptCodeAfterPassword');
                        c.AcceptCodeAfterPassword = codeAfterPwSaveEl ? codeAfterPwSaveEl.checked : (c.AcceptCodeAfterPassword === true);
                        // v1.4 fields
                        c.WebhookUrl = page.querySelector('#cfgWebhookUrl').value.trim();
                        c.WebhookSecret = page.querySelector('#cfgWebhookSecret').value.trim();
                        // [v2.5.21] (#143) Extra webhook headers, one "Name: Value"
                        // per line. Server-side ParseCustomHeaders() validates and
                        // drops anything malformed or reserved.
                        c.WebhookHeaders = page.querySelector('#cfgWebhookHeaders').value
                            .split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.AllowPrivateNotificationTargets = page.querySelector('#cfgAllowPrivateNotifTargets').checked;
                        c.GeoIpAsnDbPath = page.querySelector('#cfgGeoAsn').value.trim();
                        c.GeoIpCountryDbPath = page.querySelector('#cfgGeoCountry').value.trim();
                        var suspiciousSaveEl = page.querySelector('#cfgSuspiciousEnabled');
                        c.SuspiciousLoginEnabled = suspiciousSaveEl
                            ? suspiciousSaveEl.checked
                            : (c.SuspiciousLoginEnabled !== false);
                        var geoExternalSaveEl = page.querySelector('#cfgGeoExternal');
                        c.GeoProtectionHandledExternally = geoExternalSaveEl
                            ? geoExternalSaveEl.checked
                            : (c.GeoProtectionHandledExternally === true);
                        c.PublicBaseUrl = page.querySelector('#cfgPublicBaseUrl').value.trim();
                        c.WebAuthnRpId = page.querySelector('#cfgRpId').value.trim();
                        c.WebAuthnOrigins = page.querySelector('#cfgRpOrigins').value.split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.PreVerifyWindowSeconds = Math.max(30, Math.min(900, parseInt(page.querySelector('#cfgPreVerify').value) || 120));
                        c.TrustCookieTtlDays = Math.max(1, Math.min(90, parseInt(page.querySelector('#cfgTrustTtl').value) || 30));
                        var pairSaveEl = page.querySelector('#cfgPairSecondScreen');
                        c.PairDeviceOnSecondScreenApproval = pairSaveEl
                            ? pairSaveEl.checked
                            : (c.PairDeviceOnSecondScreenApproval === true);
                        c.DefaultMaxConcurrentSessions = Math.max(0, Math.min(100, parseInt(page.querySelector('#cfgMaxSess').value) || 0));
                        var dl = page.querySelector('#cfgDeadline').value.trim();
                        c.EnrollmentDeadline = dl ? new Date(dl + 'T00:00:00Z').toISOString() : null;
                        c.NatHairpinSelfIpBypass = page.querySelector('#cfgHairpin').checked;
                        // v2.0
                        c.IpBanEnabled = page.querySelector('#cfgBanEnabled').checked;
                        c.IpBanFailureThreshold = Math.max(3, parseInt(page.querySelector('#cfgBanThreshold').value) || 10);
                        c.IpBanFailureWindowMinutes = Math.max(1, parseInt(page.querySelector('#cfgBanWindow').value) || 10);
                        c.IpBanDurationHours = Math.max(1, parseInt(page.querySelector('#cfgBanDuration').value) || 24);
                        c.IpBanExemptCidrs = page.querySelector('#cfgBanExempt').value.split('\n').map(function(s){return s.trim();}).filter(Boolean);
                        c.ImpossibleTravelEnabled = page.querySelector('#cfgTravelEnabled').checked;
                        c.ImpossibleTravelMaxKmh = Math.max(100, parseInt(page.querySelector('#cfgTravelKmh').value) || 900);
                        c.GeoIpCityDbPath = page.querySelector('#cfgGeoCity').value.trim();
                        // [#351] A cached older admin.html has no box: keep the
                        // server's value.
                        var geoAutoSaveEl = page.querySelector('#cfgGeoAutoUpdate');
                        c.GeoIpAutoUpdate = geoAutoSaveEl
                            ? geoAutoSaveEl.checked
                            : (c.GeoIpAutoUpdate === true);
                        // [v2.5.6] (round-5 fix D): persist the tri-state
                        // SelfServiceStepUpMode. Server defaults to "Forced"
                        // for safety when missing, so we explicitly send the
                        // selected value here.
                        var ssSel = page.querySelector('#cfgSelfServiceStepUp');
                        c.SelfServiceStepUpMode = ssSel ? (ssSel.value || 'Forced') : 'Forced';
                        // [v2.5.7] (issue #48 feature, Gaarindor): per-button login-page
                        // visibility. Persisted via the standard plugin config endpoint —
                        // no step-up gate needed because it's a purely cosmetic UI toggle.
                        var hideTwoFaSaveEl = page.querySelector('#cfgHideBuiltInTwoFactorButton');
                        c.HideBuiltInTwoFactorButton = hideTwoFaSaveEl ? hideTwoFaSaveEl.checked : false;
                        var hidePasskeySaveEl = page.querySelector('#cfgHideBuiltInPasskeyButton');
                        c.HideBuiltInPasskeyButton = hidePasskeySaveEl ? hidePasskeySaveEl.checked : false;
                        // [#247] Also a UI-only toggle, saved the same way.
                        var hideSetupSsoSaveEl = page.querySelector('#cfgHideTwoFactorSetupForSsoUsers');
                        c.HideTwoFactorSetupForSsoUsers = hideSetupSsoSaveEl ? hideSetupSsoSaveEl.checked : false;
                        // v2.5.0: persist hardening toggles through the gated endpoint.
                        // Broader plugin config (other fields) still posts to the
                        // standard /Plugins/{guid}/Configuration endpoint. Keep
                        // StepUpWindowSeconds so the HardeningConfig POST can pass
                        // it through unchanged. [#374] Only that number: the whole
                        // object would keep typed SMS header values on the page.
                        _stepUpWindowSeconds = c.StepUpWindowSeconds;
                        // [v2.5.8] (issue #57, lorenatkin): route the main config
                        // POST through stepUpFetch so the v2.5.6
                        // PluginConfigStepUpFilter's 403 + stepUpRequired response
                        // triggers the existing step-up modal. Previously this
                        // call used ApiClient.updatePluginConfiguration, which is
                        // Jellyfin's built-in wrapped fetch — it doesn't know
                        // about stepUpRequired and silently rejected, so admins
                        // who'd enabled StepUpLevel saw "save" do nothing with
                        // no UI prompt to verify. stepUpFetch hits the same URL
                        // Jellyfin's ApiClient would; the filter installed on
                        // that route fires identically.
                        return savePluginConfig(c).then(function(r) {
                            if (r.ok) {
                                // [#345] The step-up modal caches whether passkeys
                                // are allowed, and this save may have changed it.
                                _stepUpFactorsPromise = null;
                                noteSmsLimits(c);
                                return refreshSmsHeaders(c.SmsGatewayHeaders).then(function() { return true; });
                            }
                            // Nothing was saved, and the form keeps what the
                            // admin set: no reload, no box put back.
                            return refusedSaveText(r).then(function(refusal) {
                                if (refusal && refusalBox) {
                                    refusalBox.textContent = refusal;
                                    refusalBox.style.display = '';
                                    return false;
                                }
                                // [#374] Or the SMS headers, shown next to them too.
                                return smsSaveErrorText(r).then(function(smsRefusal) {
                                    var s = page.querySelector('#saveStatus');
                                    s.style.color = '#f44336';
                                    s.textContent = '✗ ' + (refusal || smsRefusal || proxyError(r) || (_tr('tfa.admin.settings.save_failed', 'Save failed (HTTP ') + r.status + ')'));
                                    setTimeout(function() { s.style.color = ''; s.textContent = ''; }, 5000);
                                    return false;
                                });
                            });
                        });
                    }).catch(function(e) {
                        // [#374] A read or a save that got no answer: the
                        // status line says so, and the hardening fields wait.
                        return failureMessage(e).then(function(why) {
                            var s = page.querySelector('#saveStatus');
                            s.style.color = '#f44336';
                            s.textContent = '✗ ' + _tr('tfa.admin.common.save_failed', 'Save failed') + (why ? ': ' + why : '');
                            setTimeout(function() { s.style.color = ''; s.textContent = ''; }, 5000);
                            return false;
                        });
                    }).then(function(saved) {
                        // A refused save is on screen; the hardening fields wait
                        // for a save that goes through.
                        if (!saved) return;
                        // v2.5.0: also persist hardening fields via the gated endpoint.
                        // This lets the server enforce a step-up gate on these specific fields.
                        var indefEl = page.querySelector('#cfgAllowIndefiniteTrust');
                        var hardening = {
                            RequireTwoFactorToDisable: page.querySelector('#cfgRequire2faToDisable').checked,
                            // [v2.5.8] (bug found during #57 smoke test): send
                            // the enum NAME, not parseInt() of it. See the
                            // matching load handler comment above.
                            StepUpLevel: page.querySelector('#cfgStepUpLevel').value || 'Off',
                            StepUpWindowSeconds: _stepUpWindowSeconds || 300,
                            AllowIndefiniteTrust: indefEl ? indefEl.checked : false,
                        };
                        return stepUpFetch('TwoFactorAuth/Admin/HardeningConfig', {
                            method: 'POST',
                            headers: getHeaders(),
                            body: JSON.stringify(hardening),
                        }).catch(function() {
                            // [#374] No answer reads as an endpoint error: the
                            // other settings went through.
                            return { ok: false, status: 0 };
                        }).then(function(r) {
                            var s = page.querySelector('#saveStatus');
                            var replaced = proxyError(r);
                            if (r.ok || r.status === 200) {
                                s.style.color = '#4caf50';
                                s.textContent = '✓ ' + _tr('tfa.admin.settings.saved', 'Saved');
                            } else if (replaced) {
                                s.style.color = '#f44336';
                                s.textContent = '✗ ' + replaced;
                            } else if (r.status === 403) {
                                s.style.color = '#ff9800';
                                s.textContent = '⚠ ' + _tr('tfa.admin.settings.saved_partial_stepup', 'Other settings saved; hardening config requires step-up verification.');
                            } else {
                                s.style.color = '#f44336';
                                s.textContent = '✓ ' + _tr('tfa.admin.settings.saved_with_hardening_error', 'Settings saved (hardening config endpoint error — check server log)');
                            }
                            setTimeout(function() { s.style.color = ''; s.textContent = ''; }, 3500);
                        });
                    }).finally(function() {
                        setSmsSaving(false);
                    });
                });
                var _stepUpWindowSeconds = null;

                // ---- v2.5.0: BACKUP & RESTORE ----
                document.getElementById('btnExportConfigOnly')?.addEventListener('click', async () => {
                    try {
                        const resp = await stepUpFetch(ApiClient.getUrl('TwoFactorAuth/Config/Export?includeSecrets=false'), { method: 'GET' });
                        if (!resp.ok) throw new Error(proxyError(resp) || ('HTTP ' + resp.status));
                        const blob = await resp.blob();
                        const link = document.createElement('a');
                        link.href = URL.createObjectURL(blob);
                        link.download = '2fa-export-config-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json';
                        document.body.appendChild(link); link.click(); link.remove();
                    } catch (e) { console.error('export failed', e); alert(_tr('tfa.admin.backup.export_failed', 'Export failed:') + ' ' + e.message); }
                });

                document.getElementById('btnExportFull')?.addEventListener('click', async () => {
                    const pass = prompt(_tr('tfa.admin.backup.prompt_passphrase', 'Set a passphrase (>=8 chars). You will need this exact passphrase to restore.'));
                    if (!pass || pass.length < 8) { alert(_tr('tfa.admin.backup.passphrase_too_short', 'Passphrase must be at least 8 characters')); return; }
                    try {
                        const url = ApiClient.getUrl('TwoFactorAuth/Config/Export?includeSecrets=true');
                        const resp = await stepUpFetch(url, {
                            method: 'GET',
                            headers: Object.assign({}, getHeaders(), { 'X-Export-Passphrase': pass })
                        });
                        if (!resp.ok) {
                            const replaced = proxyError(resp);
                            if (replaced) throw new Error(replaced);
                            const txt = await resp.text();
                            throw new Error('HTTP ' + resp.status + ': ' + txt);
                        }
                        const blob = await resp.blob();
                        const link = document.createElement('a');
                        link.href = URL.createObjectURL(blob);
                        link.download = '2fa-export-full-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json';
                        document.body.appendChild(link); link.click(); link.remove();
                    } catch (e) { alert(_tr('tfa.admin.backup.export_failed', 'Export failed:') + ' ' + e.message); }
                });

                document.getElementById('btnImportConfig')?.addEventListener('click', async () => {
                    const envText = document.getElementById('importEnvelope').value.trim();
                    const passphraseEl = document.getElementById('importPassphrase');
                    const passphrase = passphraseEl.value;
                    if (!envText) { alert(_tr('tfa.admin.backup.need_envelope', 'Paste an export envelope first')); return; }
                    const resultEl = document.getElementById('importResult');
                    resultEl.innerHTML = escapeHtml(_tr('tfa.admin.import_in_progress', 'Importing…'));
                    try {
                        // [#374] The session header goes along, as with every
                        // other admin call: without it the server turns the
                        // import away before any step-up prompt. The passphrase
                        // leaves its box once it is in the request. The result
                        // box is a status region; a failure is an alert in it.
                        const request = {
                            method: 'POST',
                            headers: Object.assign(getHeaders(), { 'Content-Type': 'application/json' }),
                            body: JSON.stringify({ envelope: envText, passphrase: passphrase || null })
                        };
                        passphraseEl.value = '';
                        const resp = await stepUpFetch(ApiClient.getUrl('TwoFactorAuth/Config/Import'), request);
                        const data = await resp.json().catch(() => ({}));
                        if (!resp.ok) {
                            resultEl.innerHTML = '<span role="alert" style="color:#d9534f">' + escapeHtml(_tr('tfa.admin.import_failed', 'Failed:')) + ' ' + escapeHtml(data.message || proxyError(resp) || _tr('tfa.admin.common.unknown_error', 'unknown error')) + '</span>';
                            return;
                        }
                        // [#374] A shareable import always leaves the SMS gateway
                        // off; that warning reads in the admin's language, others
                        // as the server wrote them.
                        const warnings = (Array.isArray(data.warnings) ? data.warnings : []).map(w => w === 'SMS gateway disabled. Review its address and credentials before enabling it.'
                            ? _tr('tfa.admin.import_sms_disabled', 'SMS gateway disabled. Review its address and credentials before enabling it.')
                            : String(w));
                        resultEl.innerHTML = '<span style="color:#5cb85c">' + escapeHtml(_tr('tfa.admin.import_applied', 'Import applied.')) + '</span>' +
                            (warnings.length > 0 ? '<ul style="margin:6px 0;padding-left:18px;color:#f0ad4e;">' +
                                warnings.map(w => '<li>' + escapeHtml(w) + '</li>').join('') + '</ul>' : '');
                        // The form still shows the settings from before the
                        // import: a Save now would write them back, the SMS
                        // gateway switch included.
                        loadSettings();
                    } catch (e) { resultEl.innerHTML = '<span role="alert" style="color:#d9534f">' + escapeHtml(_tr('tfa.admin.import_network_error', 'Network error:')) + ' ' + escapeHtml(e.message) + '</span>'; }
                });

                // ---- v2.0 SSO PROVIDERS ----
                var ssoPresets = [];
                var ssoEditingId = null;
                // Discovery URL the edited provider was loaded with. The server
                // removes the provider's account links when it changes.
                var ssoEditingDiscoveryUrl = '';
                // Mirrors OidcService.SameDiscoveryUrl: only surrounding
                // whitespace and the case of the scheme and host are ignored.
                function canonicalDiscoveryUrl(raw) {
                    var v = String(raw || '').trim();
                    var m = /^([a-z][a-z0-9+.-]*:\/\/[^\/?#]*)(.*)$/i.exec(v);
                    return m ? m[1].toLowerCase() + m[2] : v;
                }
                function loadSso() {
                    var loadPresetsP = ssoPresets.length
                        ? Promise.resolve(ssoPresets)
                        : apiGet('TwoFactorAuth/Oidc/Presets').then(function(p) { ssoPresets = p || []; return ssoPresets; });
                    loadPresetsP.then(function() {
                        var sel = page.querySelector('#ssoPreset');
                        sel.innerHTML = ssoPresets.map(function(p) {
                            return '<option value="' + escapeHtml(p.key || p.Key) + '">' + escapeHtml(p.displayName || p.DisplayName) + '</option>';
                        }).join('');
                    });
                    apiGet('TwoFactorAuth/Oidc/Providers').then(function(rows) {
                        var body = page.querySelector('#ssoBody');
                        if (!rows || !rows.length) {
                            body.innerHTML = '<tr><td colspan="5" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.sso.empty', 'No providers yet. Click "Add provider" to set one up.')) + '</td></tr>';
                            return;
                        }
                        var tEnabled = _tr('tfa.admin.sso.status_enabled', 'enabled');
                        var tDisabled = _tr('tfa.admin.sso.status_disabled', 'disabled');
                        var tEdit = _tr('tfa.admin.sso.btn_edit', 'Edit');
                        var tDelete = _tr('tfa.admin.sso.btn_delete', 'Delete');
                        var tIdPrefix = _tr('tfa.admin.sso.id_prefix', 'id:');
                        body.innerHTML = rows.map(function(p) {
                            var status = p.enabled ? '<span class="tfa-badge on">' + escapeHtml(tEnabled) + '</span>' : '<span class="tfa-badge off">' + escapeHtml(tDisabled) + '</span>';
                            return '<tr>'
                                + '<td><strong>' + escapeHtml(p.displayName) + '</strong><br/><span style="font-size:11px;color:#888;">' + escapeHtml(tIdPrefix) + ' ' + escapeHtml(p.id) + '</span></td>'
                                + '<td>' + escapeHtml(p.preset || '') + '</td>'
                                + '<td style="font-family:monospace;font-size:12px;">' + escapeHtml((p.clientId || '').slice(0,18)) + (p.clientId && p.clientId.length > 18 ? '…' : '') + '</td>'
                                + '<td>' + status + '</td>'
                                + '<td><button class="tfa-btn" data-sso-edit="' + escapeHtml(p.id) + '">' + escapeHtml(tEdit) + '</button> '
                                + '<button class="tfa-btn tfa-btn-danger" data-sso-del="' + escapeHtml(p.id) + '">' + escapeHtml(tDelete) + '</button></td>'
                                + '</tr>';
                        }).join('');
                        body.querySelectorAll('[data-sso-edit]').forEach(function(b) {
                            b.addEventListener('click', function() { editSsoProvider(b.dataset.ssoEdit, rows); });
                        });
                        body.querySelectorAll('[data-sso-del]').forEach(function(b) {
                            b.addEventListener('click', function() {
                                if (!confirm(_tr('tfa.admin.sso.confirm_delete', 'Delete this OIDC provider? Users linked to it will lose the link.'))) return;
                                apiDelete('TwoFactorAuth/Oidc/Providers/' + encodeURIComponent(b.dataset.ssoDel)).then(loadSso).catch(function(err) {
                                    failureMessage(err).then(function(why) {
                                        alert(_tr('tfa.admin.common.error', 'An error occurred. Check that step-up is satisfied.') + (why ? '\n' + why : ''));
                                    });
                                });
                            });
                        });
                    }).catch(function() {
                        page.querySelector('#ssoBody').innerHTML = '<tr><td colspan="5" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.sso.load_failed', 'Failed to load providers')) + '</td></tr>';
                    });
                }
                // [v2.5.10] (#65/#66) library list cache + role-map editor.
                var ssoLibrariesCache = null;
                // [v2.5.13] (#93) user-list cache + template-user dropdown population.
                var ssoUsersCache = null;
                function loadSsoUsersOnce() {
                    if (ssoUsersCache) return Promise.resolve(ssoUsersCache);
                    return ApiClient.getUsers().then(function(users) {
                        ssoUsersCache = (users || []).map(function(u) {
                            return { id: u.Id || '', name: u.Name || '(unnamed)' };
                        }).filter(function(x) { return x.id; });
                        return ssoUsersCache;
                    }).catch(function() { ssoUsersCache = []; return ssoUsersCache; });
                }
                function populateTemplateUserSelect(selectedId) {
                    var sel = page.querySelector('#ssoTemplateUser');
                    if (!sel) return Promise.resolve();
                    return loadSsoUsersOnce().then(function(users) {
                        var opts = ['<option value="">' + _tr('tfa.admin.sso.template_user_default', '(Jellyfin defaults)') + '</option>'];
                        users.forEach(function(u) {
                            opts.push('<option value="' + u.id + '">' + (u.name || '').replace(/</g, '&lt;') + '</option>');
                        });
                        sel.innerHTML = opts.join('');
                        sel.value = selectedId || '';
                    });
                }
                function loadLibrariesOnce() {
                    if (ssoLibrariesCache) return Promise.resolve(ssoLibrariesCache);
                    return ApiClient.getVirtualFolders().then(function(folders) {
                        ssoLibrariesCache = (folders || []).map(function(f) {
                            return { id: f.ItemId || f.Id || '', name: f.Name || '(unnamed)' };
                        }).filter(function(x) { return x.id; });
                        return ssoLibrariesCache;
                    }).catch(function() { ssoLibrariesCache = []; return ssoLibrariesCache; });
                }
                function addRoleLibRow(role, libraryIdsCsv) {
                    var wrap = page.querySelector('#ssoRoleLibRows');
                    if (!wrap) return;
                    var selected = (libraryIdsCsv || '').split(',').map(function(s){ return s.trim(); }).filter(Boolean);
                    var row = document.createElement('div');
                    row.className = 'tfa-rolemap-row';
                    row.style.cssText = 'display:flex;gap:8px;align-items:flex-start;flex-wrap:wrap;border:1px solid rgba(255,255,255,0.08);padding:8px;border-radius:6px;';
                    var roleInput = document.createElement('input');
                    roleInput.type = 'text';
                    roleInput.className = 'tfa-input tfa-rolemap-role';
                    roleInput.style.width = '180px';
                    roleInput.placeholder = _tr('tfa.admin.sso.ph_role', 'role / group name');
                    roleInput.value = role || '';
                    var sel = document.createElement('select');
                    sel.multiple = true;
                    sel.className = 'tfa-input tfa-rolemap-libs';
                    sel.style.cssText = 'min-width:220px;min-height:84px;';
                    (ssoLibrariesCache || []).forEach(function(lib) {
                        var opt = document.createElement('option');
                        opt.value = lib.id;
                        opt.textContent = lib.name;
                        if (selected.indexOf(lib.id) !== -1) opt.selected = true;
                        sel.appendChild(opt);
                    });
                    var rm = document.createElement('button');
                    rm.type = 'button';
                    rm.className = 'tfa-btn tfa-btn-danger';
                    rm.textContent = _tr('tfa.admin.common.remove', 'Remove');
                    rm.addEventListener('click', function() { if (row.parentNode) row.parentNode.removeChild(row); });
                    row.appendChild(roleInput);
                    row.appendChild(sel);
                    row.appendChild(rm);
                    wrap.appendChild(row);
                }
                function renderRoleLibRows(mappings) {
                    var wrap = page.querySelector('#ssoRoleLibRows');
                    if (wrap) wrap.innerHTML = '';
                    (mappings || []).forEach(function(m) {
                        addRoleLibRow(m.role || m.Role || '', m.libraryIds || m.LibraryIds || '');
                    });
                }
                function collectRoleLibMappings() {
                    var out = [];
                    var rows = page.querySelectorAll('#ssoRoleLibRows .tfa-rolemap-row');
                    Array.prototype.forEach.call(rows, function(row) {
                        var roleEl = row.querySelector('.tfa-rolemap-role');
                        var role = (roleEl ? roleEl.value : '').trim();
                        if (!role) return;
                        var sel = row.querySelector('.tfa-rolemap-libs');
                        var ids = [];
                        if (sel) Array.prototype.forEach.call(sel.selectedOptions, function(o) { ids.push(o.value); });
                        out.push({ Role: role, LibraryIds: ids.join(',') });
                    });
                    return out;
                }
                function toggleSsoConditionalRows() {
                    var picRow = page.querySelector('#ssoPictureClaimRow');
                    var picOn = page.querySelector('#ssoSyncPicture');
                    if (picRow && picOn) picRow.style.display = picOn.checked ? '' : 'none';
                    var rlSec = page.querySelector('#ssoRoleLibSection');
                    var rlOn = page.querySelector('#ssoApplyRoleLib');
                    if (rlSec && rlOn) rlSec.style.display = rlOn.checked ? '' : 'none';
                }
                function showSsoForm(prov) {
                    page.querySelector('#ssoFormSection').style.display = 'block';
                    page.querySelector('#ssoFormTitle').textContent = prov ? (_tr('tfa.admin.sso.form_title_edit', 'Edit') + ' ' + prov.displayName) : _tr('tfa.admin.sso.form_title_new', 'New provider');
                    page.querySelector('#ssoDisplay').value = prov ? (prov.displayName || '') : '';
                    // [v2.5.14] (#94) Callback URL + editable slug — only meaningful
                    // for an existing provider (a new one has no slug/URL yet).
                    var cbRow = page.querySelector('#ssoCallbackRow');
                    var slugRow = page.querySelector('#ssoSlugRow');
                    var cbUrlEl = page.querySelector('#ssoCallbackUrl');
                    var slugEl = page.querySelector('#ssoCallbackSlug');
                    if (cbRow) cbRow.style.display = prov ? '' : 'none';
                    if (slugRow) slugRow.style.display = prov ? '' : 'none';
                    if (cbUrlEl) cbUrlEl.value = prov ? (prov.callbackUrl || '') : '';
                    if (slugEl) slugEl.value = prov ? (prov.callbackSlug || prov.id || '') : '';
                    page.querySelector('#ssoPreset').value = prov ? (prov.preset || 'generic') : 'generic';
                    page.querySelector('#ssoDiscovery').value = prov ? (prov.discoveryUrl || '') : '';
                    page.querySelector('#ssoClientId').value = prov ? (prov.clientId || '') : '';
                    page.querySelector('#ssoClientSecret').value = '';
                    page.querySelector('#ssoScopes').value = prov ? (prov.scopes || 'openid profile email') : 'openid profile email';
                    page.querySelector('#ssoUsernameClaim').value = prov ? (prov.usernameClaim || 'preferred_username') : 'preferred_username';
                    page.querySelector('#ssoAcr').value = prov ? (prov.acrValues || '') : '';
                    page.querySelector('#ssoAllowedGroups').value = prov ? (prov.allowedGroups || '') : '';
                    page.querySelector('#ssoAdminGroups').value = prov ? (prov.adminGroups || '') : '';
                    // [v2.5.13] (#96) admin-elevation opt-in + (#93) template user.
                    var elevEl = page.querySelector('#ssoAllowAdminElevation');
                    if (elevEl) elevEl.checked = prov ? !!prov.allowAdminGroupElevation : false;
                    populateTemplateUserSelect(prov ? (prov.templateUserId || '') : '');
                    page.querySelector('#ssoAutoCreate').checked = prov ? !!prov.autoCreateUsers : false;
                    page.querySelector('#ssoLinkExistingUsername').checked = prov ? !!prov.linkExistingUsersByUsername : false;
                    // [v2.5.14] (#100) force-password-on-onboarding opt-in.
                    var forcePwEl = page.querySelector('#ssoForcePassword');
                    if (forcePwEl) forcePwEl.checked = prov ? !!prov.forcePasswordSetup : false;
                    page.querySelector('#ssoRequireMfa').checked = prov ? !!prov.requireIdpMfa : false;
                    // [#134] RP-initiated logout opt-in + optional return URL.
                    var rpLogoutEl = page.querySelector('#ssoRpLogout');
                    if (rpLogoutEl) rpLogoutEl.checked = prov ? !!prov.rpInitiatedLogoutEnabled : false;
                    var rpRedirectEl = page.querySelector('#ssoRpLogoutRedirect');
                    if (rpRedirectEl) rpRedirectEl.value = (prov && prov.rpInitiatedLogoutRedirectUri) || '';
                    page.querySelector('#ssoBypass2fa').checked = prov ? prov.bypassPluginTwoFa !== false : true;
                    page.querySelector('#ssoEnabled').checked = prov ? prov.enabled !== false : true;
                    // [v2.5.13] (#97) show built-in button toggle (default on).
                    var showBtnEl = page.querySelector('#ssoShowButton');
                    if (showBtnEl) showBtnEl.checked = prov ? prov.showLoginButton !== false : true;
                    // [#297] send the login page straight to this provider (default off).
                    var autoRedirectEl = page.querySelector('#ssoAutoRedirect');
                    if (autoRedirectEl) autoRedirectEl.checked = prov ? !!prov.autoRedirect : false;
                    page.querySelector('#ssoForceHttps').checked = prov ? !!prov.forceHttps : false;
                    // [v2.5.7] (issue #54): per-provider SSRF-guard opt-out.
                    var allowPrivEl = page.querySelector('#ssoAllowPrivate');
                    if (allowPrivEl) allowPrivEl.checked = prov ? !!prov.allowPrivateNetworks : false;
                    // [v2.5.15] (#103): operator SSRF allowlist.
                    var addCidrsEl = page.querySelector('#ssoAdditionalCidrs');
                    if (addCidrsEl) addCidrsEl.value = prov ? (prov.additionalAllowedCidrs || '') : '';
                    // [v2.5.10] force account chooser.
                    page.querySelector('#ssoPromptSelect').checked = prov ? !!prov.promptSelectAccount : false;
                    page.querySelector('#ssoOmitPromptLogin').checked = prov ? !!prov.omitPromptLogin : false;
                    // [v2.5.10] (#66) profile-picture sync.
                    page.querySelector('#ssoSyncPicture').checked = prov ? !!prov.syncProfilePicture : false;
                    page.querySelector('#ssoPictureClaim').value = prov ? (prov.pictureClaim || 'picture') : 'picture';
                    // [v2.5.11] (#70) configurable email claim + auto-fill.
                    var emClaimEl = page.querySelector('#ssoEmailClaim');
                    if (emClaimEl) emClaimEl.value = prov ? (prov.emailClaim || 'email') : 'email';
                    var syncEmailEl = page.querySelector('#ssoSyncEmail');
                    if (syncEmailEl) syncEmailEl.checked = prov ? prov.syncEmailFromClaim !== false : true;
                    // [v2.5.11] (#69) custom login-button text + icon.
                    var btnTextEl = page.querySelector('#ssoButtonText');
                    if (btnTextEl) btnTextEl.value = prov ? (prov.buttonText || '') : '';
                    var btnIconEl = page.querySelector('#ssoButtonIcon');
                    if (btnIconEl) btnIconEl.value = prov ? (prov.buttonIconUrl || '') : '';
                    // [v2.5.10] (#65) role→library access.
                    page.querySelector('#ssoApplyRoleLib').checked = prov ? !!prov.applyRoleLibraryAccess : false;
                    loadLibrariesOnce().then(function() {
                        renderRoleLibRows(prov ? (prov.roleLibraryMappings || []) : []);
                        toggleSsoConditionalRows();
                    });
                    ssoEditingId = prov ? prov.id : null;
                    ssoEditingDiscoveryUrl = prov ? (prov.discoveryUrl || '') : '';
                    updateSsoHint();
                }
                function editSsoProvider(id, rows) {
                    var prov = (rows || []).find(function(r) { return r.id === id; });
                    if (!prov) return;
                    showSsoForm(prov);
                }
                function updateSsoHint() {
                    var key = page.querySelector('#ssoPreset').value;
                    var hint = (ssoPresets || []).find(function(p) { return (p.key || p.Key) === key; });
                    var box = page.querySelector('#ssoSetupHint');
                    if (hint && (hint.setupHint || hint.SetupHint)) {
                        box.style.display = 'block';
                        box.textContent = hint.setupHint || hint.SetupHint;
                        // Pre-fill discovery / scopes / username claim if blank
                        var d = page.querySelector('#ssoDiscovery');
                        if (!d.value) d.value = hint.discoveryUrl || hint.DiscoveryUrl || '';
                        var s = page.querySelector('#ssoScopes');
                        if (!s.value) s.value = hint.scopes || hint.Scopes || 'openid profile email';
                        var u = page.querySelector('#ssoUsernameClaim');
                        if (!u.value) u.value = hint.usernameClaim || hint.UsernameClaim || 'preferred_username';
                    } else {
                        box.style.display = 'none';
                    }
                }
                page.querySelector('#ssoAddBtn').addEventListener('click', function() { showSsoForm(null); });
                page.querySelector('#ssoCancelBtn').addEventListener('click', function() {
                    page.querySelector('#ssoFormSection').style.display = 'none';
                });
                // [v2.5.14] (#94) Copy the callback/redirect URL to the clipboard.
                var copyCbBtn = page.querySelector('#ssoCopyCallbackBtn');
                if (copyCbBtn) copyCbBtn.addEventListener('click', function() {
                    var el = page.querySelector('#ssoCallbackUrl');
                    if (!el || !el.value) return;
                    try {
                        if (navigator.clipboard && navigator.clipboard.writeText) {
                            navigator.clipboard.writeText(el.value);
                        } else {
                            el.removeAttribute('readonly'); el.select(); document.execCommand('copy'); el.setAttribute('readonly', '');
                        }
                        var orig = copyCbBtn.textContent;
                        copyCbBtn.textContent = '✓';
                        setTimeout(function() { copyCbBtn.textContent = orig; }, 1200);
                    } catch (e) {}
                });
                page.querySelector('#ssoPreset').addEventListener('change', updateSsoHint);
                // [v2.5.10] (#65/#66) conditional-row visibility + add-mapping.
                page.querySelector('#ssoSyncPicture').addEventListener('change', toggleSsoConditionalRows);
                page.querySelector('#ssoApplyRoleLib').addEventListener('change', toggleSsoConditionalRows);
                page.querySelector('#ssoAddRoleMapBtn').addEventListener('click', function() { addRoleLibRow('', ''); });
                page.querySelector('#ssoSaveBtn').addEventListener('click', function() {
                    var body = {
                        DisplayName: page.querySelector('#ssoDisplay').value.trim(),
                        Preset: page.querySelector('#ssoPreset').value,
                        DiscoveryUrl: page.querySelector('#ssoDiscovery').value.trim(),
                        ClientId: page.querySelector('#ssoClientId').value.trim(),
                        ClientSecret: page.querySelector('#ssoClientSecret').value,
                        Scopes: page.querySelector('#ssoScopes').value.trim() || 'openid profile email',
                        UsernameClaim: page.querySelector('#ssoUsernameClaim').value.trim() || 'preferred_username',
                        AcrValues: page.querySelector('#ssoAcr').value.trim(),
                        AllowedGroups: page.querySelector('#ssoAllowedGroups').value.trim(),
                        AdminGroups: page.querySelector('#ssoAdminGroups').value.trim(),
                        // [v2.5.13] (#96) admin-elevation opt-in + (#93) template user.
                        AllowAdminGroupElevation: (page.querySelector('#ssoAllowAdminElevation') || {}).checked === true,
                        TemplateUserId: (page.querySelector('#ssoTemplateUser') ? page.querySelector('#ssoTemplateUser').value : ''),
                        AutoCreateUsers: page.querySelector('#ssoAutoCreate').checked,
                        LinkExistingUsersByUsername: page.querySelector('#ssoLinkExistingUsername').checked,
                        // [v2.5.14] (#100) force-password-on-onboarding opt-in.
                        ForcePasswordSetup: (page.querySelector('#ssoForcePassword') || {}).checked === true,
                        RequireIdpMfa: page.querySelector('#ssoRequireMfa').checked,
                        RpInitiatedLogoutEnabled: (page.querySelector('#ssoRpLogout') || {}).checked === true,
                        RpInitiatedLogoutRedirectUri: ((page.querySelector('#ssoRpLogoutRedirect') || {}).value || '').trim(),
                        BypassPluginTwoFa: page.querySelector('#ssoBypass2fa').checked,
                        Enabled: page.querySelector('#ssoEnabled').checked,
                        // [v2.5.13] (#97) show built-in button on login page.
                        ShowLoginButton: (page.querySelector('#ssoShowButton') ? page.querySelector('#ssoShowButton').checked : true),
                        // [#297] send the login page straight to this provider.
                        AutoRedirect: (page.querySelector('#ssoAutoRedirect') || {}).checked === true,
                        ForceHttps: page.querySelector('#ssoForceHttps').checked,
                        // [v2.5.7] (issue #54): per-provider SSRF-guard opt-out.
                        AllowPrivateNetworks: (page.querySelector('#ssoAllowPrivate') || {}).checked === true,
                        // [v2.5.15] (#103): operator SSRF allowlist.
                        AdditionalAllowedCidrs: (page.querySelector('#ssoAdditionalCidrs') ? page.querySelector('#ssoAdditionalCidrs').value.trim() : ''),
                        // [v2.5.10] force account chooser (prompt=select_account).
                        PromptSelectAccount: page.querySelector('#ssoPromptSelect').checked,
                        OmitPromptLogin: page.querySelector('#ssoOmitPromptLogin').checked,
                        // [v2.5.10] (#66) profile-picture sync + (#65) role→library access.
                        SyncProfilePicture: page.querySelector('#ssoSyncPicture').checked,
                        PictureClaim: page.querySelector('#ssoPictureClaim').value.trim() || 'picture',
                        ApplyRoleLibraryAccess: page.querySelector('#ssoApplyRoleLib').checked,
                        RoleLibraryMappings: collectRoleLibMappings(),
                        // [v2.5.11] (#70) configurable email claim + auto-fill.
                        EmailClaim: (page.querySelector('#ssoEmailClaim') ? page.querySelector('#ssoEmailClaim').value.trim() : '') || 'email',
                        SyncEmailFromClaim: (page.querySelector('#ssoSyncEmail') || {}).checked === true,
                        // [v2.5.11] (#69) custom login-button text + icon.
                        ButtonText: (page.querySelector('#ssoButtonText') ? page.querySelector('#ssoButtonText').value.trim() : ''),
                        ButtonIconUrl: (page.querySelector('#ssoButtonIcon') ? page.querySelector('#ssoButtonIcon').value.trim() : ''),
                        // [v2.5.14] (#94) Only send the slug when editing — pre-filled
                        // with the current slug, so an untouched value is a no-op
                        // rename on the server. Blank on create (slug derives from
                        // the display name).
                        CallbackSlug: (ssoEditingId && page.querySelector('#ssoCallbackSlug')) ? page.querySelector('#ssoCallbackSlug').value.trim() : '',
                    };
                    if (!body.DisplayName) { alert(_tr('tfa.admin.sso.alert_display_required', 'Display name is required.')); return; }
                    if (!body.ClientId) { alert(_tr('tfa.admin.sso.alert_client_id_required', 'Client ID is required.')); return; }
                    if (ssoEditingId
                        && canonicalDiscoveryUrl(body.DiscoveryUrl) !== canonicalDiscoveryUrl(ssoEditingDiscoveryUrl)
                        && !confirm(_tr('tfa.admin.sso.confirm_discovery_change', 'Change the discovery URL? This provider\'s existing account links will stop working, and each user will have to link again from their Setup page. Users who can only sign in through this provider, including accounts it created (they have a random password), first need another way in: a password reset by you or by email, if enabled.'))) return;
                    var status = page.querySelector('#ssoSaveStatus');
                    status.style.color = '#888'; status.textContent = _tr('tfa.admin.common.saving', 'Saving…');
                    var p = ssoEditingId
                        ? stepUpFetch(ApiClient.serverAddress() + '/TwoFactorAuth/Oidc/Providers/' + encodeURIComponent(ssoEditingId),
                            { method: 'PUT', headers: getHeaders(), body: JSON.stringify(body) })
                        : stepUpFetch(ApiClient.serverAddress() + '/TwoFactorAuth/Oidc/Providers',
                            { method: 'POST', headers: getHeaders(), body: JSON.stringify(body) });
                    p.then(function(r) {
                        if (!r.ok) throw r;
                        return r.json().catch(function() { return {}; });
                    }).then(function(res) {
                        status.style.color = '#4caf50'; status.textContent = '✓ ' + _tr('tfa.admin.settings.saved', 'Saved');
                        setTimeout(function() { status.textContent = ''; }, 2000);
                        page.querySelector('#ssoFormSection').style.display = 'none';
                        // [v2.5.14] (#94) If the callback slug was renamed, the IdP's
                        // redirect_uri no longer matches — make the admin update it.
                        if (res && res.renamed && res.callbackUrl) {
                            alert(_tr('tfa.admin.sso.alert_slug_renamed',
                                'Callback slug renamed. Update the redirect URI at your identity provider to:\n\n')
                                + res.callbackUrl);
                        }
                        loadSso();
                    }).catch(function(err) {
                        failureMessage(err).then(function(why) {
                            status.style.color = '#f44336';
                            status.textContent = '✗ ' + _tr('tfa.admin.common.save_failed', 'Save failed') + (why ? ': ' + why : '');
                            console.error('[2FA] SSO save:', why || err);
                        });
                    });
                });

                // ---- v2.0 IP BANS ----
                function loadBans() {
                    apiGet('TwoFactorAuth/IpBans').then(function(rows) {
                        var body = page.querySelector('#bansBody');
                        if (!rows || !rows.length) {
                            body.innerHTML = '<tr><td colspan="6" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.no_active_bans', 'No active bans')) + '</td></tr>';
                            return;
                        }
                        var tUnban = _tr('tfa.admin.bans.btn_unban', 'Unban');
                        body.innerHTML = rows.map(function(b) {
                            return '<tr>'
                                + '<td style="font-family:monospace;">' + escapeHtml(b.ip || b.Ip) + '</td>'
                                + '<td style="font-size:12px;">' + new Date(b.bannedAt || b.BannedAt).toLocaleString() + '</td>'
                                + '<td style="font-size:12px;">' + new Date(b.expiresAt || b.ExpiresAt).toLocaleString() + '</td>'
                                + '<td>' + escapeHtml(b.source || b.Source || '') + '</td>'
                                + '<td>' + escapeHtml(b.note || b.Note || '') + '</td>'
                                + '<td><button class="tfa-btn tfa-btn-success" data-unban="' + escapeHtml(b.ip || b.Ip) + '">' + escapeHtml(tUnban) + '</button></td>'
                                + '</tr>';
                        }).join('');
                        body.querySelectorAll('[data-unban]').forEach(function(btn) {
                            btn.addEventListener('click', function() {
                                // Unban is step-up gated; apiDelete prompts, and a cancelled
                                // or refused prompt lands here instead of an unhandled rejection.
                                apiDelete('TwoFactorAuth/IpBans/' + encodeURIComponent(btn.dataset.unban)).then(loadBans).catch(function(err) {
                                    failureMessage(err).then(function(why) {
                                        alert(_tr('tfa.admin.common.error', 'An error occurred. Check that step-up is satisfied.') + (why ? '\n' + why : ''));
                                    });
                                });
                            });
                        });
                    }).catch(function() {
                        page.querySelector('#bansBody').innerHTML = '<tr><td colspan="6" class="tfa-empty">' + escapeHtml(_tr('tfa.admin.common.failed_to_load', 'Failed to load')) + '</td></tr>';
                    });
                }
                page.querySelector('#banAddBtn').addEventListener('click', function() {
                    var ip = page.querySelector('#banIp').value.trim();
                    if (!ip) { alert(_tr('tfa.admin.bans.alert_ip_required', 'IP is required.')); return; }
                    var body = {
                        Ip: ip,
                        Note: page.querySelector('#banNote').value.trim(),
                        Hours: parseInt(page.querySelector('#banHours').value) || 24,
                    };
                    apiPost('TwoFactorAuth/IpBans', body).then(function() {
                        page.querySelector('#banIp').value = '';
                        page.querySelector('#banNote').value = '';
                        loadBans();
                    });
                });

                // Overview is the default active tab, but the tab-click handler
                // only loads its data on click. Kick off renderOverview explicitly
                // so the dashboard populates on first paint without a tab toggle.
                page.addEventListener('pageshow', function() {
                    renderOverview();
                    loadUsers();
                    _initAdminLangPicker();
                });
                document.addEventListener('DOMContentLoaded', _initAdminLangPicker);

                // v2.5.0 externalize-fix: the script tag is fetched async, so by
                // the time the IIFE finishes parsing, the SPA's pageshow event has
                // already fired. The pageshow listener above only catches
                // subsequent re-entries. Kick off the initial render directly so
                // the Overview populates on first paint. Small setTimeout lets
                // ApiClient finish initializing its auth state before we hit
                // /Dashboard/Overview (otherwise the first call can race with
                // token rehydration and get an empty response).
                //
                // v2.5.3: gate the initial render on window.tfaI18n.ready so the
                // translation bundle is loaded BEFORE _tr() calls fire. Without
                // the gate, in non-English locales the bundle fetch races
                // renderOverview and "Top action:", "of", "users", etc. return
                // the English fallback because _bundle isn't populated yet. The
                // gate plus the data-i18n-key strip inside renderOverview fixes
                // both halves of the screenshot bug (English Top-action prose +
                // stuck "読み込み中..." for score breakdown / enrollment bars).
                // tfaI18n.ready always resolves (even on bundle fetch failure)
                // so this never hangs.
                setTimeout(function() {
                    var ready = (window.tfaI18n && window.tfaI18n.ready)
                        ? window.tfaI18n.ready
                        : Promise.resolve();
                    ready.then(function() {
                        renderOverview();
                        loadUsers();
                        _initAdminLangPicker();
                    });
                }, 100);
            })();
