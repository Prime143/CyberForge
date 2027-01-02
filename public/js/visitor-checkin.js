/**
 * Shared TOMOS Public Visitor Check-In & Download Flow
 * Used by both / (index.html) and /docs (docs.html) with zero duplication.
 */
(function () {
  let cachedPolicyMode = 'optional';
  let pendingDownload = null;

  fetch('/api/public/visitor-config')
    .then((r) => (r.ok ? r.json() : { checkin_mode: 'optional' }))
    .then((cfg) => {
      if (cfg && (cfg.checkin_mode === 'required' || cfg.checkin_mode === 'optional')) {
        cachedPolicyMode = cfg.checkin_mode;
      }
    })
    .catch(() => {});

  function ensureModal() {
    if (document.getElementById('tomosVisitorModal')) return;

    const style = document.createElement('style');
    style.textContent = `
      .tv-overlay {
        position: fixed; inset: 0; background: rgba(6, 7, 10, 0.82); backdrop-filter: blur(4px);
        display: none; align-items: center; justify-content: center; padding: 1rem; z-index: 9999;
      }
      .tv-overlay.open { display: flex; }
      .tv-box {
        width: 100%; max-width: 470px; background: #141210; border: 1px solid #3d352a;
        border-top: 3px solid #22d3ee; border-radius: 8px; padding: 1.35rem; color: #f4efe6;
        font-family: 'Inter', system-ui, sans-serif; box-shadow: 0 24px 60px rgba(0,0,0,0.65);
      }
      .tv-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 0.75rem; margin-bottom: 0.75rem; }
      .tv-eyebrow { font-family: ui-monospace, monospace; font-size: 10.5px; color: #22d3ee; letter-spacing: 0.08em; text-transform: uppercase; }
      .tv-title { font-size: 17px; font-weight: 700; color: #f4efe6; margin: 0.15rem 0 0 0; }
      .tv-close { background: transparent; border: 1px solid #3a332a; color: #b8aa99; border-radius: 4px; cursor: pointer; padding: 2px 8px; font-size: 14px; }
      .tv-sub { font-size: 12.5px; color: #b8aa99; margin-bottom: 0.9rem; line-height: 1.5; }
      .tv-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.65rem; }
      .tv-field { margin-bottom: 0.65rem; }
      .tv-label { display: block; font-size: 11px; color: #d6c8b8; margin-bottom: 0.25rem; font-weight: 500; }
      .tv-input, .tv-select {
        width: 100%; background: #0c0b09; border: 1px solid #383127; border-radius: 4px;
        color: #f4efe6; font-size: 12.5px; padding: 0.48rem 0.65rem; font-family: inherit;
      }
      .tv-input:focus, .tv-select:focus { outline: none; border-color: #22d3ee; }
      .tv-consent { display: flex; align-items: flex-start; gap: 0.5rem; font-size: 11.5px; color: #b8aa99; margin: 0.45rem 0 0.9rem 0; cursor: pointer; }
      .tv-error { font-size: 12px; color: #f87171; margin-bottom: 0.65rem; display: none; }
      .tv-actions { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; justify-content: flex-end; }
      .tv-btn-primary {
        background: #d4af37; color: #090908; border: none; border-radius: 4px;
        font-weight: 700; font-size: 12.5px; padding: 0.55rem 1rem; cursor: pointer;
      }
      .tv-btn-primary:hover { background: #e6c34d; }
      .tv-btn-skip {
        background: transparent; color: #b8aa99; border: 1px solid #383127; border-radius: 4px;
        font-size: 12px; padding: 0.52rem 0.85rem; cursor: pointer;
      }
      .tv-btn-skip:hover { color: #f4efe6; border-color: #6b5e4d; }
      @media (max-width: 520px) { .tv-grid { grid-template-columns: 1fr; } }
    `;
    document.head.appendChild(style);

    const wrap = document.createElement('div');
    wrap.id = 'tomosVisitorModal';
    wrap.className = 'tv-overlay';
    wrap.innerHTML = `
      <div class="tv-box" role="dialog" aria-modal="true" aria-labelledby="tvModalTitle">
        <div class="tv-head">
          <div>
            <div class="tv-eyebrow">// TRANSPARENT EVALUATOR CHECK-IN</div>
            <h3 id="tvModalTitle" class="tv-title">Technical Documentation Access</h3>
          </div>
          <button type="button" class="tv-close" id="tvCloseBtn" aria-label="Close">&times;</button>
        </div>
        <p id="tvSubText" class="tv-sub">
          Optionally share your details so TOMOS Corporation knows which engineering teams, drone labs, or evaluators are reviewing this material.
        </p>
        <form id="tvCheckinForm">
          <div class="tv-grid">
            <div class="tv-field">
              <label class="tv-label" for="tvName">Full Name *</label>
              <input id="tvName" class="tv-input" type="text" placeholder="e.g. Aarav Sharma" required />
            </div>
            <div class="tv-field">
              <label class="tv-label" for="tvOrg">Organization / Lab / Company</label>
              <input id="tvOrg" class="tv-input" type="text" placeholder="e.g. AeroTech Robotics" />
            </div>
          </div>
          <div class="tv-grid">
            <div class="tv-field">
              <label class="tv-label" for="tvRole">Role</label>
              <select id="tvRole" class="tv-select">
                <option value="Drone / Robotics Engineer">Drone / Robotics Engineer</option>
                <option value="Defense / Aerospace Evaluator">Defense / Aerospace Evaluator</option>
                <option value="Hiring Manager / Recruiter">Hiring Manager / Recruiter</option>
                <option value="Security Researcher">Security Researcher</option>
                <option value="Student / Academia">Student / Academia</option>
                <option value="Other">Other</option>
              </select>
            </div>
            <div class="tv-field">
              <label class="tv-label" for="tvEmail">Work / Contact Email *</label>
              <input id="tvEmail" class="tv-input" type="email" placeholder="name@organization.com" required />
            </div>
          </div>
          <div class="tv-field">
            <label class="tv-label" for="tvPurpose">Evaluation Purpose (Optional)</label>
            <input id="tvPurpose" class="tv-input" type="text" placeholder="e.g. Reviewing MAVLink v2 sidecar architecture" />
          </div>
          <label class="tv-consent">
            <input id="tvConsent" type="checkbox" checked />
            <span>I consent to TOMOS Corporation recording these check-in details for transparent documentation access and follow-up.</span>
          </label>
          <div id="tvErrorBox" class="tv-error"></div>
          <div class="tv-actions">
            <button type="button" id="tvSkipBtn" class="tv-btn-skip">Continue Without Details</button>
            <button type="submit" id="tvSubmitBtn" class="tv-btn-primary">Submit &amp; Proceed</button>
          </div>
        </form>
      </div>
    `;
    document.body.appendChild(wrap);

    document.getElementById('tvCloseBtn').addEventListener('click', closeModal);
    wrap.addEventListener('click', (e) => {
      if (e.target === wrap) closeModal();
    });

    document.getElementById('tvSkipBtn').addEventListener('click', () => {
      const dl = pendingDownload;
      closeModal();
      if (dl && dl.downloadUrl) {
        triggerBrowserDownload(dl.downloadUrl);
      }
    });

    document.getElementById('tvCheckinForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('tvErrorBox');
      const submitBtn = document.getElementById('tvSubmitBtn');
      errBox.style.display = 'none';

      const payload = {
        name: document.getElementById('tvName').value.trim(),
        organization: document.getElementById('tvOrg').value.trim(),
        role: document.getElementById('tvRole').value,
        email: document.getElementById('tvEmail').value.trim(),
        purpose: document.getElementById('tvPurpose').value.trim(),
        consent_given: document.getElementById('tvConsent').checked,
        doc_id: pendingDownload ? pendingDownload.docId : null,
        doc_title: pendingDownload ? pendingDownload.docTitle : ''
      };

      const prevText = submitBtn.innerText;
      submitBtn.disabled = true;
      submitBtn.innerText = 'Recording...';

      try {
        const res = await fetch('/api/public/visitor-checkin', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.message || data.error || 'Unable to submit check-in.');
        }

        if (data.download_token) {
          try { sessionStorage.setItem('tomos_dl_token_' + (pendingDownload?.docId || 0), data.download_token); } catch (_) {}
        }

        const dl = pendingDownload;
        closeModal();
        if (dl && dl.downloadUrl) {
          const sep = dl.downloadUrl.includes('?') ? '&' : '?';
          const finalUrl = data.download_token ? `${dl.downloadUrl}${sep}dl_token=${encodeURIComponent(data.download_token)}` : dl.downloadUrl;
          triggerBrowserDownload(finalUrl);
        } else {
          alert(data.message || 'Check-in recorded. Thank you!');
        }
      } catch (err) {
        errBox.innerText = err.message;
        errBox.style.display = 'block';
      } finally {
        submitBtn.disabled = false;
        submitBtn.innerText = prevText;
      }
    });
  }

  function closeModal() {
    const m = document.getElementById('tomosVisitorModal');
    if (m) m.classList.remove('open');
  }

  function triggerBrowserDownload(url) {
    const a = document.createElement('a');
    a.href = url;
    a.setAttribute('download', '');
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  window.openVisitorCheckinModal = function (opts = null) {
    ensureModal();
    pendingDownload = opts && opts.downloadUrl ? opts : null;

    if (pendingDownload) {
      let existingToken = '';
      try { existingToken = sessionStorage.getItem('tomos_dl_token_' + (pendingDownload.docId || 0)) || ''; } catch (_) {}
      if (existingToken) {
        const sep = pendingDownload.downloadUrl.includes('?') ? '&' : '?';
        triggerBrowserDownload(`${pendingDownload.downloadUrl}${sep}dl_token=${encodeURIComponent(existingToken)}`);
        return;
      }
    }

    const skipBtn = document.getElementById('tvSkipBtn');
    const subText = document.getElementById('tvSubText');
    const submitBtn = document.getElementById('tvSubmitBtn');
    const titleEl = document.getElementById('tvModalTitle');

    if (pendingDownload) {
      titleEl.innerText = 'Download: ' + (pendingDownload.docTitle || 'Technical Document');
      submitBtn.innerText = 'Submit & Download';
      skipBtn.style.display = cachedPolicyMode === 'required' ? 'none' : 'inline-block';
      subText.innerText = cachedPolicyMode === 'required'
        ? 'Please complete this brief evaluator check-in to download cleared TOMOS Corporation documentation.'
        : 'Optionally share who is reviewing this document, or continue directly without details.';
    } else {
      titleEl.innerText = 'Evaluator & Partner Check-In';
      submitBtn.innerText = 'Submit Check-In';
      skipBtn.style.display = 'none';
      subText.innerText = 'Introduce yourself or your organization if you are evaluating Project Swarm-Sec or TOMOS Corporation systems.';
    }

    document.getElementById('tomosVisitorModal').classList.add('open');
  };

  // ========================================================================
  // Transparent Real-Browser Keen Engagement & Journey Telemetry
  // ========================================================================
  (function initKeenVisitorTelemetry() {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    const pathNow = window.location.pathname || '/';
    if (pathNow.startsWith('/lead-hub') || pathNow.startsWith('/workstation')) return;

    let sid = '';
    try {
      sid = sessionStorage.getItem('tomos_v_sid') || '';
      if (!sid) {
        sid = 'v_' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
        sessionStorage.setItem('tomos_v_sid', sid);
      }
    } catch (_) {
      sid = 'v_anon';
    }

    const searchParams = new URLSearchParams(window.location.search || '');
    const utmParts = [];
    if (searchParams.get('utm_source')) utmParts.push('src=' + searchParams.get('utm_source').slice(0, 32));
    if (searchParams.get('utm_medium')) utmParts.push('med=' + searchParams.get('utm_medium').slice(0, 32));
    if (searchParams.get('utm_campaign')) utmParts.push('cmp=' + searchParams.get('utm_campaign').slice(0, 40));
    const utmString = utmParts.join(' · ');

    const startedAt = Date.now();
    let maxScrollPct = 0;
    const clickedActions = [];

    function measureScroll() {
      try {
        const doc = document.documentElement;
        const body = document.body;
        const scrollTop = window.scrollY || doc.scrollTop || body.scrollTop || 0;
        const scrollHeight = Math.max(doc.scrollHeight, body.scrollHeight) - window.innerHeight;
        const pct = scrollHeight > 0 ? Math.min(100, Math.max(0, Math.round((scrollTop / scrollHeight) * 100))) : 100;
        if (pct > maxScrollPct) maxScrollPct = pct;
      } catch (_) {}
    }

    function buildPayload(actionLabel) {
      measureScroll();
      let tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) {}
      const scr = (window.screen && window.screen.width && window.screen.height)
        ? `${window.screen.width}x${window.screen.height}`
        : '';
      return {
        path: pathNow,
        session_id: sid,
        timezone: tz,
        language: navigator.language || '',
        screen: scr,
        time_on_page_sec: Math.round((Date.now() - startedAt) / 1000),
        scroll_depth_pct: maxScrollPct,
        utm: utmString,
        webdriver: Boolean(navigator.webdriver),
        action: actionLabel || ''
      };
    }

    function sendPing(actionLabel, useBeacon = false) {
      try {
        const payloadStr = JSON.stringify(buildPayload(actionLabel));
        if (useBeacon && navigator.sendBeacon) {
          const blob = new Blob([payloadStr], { type: 'application/json' });
          navigator.sendBeacon('/api/public/visitor-ping', blob);
          return;
        }
        fetch('/api/public/visitor-ping', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: payloadStr,
          keepalive: useBeacon
        }).catch(() => {});
      } catch (_) {}
    }

    window.addEventListener('scroll', measureScroll, { passive: true });
    document.addEventListener('click', (ev) => {
      const target = ev.target && ev.target.closest ? ev.target.closest('a, button') : null;
      if (!target) return;
      const href = target.getAttribute('href') || '';
      let label = '';
      if (href.includes('github.com')) label = 'Click: GitHub';
      else if (target.innerText && /download|whitepaper|architecture/i.test(target.innerText)) label = 'Click: Download Docs';
      else if (target.innerText && /check-in|evaluator/i.test(target.innerText)) label = 'Click: Check-In Modal';
      else if (href === '/projects' || href === '/docs' || href === '/security') label = `Nav: ${href}`;
      if (label && !clickedActions.includes(label)) {
        clickedActions.push(label);
        sendPing(label, false);
      }
    }, { passive: true });

    setTimeout(() => sendPing('', false), 450);
    const pingTimer = setInterval(() => {
      if (!document.hidden) sendPing('', false);
    }, 15000);
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) sendPing('', true);
    });
    window.addEventListener('pagehide', () => {
      clearInterval(pingTimer);
      sendPing('', true);
    });
  })();
})();
