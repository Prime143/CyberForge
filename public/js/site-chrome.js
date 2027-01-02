/**
 * TOMOS Corporation — Shared Header & Footer Hydration
 * Ensures identical navigation links, brand metadata, pre-incorporation disclosures,
 * and analytics notice across /, /projects, and /docs (matching /compliance, /privacy, /terms, /security).
 */
(function () {
  const NAV_ITEMS = [
    { href: '/', label: 'Company' },
    { href: '/#leadership', label: 'Team' },
    { href: '/#roadmap', label: 'Roadmap' },
    { href: '/projects', label: 'Projects' },
    { href: '/docs', label: 'Documentation' },
    { href: '/videos', label: 'Videos' },
    { href: '/compliance', label: 'Compliance' },
    { href: '/security', label: 'Security' }
  ];

  const path = window.location.pathname.replace(/\/$/, '') || '/';

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderNavLinks(isMobile) {
    return NAV_ITEMS.map((item) => {
      const active = item.href === path ? 'active' : '';
      return isMobile
        ? `<a href="${item.href}" class="${active}">${item.label}</a>`
        : `<a href="${item.href}" class="nav-link ${active}">${item.label}</a>`;
    }).join('');
  }

  function hydrateHeader() {
    const header = document.querySelector('header.top-nav');
    if (!header) return;
    const actionHref = path === '/projects' ? '/docs' : '/projects';
    const actionLabel = path === '/projects' ? 'Public Docs &rarr;' : 'Explore Projects &rarr;';

    header.innerHTML = `
      <div class="nav-inner">
        <a href="/" class="brand-group">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M12 2L20 6V12C20 17.2 16.6 20.9 12 22C7.4 20.9 4 17.2 4 12V6L12 2Z" stroke="#22d3ee" stroke-width="1.6"/>
            <path d="M12 7L15.5 12L12 17L8.5 12L12 7Z" fill="#e6c67c"/>
          </svg>
          <span class="brand-mark">TOMOS Corporation</span>
          <span class="brand-tag">THREAT OVERSIGHT &amp; SECURITY</span>
        </a>
        <nav class="nav-menu" aria-label="Primary navigation">
          ${renderNavLinks(false)}
        </nav>
        <div class="nav-actions">
          <a href="${actionHref}" class="btn-primary-nav">${actionLabel}</a>
        </div>
      </div>
      <nav class="mobile-nav-strip" aria-label="Mobile quick navigation">
        ${renderNavLinks(true)}
      </nav>
    `;
  }

  function hydrateFooter(profile) {
    const footer = document.querySelector('footer.bottom-footer');
    if (!footer) return;

    const p = profile || {
      brandAttribution: 'TOMOS Corporation',
      tagline: 'Threat Oversight, Monitoring & Open Security',
      entityStatusLine: 'Pre-Incorporation Engineering Project — Proposed Entity: TOMOS Security Operations Private Limited (incorporation in progress)',
      registeredOffice: 'Pune, Maharashtra, India (pre-incorporation operating location)',
      jurisdiction: 'Pune, Maharashtra, India',
      contactEmail: 'contact@tomoscorp.in',
      grievanceOfficer: 'Vijay Bhagwat Ukande, Founder & Lead Systems Architect',
      repositoryUrl: 'https://github.com/Prime143/tomos-swarm-sec',
      copyright: '© 2026–2027 TOMOS Corporation (Pre-incorporation engineering team: Vijay Bhagwat Ukande & Nadir Murudkar, Pune, India).'
    };

    footer.innerHTML = `
      <div class="footer-inner">
        <div class="footer-top">
          <div>
            <strong style="color:var(--text-primary);">${esc(p.brandAttribution)}</strong> &middot;
            <span>${esc(p.tagline)}</span><br>
            <span style="font-size:11px; color:var(--text-secondary);">${esc(p.entityStatusLine)}</span>
          </div>
          <div class="footer-links">
            <a href="/projects">Projects</a>
            <a href="/docs">Documentation</a>
            <a href="/videos">Videos</a>
            <a href="/compliance">Compliance</a>
            <a href="/privacy">Privacy Policy</a>
            <a href="/terms">Terms of Use</a>
            <a href="/security">Security Policy</a>
            <a href="/.well-known/security.txt">security.txt</a>
            <a href="${esc(p.repositoryUrl)}" target="_blank" rel="noopener" style="color:var(--accent-cyan);">GitHub Repository &nearr;</a>
          </div>
        </div>
        <div class="footer-statutory">
          Location: ${esc(p.registeredOffice)} &middot;
          Jurisdiction: ${esc(p.jurisdiction)} &middot;
          Contact: <a href="mailto:${esc(p.contactEmail)}" style="color:var(--accent-cyan); text-decoration:none;">${esc(p.contactEmail)}</a> &middot;
          Grievance Officer: ${esc(p.grievanceOfficer)}<br>
          ${esc(p.copyright)}
        </div>
        <div style="font-size:11px; color:var(--text-muted);">
          Analytics &amp; Transparency Notice: Page views and file downloads log browser category, referrer domain, coarse city/network metadata, and an irreversible HMAC-hashed IP. Identifying contact details are stored only when submitted via <a href="#" id="footerCheckinTrigger" style="color:var(--accent-cyan);">Evaluator Check-In</a>. Retention &amp; deletion rights are detailed in our <a href="/privacy" style="color:var(--accent-cyan);">Privacy Policy</a>.
        </div>
      </div>
    `;

    const trigger = document.getElementById('footerCheckinTrigger');
    if (trigger) {
      trigger.addEventListener('click', (e) => {
        e.preventDefault();
        if (window.openVisitorCheckinModal) window.openVisitorCheckinModal();
      });
    }
  }

  hydrateHeader();
  hydrateFooter(null);

  fetch('/api/public/company-profile')
    .then((res) => (res.ok ? res.json() : null))
    .then((profile) => {
      if (!profile) return;
      hydrateFooter(profile);
      const badge = document.getElementById('corpAttributionBadge');
      if (badge) badge.innerText = `${profile.entityStatusLine} · Jurisdiction: ${profile.jurisdiction}`;
    })
    .catch(() => {});
})();
