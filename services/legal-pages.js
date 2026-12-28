/**
 * TOMOS Corporation — Statutory, DPDP Privacy, Terms & Vulnerability Disclosure Pages
 *
 * Server-rendered dark-mode tactical HUD legal pages synced dynamically from config/company.js.
 */

const { getCompanyProfile } = require('../config/company');

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderLegalShell({ title, eyebrow, heading, subtitle, activePath, bodyHtml }) {
  const profile = getCompanyProfile();

  const navLinks = [
    { href: '/', label: 'Company' },
    { href: '/projects', label: 'Projects' },
    { href: '/docs', label: 'Documentation' },
    { href: '/compliance', label: 'Statutory Compliance' },
    { href: '/privacy', label: 'Privacy (DPDP)' },
    { href: '/terms', label: 'Terms of Use' },
    { href: '/security', label: 'Security & VDP' }
  ];

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(title)} | ${escapeHtml(profile.displayName)}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-root: #090908;
      --bg-surface: #121110;
      --bg-surface-elevated: #1c1a17;
      --border-subtle: rgba(230, 204, 178, 0.12);
      --border-strong: rgba(212, 175, 55, 0.28);
      --text-primary: #ffffff;
      --text-secondary: #d6cec2;
      --text-muted: #968d81;
      --accent-gold: #d4af37;
      --accent-gold-bright: #e6c67c;
      --accent-cyan: #22d3ee;
      --accent-red: #e56b6f;
      --status-green: #34d399;
      --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html { overflow-x: clip; scroll-behavior: smooth; }
    body {
      background-color: var(--bg-root);
      background-image:
        radial-gradient(circle at 50% 0%, rgba(34, 211, 238, 0.05), transparent 45%),
        radial-gradient(circle, rgba(230, 204, 178, 0.04) 1px, transparent 1px);
      background-size: 100% 100%, 28px 28px;
      color: var(--text-primary);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.65;
      min-height: 100vh;
      overflow-x: clip;
      display: flex;
      flex-direction: column;
      -webkit-font-smoothing: antialiased;
    }
    header.top-nav {
      border-bottom: 1px solid var(--border-strong);
      background: rgba(9, 9, 8, 0.94);
      backdrop-filter: blur(12px);
      position: sticky;
      top: 0;
      z-index: 100;
    }
    .nav-inner {
      max-width: 1120px;
      margin: 0 auto;
      padding: 0.85rem 1.25rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
    }
    .brand-group {
      display: flex;
      align-items: center;
      gap: 0.65rem;
      text-decoration: none;
    }
    .brand-mark {
      font-family: var(--font-mono);
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: var(--text-primary);
    }
    .brand-tag {
      font-family: var(--font-mono);
      font-size: 10px;
      padding: 2px 7px;
      border-radius: 4px;
      background: rgba(34, 211, 238, 0.09);
      border: 1px solid rgba(34, 211, 238, 0.30);
      color: var(--accent-cyan);
    }
    .nav-links {
      display: flex;
      align-items: center;
      gap: 0.35rem;
      flex-wrap: wrap;
    }
    .nav-link {
      font-size: 12px;
      color: var(--text-secondary);
      text-decoration: none;
      padding: 0.35rem 0.65rem;
      border-radius: 4px;
      border: 1px solid transparent;
      transition: color 0.15s, background 0.15s;
    }
    .nav-link:hover {
      color: var(--text-primary);
      background: var(--bg-surface-elevated);
    }
    .nav-link.active {
      color: var(--accent-cyan);
      background: rgba(34, 211, 238, 0.08);
      border-color: rgba(34, 211, 238, 0.25);
    }
    main.container {
      max-width: 1120px;
      width: 100%;
      margin: 0 auto;
      padding: 2.25rem 1.25rem 3.5rem;
      flex: 1;
    }
    .page-header {
      border-bottom: 1px solid var(--border-subtle);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }
    .eyebrow {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--accent-cyan);
      letter-spacing: 0.06em;
      margin-bottom: 0.4rem;
    }
    h1 {
      font-size: 28px;
      font-weight: 700;
      color: var(--text-primary);
      letter-spacing: -0.02em;
      margin-bottom: 0.5rem;
    }
    .page-subtitle {
      color: var(--text-secondary);
      font-size: 14px;
      max-width: 820px;
    }
    .notice-banner {
      background: rgba(212, 175, 55, 0.07);
      border: 1px solid rgba(212, 175, 55, 0.28);
      border-left: 3px solid var(--accent-gold);
      border-radius: 6px;
      padding: 0.9rem 1.1rem;
      margin-bottom: 1.75rem;
      font-size: 12px;
      color: var(--text-secondary);
    }
    .legal-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: 6px;
      padding: 1.4rem 1.5rem;
      margin-bottom: 1.25rem;
    }
    .legal-card h2 {
      font-size: 16px;
      font-weight: 600;
      color: var(--text-primary);
      margin-bottom: 0.75rem;
      border-bottom: 1px solid var(--border-subtle);
      padding-bottom: 0.45rem;
    }
    .legal-card p, .legal-card li {
      color: var(--text-secondary);
      font-size: 13px;
      line-height: 1.65;
    }
    .legal-card ul {
      padding-left: 1.25rem;
      margin-top: 0.4rem;
      display: grid;
      gap: 0.4rem;
    }
    .kv-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr));
      gap: 0.85rem;
      margin-top: 0.5rem;
    }
    .kv-item {
      background: var(--bg-root);
      border: 1px solid var(--border-subtle);
      border-radius: 4px;
      padding: 0.75rem 0.9rem;
    }
    .kv-label {
      font-family: var(--font-mono);
      font-size: 10px;
      color: var(--text-muted);
      letter-spacing: 0.04em;
      text-transform: uppercase;
      margin-bottom: 0.2rem;
    }
    .kv-val {
      font-size: 13px;
      font-weight: 500;
      color: var(--text-primary);
      word-break: break-word;
    }
    code {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--accent-cyan);
      background: rgba(34, 211, 238, 0.08);
      padding: 1px 5px;
      border-radius: 3px;
    }
    a.inline-link {
      color: var(--accent-cyan);
      text-decoration: underline;
    }
    footer.statutory-footer {
      border-top: 1px solid var(--border-strong);
      background: rgba(9, 9, 8, 0.98);
      padding: 1.75rem 1.25rem;
      font-size: 12px;
      color: var(--text-muted);
      margin-top: auto;
    }
    .footer-inner {
      max-width: 1120px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .footer-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 1rem;
    }
    .footer-links {
      display: flex;
      flex-wrap: wrap;
      gap: 0.85rem 1.25rem;
    }
    .footer-links a {
      color: var(--text-secondary);
      text-decoration: none;
    }
    .footer-links a:hover { color: var(--accent-cyan); }
    .footer-statutory-line {
      font-size: 11px;
      color: var(--text-muted);
      line-height: 1.6;
      border-top: 1px solid var(--border-subtle);
      padding-top: 0.75rem;
    }
    @media (max-width: 640px) {
      h1 { font-size: 22px; }
      main.container { padding: 1.5rem 1rem 2.5rem; }
      .legal-card { padding: 1.1rem; }
      .brand-tag { display: none; }
    }
  </style>
</head>
<body>
  <header class="top-nav">
    <div class="nav-inner">
      <a href="/" class="brand-group">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M12 2L20 6V12C20 17.2 16.6 20.9 12 22C7.4 20.9 4 17.2 4 12V6L12 2Z" stroke="#22d3ee" stroke-width="1.6"/>
          <path d="M12 7L15.5 12L12 17L8.5 12L12 7Z" fill="#e6c67c"/>
        </svg>
        <span class="brand-mark">${escapeHtml(profile.displayName)}</span>
        <span class="brand-tag">${escapeHtml(profile.shortName)} // TRUST &amp; GOVERNANCE</span>
      </a>
      <nav class="nav-links" aria-label="Legal and governance navigation">
        ${navLinks.map(n => `<a href="${n.href}" class="nav-link ${activePath === n.href ? 'active' : ''}">${escapeHtml(n.label)}</a>`).join('')}
      </nav>
    </div>
  </header>

  <main class="container">
    <div class="page-header">
      <div class="eyebrow">${escapeHtml(eyebrow)}</div>
      <h1>${escapeHtml(heading)}</h1>
      <p class="page-subtitle">${escapeHtml(subtitle)}</p>
    </div>

    <div class="notice-banner">
      <strong>${escapeHtml(profile.brandAttribution)}</strong> &middot; ${escapeHtml(profile.entityStatusLine)}<br>
      ${escapeHtml(profile.legalNotice)}
    </div>

    ${bodyHtml}
  </main>

  <footer class="statutory-footer">
    <div class="footer-inner">
      <div class="footer-top">
        <div>
          <strong style="color:var(--text-primary);">${escapeHtml(profile.brandAttribution)}</strong><br>
          <span style="font-size:11px; color:var(--text-secondary);">${escapeHtml(profile.tagline)}</span>
        </div>
        <div class="footer-links">
          <a href="/">Company</a>
          <a href="/projects">Projects</a>
          <a href="/docs">Documentation</a>
          <a href="/compliance">Compliance</a>
          <a href="/privacy">Privacy Policy</a>
          <a href="/terms">Terms of Use</a>
          <a href="/security">Security Policy</a>
          <a href="/.well-known/security.txt">security.txt</a>
          <a href="${escapeHtml(profile.repositoryUrl)}" target="_blank" rel="noopener">GitHub Repository</a>
        </div>
      </div>
      <div class="footer-statutory-line">
        ${escapeHtml(profile.entityStatusLine)} &middot;
        Registered Office: ${escapeHtml(profile.registeredOffice)} &middot;
        Jurisdiction: ${escapeHtml(profile.jurisdiction)} &middot;
        Contact: <a href="mailto:${escapeHtml(profile.contactEmail)}" class="inline-link">${escapeHtml(profile.contactEmail)}</a> &middot;
        Grievance Officer: ${escapeHtml(profile.grievanceOfficer)}<br>
        ${escapeHtml(profile.copyright)}
      </div>
    </div>
  </footer>
</body>
</html>`;
}

function renderCompliancePage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Corporate & Statutory Disclosures',
    eyebrow: '// COMPANIES ACT, 2013 SECTION 12(3) & RULE 26',
    heading: 'Corporate & Statutory Disclosures',
    subtitle: 'Official entity disclosures, regulatory governance posture, and engineering compliance controls of TOMOS Corporation.',
    activePath: '/compliance',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Statutory Entity Profile (Section 12(3) &amp; Rule 26 Readiness)</h2>
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">Primary Brand Identity</div>
            <div class="kv-val">${escapeHtml(profile.brandAttribution)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">${profile.incorporationStatus ? 'Registered Corporate Entity' : 'Proposed Legal Entity (Incorporation in Progress)'}</div>
            <div class="kv-val">${escapeHtml(profile.registeredName)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Corporate Identification Number (CIN)</div>
            <div class="kv-val" style="font-family:var(--font-mono);">${escapeHtml(profile.cin)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Incorporation Status</div>
            <div class="kv-val">${profile.incorporationStatus ? 'Active Incorporated Entity (MCA Issued)' : 'Incorporation in Progress — Pre-Incorporation Notice Applies'}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Registered Office &amp; Jurisdiction</div>
            <div class="kv-val">${escapeHtml(profile.registeredOffice)} &middot; ${escapeHtml(profile.jurisdiction)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Official Contact &amp; Telephone</div>
            <div class="kv-val">${escapeHtml(profile.contactEmail)} &middot; Tel: ${escapeHtml(profile.phone)}</div>
          </div>
        </div>
      </section>

      <section class="legal-card">
        <h2>2. Engineering &amp; Regulatory Governance Frameworks</h2>
        <ul>
          <li><strong>RTCA DO-326A / ED-202A Aligned Workflow:</strong> Airborne software security governance enforcing strict separation of concerns, isolated module lanes, cryptographic ingress verification (Ed25519), anti-replay windows, and kinematics anomaly gating.</li>
          <li><strong>Zero-Trust CI Path-Guards:</strong> Pull requests on <code>Prime143/cyberforge-swarm-sec</code> pass deterministic GitHub Actions Path-Guard enforcement and CODEOWNERS sign-off before merge.</li>
          <li><strong>CERT-In Directions (2022) Readiness Posture:</strong> Security-relevant authentication, role, task, webhook, and failure events are recorded with synchronized UTC ISO-8601 timestamps in an append-only audit log with secret redaction and 6-hour incident triage readiness.</li>
          <li><strong>India DPDP Act, 2023 Alignment:</strong> Data minimization, explicit purpose limitation for cohort governance and security auditing, grievance redressal, and Data Principal rights enforcement.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Grievance Redressal Officer &amp; SLA</h2>
        <p>
          In accordance with the Information Technology Act, 2000, the Digital Personal Data Protection Act, 2023, and corporate governance standards, concerns relating to data processing, platform security, or statutory compliance may be directed to:
        </p>
        <div class="kv-grid" style="margin-top:0.85rem;">
          <div class="kv-item">
            <div class="kv-label">Grievance Officer</div>
            <div class="kv-val">${escapeHtml(profile.grievanceOfficer)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Dedicated Escalation Channel</div>
            <div class="kv-val"><a href="mailto:${escapeHtml(profile.email)}" class="inline-link">${escapeHtml(profile.email)}</a></div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Acknowledgment &amp; Resolution SLA</div>
            <div class="kv-val">Acknowledgment within 24 hours; formal resolution target within 15 working days.</div>
          </div>
        </div>
      </section>
    `
  });
}

function renderPrivacyPage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Privacy Notice (India DPDP Act, 2023)',
    eyebrow: '// DIGITAL PERSONAL DATA PROTECTION ACT, 2023 & DPDP RULES, 2025',
    heading: 'Privacy Notice',
    subtitle: 'Clear, plain-language notice governing how TOMOS Corporation processes personal data across our governance platform and engineering repositories.',
    activePath: '/privacy',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Data Fiduciary Identity</h2>
        <p>
          The Data Fiduciary responsible for determining the purpose and means of processing personal data on this platform is <strong>${escapeHtml(profile.displayName)}</strong> (${escapeHtml(profile.entityStatusLine)}), operating from ${escapeHtml(profile.jurisdiction)}.
        </p>
      </section>

      <section class="legal-card">
        <h2>2. Itemized Personal Data Processed</h2>
        <p>We collect and process only the minimum personal data strictly necessary for cohort governance, system security, and engineering evaluation:</p>
        <ul>
          <li><strong>Identity &amp; Cohort Attributes:</strong> Candidate name, seat/role classification, and institutional or personal contact email (when provided).</li>
          <li><strong>Developer &amp; Repository Identifiers:</strong> GitHub username/handle, Pull Request numbers, commit SHAs, branch names, and CI/Path-Guard execution results.</li>
          <li><strong>Operational Telemetry &amp; Audit Logs:</strong> Workstation login/logout timestamps, originating IP address, browser User-Agent metadata, active task status checkpoints, security failure alerts, and browser Web Push subscription endpoints (when opted in).</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Purpose Limitation</h2>
        <p>Your personal data is processed strictly for legitimate, specified purposes:</p>
        <ul>
          <li>Authenticating authorized candidates and Lead Architects onto the governance platform.</li>
          <li>Matching Pull Requests and CI checks against assigned engineering file lanes.</li>
          <li>Maintaining non-repudiation audit logs, cybersecurity compliance, and incident response readiness.</li>
          <li>Delivering operational notifications (including opted-in browser or mobile alerts for task deadlines and status reviews).</li>
        </ul>
        <p style="margin-top:0.6rem;">TOMOS Corporation does <strong>not</strong> sell personal data, serve third-party behavioral advertising, or share candidate credentials.</p>
      </section>

      <section class="legal-card">
        <h2>4. Rights of Data Principals</h2>
        <p>Under the Digital Personal Data Protection Act, 2023, every Data Principal has the right to:</p>
        <ul>
          <li><strong>Right to Access:</strong> Request a summary of personal data processed and associated processing activities.</li>
          <li><strong>Right to Correction &amp; Updating:</strong> Request correction of inaccurate, incomplete, or outdated details (e.g., updated GitHub handle).</li>
          <li><strong>Right to Erasure:</strong> Request deletion of personal data once no longer required for governance or statutory audit retention.</li>
          <li><strong>Right to Withdraw Consent:</strong> Withdraw optional notifications or opt-in consent at any time without retroactive impairment of prior lawful processing.</li>
          <li><strong>Right to Grievance Redressal:</strong> Escalate unresolved privacy complaints to our Grievance Officer at <a href="mailto:${escapeHtml(profile.email)}" class="inline-link">${escapeHtml(profile.email)}</a>, and thereafter to the <strong>Data Protection Board of India</strong>.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>5. Data Retention, Security &amp; Breach Notification</h2>
        <p>
          Active candidate data is retained for the duration of the candidate's cohort engagement. Upon voluntary exit, offboarding, or completion, active tokens and push channels are immediately revoked, and core security/audit logs are retained strictly in accordance with CERT-In 2022 log-retention mandates (180 days minimum for ICT security logs) before scheduled sanitization.
        </p>
        <p style="margin-top:0.6rem;">
          In the event of a confirmed personal data breach affecting Data Principals, TOMOS Corporation commits to prompt user notification with clear mitigation guidance alongside regulatory reporting readiness within <strong>72 hours</strong> (and CERT-In reporting within applicable statutory timelines).
        </p>
      </section>
    `
  });
}

function renderTermsPage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Terms of Use & Acceptable Use Policy',
    eyebrow: '// PLATFORM ACCESS GOVERNANCE & INTELLECTUAL PROPERTY',
    heading: 'Terms of Use & Acceptable Use Policy',
    subtitle: 'Binding conditions governing public website access, engineering portal accounts, security conduct, and TOMOS intellectual property.',
    activePath: '/terms',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Scope &amp; Portal Access</h2>
        <p>
          By accessing this website or authenticated engineering consoles operated by <strong>${escapeHtml(profile.displayName)}</strong> (${escapeHtml(profile.registeredName)}), you agree to comply with these Terms of Use and all applicable laws of India. Candidate workstation access and Lead governance access are strictly revocable privileges granted solely to authorized cohort participants and administrators.
        </p>
      </section>

      <section class="legal-card">
        <h2>2. Confidentiality of Governance Credentials</h2>
        <ul>
          <li>Access tokens, Personal Keys, API keys, and private notification topics (including <code>ntfy</code> channel identifiers) are strictly confidential to the assigned seat holder.</li>
          <li>Sharing credentials, delegating authenticated sessions to unauthorized third parties, or attempting to bypass key rotation, lockout controls, or RBAC guards is a material breach warranting immediate permanent revocation.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Acceptable Use &amp; Prohibition on Unauthorized Testing</h2>
        <p>Users and visitors MUST NOT:</p>
        <ul>
          <li>Conduct denial-of-service attacks, credential stuffing, automated scraping, or intrusive penetration testing against production endpoints without explicit written authorization or outside our <a href="/security" class="inline-link">Vulnerability Disclosure Policy</a>.</li>
          <li>Use offensive adversary tools (such as <code>services/adversary_harness/mitm_proxy.py</code>) against any third-party, public, or unauthorized network. Lab adversary code is authorized exclusively for controlled local testing against the Swarm-Sec proving ground.</li>
          <li>Attempt to modify protected repository contracts, CI Path-Guard workflows, or peer contributor directories without Lead Architect authorization.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>4. Intellectual Property Ownership</h2>
        <p>
          All platform architecture, source code, documentation, UI designs, evaluation rubrics, and trademarks — including <strong>TOMOS</strong>, <strong>TOMOS Corporation</strong>, and <strong>TOMOS Security Operations Private Limited</strong> — are the exclusive intellectual property of ${escapeHtml(profile.displayName)} / ${escapeHtml(profile.registeredName)}, unless explicitly released under an open-source license notice. Contributions submitted to <code>Prime143/cyberforge-swarm-sec</code> via Pull Request are governed by the repository's <code>CONTRIBUTING.md</code> license and assignment terms.
        </p>
      </section>

      <section class="legal-card">
        <h2>5. Governing Law &amp; Jurisdiction</h2>
        <p>
          These Terms are governed by and construed in accordance with the laws of the Republic of India. Any disputes arising out of or relating to this platform shall be subject to the exclusive jurisdiction of the competent courts in <strong>${escapeHtml(profile.jurisdiction)}</strong>.
        </p>
      </section>
    `
  });
}

function renderSecurityPage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Vulnerability Disclosure Policy (VDP)',
    eyebrow: '// COORDINATED VULNERABILITY DISCLOSURE & SAFE HARBOR',
    heading: 'Vulnerability Disclosure Policy & Security Posture',
    subtitle: 'Guidelines, Safe Harbor protections, and triage SLAs for security researchers reporting issues to TOMOS Corporation.',
    activePath: '/security',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Coordinated Disclosure Channel</h2>
        <p>
          We welcome responsible reports from independent security researchers. Please report suspected vulnerabilities directly to <a href="mailto:${escapeHtml(profile.email)}" class="inline-link">${escapeHtml(profile.email)}</a> (also published in RFC 9116 format at <a href="/.well-known/security.txt" class="inline-link">/.well-known/security.txt</a>). Include clear reproduction steps, affected endpoints, and potential impact. Do not disclose vulnerabilities publicly before coordinated remediation.
        </p>
      </section>

      <section class="legal-card">
        <h2>2. Safe Harbor Statement</h2>
        <p>
          ${escapeHtml(profile.displayName)} will not initiate legal action or refer good-faith researchers to law enforcement when security research strictly adheres to this policy:
        </p>
        <ul>
          <li>Avoid accessing, modifying, or exfiltrating personal data belonging to other users or candidates beyond minimal proof-of-concept verification.</li>
          <li>Avoid volumetric Denial-of-Service (DoS/DDoS), spam, social engineering, or physical attacks against personnel or infrastructure.</li>
          <li>Allow reasonable remediation time before any coordinated technical write-up.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. In-Scope vs. Out-of-Scope Assets</h2>
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">In-Scope Assets</div>
            <div class="kv-val">Official TOMOS Corporation Governance Platform web portals, public REST endpoints, authentication &amp; RBAC controls, and <code>Prime143/cyberforge-swarm-sec</code>.</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Out-of-Scope Activities</div>
            <div class="kv-val">Volumetric DoS attacks, phishing against staff/candidates, third-party SaaS platforms (GitHub/Render/ntfy infrastructure), and intentional lab adversary stubs run locally.</div>
          </div>
        </div>
      </section>

      <section class="legal-card">
        <h2>4. Severity Triage Targets</h2>
        <ul>
          <li><strong>Critical (Auth Bypass, RCE, Secret Exposure):</strong> Initial acknowledgment within 24 hours; urgent hotfix target within 72 hours.</li>
          <li><strong>High (Privilege Escalation, Stored XSS, Webhook Forgery):</strong> Acknowledgment within 48 hours; remediation target within 7 days.</li>
          <li><strong>Medium / Low (Header Hardening, Info Disclosure):</strong> Acknowledgment within 5 business days; remediation scheduled in next sprint release.</li>
        </ul>
      </section>
    `
  });
}

function renderSecurityTxt(req) {
  const profile = getCompanyProfile();
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host = req.get('host') || 'localhost:4000';
  const origin = `${proto}://${host}`;
  const expires = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();

  return [
    `# TOMOS Corporation — Vulnerability Disclosure Contact (RFC 9116)`,
    `Contact: mailto:${profile.email}`,
    `Expires: ${expires}`,
    `Preferred-Languages: en`,
    `Canonical: ${origin}/.well-known/security.txt`,
    `Policy: ${origin}/security`,
    ''
  ].join('\n');
}

module.exports = {
  renderCompliancePage,
  renderPrivacyPage,
  renderTermsPage,
  renderSecurityPage,
  renderSecurityTxt
};
