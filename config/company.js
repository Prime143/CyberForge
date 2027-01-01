/**
 * TOMOS Corporation — Centralized Corporate & Statutory Identity Configuration
 *
 * Single source of truth consumed by Express routes, server-rendered legal/compliance
 * pages, JSON API metadata (GET /api/public/company-profile), and frontend pages.
 *
 * Indian Companies Act, 2013 Section 453 Compliance:
 * Never display "Private Limited" as an active incorporated status or invent a CIN
 * unless process.env.COMPANY_INCORPORATED === 'true' with an authentic MCA CIN.
 */

require('dotenv').config();

function cleanEnv(key, fallback) {
  const raw = process.env[key];
  return raw && String(raw).trim() ? String(raw).trim() : fallback;
}

/**
 * Resolves live corporate identity and pre/post-incorporation disclosure metadata.
 * Evaluated dynamically per request so environment toggles apply immediately.
 */
function getCompanyProfile() {
  const incorporationStatus = process.env.COMPANY_INCORPORATED === 'true';
  const displayName = 'TOMOS Corporation';
  const shortName = 'TOMOS';
  const tagline = 'Threat Oversight, Monitoring & Open Security';
  const registeredName = 'TOMOS Security Operations Private Limited';
  const cin = incorporationStatus
    ? cleanEnv('COMPANY_CIN', 'Registered with MCA')
    : cleanEnv('COMPANY_CIN', 'Registration in progress (MCA)');
  const registeredOffice = cleanEnv(
    'COMPANY_REGISTERED_OFFICE',
    'Pune, Maharashtra, India (pre-incorporation operating location)'
  );
  const email = cleanEnv('COMPANY_EMAIL', 'security@tomoscorp.in');
  const contactEmail = cleanEnv('COMPANY_CONTACT_EMAIL', 'contact@tomoscorp.in');
  const phone = cleanEnv('COMPANY_PHONE', 'Via email: contact@tomoscorp.in');
  const grievanceOfficer = cleanEnv(
    'COMPANY_GRIEVANCE_OFFICER',
    'Vijay Bhagwat Ukande, Founder & Lead Systems Architect'
  );
  const jurisdiction = cleanEnv('COMPANY_JURISDICTION', 'Pune, Maharashtra, India');

  const brandAttribution = incorporationStatus
    ? `${displayName} — A brand of ${registeredName}`
    : displayName;

  const entityStatusLine = incorporationStatus
    ? `Incorporated Legal Entity: ${registeredName} · CIN: ${cin}`
    : `Pre-Incorporation Engineering Project — Proposed Entity: ${registeredName} (incorporation in progress)`;

  const legalNotice = incorporationStatus
    ? `${displayName} operates under ${registeredName} (CIN: ${cin}).`
    : `Pre-Incorporation Notice (Companies Act, 2013 Section 453): ${registeredName} is not yet incorporated. Incorporation filing with the Ministry of Corporate Affairs (MCA) is in progress.`;

  const copyright = incorporationStatus
    ? `© 2026–2027 ${displayName} (${registeredName}). All rights reserved.`
    : `© 2026–2027 ${displayName} (Pre-incorporation engineering team: Vijay Bhagwat Ukande & Nadir Murudkar, Pune, India).`;

  return {
    displayName,
    shortName,
    tagline,
    registeredName,
    incorporationStatus,
    brandAttribution,
    entityStatusLine,
    legalNotice,
    cin,
    registeredOffice,
    email,
    contactEmail,
    phone,
    grievanceOfficer,
    jurisdiction,
    websiteUrl: (process.env.PUBLIC_BASE_URL || 'https://tomoscorp.in').trim(),
    repositoryUrl: 'https://github.com/Prime143/cyberforge-swarm-sec',
    copyright
  };
}

module.exports = {
  getCompanyProfile
};
