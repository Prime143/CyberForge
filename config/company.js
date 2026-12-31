/**
 * TOMOS Corporation — Centralized Corporate & Statutory Identity Configuration
 *
 * Single source of truth consumed by Express routes, server-rendered legal/compliance
 * pages, JSON API metadata (GET /api/public/company-profile), audit banners, and frontend HUDs.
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
 * Resolves live corporate identity and statutory disclosure metadata from environment variables.
 * Evaluated dynamically per request so env toggles are reflected immediately.
 */
function getCompanyProfile() {
  const incorporationStatus = process.env.COMPANY_INCORPORATED === 'true';
  const displayName = 'TOMOS Corporation';
  const shortName = 'TOMOS';
  const tagline = 'Threat Oversight, Monitoring & Open Security';
  const registeredName = 'TOMOS Security Operations Private Limited';
  const cin = cleanEnv('COMPANY_CIN', '[PENDING_MCA_ISSUANCE]');
  const registeredOffice = cleanEnv(
    'COMPANY_REGISTERED_OFFICE',
    'Pune, Maharashtra, India (Registered Office Address Pending MCA Verification)'
  );
  const email = cleanEnv('COMPANY_EMAIL', 'security@tomoscorp.in');
  const contactEmail = cleanEnv('COMPANY_CONTACT_EMAIL', cleanEnv('COMPANY_EMAIL', 'contact@tomoscorp.in'));
  const phone = cleanEnv('COMPANY_PHONE', '[CONFIGURE_IN_ENV]');
  const grievanceOfficer = cleanEnv(
    'COMPANY_GRIEVANCE_OFFICER',
    'Vijay Bhagwat Ukande, Founder, CEO & Lead Systems Architect'
  );
  const jurisdiction = cleanEnv('COMPANY_JURISDICTION', 'Pune, Maharashtra, India');

  const brandAttribution = incorporationStatus
    ? `${displayName} — A brand of ${registeredName}`
    : displayName;

  const entityStatusLine = incorporationStatus
    ? `Incorporated Legal Entity: ${registeredName} | CIN: ${cin}`
    : `Proposed Legal Entity (Incorporation in Progress): ${registeredName} | CIN: ${cin}`;

  const legalNotice = incorporationStatus
    ? `${displayName} is an operating brand of ${registeredName} (CIN: ${cin}).`
    : `Pre-Incorporation Disclosure (Companies Act, 2013 Section 453): ${registeredName} is currently undergoing registration with the Ministry of Corporate Affairs (MCA). Active Private Limited status and CIN are pending official issuance.`;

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
    copyright: `© 2026 ${displayName} (${registeredName}). All rights reserved.`
  };
}

module.exports = {
  getCompanyProfile
};
