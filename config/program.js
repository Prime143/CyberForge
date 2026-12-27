/**
 * TOMOS Corporation — Canonical Project Swarm-Sec Program Schedule & KPI Config
 *
 * Single source of truth for public engineering milestone timelines, Sprint windows,
 * release tags (v0.1.0-alpha -> v0.2.0-rc1 -> v1.0.0), MAVLink v2 sidecar stack, and KPI targets.
 * Contains strictly public program metadata (zero candidate tokens or private HR logs).
 */

function getProgramRoadmap() {
  return {
    organization: 'TOMOS Corporation',
    proposedEntity: 'TOMOS Security Operations Private Limited',
    projectName: 'Project Swarm-Sec',
    headline: 'Project Swarm-Sec — Real-World MAVLink v2 Zero-Trust Telemetry Sidecar for Autonomous UAVs',
    valueProposition:
      'A lightweight, drop-in, RTCA DO-326A aligned runtime security gateway for commercial and dual-use ArduPilot/PX4 drone fleets. Sits in front of the flight controller inside a non-root Google Distroless container to block unsigned commands (Ed25519), replay attacks, and mid-flight GPS spoofing (+0.005° physics anomaly detection) in real time without modifying flight-stack firmware.',
    validationStack: ['Python 3.11', 'pymavlink', 'PyNaCl', 'Google Distroless', 'ArduPilot SITL', 'QGroundControl', 'Red-Team UDP MITM Harness'],
    techStackTags: ['MAVLink v2', 'ArduPilot SITL', 'Ed25519', 'DO-326A', 'Distroless'],
    targetAudience:
      'Built as an open-source defense utility ready for immediate testing by drone startups, robotics labs, and defense/aerospace evaluators.',
    standard: 'RTCA DO-326A / ED-202A Aligned',
    goal:
      'Deploy a drop-in MAVLink v2 zero-trust telemetry sidecar validated against live ArduPilot SITL & QGroundControl flight streams—enforced by Ed25519 signatures, anti-replay windows, +0.005° GPS spoof physics anomaly gating, and non-root Google Distroless isolation without altering flight-controller firmware.',
    kickoffDate: '2027-01-01',
    internalCompletionDate: '2027-01-25',
    hardPublicCutoffDate: '2027-01-31',
    slaPolicyHours: 72,
    repositoryUrl: 'https://github.com/Prime143/cyberforge-swarm-sec',
    activeSprint: {
      id: 'sprint-1',
      name: 'Sprint 1: Isolated MAVLink v2 Sidecar Module Execution',
      windowLabel: 'Jan 1 – Jan 10, 2027',
      targetTag: 'v0.1.0-alpha',
      slaLabel: '72-Hour Non-Response Escalation SLA',
      activeSquadHandles: ['Prime143', 'Kaif2470', 'NadirMurudkar', 'MaazKhot']
    },
    scopePosture: {
      frozenVersion: 'v1.0.0',
      inScope: [
        'verifier.py (Ed25519 signature verifier for MAVLink v2 telemetry)',
        'replay_guard.py (anti-replay sliding window over sequence_id / MAVLink seq)',
        'kinematics.py (+0.005° GPS spoof & physics anomaly filter)',
        'mitm_proxy.py (Red-Team UDP MITM harness targeting ArduPilot/SITL streams)',
        'Dockerfile.gateway (multi-stage non-root Google Distroless sidecar)',
        'Frozen /contracts/telemetry_frame.py + pymavlink / pytest validation suite',
        'CI Path-Guards, live webhook telemetry & security audit'
      ],
      deferredToV2: [
        'Live RF radio / physical flight controller hardware deployment',
        'ML anomaly detection models',
        'Kubernetes orchestration & external cloud drone hosting',
        'Custom web flight-control UI beyond QGroundControl validation'
      ],
      complianceStandards: [
        'RTCA DO-326A / ED-202A Airworthiness Process',
        'Zero-Trust GitHub CI Path-Guard Lane Isolation',
        'CERT-In 2022 Audit Trail & 6h Triage Readiness',
        'India DPDP Act, 2023 Data Minimization Alignment'
      ]
    },
    kpiTargets: [
      { label: 'MAVLink Attack Drop Rate', target: '100%', metric: '4 MAVLink attack vectors intercepted in live QGroundControl demo' },
      { label: 'Clean Telemetry False Positives', target: '0%', metric: 'Unaltered ArduPilot SITL flight stream pass-through' },
      { label: 'CI Path-Guard Compliance', target: '100%', metric: 'Zero unauthorized cross-lane merges' },
      { label: 'Sidecar Runtime Posture', target: 'Non-Root Distroless', metric: 'gcr.io/distroless/python3 UID nonroot (zero firmware changes)' },
      { label: 'Squad Delivery SLA', target: '>= 85%', metric: '72-hour check-in & Friday cutoff adherence' }
    ],
    milestones: [
      {
        phase: 'Phase 0',
        title: 'Pre-Launch Readiness',
        window: 'Dec 27 – Dec 31, 2026',
        targetTag: 'Pre-Launch',
        status: 'in_progress',
        summary: 'Active 4-person squad confirmed, contracts frozen, CI Path-Guards bound, Sprint 1 issues staged for Dec 30 opening, Python 3.11 + pymavlink + SITL workspace verified.'
      },
      {
        phase: 'Sprint 1',
        title: 'Isolated Sidecar Module Execution',
        window: 'Jan 1 – Jan 10, 2027',
        targetTag: 'v0.1.0-alpha',
        status: 'scheduled',
        summary: 'Single-lane MAVLink v2 sidecar implementation (kinematics.py & replay_guard.py Jan 1–3; verifier.py & mitm_proxy.py Jan 1–6; Dockerfile.gateway Jan 1–7), unit tests, PR merges Jan 8–10, Demo Clip 1.'
      },
      {
        phase: 'Sprint 2',
        title: 'Live QGroundControl Hijack-Defense Validation',
        window: 'Jan 11 – Jan 18, 2027',
        targetTag: 'v0.2.0-rc1',
        status: 'scheduled',
        summary: 'Sequential verifier -> replay_guard -> kinematics MAVLink v2 sidecar wiring validated live against ArduPilot SITL & QGroundControl: 100% interception across 4 MAVLink attack vectors (unsigned command, replay, +0.005° GPS spoof, malformed schema), 0% false positives, Demo Clip 2.'
      },
      {
        phase: 'Sprint 3',
        title: 'Security Audit & GA Release',
        window: 'Jan 19 – Jan 25, 2027',
        targetTag: 'v1.0.0',
        status: 'scheduled',
        summary: 'Static & container scans (bandit/ruff/Trivy non-root verification), docs/security-audit-v1.md, CHANGELOG.md polish, Demo Clip 3 (Distroless build + release walkthrough), and internal v1.0.0 GA completion.'
      },
      {
        phase: 'Phase 4',
        title: 'Stabilization Buffer & v2.0 Planning',
        window: 'Jan 26 – Jan 31, 2027',
        targetTag: 'Hard Cutoff Jan 31',
        status: 'scheduled',
        summary: 'Protected 6-day contingency buffer prior to Jan 31 hard public release cutoff, engineering post-mortem, and v2.0 hardware/ML expansion roadmap.'
      }
    ]
  };
}

module.exports = {
  getProgramRoadmap
};
