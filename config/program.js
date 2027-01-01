/**
 * TOMOS Corporation — Canonical Project Swarm-Sec Program Schedule & Engineering Goals
 *
 * Single source of truth for public engineering milestone schedules, Sprint windows,
 * release targets (v0.1.0-alpha -> v0.2.0-rc1 -> v1.0.0), MAVLink v2 sidecar scope,
 * and repeatable verification commands. Strictly public metadata only.
 */

function getProgramRoadmap() {
  return {
    organization: 'TOMOS Corporation',
    proposedEntity: 'TOMOS Security Operations Private Limited',
    projectName: 'Project Swarm-Sec',
    headline: 'Project Swarm-Sec — MAVLink v2 Telemetry Security Sidecar for Autonomous UAVs',
    valueProposition:
      'A lightweight host-side container sidecar aligned with RTCA DO-326A separation principles for ArduPilot and PX4 drone workflows. Validates telemetry and command envelopes via Ed25519 signatures, bounded sequence/timestamp replay checks, and 3D kinematic jump thresholds inside a non-root Google Distroless container without altering flight-controller firmware.',
    validationStack: ['Python 3.11', 'pymavlink', 'PyNaCl', 'Google Distroless', 'ArduPilot SITL', 'QGroundControl', 'Red-Team UDP MITM Harness'],
    techStackTags: ['MAVLink v2', 'ArduPilot SITL', 'Ed25519', 'DO-326A Aligned', 'Distroless'],
    targetAudience:
      'Open-source research and runtime defense utility designed for UAV engineering labs, robotics teams, and security evaluators.',
    standard: 'RTCA DO-326A / ED-202A Process Principles',
    goal:
      'Assemble and evaluate a modular MAVLink v2 telemetry sidecar against local ArduPilot SITL & QGroundControl test streams using Ed25519 verification, sliding-window sequence freshness, 3D kinematic velocity bounds, and non-root Distroless isolation.',
    kickoffDate: '2027-01-01',
    internalCompletionDate: '2027-01-25',
    hardPublicCutoffDate: '2027-01-31',
    slaPolicyHours: 72,
    repositoryUrl: 'https://github.com/Prime143/cyberforge-swarm-sec',
    activeSprint: {
      id: 'sprint-1',
      name: 'Sprint 1: Isolated Module Implementation & Unit Verification',
      windowLabel: 'Jan 1 – Jan 10, 2027',
      targetTag: 'v0.1.0-alpha',
      slaLabel: '72-Hour Check-In Cadence',
      activeSquadHandles: ['Prime143', 'Kaif2470', 'NadirMurudkar', 'MaazKhot']
    },
    scopePosture: {
      frozenVersion: 'v1.0.0',
      inScope: [
        'verifier.py (canonical JSON + PyNaCl Ed25519 signature verification)',
        'replay_guard.py (O(1) bounded sequence window & monotonic floor)',
        'kinematics.py (3D WGS-84 tangent-plane velocity/descent bounds)',
        'mitm_proxy.py (controlled lab UDP fault-injection harness)',
        'Dockerfile.gateway (multi-stage non-root Google Distroless container)',
        'Frozen /contracts/telemetry_frame.py + pytest unit suite'
      ],
      deferredToV2: [
        'Live RF radio & physical flight-controller hardware integration',
        'Machine-learning anomaly detection models',
        'Kubernetes orchestration & multi-region cloud hosting',
        'Custom flight-control UI beyond QGroundControl simulation'
      ],
      complianceStandards: [
        'RTCA DO-326A / ED-202A separation-of-concerns workflow principles',
        'GitHub Actions CI Path-Guard module boundary isolation',
        'India DPDP Act, 2023 visitor consent & erasure alignment'
      ]
    },
    kpiTargets: [
      { label: 'Unit & Static Gate', target: 'pytest + ruff + mypy', metric: 'Repeatable local & CI checks under pyproject.toml' },
      { label: 'Planned SITL Fault Target', target: '4 Attack Vectors', metric: 'Scheduled Sprint 2 test: unsigned, replay, +0.005° jump, malformed' },
      { label: 'CI Path-Guard Isolation', target: 'PR Diff Check', metric: 'Enforces module ownership boundaries on main' },
      { label: 'Container Target', target: 'Non-Root Distroless', metric: 'gcr.io/distroless/python3 running as UID nonroot' }
    ],
    milestones: [
      {
        phase: 'Phase 0',
        title: 'Pre-Launch Setup & Baseline Filters',
        window: 'Dec 27 – Dec 31, 2026',
        targetTag: 'Completed',
        status: 'completed',
        summary: 'Contracts frozen in telemetry_frame.py, CI Path-Guard workflows enabled, and initial ReplayGuard + KinematicFilter unit baseline merged via PR #2.'
      },
      {
        phase: 'Sprint 1',
        title: 'Isolated Module Execution',
        window: 'Jan 1 – Jan 10, 2027',
        targetTag: 'Target: v0.1.0-alpha',
        status: 'in_progress',
        summary: 'Active Sprint 1 development on Ed25519 verifier.py, lab mitm_proxy.py, and non-root Dockerfile.gateway with unit test coverage and code review.'
      },
      {
        phase: 'Sprint 2',
        title: 'Planned ArduPilot SITL Integration',
        window: 'Jan 11 – Jan 18, 2027',
        targetTag: 'Target: v0.2.0-rc1',
        status: 'scheduled',
        summary: 'Upcoming pipeline integration wiring verifier -> replay_guard -> kinematics, scheduled for repeatable lab runs against ArduPilot SITL & QGroundControl across four fault vectors.'
      },
      {
        phase: 'Sprint 3',
        title: 'Security Scans & Release Packaging',
        window: 'Jan 19 – Jan 25, 2027',
        targetTag: 'Target: v1.0.0',
        status: 'scheduled',
        summary: 'Planned bandit, ruff, and container image scans, public audit summary publication, and v1.0.0 release cut (followed by Jan 26–31 stabilization window).'
      }
    ]
  };
}

module.exports = {
  getProgramRoadmap
};
