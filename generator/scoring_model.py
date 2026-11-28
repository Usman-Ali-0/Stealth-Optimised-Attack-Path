#!/usr/bin/env python3
"""
SOPF Scoring Model — Centralized severity and detection scoring.

Implements the two-part scoring model from Section 2.5 of the Scope Pack:
  A. Structural exposure severity (ordinal 1–5)
  B. Detection-coverage index (0–5 checklist)

Each edge type maps to:
  - A severity score (used as search objective)
  - A detection coverage score (used as post-search annotation)
  - A MITRE ATT&CK technique ID (for reporting)

References:
  [4] MITRE ATT&CK Knowledge Base — https://attack.mitre.org
  [5] SigmaHQ Sigma Rules — https://github.com/SigmaHQ/sigma
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EdgeScore:
    """Score profile for a single edge/relationship type."""
    severity: int            # 1-5 structural exposure severity
    detection_coverage: int  # 0-5 detection-coverage index
    technique_id: str        # MITRE ATT&CK technique ID (empty if none)
    technique_name: str      # Human-readable technique name
    tactic: str              # ATT&CK tactic
    description: str         # Why this severity level

    def __post_init__(self) -> None:
        if not (1 <= self.severity <= 5):
            raise ValueError(f"Severity must be 1-5, got {self.severity}")
        if not (0 <= self.detection_coverage <= 5):
            raise ValueError(f"Detection coverage must be 0-5, got {self.detection_coverage}")


# ---------------------------------------------------------------------------
# Master scoring table — Section 2.5 of the Scope Pack
# ---------------------------------------------------------------------------

EDGE_SCORES: Dict[str, EdgeScore] = {
    "DCSync": EdgeScore(
        severity=5,
        detection_coverage=4,
        technique_id="T1003.006",
        technique_name="OS Credential Dumping: DCSync",
        tactic="Credential Access",
        description="Direct path to extracting every credential in the domain",
    ),
    "GenericAll": EdgeScore(
        severity=5,
        detection_coverage=2,
        technique_id="T1222.001",
        technique_name="File and Directory Permissions Modification",
        tactic="Defense Evasion",
        description="Full control over a critical asset",
    ),
    "WriteDACL": EdgeScore(
        severity=5,
        detection_coverage=2,
        technique_id="T1222.001",
        technique_name="File and Directory Permissions Modification",
        tactic="Defense Evasion",
        description="DACL write on a Tier-0 object allows privilege escalation",
    ),
    "AdminTo": EdgeScore(
        severity=4,
        detection_coverage=3,
        technique_id="T1078",
        technique_name="Valid Accounts",
        tactic="Persistence",
        description="Local admin on a high-value box",
    ),
    "ForceChangePassword": EdgeScore(
        severity=4,
        detection_coverage=2,
        technique_id="T1098",
        technique_name="Account Manipulation",
        tactic="Persistence",
        description="Direct account takeover via password reset",
    ),
    "HasSession": EdgeScore(
        severity=3,
        detection_coverage=1,
        technique_id="T1563",
        technique_name="Remote Service Session Hijacking",
        tactic="Lateral Movement",
        description="Credential-theft opportunity, needs a second step",
    ),
    "CanRDP": EdgeScore(
        severity=2,
        detection_coverage=3,
        technique_id="T1021.001",
        technique_name="Remote Desktop Protocol",
        tactic="Lateral Movement",
        description="Access only, no privilege granted directly",
    ),
    "MemberOf": EdgeScore(
        severity=1,
        detection_coverage=0,
        technique_id="",
        technique_name="Group Membership",
        tactic="Discovery",
        description="Identity fact, no exploitable access by itself",
    ),
    "Contains": EdgeScore(
        severity=1,
        detection_coverage=0,
        technique_id="",
        technique_name="OU Containment",
        tactic="Discovery",
        description="Organizational structure, no exploitable access",
    ),
    "Owns": EdgeScore(
        severity=3,
        detection_coverage=1,
        technique_id="T1222",
        technique_name="File and Directory Permissions Modification",
        tactic="Defense Evasion",
        description="Object ownership allows DACL modification",
    ),
    "ReadLAPSPassword": EdgeScore(
        severity=4,
        detection_coverage=3,
        technique_id="T1552.004",
        technique_name="Unsecured Credentials: LAPS",
        tactic="Credential Access",
        description="Direct credential access via LAPS",
    ),
    "AddMember": EdgeScore(
        severity=3,
        detection_coverage=2,
        technique_id="T1098",
        technique_name="Account Manipulation",
        tactic="Persistence",
        description="Add self or controlled account to a privileged group",
    ),
    "AllExtendedRights": EdgeScore(
        severity=4,
        detection_coverage=2,
        technique_id="T1003.006",
        technique_name="OS Credential Dumping: DCSync",
        tactic="Credential Access",
        description="Extended rights can include DCSync and password reset",
    ),
    "GPLink": EdgeScore(
        severity=2,
        detection_coverage=1,
        technique_id="",
        technique_name="Group Policy Modification",
        tactic="Defense Evasion",
        description="GPO linkage can enable policy-based attacks",
    ),
    "WriteOwner": EdgeScore(
        severity=4,
        detection_coverage=1,
        technique_id="T1222.001",
        technique_name="File and Directory Permissions Modification",
        tactic="Defense Evasion",
        description="Can take ownership then modify DACL",
    ),
    "GenericWrite": EdgeScore(
        severity=3,
        detection_coverage=2,
        technique_id="T1222",
        technique_name="File and Directory Permissions Modification",
        tactic="Defense Evasion",
        description="Write access to attributes for Kerberoasting or delegation",
    ),
    "ExecuteDCOM": EdgeScore(
        severity=3,
        detection_coverage=2,
        technique_id="T1021.003",
        technique_name="Distributed Component Object Model",
        tactic="Lateral Movement",
        description="Remote code execution via DCOM",
    ),
    "AllowedToDelegate": EdgeScore(
        severity=3,
        detection_coverage=1,
        technique_id="T1550.003",
        technique_name="Use Alternate Authentication Material: Pass the Ticket",
        tactic="Credential Access",
        description="Kerberos delegation abuse",
    ),
    "AddAllowedToAct": EdgeScore(
        severity=4,
        detection_coverage=1,
        technique_id="T1550.003",
        technique_name="Use Alternate Authentication Material: Pass the Ticket",
        tactic="Credential Access",
        description="Resource-based constrained delegation attack",
    ),
    "SQLAdmin": EdgeScore(
        severity=3,
        detection_coverage=2,
        technique_id="T1505.001",
        technique_name="SQL Stored Procedures",
        tactic="Persistence",
        description="SQL Server admin can execute OS commands",
    ),
}

# Alternative weighting configurations for sensitivity analysis (Section 5.4)
ALTERNATIVE_WEIGHTS: Dict[str, Dict[str, int]] = {
    "conservative": {
        "DCSync": 5, "GenericAll": 5, "WriteDACL": 5, "AdminTo": 5,
        "ForceChangePassword": 5, "HasSession": 4, "CanRDP": 3,
        "MemberOf": 1, "Contains": 1, "Owns": 4, "ReadLAPSPassword": 5,
        "AddMember": 4, "AllExtendedRights": 5, "GPLink": 3,
        "WriteOwner": 5, "GenericWrite": 4, "ExecuteDCOM": 4,
        "AllowedToDelegate": 4, "AddAllowedToAct": 5, "SQLAdmin": 4,
    },
    "aggressive": {
        "DCSync": 5, "GenericAll": 4, "WriteDACL": 4, "AdminTo": 3,
        "ForceChangePassword": 3, "HasSession": 2, "CanRDP": 1,
        "MemberOf": 1, "Contains": 1, "Owns": 2, "ReadLAPSPassword": 3,
        "AddMember": 2, "AllExtendedRights": 3, "GPLink": 1,
        "WriteOwner": 3, "GenericWrite": 2, "ExecuteDCOM": 2,
        "AllowedToDelegate": 2, "AddAllowedToAct": 3, "SQLAdmin": 2,
    },
    "flat": {
        edge_type: 3 for edge_type in EDGE_SCORES
    },
}


# ---------------------------------------------------------------------------
# Lookup functions
# ---------------------------------------------------------------------------

def get_severity(edge_type: str) -> int:
    """Return the structural severity score (1-5) for the given edge type."""
    score = EDGE_SCORES.get(edge_type)
    if score is None:
        return 1  # Unknown edge types get minimum severity
    return score.severity


def get_detection_coverage(edge_type: str) -> int:
    """Return the detection-coverage index (0-5) for the given edge type."""
    score = EDGE_SCORES.get(edge_type)
    if score is None:
        return 0  # Unknown edge types have no known detection
    return score.detection_coverage


def get_attack_technique(edge_type: str) -> Tuple[str, str, str]:
    """Return (technique_id, technique_name, tactic) for the given edge type."""
    score = EDGE_SCORES.get(edge_type)
    if score is None:
        return ("", "Unknown", "Unknown")
    return (score.technique_id, score.technique_name, score.tactic)


def get_risk_score(edge_type: str) -> float:
    """
    Compute combined risk score: high severity with low detection = highest risk.
    risk = severity * (1 - coverage/5)
    """
    sev = get_severity(edge_type)
    cov = get_detection_coverage(edge_type)
    return sev * (1.0 - cov / 5.0)


def get_all_edge_types() -> list:
    """Return all known edge type names."""
    return list(EDGE_SCORES.keys())


def get_score(edge_type: str) -> Optional[EdgeScore]:
    """Return the full EdgeScore for the given edge type, or None."""
    return EDGE_SCORES.get(edge_type)


def validate_all_scores() -> bool:
    """Validate that all scores are in valid ranges. Returns True if valid."""
    for name, score in EDGE_SCORES.items():
        assert 1 <= score.severity <= 5, f"{name}: severity {score.severity} out of range"
        assert 0 <= score.detection_coverage <= 5, f"{name}: coverage {score.detection_coverage} out of range"
    return True


def get_severity_with_config(edge_type: str, config: str = "default") -> int:
    """
    Return severity under a named weighting configuration.
    Used for the weight-sensitivity analysis (Section 5.4).
    """
    if config == "default":
        return get_severity(edge_type)
    alt = ALTERNATIVE_WEIGHTS.get(config)
    if alt is None:
        raise ValueError(f"Unknown weight config: {config}")
    return alt.get(edge_type, 1)


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    validate_all_scores()
    print("All scores valid.")
    print(f"\n{'Edge Type':<25} {'Sev':>3} {'Cov':>3} {'Risk':>5}  {'ATT&CK':<15} {'Technique'}")
    print("-" * 95)
    for name, score in EDGE_SCORES.items():
        risk = get_risk_score(name)
        print(f"{name:<25} {score.severity:>3} {score.detection_coverage:>3} {risk:>5.2f}  "
              f"{score.technique_id:<15} {score.technique_name}")
