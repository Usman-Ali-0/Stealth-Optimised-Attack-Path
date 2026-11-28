#!/usr/bin/env python3
"""
SOPF Synthetic Active Directory Graph Generator.

Generates realistic AD environments with planted misconfigurations for
the Stealth-Optimized Attack-Path Finder project. Outputs edge/node CSVs,
JSON (BloodHound-compatible structure), and binary format for fast C++ loading.

Usage:
    python3 ad_generator.py --size medium --output-dir ../data/medium --format all --seed 42
    python3 ad_generator.py --nodes 50000 --edge-factor 10 --misconfigs 20 --output-dir ../data/custom
    python3 ad_generator.py --size tiny --format csv --output-dir ../data/tiny --verbose

References:
    - BloodHound DBCreator approach for realistic AD structure
    - MITRE ATT&CK for edge type semantics
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import random as _random_mod

from scoring_model import (
    EDGE_SCORES,
    get_severity,
    get_detection_coverage,
    get_attack_technique,
)

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
logger = logging.getLogger("ad_generator")

# ---------------------------------------------------------------------------
# Size presets matching Section 5.2 of the Scope Pack
# ---------------------------------------------------------------------------

SIZE_PRESETS = {
    "tiny":    {"nodes": 100,     "edges": 500,       "misconfigs": 3},
    "small":   {"nodes": 1_000,   "edges": 10_000,    "misconfigs": 8},
    "medium":  {"nodes": 10_000,  "edges": 100_000,   "misconfigs": 15},
    "large":   {"nodes": 100_000, "edges": 1_000_000, "misconfigs": 40},
    "xlarge":  {"nodes": 500_000, "edges": 5_000_000, "misconfigs": 80},
    "extreme": {"nodes": 1_000_000, "edges": 10_000_000, "misconfigs": 150},
}

# Node type distribution (approximate real-world ratios)
NODE_DISTRIBUTION = {
    "User": 0.45,
    "Computer": 0.25,
    "Group": 0.15,
    "ServiceAccount": 0.10,
    "OU": 0.05,
}

# Tier distribution
TIER_DISTRIBUTION = {0: 0.05, 1: 0.20, 2: 0.75}

# Edge type probabilities for random edge generation
EDGE_TYPE_WEIGHTS = {
    "MemberOf": 0.30,
    "HasSession": 0.15,
    "AdminTo": 0.08,
    "CanRDP": 0.10,
    "GenericAll": 0.03,
    "WriteDACL": 0.03,
    "ForceChangePassword": 0.02,
    "Contains": 0.08,
    "Owns": 0.04,
    "GenericWrite": 0.04,
    "ReadLAPSPassword": 0.02,
    "AddMember": 0.03,
    "AllExtendedRights": 0.02,
    "GPLink": 0.02,
    "WriteOwner": 0.01,
    "ExecuteDCOM": 0.01,
    "AllowedToDelegate": 0.01,
    "AddAllowedToAct": 0.01,
}

# Privileged group names
PRIVILEGED_GROUPS = [
    "Domain Admins", "Enterprise Admins", "Administrators",
    "Schema Admins", "Account Operators", "Backup Operators",
    "Server Operators", "Print Operators", "DnsAdmins",
]


# ---------------------------------------------------------------------------
# Node and Edge data classes
# ---------------------------------------------------------------------------

@dataclass
class ADNode:
    """A node in the synthetic AD graph."""
    node_id: int
    name: str
    node_type: str
    tier: int
    attributes: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_domain_admin(self) -> bool:
        return self.name in ("Domain Admins", "DOMAIN_ADMIN_TARGET")

    @property
    def is_entry_point(self) -> bool:
        return self.attributes.get("is_entry_point", False)


@dataclass
class ADEdge:
    """A directed edge in the synthetic AD graph."""
    src_id: int
    dst_id: int
    edge_type: str
    severity: int
    detection_coverage: int
    attack_technique: str
    is_misconfiguration: bool = False


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------

class ADGraphGenerator:
    """Generates synthetic AD graphs with realistic structure and planted vulns."""

    def __init__(
        self,
        num_nodes: int = 1000,
        num_edges: int = 10000,
        num_misconfigs: int = 8,
        seed: int = 42,
        verbose: bool = False,
    ):
        self.num_nodes = num_nodes
        self.target_edges = num_edges
        self.num_misconfigs = num_misconfigs
        self.rng = _random_mod.Random(seed)
        self.verbose = verbose

        self.nodes: List[ADNode] = []
        self.edges: List[ADEdge] = []
        self.edge_set: Set[Tuple[int, int, str]] = set()

        # Special node IDs
        self.domain_admin_group_id: int = -1
        self.entry_point_ids: List[int] = []

        # Tier buckets
        self.tier_nodes: Dict[int, List[int]] = {0: [], 1: [], 2: []}
        self.type_nodes: Dict[str, List[int]] = {}

        if verbose:
            logger.setLevel(logging.DEBUG)

    # -----------------------------------------------------------------------
    # Main generation pipeline
    # -----------------------------------------------------------------------

    def generate(self) -> Tuple[List[ADNode], List[ADEdge]]:
        """Run the full generation pipeline."""
        t0 = time.time()
        logger.info(f"Generating AD graph: {self.num_nodes} nodes, ~{self.target_edges} edges, "
                     f"{self.num_misconfigs} misconfigs")

        self._create_nodes()
        self._create_structural_edges()
        self._create_random_edges()
        self._plant_misconfigurations()
        self._ensure_reachability()

        elapsed = time.time() - t0
        logger.info(f"Generated {len(self.nodes)} nodes, {len(self.edges)} edges in {elapsed:.2f}s")
        logger.info(f"  Entry points: {len(self.entry_point_ids)}")
        logger.info(f"  Domain Admin group: node {self.domain_admin_group_id}")
        logger.info(f"  Misconfigurations planted: {sum(1 for e in self.edges if e.is_misconfiguration)}")

        return self.nodes, self.edges

    # -----------------------------------------------------------------------
    # Node creation
    # -----------------------------------------------------------------------

    def _create_nodes(self) -> None:
        """Create nodes with realistic type and tier distribution."""
        node_id = 0

        # Always create the Domain Admins group first (Tier 0)
        da_group = ADNode(
            node_id=node_id, name="Domain Admins", node_type="Group",
            tier=0, attributes={"is_privileged": True}
        )
        self.nodes.append(da_group)
        self.domain_admin_group_id = node_id
        self.tier_nodes[0].append(node_id)
        self.type_nodes.setdefault("Group", []).append(node_id)
        node_id += 1

        # Create other privileged groups
        for gname in PRIVILEGED_GROUPS[1:]:
            if node_id >= self.num_nodes:
                break
            g = ADNode(node_id=node_id, name=gname, node_type="Group",
                       tier=0, attributes={"is_privileged": True})
            self.nodes.append(g)
            self.tier_nodes[0].append(node_id)
            self.type_nodes.setdefault("Group", []).append(node_id)
            node_id += 1

        # Create Domain Controllers (Tier 0 computers)
        num_dcs = max(1, self.num_nodes // 200)
        for i in range(num_dcs):
            if node_id >= self.num_nodes:
                break
            dc = ADNode(node_id=node_id, name=f"DC{i+1:03d}",
                        node_type="Computer", tier=0,
                        attributes={"is_dc": True, "has_edr": True, "os": "Windows Server 2022"})
            self.nodes.append(dc)
            self.tier_nodes[0].append(node_id)
            self.type_nodes.setdefault("Computer", []).append(node_id)
            node_id += 1

        # Fill remaining nodes with realistic distribution
        remaining = self.num_nodes - node_id
        type_names = list(NODE_DISTRIBUTION.keys())
        type_weights = [NODE_DISTRIBUTION[t] for t in type_names]

        tier_ids = list(TIER_DISTRIBUTION.keys())
        tier_weights = [TIER_DISTRIBUTION[t] for t in tier_ids]

        for i in range(remaining):
            ntype = self.rng.choices(type_names, weights=type_weights, k=1)[0]
            tier = self.rng.choices(tier_ids, weights=tier_weights, k=1)[0]

            attrs: Dict[str, Any] = {}
            if ntype == "User":
                name = f"user_{node_id:06d}"
                attrs = {
                    "enabled": self.rng.random() > 0.05,
                    "is_admin": tier == 0 and self.rng.random() > 0.7,
                    "has_spn": self.rng.random() > 0.9,
                    "password_age_days": self.rng.randint(1, 365),
                }
            elif ntype == "Computer":
                name = f"WS{node_id:06d}" if tier == 2 else f"SRV{node_id:06d}"
                attrs = {
                    "is_dc": False,
                    "has_edr": self.rng.random() > 0.4,
                    "is_jump_server": tier == 1 and self.rng.random() > 0.85,
                    "os": self.rng.choice(["Windows 10", "Windows 11", "Windows Server 2019", "Windows Server 2022"]),
                }
            elif ntype == "Group":
                name = f"GRP_{node_id:06d}"
                attrs = {"is_privileged": tier == 0 and self.rng.random() > 0.8}
            elif ntype == "ServiceAccount":
                name = f"svc_{node_id:06d}"
                attrs = {
                    "has_spn": True,
                    "password_age_days": self.rng.randint(30, 1800),
                    "monitored": self.rng.random() > 0.6,
                }
            elif ntype == "OU":
                name = f"OU_{node_id:06d}"
                attrs = {}

            node = ADNode(node_id=node_id, name=name, node_type=ntype,
                          tier=tier, attributes=attrs)
            self.nodes.append(node)
            self.tier_nodes[tier].append(node_id)
            self.type_nodes.setdefault(ntype, []).append(node_id)
            node_id += 1

        # Mark some Tier-2 users as entry points
        t2_users = [n.node_id for n in self.nodes
                     if n.node_type == "User" and n.tier == 2]
        num_entry = max(3, len(t2_users) // 20)
        if t2_users:
            ep_ids = self.rng.sample(t2_users, k=min(num_entry, len(t2_users)))
            for eid in ep_ids:
                self.nodes[eid].attributes["is_entry_point"] = True
                self.entry_point_ids.append(int(eid))

        logger.debug(f"Created {len(self.nodes)} nodes across tiers: "
                     f"T0={len(self.tier_nodes[0])}, T1={len(self.tier_nodes[1])}, "
                     f"T2={len(self.tier_nodes[2])}")

    # -----------------------------------------------------------------------
    # Edge creation
    # -----------------------------------------------------------------------

    def _add_edge(self, src: int, dst: int, edge_type: str,
                  is_misconfig: bool = False) -> bool:
        """Add an edge if it doesn't already exist. Returns True if added."""
        if src == dst:
            return False
        key = (src, dst, edge_type)
        if key in self.edge_set:
            return False
        self.edge_set.add(key)

        severity = get_severity(edge_type)
        detection = get_detection_coverage(edge_type)
        technique_id, _, _ = get_attack_technique(edge_type)

        self.edges.append(ADEdge(
            src_id=src, dst_id=dst, edge_type=edge_type,
            severity=severity, detection_coverage=detection,
            attack_technique=technique_id, is_misconfiguration=is_misconfig,
        ))
        return True

    def _create_structural_edges(self) -> None:
        """Create the core AD structure: group nesting, OU containment, sessions."""
        # Domain Admins ← Enterprise Admins, Administrators
        priv_groups = [n for n in self.nodes if n.node_type == "Group"
                       and n.attributes.get("is_privileged")]
        for g in priv_groups:
            if g.node_id != self.domain_admin_group_id:
                self._add_edge(g.node_id, self.domain_admin_group_id, "MemberOf")

        # Tier-0 users → Domain Admins
        t0_users = [n.node_id for n in self.nodes
                     if n.node_type == "User" and n.tier == 0]
        for uid in t0_users[:max(1, len(t0_users) // 2)]:
            self._add_edge(uid, self.domain_admin_group_id, "MemberOf")

        # Domain Controllers: AdminTo from Domain Admins
        dcs = [n.node_id for n in self.nodes
               if n.node_type == "Computer" and n.attributes.get("is_dc")]
        for dc in dcs:
            self._add_edge(self.domain_admin_group_id, dc, "AdminTo")

        # Regular group memberships within tiers
        groups = self.type_nodes.get("Group", [])
        users = self.type_nodes.get("User", [])
        for uid in users:
            user = self.nodes[uid]
            # Each user joins 1-5 groups, preferring same tier
            same_tier_groups = [g for g in groups if self.nodes[g].tier == user.tier]
            if same_tier_groups:
                n_groups = min(len(same_tier_groups), self.rng.randint(1, 5))
                chosen = self.rng.sample(same_tier_groups, k=n_groups)
                for gid in chosen:
                    self._add_edge(uid, int(gid), "MemberOf")

        # Sessions: some computers have admin sessions
        computers = self.type_nodes.get("Computer", [])
        for cid in computers:
            comp = self.nodes[cid]
            # Admins logged into Tier-0/1 servers
            if comp.tier <= 1:
                admin_users = [u for u in t0_users]
                if admin_users and self.rng.random() > 0.5:
                    uid = self.rng.choice(admin_users)
                    self._add_edge(cid, uid, "HasSession")

        logger.debug(f"Structural edges: {len(self.edges)}")

    def _create_random_edges(self) -> None:
        """Fill up to target edge count with random, realistic edges."""
        remaining = self.target_edges - len(self.edges)
        if remaining <= 0:
            return

        edge_types = list(EDGE_TYPE_WEIGHTS.keys())
        edge_weights = [EDGE_TYPE_WEIGHTS[t] for t in edge_types]

        attempts = 0
        max_attempts = remaining * 5
        added = 0

        node_ids = list(range(len(self.nodes)))

        for _ in range(max_attempts):
            if added >= remaining:
                break

            etype = self.rng.choices(edge_types, weights=edge_weights, k=1)[0]
            src = self.rng.choice(node_ids)
            dst = self.rng.choice(node_ids)

            # Apply type constraints
            src_node = self.nodes[src]
            dst_node = self.nodes[dst]

            # MemberOf: user/group → group
            if etype == "MemberOf":
                if dst_node.node_type != "Group":
                    continue
                if src_node.node_type not in ("User", "Group", "ServiceAccount"):
                    continue
            # AdminTo: user/group → computer
            elif etype == "AdminTo":
                if dst_node.node_type != "Computer":
                    continue
                if src_node.node_type not in ("User", "Group"):
                    continue
            # HasSession: computer → user
            elif etype == "HasSession":
                if src_node.node_type != "Computer":
                    continue
                if dst_node.node_type not in ("User", "ServiceAccount"):
                    continue
            # CanRDP: user/group → computer
            elif etype == "CanRDP":
                if dst_node.node_type != "Computer":
                    continue
                if src_node.node_type not in ("User", "Group"):
                    continue
            # Contains: OU → anything
            elif etype == "Contains":
                if src_node.node_type != "OU":
                    continue
            # DCSync: very rare, only user/group → DC
            elif etype == "DCSync":
                if dst_node.node_type != "Computer" or not dst_node.attributes.get("is_dc"):
                    continue
                if src_node.node_type not in ("User", "Group", "ServiceAccount"):
                    continue

            if self._add_edge(src, dst, etype):
                added += 1

        logger.debug(f"Added {added} random edges (total: {len(self.edges)})")

    # -----------------------------------------------------------------------
    # Misconfiguration planting
    # -----------------------------------------------------------------------

    def _plant_misconfigurations(self) -> None:
        """Plant realistic security misconfigurations that create attack paths."""
        misconfig_types = [
            self._misconfig_genericall_cross_tier,
            self._misconfig_stale_service_account,
            self._misconfig_forgotten_session,
            self._misconfig_writedacl_chain,
            self._misconfig_dcsync_non_dc,
            self._misconfig_laps_exposure,
            self._misconfig_delegation_abuse,
        ]

        planted = 0
        for i in range(self.num_misconfigs):
            func = misconfig_types[i % len(misconfig_types)]
            if func():
                planted += 1

        logger.info(f"Planted {planted}/{self.num_misconfigs} misconfigurations")

    def _misconfig_genericall_cross_tier(self) -> bool:
        """Tier-2 user with GenericAll on a Tier-0 object."""
        t2_users = [n for n in self.nodes if n.node_type == "User" and n.tier == 2]
        t0_objects = [n for n in self.nodes if n.tier == 0]
        if not t2_users or not t0_objects:
            return False
        src = self.rng.choice(t2_users)
        dst = self.rng.choice(t0_objects)
        return self._add_edge(src.node_id, dst.node_id, "GenericAll", is_misconfig=True)

    def _misconfig_stale_service_account(self) -> bool:
        """Stale service account with high privileges (old password, unmonitored)."""
        svc_accounts = [n for n in self.nodes if n.node_type == "ServiceAccount"
                        and n.attributes.get("password_age_days", 0) > 180]
        t0_groups = [n for n in self.nodes if n.node_type == "Group" and n.tier == 0]
        if not svc_accounts or not t0_groups:
            return False
        svc = self.rng.choice(svc_accounts)
        grp = self.rng.choice(t0_groups)
        self.nodes[svc.node_id].attributes["monitored"] = False
        return self._add_edge(svc.node_id, grp.node_id, "MemberOf", is_misconfig=True)

    def _misconfig_forgotten_session(self) -> bool:
        """Admin session on a Tier-2 workstation (forgotten logout)."""
        t2_computers = [n for n in self.nodes if n.node_type == "Computer" and n.tier == 2]
        t0_users = [n for n in self.nodes if n.node_type == "User" and n.tier == 0]
        if not t2_computers or not t0_users:
            return False
        comp = self.rng.choice(t2_computers)
        user = self.rng.choice(t0_users)
        return self._add_edge(comp.node_id, user.node_id, "HasSession", is_misconfig=True)

    def _misconfig_writedacl_chain(self) -> bool:
        """WriteDACL chain: Tier-2 → Tier-1 → Tier-0."""
        t2 = [n for n in self.nodes if n.tier == 2 and n.node_type in ("User", "Group")]
        t1 = [n for n in self.nodes if n.tier == 1]
        t0 = [n for n in self.nodes if n.tier == 0]
        if not t2 or not t1 or not t0:
            return False
        a = self.rng.choice(t2)
        b = self.rng.choice(t1)
        c = self.rng.choice(t0)
        self._add_edge(a.node_id, b.node_id, "WriteDACL", is_misconfig=True)
        return self._add_edge(b.node_id, c.node_id, "WriteDACL", is_misconfig=True)

    def _misconfig_dcsync_non_dc(self) -> bool:
        """Non-DC account with replication rights (DCSync)."""
        non_dc = [n for n in self.nodes if n.node_type in ("User", "ServiceAccount")
                  and n.tier >= 1]
        dcs = [n for n in self.nodes if n.node_type == "Computer"
               and n.attributes.get("is_dc")]
        if not non_dc or not dcs:
            return False
        src = self.rng.choice(non_dc)
        dst = self.rng.choice(dcs)
        return self._add_edge(src.node_id, dst.node_id, "DCSync", is_misconfig=True)

    def _misconfig_laps_exposure(self) -> bool:
        """Low-tier user can read LAPS passwords on higher-tier computers."""
        t2_users = [n for n in self.nodes if n.node_type == "User" and n.tier == 2]
        t01_computers = [n for n in self.nodes if n.node_type == "Computer"
                         and n.tier <= 1]
        if not t2_users or not t01_computers:
            return False
        user = self.rng.choice(t2_users)
        comp = self.rng.choice(t01_computers)
        return self._add_edge(user.node_id, comp.node_id, "ReadLAPSPassword",
                              is_misconfig=True)

    def _misconfig_delegation_abuse(self) -> bool:
        """Unconstrained or resource-based delegation misconfiguration."""
        services = [n for n in self.nodes if n.node_type == "ServiceAccount"]
        targets = [n for n in self.nodes if n.tier == 0 and n.node_type == "Computer"]
        if not services or not targets:
            return False
        svc = self.rng.choice(services)
        tgt = self.rng.choice(targets)
        return self._add_edge(svc.node_id, tgt.node_id, "AllowedToDelegate",
                              is_misconfig=True)

    # -----------------------------------------------------------------------
    # Reachability guarantee
    # -----------------------------------------------------------------------

    def _ensure_reachability(self) -> None:
        """Ensure at least one entry point can reach Domain Admin."""
        if not self.entry_point_ids:
            return

        # Simple BFS from each entry point to check reachability
        adj: Dict[int, List[int]] = {}
        for e in self.edges:
            adj.setdefault(e.src_id, []).append(e.dst_id)

        da_id = self.domain_admin_group_id
        reachable_entries = []

        for ep in self.entry_point_ids:
            visited = set()
            queue = [ep]
            while queue:
                node = queue.pop(0)
                if node == da_id:
                    reachable_entries.append(ep)
                    break
                if node in visited:
                    continue
                visited.add(node)
                for neighbor in adj.get(node, []):
                    if neighbor not in visited:
                        queue.append(neighbor)

        if not reachable_entries:
            # Create a bridge path from an entry point to DA
            logger.warning("No entry point reaches Domain Admin — creating bridge path")
            ep = self.entry_point_ids[0]
            # Find intermediate nodes across tiers
            t1_nodes = [n for n in self.nodes if n.tier == 1]
            if t1_nodes:
                mid = self.rng.choice(t1_nodes)
                self._add_edge(ep, mid.node_id, "HasSession", is_misconfig=True)
                self._add_edge(mid.node_id, da_id, "GenericAll", is_misconfig=True)
            else:
                self._add_edge(ep, da_id, "GenericAll", is_misconfig=True)
            logger.info(f"Bridge path created from entry {ep} to DA {da_id}")
        else:
            logger.info(f"{len(reachable_entries)} entry points can reach Domain Admin")

    # -----------------------------------------------------------------------
    # Output: CSV
    # -----------------------------------------------------------------------

    def write_csv(self, output_dir: str) -> None:
        """Write node and edge CSV files."""
        os.makedirs(output_dir, exist_ok=True)

        # Edges CSV
        edges_path = os.path.join(output_dir, "edges.csv")
        with open(edges_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "src_id", "dst_id", "src_name", "dst_name", "src_type", "dst_type",
                "edge_type", "severity", "detection_coverage", "attack_technique",
                "src_tier", "dst_tier",
            ])
            for e in self.edges:
                src_node = self.nodes[e.src_id]
                dst_node = self.nodes[e.dst_id]
                writer.writerow([
                    e.src_id, e.dst_id, src_node.name, dst_node.name,
                    src_node.node_type, dst_node.node_type,
                    e.edge_type, e.severity, e.detection_coverage,
                    e.attack_technique, src_node.tier, dst_node.tier,
                ])

        # Nodes CSV
        nodes_path = os.path.join(output_dir, "nodes.csv")
        with open(nodes_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["node_id", "name", "type", "tier", "attributes_json"])
            for n in self.nodes:
                writer.writerow([n.node_id, n.name, n.node_type, n.tier,
                                 json.dumps(n.attributes)])

        # Metadata
        meta_path = os.path.join(output_dir, "metadata.json")
        meta = {
            "num_nodes": len(self.nodes),
            "num_edges": len(self.edges),
            "domain_admin_node_id": self.domain_admin_group_id,
            "entry_point_ids": self.entry_point_ids,
            "num_misconfigurations": sum(1 for e in self.edges if e.is_misconfiguration),
            "tier_counts": {str(k): len(v) for k, v in self.tier_nodes.items()},
            "type_counts": {k: len(v) for k, v in self.type_nodes.items()},
            "edge_type_counts": {},
        }
        for e in self.edges:
            meta["edge_type_counts"][e.edge_type] = \
                meta["edge_type_counts"].get(e.edge_type, 0) + 1
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=2)

        logger.info(f"CSV written to {output_dir}/")

    # -----------------------------------------------------------------------
    # Output: JSON (BloodHound-compatible structure)
    # -----------------------------------------------------------------------

    def write_json(self, output_dir: str) -> None:
        """Write BloodHound-compatible JSON structure."""
        os.makedirs(output_dir, exist_ok=True)

        # Build BloodHound-style output
        bh_data = {
            "meta": {
                "type": "sopf_synthetic",
                "version": 5,
                "count": len(self.nodes),
            },
            "data": [],
        }

        # Group by type
        type_data: Dict[str, list] = {}
        for n in self.nodes:
            entry = {
                "ObjectIdentifier": f"S-1-5-21-SYNTHETIC-{n.node_id}",
                "Properties": {
                    "name": n.name,
                    "domain": "SYNTHETIC.LOCAL",
                    "objectid": f"S-1-5-21-SYNTHETIC-{n.node_id}",
                    "tier": n.tier,
                    "highvalue": n.tier == 0,
                    **n.attributes,
                },
                "Aces": [],
                "Links": [],
            }

            # Add relevant edges as Aces
            for e in self.edges:
                if e.src_id == n.node_id:
                    entry["Aces"].append({
                        "PrincipalSID": f"S-1-5-21-SYNTHETIC-{e.dst_id}",
                        "PrincipalType": self.nodes[e.dst_id].node_type,
                        "RightName": e.edge_type,
                        "IsInherited": False,
                    })

            type_data.setdefault(n.node_type.lower() + "s", []).append(entry)

        # Write per-type JSON files
        for type_name, entries in type_data.items():
            file_data = {
                "meta": {"type": type_name, "count": len(entries), "version": 5},
                "data": entries,
            }
            path = os.path.join(output_dir, f"{type_name}.json")
            with open(path, "w") as f:
                json.dump(file_data, f, indent=2)

        # Write combined graph JSON
        graph_json = {
            "nodes": [{"id": n.node_id, "name": n.name, "type": n.node_type,
                        "tier": n.tier, **n.attributes} for n in self.nodes],
            "edges": [{"src": e.src_id, "dst": e.dst_id, "type": e.edge_type,
                        "severity": e.severity, "detection_coverage": e.detection_coverage,
                        "attack_technique": e.attack_technique,
                        "is_misconfiguration": e.is_misconfiguration}
                       for e in self.edges],
            "metadata": {
                "domain_admin_id": self.domain_admin_group_id,
                "entry_points": self.entry_point_ids,
            },
        }
        with open(os.path.join(output_dir, "graph.json"), "w") as f:
            json.dump(graph_json, f, indent=2)

        logger.info(f"JSON written to {output_dir}/")

    # -----------------------------------------------------------------------
    # Output: Binary (fast C++ loading)
    # -----------------------------------------------------------------------

    def write_binary(self, output_dir: str) -> None:
        """Write binary format for fast C++ loading.

        Format:
            Header: magic(4B) + version(4B) + num_nodes(4B) + num_edges(4B)
                    + da_id(4B) + num_entry(4B) + entry_ids(num_entry*4B)
            Edges:  [src(4B) + dst(4B) + type(1B) + severity(1B) + coverage(1B) + pad(1B)] × num_edges
        """
        os.makedirs(output_dir, exist_ok=True)
        path = os.path.join(output_dir, "graph.bin")

        EDGE_TYPE_MAP = {name: i for i, name in enumerate([
            "MemberOf", "AdminTo", "HasSession", "GenericAll", "WriteDACL",
            "CanRDP", "ForceChangePassword", "DCSync", "Contains", "Owns",
            "ReadLAPSPassword", "AddMember", "AllExtendedRights", "GPLink",
            "WriteOwner", "GenericWrite", "ExecuteDCOM", "AllowedToDelegate",
            "AddAllowedToAct", "SQLAdmin",
        ])}

        with open(path, "wb") as f:
            # Magic: "SOPF"
            f.write(b"SOPF")
            f.write(struct.pack("<I", 1))  # version
            f.write(struct.pack("<I", len(self.nodes)))
            f.write(struct.pack("<I", len(self.edges)))
            f.write(struct.pack("<I", self.domain_admin_group_id))
            f.write(struct.pack("<I", len(self.entry_point_ids)))
            for ep in self.entry_point_ids:
                f.write(struct.pack("<I", ep))

            # Edges
            for e in self.edges:
                etype_id = EDGE_TYPE_MAP.get(e.edge_type, 255)
                f.write(struct.pack("<IIBBBx", e.src_id, e.dst_id,
                                    etype_id, e.severity, e.detection_coverage))

        logger.info(f"Binary written to {path}")

    # -----------------------------------------------------------------------
    # Write all formats
    # -----------------------------------------------------------------------

    def write_all(self, output_dir: str) -> None:
        """Write all output formats."""
        self.write_csv(output_dir)
        self.write_json(output_dir)
        self.write_binary(output_dir)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="SOPF Synthetic Active Directory Graph Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 ad_generator.py --size tiny --output-dir ../data/tiny --format csv
  python3 ad_generator.py --size medium --output-dir ../data/medium --format all --seed 42
  python3 ad_generator.py --nodes 50000 --edge-factor 10 --output-dir ../data/custom
        """,
    )
    parser.add_argument("--size", choices=SIZE_PRESETS.keys(),
                        help="Preset size (overrides --nodes/--edges)")
    parser.add_argument("--nodes", type=int, default=1000,
                        help="Number of nodes (default: 1000)")
    parser.add_argument("--edges", type=int, default=None,
                        help="Target number of edges")
    parser.add_argument("--edge-factor", type=int, default=10,
                        help="Edges = nodes * edge_factor (if --edges not set)")
    parser.add_argument("--misconfigs", type=int, default=None,
                        help="Number of misconfigurations to plant")
    parser.add_argument("--output-dir", type=str, required=True,
                        help="Output directory")
    parser.add_argument("--format", choices=["csv", "json", "binary", "all"],
                        default="all", help="Output format (default: all)")
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed for reproducibility")
    parser.add_argument("--verbose", action="store_true",
                        help="Verbose output")

    args = parser.parse_args()

    if args.size:
        preset = SIZE_PRESETS[args.size]
        num_nodes = preset["nodes"]
        num_edges = preset["edges"]
        num_misconfigs = args.misconfigs or preset["misconfigs"]
    else:
        num_nodes = args.nodes
        num_edges = args.edges or (num_nodes * args.edge_factor)
        num_misconfigs = args.misconfigs or max(3, num_nodes // 500)

    gen = ADGraphGenerator(
        num_nodes=num_nodes,
        num_edges=num_edges,
        num_misconfigs=num_misconfigs,
        seed=args.seed,
        verbose=args.verbose,
    )

    gen.generate()

    if args.format == "csv":
        gen.write_csv(args.output_dir)
    elif args.format == "json":
        gen.write_json(args.output_dir)
    elif args.format == "binary":
        gen.write_binary(args.output_dir)
    else:
        gen.write_all(args.output_dir)

    print(f"\n✓ Graph generated: {len(gen.nodes)} nodes, {len(gen.edges)} edges")
    print(f"  Output: {args.output_dir}/")


if __name__ == "__main__":
    main()
