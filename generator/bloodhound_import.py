#!/usr/bin/env python3
"""
SOPF BloodHound Data Importer.

Converts real BloodHound JSON exports (SharpHound/AzureHound collection)
into SOPF's CSV edge-list format with severity scores applied.

Supports:
  - BloodHound CE format (v5+): separate users.json, computers.json, etc.
  - Legacy BloodHound format: single combined JSON
  - Both single-file and multi-file exports

Usage:
    python3 bloodhound_import.py --input-dir /path/to/bloodhound/export --output-dir ../data/real_ad
    python3 bloodhound_import.py --input-file export.json --output-dir ../data/real_ad
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from scoring_model import (
    get_severity_with_config,
    get_detection_coverage,
    get_attack_technique,
)

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
logger = logging.getLogger("bh_import")

# BloodHound edge type to SOPF edge type mapping
BH_EDGE_MAP = {
    # Direct matches
    "MemberOf": "MemberOf",
    "AdminTo": "AdminTo",
    "HasSession": "HasSession",
    "GenericAll": "GenericAll",
    "WriteDacl": "WriteDACL",
    "WriteDACL": "WriteDACL",
    "CanRDP": "CanRDP",
    "ForceChangePassword": "ForceChangePassword",
    "DCSync": "DCSync",
    "GetChanges": "DCSync",
    "GetChangesAll": "DCSync",
    "Contains": "Contains",
    "Owns": "Owns",
    "ReadLAPSPassword": "ReadLAPSPassword",
    "AddMember": "AddMember",
    "AllExtendedRights": "AllExtendedRights",
    "GPLink": "GPLink",
    "WriteOwner": "WriteOwner",
    "GenericWrite": "GenericWrite",
    "ExecuteDCOM": "ExecuteDCOM",
    "AllowedToDelegate": "AllowedToDelegate",
    "AddAllowedToAct": "AddAllowedToAct",
    "SQLAdmin": "SQLAdmin",
    # BloodHound-specific
    "CanPSRemote": "CanRDP",          # Map to similar access type
    "AllowedToAct": "AddAllowedToAct",
    "AddSelf": "AddMember",
    "ReadGMSAPassword": "ReadLAPSPassword",
    "HasSIDHistory": "GenericAll",
    "AZResetPassword": "ForceChangePassword",
    "AZGlobalAdmin": "GenericAll",
    "AZPrivilegedRoleAdmin": "GenericAll",
    "AZOwns": "Owns",
    "AZMemberOf": "MemberOf",
}

# BloodHound node type mapping
BH_NODE_TYPE_MAP = {
    "User": "User",
    "Computer": "Computer",
    "Group": "Group",
    "Domain": "Group",        # Treat domain as a group node
    "GPO": "OU",              # Map GPO to OU for simplicity
    "OU": "OU",
    "Container": "OU",
    "AZUser": "User",
    "AZGroup": "Group",
    "AZApp": "ServiceAccount",
    "AZServicePrincipal": "ServiceAccount",
    "AZDevice": "Computer",
    "AZManagementGroup": "Group",
    "AZSubscription": "Group",
    "AZResourceGroup": "Group",
    "AZTenant": "Group",
    "AZVM": "Computer",
}


class BloodHoundImporter:
    """Converts BloodHound JSON exports (CE v5+ and legacy single-file) to SOPF CSV."""

    def __init__(self, weight_config: str = "default"):
        self.weight_config = weight_config
        self.nodes: Dict[str, Dict[str, Any]] = {}  # SID → node info
        self.edges: List[Dict[str, Any]] = []
        self._edge_keys: Set[Tuple[str, str, str]] = set()
        self.node_id_map: Dict[str, int] = {}      # SID → numeric ID
        self.next_id: int = 0

    def _get_node_id(self, sid: str) -> int:
        """Get or create a numeric ID for a SID."""
        if sid not in self.node_id_map:
            self.node_id_map[sid] = self.next_id
            self.next_id += 1
        return self.node_id_map[sid]

    @staticmethod
    def _extract_member_sid(entry: Any) -> str:
        """Extract SID from either a dict entry or plain SID string."""
        if isinstance(entry, str):
            return entry
        if isinstance(entry, dict):
            return (
                entry.get("ObjectIdentifier")
                or entry.get("MemberId")
                or entry.get("PrincipalSID")
                or entry.get("principalsid")
                or entry.get("UserId")
                or entry.get("userid")
                or entry.get("GUID")
                or entry.get("objectid")
                or ""
            )
        return ""

    def _add_edge(self, src_sid: str, dst_sid: str, edge_type: str, original_type: str = "") -> None:
        if not src_sid or not dst_sid or src_sid == dst_sid:
            return
        key = (src_sid, dst_sid, edge_type)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append({
            "src_sid": src_sid,
            "dst_sid": dst_sid,
            "edge_type": edge_type,
            "original_type": original_type or edge_type,
        })

    def _is_domain_admin_node(self, name: str) -> bool:
        upper = name.upper()
        return (
            upper == "DOMAIN ADMINS"
            or upper.startswith("DOMAIN ADMINS@")
            or upper == "ENTERPRISE ADMINS"
            or upper.startswith("ENTERPRISE ADMINS@")
            or upper == "DOMAIN_ADMIN_TARGET"
        )

    def _infer_tier(self, node: Dict[str, Any]) -> int:
        """Infer AD tier from node properties."""
        props = node.get("Properties", node.get("properties", {})) or {}
        name = str(props.get("name", "")).upper()

        if (
            self._is_domain_admin_node(name)
            or any(x in name for x in ["SCHEMA ADMIN", "DOMAIN CONTROLLER", "DC0"])
            or props.get("isdc", False)
            or props.get("unconstraineddelegation", False)
            or props.get("highvalue", False)
        ):
            return 0

        os_val = props.get("operatingsystem", "")
        if isinstance(os_val, str) and "server" in os_val.lower():
            return 1
        tier_val = props.get("tier")
        if tier_val in (0, 1, 2):
            return int(tier_val)

        return 2

    def _process_item(self, item: Dict[str, Any], default_node_type: Optional[str] = None) -> None:
        """Process a single BloodHound node + all incoming/outgoing relationships."""
        props = item.get("Properties", item.get("properties", {})) or {}
        sid = (
            item.get("ObjectIdentifier")
            or item.get("objectid")
            or props.get("objectid")
            or ""
        )
        if not sid:
            return

        name = str(props.get("name", sid))
        raw_type = props.get("type", item.get("type", ""))
        node_type = BH_NODE_TYPE_MAP.get(raw_type, default_node_type or "User")
        tier = self._infer_tier(item)

        node_props = dict(props)
        if self._is_domain_admin_node(name):
            node_props["is_domain_admin"] = True
            tier = 0

        self.nodes[sid] = {
            "name": name,
            "type": node_type,
            "tier": tier,
            "sid": sid,
            "properties": node_props,
        }

        # ACEs on object `sid`: PrincipalSID --[RightName]--> sid
        for ace in item.get("Aces", item.get("aces", [])) or []:
            principal_sid = ace.get("PrincipalSID", ace.get("principalsid", ""))
            right = ace.get("RightName", ace.get("rightname", ""))
            if principal_sid and right:
                sopf_type = BH_EDGE_MAP.get(right, "GenericWrite")
                self._add_edge(principal_sid, sid, sopf_type, right)

        # Group Members: member_sid --[MemberOf]--> group (sid)
        for member in item.get("Members", item.get("members", [])) or []:
            self._add_edge(self._extract_member_sid(member), sid, "MemberOf", "MemberOf")

        # Computer Sessions: computer (sid) --[HasSession]--> user_sid
        for sess_key in ("Sessions", "sessions", "PrivilegedSessions", "RegistrySessions"):
            sess_val = item.get(sess_key) or {}
            sess_list = sess_val.get("Results", []) if isinstance(sess_val, dict) else sess_val
            for session in sess_list or []:
                self._add_edge(sid, self._extract_member_sid(session), "HasSession", "HasSession")

        # Computer Admin / RDP / PSRemote / DCOM / RBCD relationships
        rel_sources = [
            (("LocalAdmins", "localadmins"), "AdminTo"),
            (("RemoteDesktopUsers", "remotedesktopusers"), "CanRDP"),
            (("PSRemoteUsers", "psremoteusers"), "CanRDP"),
            (("DcomUsers", "dcomusers"), "ExecuteDCOM"),
            (("AllowedToAct", "allowedtoact"), "AddAllowedToAct"),
        ]
        for keys, edge_type in rel_sources:
            for k in keys:
                val = item.get(k)
                entries = val.get("Results", []) if isinstance(val, dict) else (val or [])
                for entry in entries:
                    self._add_edge(self._extract_member_sid(entry), sid, edge_type, edge_type)

        # Constrained delegation: sid --[AllowedToDelegate]--> target
        for target in item.get("AllowedToDelegate", item.get("allowedtodelegate", [])) or []:
            self._add_edge(sid, self._extract_member_sid(target), "AllowedToDelegate", "AllowedToDelegate")

        # OU / Domain child objects: container (sid) --[Contains]--> child
        for child in item.get("ChildObjects", item.get("childobjects", [])) or []:
            self._add_edge(sid, self._extract_member_sid(child), "Contains", "Contains")

        # GPO links onto OU / Domain: gpo_sid --[GPLink]--> sid
        for link in item.get("Links", item.get("links", [])) or []:
            self._add_edge(self._extract_member_sid(link), sid, "GPLink", "GPLink")

        # SID History
        for hist in item.get("HasSIDHistory", item.get("hassidhistory", [])) or []:
            self._add_edge(sid, self._extract_member_sid(hist), "GenericAll", "HasSIDHistory")

    def load_ce_format(self, input_dir: str) -> None:
        """Load BloodHound CE format (v5+): separate JSON files per type."""
        dir_path = Path(input_dir)
        type_files = {
            "users": "User",
            "computers": "Computer",
            "groups": "Group",
            "domains": "Domain",
            "ous": "OU",
            "gpos": "GPO",
            "containers": "OU",
        }

        for filename, node_type in type_files.items():
            filepath = dir_path / f"{filename}.json"
            if not filepath.exists():
                continue

            logger.info(f"Loading {filepath}...")
            with open(filepath) as f:
                data = json.load(f)

            items = data.get("data", data) if isinstance(data, dict) else data
            if not isinstance(items, list):
                items = [items]

            for item in items:
                if isinstance(item, dict):
                    self._process_item(item, default_node_type=node_type)

    def load_single_file(self, filepath: str) -> None:
        """Load a single combined BloodHound JSON export."""
        logger.info(f"Loading {filepath}...")
        with open(filepath) as f:
            data = json.load(f)

        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    self._process_item(item)
        elif isinstance(data, dict):
            if "data" in data and isinstance(data["data"], list):
                for item in data["data"]:
                    if isinstance(item, dict):
                        self._process_item(item)
            else:
                key_types = {
                    "users": "User",
                    "computers": "Computer",
                    "groups": "Group",
                    "domains": "Domain",
                    "ous": "OU",
                    "gpos": "GPO",
                }
                for key, nt in key_types.items():
                    if key in data and isinstance(data[key], list):
                        for item in data[key]:
                            if isinstance(item, dict):
                                self._process_item(item, default_node_type=nt)

    def write_csv(self, output_dir: str) -> None:
        """Write SOPF-format CSV files."""
        os.makedirs(output_dir, exist_ok=True)

        # Prefer Domain Admins / primary target cleanly at node ID 0 when present,
        # or keep deterministic sorted SID ordering with valid endpoints.
        for sid in self.nodes:
            self._get_node_id(sid)

        outgoing_sids: Set[str] = set()
        for e in self.edges:
            self._get_node_id(e["src_sid"])
            self._get_node_id(e["dst_sid"])
            outgoing_sids.add(e["src_sid"])
            for sid_key in ("src_sid", "dst_sid"):
                sid = e[sid_key]
                if sid not in self.nodes:
                    self.nodes[sid] = {
                        "name": sid, "type": "User",
                        "tier": 2, "sid": sid, "properties": {},
                    }

        # Ensure at least one connected Tier-2 enabled User is tagged is_entry_point
        has_explicit_entry = any(
            bool((n.get("properties") or {}).get("is_entry_point"))
            for n in self.nodes.values()
        )
        if not has_explicit_entry:
            marked = 0
            for sid, n in self.nodes.items():
                if (
                    n["type"] == "User"
                    and n["tier"] == 2
                    and sid in outgoing_sids
                    and (n.get("properties") or {}).get("enabled", True)
                ):
                    n.setdefault("properties", {})["is_entry_point"] = True
                    marked += 1
                    if marked >= 5:
                        break

        # Write edges CSV
        edges_path = os.path.join(output_dir, "edges.csv")
        with open(edges_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "src_id", "dst_id", "src_name", "dst_name", "src_type", "dst_type",
                "edge_type", "severity", "detection_coverage", "attack_technique",
                "src_tier", "dst_tier",
            ])
            for e in self.edges:
                src_sid = e["src_sid"]
                dst_sid = e["dst_sid"]
                src_node = self.nodes[src_sid]
                dst_node = self.nodes[dst_sid]
                edge_type = e["edge_type"]

                severity = get_severity_with_config(edge_type, self.weight_config)
                detection = get_detection_coverage(edge_type)
                technique_id, _, _ = get_attack_technique(edge_type)

                writer.writerow([
                    self.node_id_map[src_sid],
                    self.node_id_map[dst_sid],
                    src_node["name"],
                    dst_node["name"],
                    src_node["type"],
                    dst_node["type"],
                    edge_type,
                    severity,
                    detection,
                    technique_id,
                    src_node["tier"],
                    dst_node["tier"],
                ])

        # Write nodes CSV
        nodes_path = os.path.join(output_dir, "nodes.csv")
        with open(nodes_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["node_id", "name", "type", "tier", "attributes_json"])
            for sid, node in self.nodes.items():
                writer.writerow([
                    self.node_id_map[sid],
                    node["name"],
                    node["type"],
                    node["tier"],
                    json.dumps(node.get("properties", {})),
                ])

        # Write metadata
        meta = {
            "source": "bloodhound_import",
            "weight_config": self.weight_config,
            "num_nodes": len(self.nodes),
            "num_edges": len(self.edges),
            "type_counts": {},
            "edge_type_counts": {},
        }
        for node in self.nodes.values():
            t = node["type"]
            meta["type_counts"][t] = meta["type_counts"].get(t, 0) + 1
        for e in self.edges:
            t = e["edge_type"]
            meta["edge_type_counts"][t] = meta["edge_type_counts"].get(t, 0) + 1

        with open(os.path.join(output_dir, "metadata.json"), "w") as f:
            json.dump(meta, f, indent=2)

        logger.info(f"Imported {len(self.nodes)} nodes, {len(self.edges)} edges → {output_dir}/")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert BloodHound JSON exports to SOPF CSV format",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input-dir", type=str,
                       help="Directory with BloodHound CE JSON files")
    group.add_argument("--input-file", type=str,
                       help="Single BloodHound JSON export file")
    parser.add_argument("--output-dir", type=str, required=True,
                        help="Output directory for SOPF CSV files")
    parser.add_argument("--weight-profile", type=str, default="default",
                        choices=["default", "conservative", "aggressive", "flat"],
                        help="Structural severity weighting profile")

    args = parser.parse_args()

    importer = BloodHoundImporter(weight_config=args.weight_profile)

    if args.input_dir:
        importer.load_ce_format(args.input_dir)
    else:
        importer.load_single_file(args.input_file)

    importer.write_csv(args.output_dir)
    print(f"\n✓ BloodHound data imported: {len(importer.nodes)} nodes, "
          f"{len(importer.edges)} edges")


if __name__ == "__main__":
    main()
