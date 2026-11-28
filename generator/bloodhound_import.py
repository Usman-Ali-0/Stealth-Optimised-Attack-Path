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
    get_severity,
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
    """Converts BloodHound JSON exports to SOPF CSV format."""

    def __init__(self):
        self.nodes: Dict[str, Dict[str, Any]] = {}  # SID → node info
        self.edges: List[Dict[str, Any]] = []
        self.node_id_map: Dict[str, int] = {}  # SID → numeric ID
        self.next_id: int = 0

    def _get_node_id(self, sid: str) -> int:
        """Get or create a numeric ID for a SID."""
        if sid not in self.node_id_map:
            self.node_id_map[sid] = self.next_id
            self.next_id += 1
        return self.node_id_map[sid]

    def _infer_tier(self, node: Dict[str, Any]) -> int:
        """Infer AD tier from node properties."""
        props = node.get("Properties", node.get("properties", {}))
        name = props.get("name", "").upper()

        # Tier 0: Domain Controllers, Domain Admins, etc.
        if any(x in name for x in ["DOMAIN ADMIN", "ENTERPRISE ADMIN",
                                      "SCHEMA ADMIN", "DOMAIN CONTROLLER"]):
            return 0
        if props.get("isdc", False) or props.get("unconstraineddelegation", False):
            return 0
        if props.get("highvalue", False):
            return 0

        # Tier 1: Servers
        os_val = props.get("operatingsystem", "")
        if isinstance(os_val, str) and "server" in os_val.lower():
            return 1

        # Default: Tier 2
        return 2

    def load_ce_format(self, input_dir: str) -> None:
        """Load BloodHound CE format (v5+): separate JSON files per type."""
        dir_path = Path(input_dir)

        type_files = {
            "users": "User",
            "computers": "Computer",
            "groups": "Group",
            "domains": "Group",
            "ous": "OU",
            "gpos": "OU",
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
                sid = (item.get("ObjectIdentifier") or
                       item.get("objectid") or
                       item.get("Properties", {}).get("objectid", ""))
                if not sid:
                    continue

                props = item.get("Properties", item.get("properties", {}))
                name = props.get("name", sid)

                self.nodes[sid] = {
                    "name": name,
                    "type": node_type,
                    "tier": self._infer_tier(item),
                    "sid": sid,
                    "properties": props,
                }

                # Extract edges from Aces
                for ace in item.get("Aces", item.get("aces", [])):
                    target_sid = ace.get("PrincipalSID", ace.get("principalsid", ""))
                    right = ace.get("RightName", ace.get("rightname", ""))
                    if target_sid and right:
                        sopf_type = BH_EDGE_MAP.get(right, "GenericWrite")
                        self.edges.append({
                            "src_sid": sid,
                            "dst_sid": target_sid,
                            "edge_type": sopf_type,
                            "original_type": right,
                        })

                # Extract edges from Members
                for member in item.get("Members", item.get("members", [])):
                    member_sid = member.get("ObjectIdentifier",
                                            member.get("MemberId", ""))
                    if member_sid:
                        self.edges.append({
                            "src_sid": member_sid,
                            "dst_sid": sid,
                            "edge_type": "MemberOf",
                            "original_type": "MemberOf",
                        })

                # Extract edges from Sessions
                for session in item.get("Sessions", item.get("sessions", [])):
                    user_sid = session.get("UserId", session.get("userid", ""))
                    if user_sid:
                        self.edges.append({
                            "src_sid": sid,
                            "dst_sid": user_sid,
                            "edge_type": "HasSession",
                            "original_type": "HasSession",
                        })

                # Extract edges from LocalAdmins
                for admin in item.get("LocalAdmins", item.get("localadmins", [])):
                    admin_sid = admin.get("ObjectIdentifier",
                                          admin.get("MemberId", ""))
                    if admin_sid:
                        self.edges.append({
                            "src_sid": admin_sid,
                            "dst_sid": sid,
                            "edge_type": "AdminTo",
                            "original_type": "AdminTo",
                        })

    def load_single_file(self, filepath: str) -> None:
        """Load a single combined BloodHound JSON export."""
        logger.info(f"Loading {filepath}...")
        with open(filepath) as f:
            data = json.load(f)

        # Try to detect format
        if isinstance(data, list):
            # List of objects
            for item in data:
                self._process_item(item)
        elif isinstance(data, dict):
            if "data" in data:
                for item in data["data"]:
                    self._process_item(item)
            else:
                # Try known keys
                for key in ["users", "computers", "groups", "domains"]:
                    if key in data:
                        for item in data[key]:
                            self._process_item(item)

    def _process_item(self, item: Dict[str, Any]) -> None:
        """Process a single BloodHound data item."""
        sid = (item.get("ObjectIdentifier") or
               item.get("objectid") or
               item.get("Properties", {}).get("objectid", ""))
        if not sid:
            return

        props = item.get("Properties", item.get("properties", {}))
        name = props.get("name", sid)
        bh_type = props.get("type", item.get("type", "Unknown"))
        node_type = BH_NODE_TYPE_MAP.get(bh_type, "User")

        self.nodes[sid] = {
            "name": name,
            "type": node_type,
            "tier": self._infer_tier(item),
            "sid": sid,
        }

    def write_csv(self, output_dir: str) -> None:
        """Write SOPF-format CSV files."""
        os.makedirs(output_dir, exist_ok=True)

        # Assign numeric IDs
        for sid in self.nodes:
            self._get_node_id(sid)

        # Also assign IDs to edge endpoints not yet seen as nodes
        for e in self.edges:
            self._get_node_id(e["src_sid"])
            self._get_node_id(e["dst_sid"])
            # Create placeholder nodes for unknown SIDs
            for sid_key in ("src_sid", "dst_sid"):
                sid = e[sid_key]
                if sid not in self.nodes:
                    self.nodes[sid] = {
                        "name": sid, "type": "User",
                        "tier": 2, "sid": sid,
                    }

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

                severity = get_severity(edge_type)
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

    args = parser.parse_args()

    importer = BloodHoundImporter()

    if args.input_dir:
        importer.load_ce_format(args.input_dir)
    else:
        importer.load_single_file(args.input_file)

    importer.write_csv(args.output_dir)
    print(f"\n✓ BloodHound data imported: {len(importer.nodes)} nodes, "
          f"{len(importer.edges)} edges")


if __name__ == "__main__":
    main()
