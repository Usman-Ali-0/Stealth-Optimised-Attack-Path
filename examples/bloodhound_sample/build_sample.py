#!/usr/bin/env python3
"""
Builds a self-generated synthetic BloodHound sample export (SYNTHCORP.LOCAL)
in both BloodHound CE v5 multi-file JSON and legacy single-file JSON formats.

Used to demonstrate and test end-to-end BloodHound JSON -> SOPF CSV import
without accessing any real organisation's Active Directory (Scope Pack Sec. 7).
"""

import json
import os
import random
from pathlib import Path


def build_sample(output_root: Path, seed: int = 42) -> None:
    rng = random.Random(seed)
    domain = "SYNTHCORP.LOCAL"
    dom_sid = "S-1-5-21-998877665-1122334455-5566778899"

    def sid(idx: int) -> str:
        return f"{dom_sid}-{1000 + idx}"

    # Fixed core objects forming a rich multi-path Pareto trade-off from ALICE.INTERN -> DOMAIN ADMINS
    core_users = [
        ("ALICE.INTERN", 1, {"is_entry_point": True, "enabled": True, "department": "Intern"}),
        ("TIER0_HELPDESK", 2, {"enabled": True, "department": "Helpdesk"}),
        ("SQL_DBA", 3, {"enabled": True, "department": "Database"}),
        ("DEV_LEAD", 4, {"enabled": True, "department": "Engineering"}),
        ("BOB.ANALYST", 5, {"is_entry_point": True, "enabled": True, "department": "Finance"}),
        ("SVC_BACKUP", 6, {"enabled": True, "hasspn": True, "department": "ServiceAccounts"}),
    ]
    for i in range(7, 29):
        core_users.append((f"USER_{i:02d}", i, {"enabled": True, "tier": 2}))

    core_groups = [
        (f"DOMAIN ADMINS@{domain}", 512, {"highvalue": True}),
        (f"ENTERPRISE ADMINS@{domain}", 519, {"highvalue": True}),
        (f"PRIV_INFRA_OPS@{domain}", 101, {"tier": 1}),
        (f"LEGACY_HELP_USERS@{domain}", 102, {"tier": 2}),
        (f"APP_OPERATORS@{domain}", 103, {"tier": 2}),
        (f"AUDIT_READERS@{domain}", 104, {"tier": 1}),
        (f"SERVER_DELEGATES@{domain}", 105, {"tier": 1}),
        (f"AD_TIER0_SHADOW@{domain}", 106, {"tier": 1}),
        (f"WORKSTATION_ADMINS@{domain}", 107, {"tier": 1}),
        (f"FINANCE_STAFF@{domain}", 108, {"tier": 2}),
    ]

    core_computers = [
        (f"DC01.{domain}", 201, {"isdc": True, "operatingsystem": "Windows Server 2022 Datacenter"}),
        (f"JUMPBOX01.{domain}", 202, {"operatingsystem": "Windows Server 2019 Standard"}),
        (f"WS_DEV04.{domain}", 203, {"operatingsystem": "Windows 11 Enterprise"}),
        (f"SQL01.{domain}", 204, {"operatingsystem": "Windows Server 2019 Standard"}),
        (f"FILES01.{domain}", 205, {"operatingsystem": "Windows Server 2022 Standard"}),
    ]
    for i in range(206, 215):
        core_computers.append((f"WS_{i:03d}.{domain}", i, {"operatingsystem": "Windows 11 Enterprise"}))

    user_sid_map = {name: sid(idx) for name, idx, _ in core_users}
    group_sid_map = {name.split("@")[0]: (f"{dom_sid}-{idx}" if idx in (512, 519) else sid(idx))
                     for name, idx, _ in core_groups}
    comp_sid_map = {name.split(".")[0]: sid(idx) for name, idx, _ in core_computers}

    users_data = []
    for name, idx, props in core_users:
        aces = []
        if name == "TIER0_HELPDESK":
            # Route 1 hop 1: ALICE.INTERN --ForceChangePassword(4)--> TIER0_HELPDESK
            aces.append({
                "PrincipalSID": user_sid_map["ALICE.INTERN"],
                "PrincipalType": "User",
                "RightName": "ForceChangePassword",
                "IsInherited": False,
            })
        elif name == "SVC_BACKUP":
            aces.append({
                "PrincipalSID": user_sid_map["BOB.ANALYST"],
                "PrincipalType": "User",
                "RightName": "GenericWrite",
                "IsInherited": False,
            })
        u_props = {"name": f"{name}@{domain}", "objectid": user_sid_map[name], "type": "User"}
        u_props.update(props)
        users_data.append({
            "ObjectIdentifier": user_sid_map[name],
            "Properties": u_props,
            "Aces": aces,
            "AllowedToDelegate": [comp_sid_map["SQL01"]] if name == "SVC_BACKUP" else [],
        })

    groups_data = []
    for full_name, idx, props in core_groups:
        short = full_name.split("@")[0]
        gsid = group_sid_map[short]
        aces = []
        members = []

        if short == "DOMAIN ADMINS":
            # Route 1 hop 2: TIER0_HELPDESK --WriteDacl(5)--> DOMAIN ADMINS (2 hops, sev 9)
            aces.append({
                "PrincipalSID": user_sid_map["TIER0_HELPDESK"],
                "PrincipalType": "User",
                "RightName": "WriteDacl",
                "IsInherited": False,
            })
            # Route 2 hop 3: SQL_DBA --AddMember(3)--> DOMAIN ADMINS (3 hops, sev 8)
            aces.append({
                "PrincipalSID": user_sid_map["SQL_DBA"],
                "PrincipalType": "User",
                "RightName": "AddMember",
                "IsInherited": False,
            })
            # Route 3 hop 4: PRIV_INFRA_OPS --MemberOf(1)--> DOMAIN ADMINS
            members.append({"ObjectIdentifier": group_sid_map["PRIV_INFRA_OPS"], "MemberType": "Group"})
            # Route 4 hop 6: AD_TIER0_SHADOW --MemberOf(1)--> DOMAIN ADMINS
            members.append({"ObjectIdentifier": group_sid_map["AD_TIER0_SHADOW"], "MemberType": "Group"})
            # Alternative from SVC_BACKUP: GenericAll(5)
            aces.append({
                "PrincipalSID": user_sid_map["SVC_BACKUP"],
                "PrincipalType": "User",
                "RightName": "GenericAll",
                "IsInherited": False,
            })
        elif short == "PRIV_INFRA_OPS":
            members.append({"ObjectIdentifier": user_sid_map["DEV_LEAD"], "MemberType": "User"})
        elif short == "AD_TIER0_SHADOW":
            members.append({"ObjectIdentifier": group_sid_map["SERVER_DELEGATES"], "MemberType": "Group"})
        elif short == "SERVER_DELEGATES":
            members.append({"ObjectIdentifier": group_sid_map["AUDIT_READERS"], "MemberType": "Group"})
        elif short == "AUDIT_READERS":
            members.append({"ObjectIdentifier": group_sid_map["APP_OPERATORS"], "MemberType": "Group"})
        elif short == "APP_OPERATORS":
            members.append({"ObjectIdentifier": group_sid_map["LEGACY_HELP_USERS"], "MemberType": "Group"})
        elif short == "LEGACY_HELP_USERS":
            members.append({"ObjectIdentifier": user_sid_map["ALICE.INTERN"], "MemberType": "User"})
            members.append({"ObjectIdentifier": user_sid_map["BOB.ANALYST"], "MemberType": "User"})
        elif short == "WORKSTATION_ADMINS":
            members.append({"ObjectIdentifier": user_sid_map["BOB.ANALYST"], "MemberType": "User"})
        elif short == "FINANCE_STAFF":
            for i in range(7, 15):
                members.append({"ObjectIdentifier": user_sid_map[f"USER_{i:02d}"], "MemberType": "User"})

        g_props = {"name": full_name, "objectid": gsid, "type": "Group"}
        g_props.update(props)
        groups_data.append({
            "ObjectIdentifier": gsid,
            "Properties": g_props,
            "Members": members,
            "Aces": aces,
        })

    computers_data = []
    for full_name, idx, props in core_computers:
        short = full_name.split(".")[0]
        csid = comp_sid_map[short]
        local_admins = []
        rdp_users = []
        sessions = []
        aces = []

        if short == "JUMPBOX01":
            # Route 2: ALICE.INTERN --CanRDP(2)--> JUMPBOX01 --HasSession(3)--> SQL_DBA
            rdp_users.append({"ObjectIdentifier": user_sid_map["ALICE.INTERN"], "MemberType": "User"})
            sessions.append({"UserId": user_sid_map["SQL_DBA"], "ComputerId": csid})
        elif short == "WS_DEV04":
            # Route 3: ALICE.INTERN --CanRDP(2)--> WS_DEV04 --HasSession(3)--> DEV_LEAD
            rdp_users.append({"ObjectIdentifier": user_sid_map["ALICE.INTERN"], "MemberType": "User"})
            sessions.append({"UserId": user_sid_map["DEV_LEAD"], "ComputerId": csid})
        elif short == "SQL01":
            local_admins.append({"ObjectIdentifier": user_sid_map["SQL_DBA"], "MemberType": "User"})
            sessions.append({"UserId": user_sid_map["SVC_BACKUP"], "ComputerId": csid})
        elif short == "FILES01":
            local_admins.append({"ObjectIdentifier": group_sid_map["WORKSTATION_ADMINS"], "MemberType": "Group"})
            sessions.append({"UserId": user_sid_map["TIER0_HELPDESK"], "ComputerId": csid})
        elif short == "DC01":
            aces.append({
                "PrincipalSID": group_sid_map["DOMAIN ADMINS"],
                "PrincipalType": "Group",
                "RightName": "DCSync",
                "IsInherited": False,
            })
        else:
            u_pick = user_sid_map[f"USER_{rng.randint(7, 28):02d}"]
            sessions.append({"UserId": u_pick, "ComputerId": csid})
            local_admins.append({"ObjectIdentifier": group_sid_map["WORKSTATION_ADMINS"], "MemberType": "Group"})

        c_props = {"name": full_name, "objectid": csid, "type": "Computer"}
        c_props.update(props)
        computers_data.append({
            "ObjectIdentifier": csid,
            "Properties": c_props,
            "LocalAdmins": local_admins,
            "RemoteDesktopUsers": rdp_users,
            "Sessions": sessions,
            "Aces": aces,
        })

    ou_sid = "OU-SYNTHCORP-WORKSTATIONS"
    gpo_sid = "GPO-SYNTHCORP-BASELINE"
    domains_data = [{
        "ObjectIdentifier": dom_sid,
        "Properties": {"name": domain, "objectid": dom_sid, "type": "Domain", "highvalue": True},
        "ChildObjects": [{"ObjectIdentifier": ou_sid}],
        "Links": [{"GUID": gpo_sid}],
        "Aces": [
            {"PrincipalSID": group_sid_map["DOMAIN ADMINS"], "RightName": "GetChanges"},
            {"PrincipalSID": group_sid_map["DOMAIN ADMINS"], "RightName": "GetChangesAll"},
        ],
    }]
    ous_data = [{
        "ObjectIdentifier": ou_sid,
        "Properties": {"name": f"WORKSTATIONS@{domain}", "objectid": ou_sid, "type": "OU"},
        "ChildObjects": [{"ObjectIdentifier": comp_sid_map["WS_DEV04"]}],
        "Links": [{"GUID": gpo_sid}],
        "Aces": [],
    }]
    gpos_data = [{
        "ObjectIdentifier": gpo_sid,
        "Properties": {"name": f"BASELINE_POLICY@{domain}", "objectid": gpo_sid, "type": "GPO"},
        "Aces": [
            {"PrincipalSID": group_sid_map["PRIV_INFRA_OPS"], "RightName": "WriteOwner"},
        ],
    }]

    ce_dir = output_root / "ce"
    ce_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "users.json": users_data,
        "groups.json": groups_data,
        "computers.json": computers_data,
        "domains.json": domains_data,
        "ous.json": ous_data,
        "gpos.json": gpos_data,
    }
    for fname, items in files.items():
        with open(ce_dir / fname, "w") as f:
            json.dump({"data": items, "meta": {"type": fname.split(".")[0], "count": len(items), "version": 5}}, f, indent=2)

    combined = users_data + groups_data + computers_data + domains_data + ous_data + gpos_data
    with open(output_root / "combined_legacy.json", "w") as f:
        json.dump({"data": combined}, f, indent=2)

    print(f"Generated synthetic BloodHound CE + legacy fixtures in {output_root} ({len(combined)} objects)")


if __name__ == "__main__":
    build_sample(Path(__file__).resolve().parent)
