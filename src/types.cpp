// ============================================================================
// SOPF — Type Conversion Implementations
// ============================================================================

#include "types.hpp"
#include <algorithm>
#include <cctype>

namespace sopf {

// ── String conversions ──────────────────────────────────────────────────────

const char* node_type_to_string(NodeType t) {
    switch (t) {
        case NodeType::User:           return "User";
        case NodeType::Computer:       return "Computer";
        case NodeType::Group:          return "Group";
        case NodeType::ServiceAccount: return "ServiceAccount";
        case NodeType::OU:             return "OU";
        case NodeType::Domain:         return "Domain";
        case NodeType::GPO:            return "GPO";
        default:                       return "Unknown";
    }
}

const char* edge_type_to_string(EdgeType t) {
    switch (t) {
        case EdgeType::MemberOf:            return "MemberOf";
        case EdgeType::AdminTo:             return "AdminTo";
        case EdgeType::HasSession:          return "HasSession";
        case EdgeType::GenericAll:          return "GenericAll";
        case EdgeType::WriteDACL:           return "WriteDACL";
        case EdgeType::CanRDP:              return "CanRDP";
        case EdgeType::ForceChangePassword: return "ForceChangePassword";
        case EdgeType::DCSync:              return "DCSync";
        case EdgeType::Contains:            return "Contains";
        case EdgeType::Owns:                return "Owns";
        case EdgeType::ReadLAPSPassword:    return "ReadLAPSPassword";
        case EdgeType::AddMember:           return "AddMember";
        case EdgeType::AllExtendedRights:   return "AllExtendedRights";
        case EdgeType::GPLink:              return "GPLink";
        case EdgeType::WriteOwner:          return "WriteOwner";
        case EdgeType::GenericWrite:        return "GenericWrite";
        case EdgeType::ExecuteDCOM:         return "ExecuteDCOM";
        case EdgeType::AllowedToDelegate:   return "AllowedToDelegate";
        case EdgeType::AddAllowedToAct:     return "AddAllowedToAct";
        case EdgeType::SQLAdmin:            return "SQLAdmin";
        default:                            return "Unknown";
    }
}

const char* tier_to_string(Tier t) {
    switch (t) {
        case Tier::Tier0:   return "Tier-0";
        case Tier::Tier1:   return "Tier-1";
        case Tier::Tier2:   return "Tier-2";
        default:            return "Unknown";
    }
}

static std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

NodeType string_to_node_type(const std::string& s) {
    std::string low = to_lower(s);
    if (low == "user")           return NodeType::User;
    if (low == "computer")       return NodeType::Computer;
    if (low == "group")          return NodeType::Group;
    if (low == "serviceaccount") return NodeType::ServiceAccount;
    if (low == "ou")             return NodeType::OU;
    if (low == "domain")         return NodeType::Domain;
    if (low == "gpo")            return NodeType::GPO;
    return NodeType::Unknown;
}

EdgeType string_to_edge_type(const std::string& s) {
    if (s == "MemberOf")            return EdgeType::MemberOf;
    if (s == "AdminTo")             return EdgeType::AdminTo;
    if (s == "HasSession")          return EdgeType::HasSession;
    if (s == "GenericAll")          return EdgeType::GenericAll;
    if (s == "WriteDACL")           return EdgeType::WriteDACL;
    if (s == "CanRDP")              return EdgeType::CanRDP;
    if (s == "ForceChangePassword") return EdgeType::ForceChangePassword;
    if (s == "DCSync")              return EdgeType::DCSync;
    if (s == "Contains")            return EdgeType::Contains;
    if (s == "Owns")                return EdgeType::Owns;
    if (s == "ReadLAPSPassword")    return EdgeType::ReadLAPSPassword;
    if (s == "AddMember")           return EdgeType::AddMember;
    if (s == "AllExtendedRights")   return EdgeType::AllExtendedRights;
    if (s == "GPLink")              return EdgeType::GPLink;
    if (s == "WriteOwner")          return EdgeType::WriteOwner;
    if (s == "GenericWrite")        return EdgeType::GenericWrite;
    if (s == "ExecuteDCOM")         return EdgeType::ExecuteDCOM;
    if (s == "AllowedToDelegate")   return EdgeType::AllowedToDelegate;
    if (s == "AddAllowedToAct")     return EdgeType::AddAllowedToAct;
    if (s == "SQLAdmin")            return EdgeType::SQLAdmin;
    return EdgeType::Unknown;
}

Tier string_to_tier(const std::string& s) {
    if (s == "0" || s == "Tier-0" || s == "Tier0") return Tier::Tier0;
    if (s == "1" || s == "Tier-1" || s == "Tier1") return Tier::Tier1;
    if (s == "2" || s == "Tier-2" || s == "Tier2") return Tier::Tier2;
    return Tier::Unknown;
}

// ── Default scoring (matches Section 2.5 of the Scope Pack) ─────────────────

uint8_t get_default_severity(EdgeType type) {
    switch (type) {
        case EdgeType::DCSync:              return 5;
        case EdgeType::GenericAll:          return 5;
        case EdgeType::WriteDACL:           return 5;
        case EdgeType::AdminTo:             return 4;
        case EdgeType::ForceChangePassword: return 4;
        case EdgeType::ReadLAPSPassword:    return 4;
        case EdgeType::AllExtendedRights:   return 4;
        case EdgeType::WriteOwner:          return 4;
        case EdgeType::AddAllowedToAct:     return 4;
        case EdgeType::HasSession:          return 3;
        case EdgeType::Owns:                return 3;
        case EdgeType::AddMember:           return 3;
        case EdgeType::GenericWrite:        return 3;
        case EdgeType::ExecuteDCOM:         return 3;
        case EdgeType::AllowedToDelegate:   return 3;
        case EdgeType::SQLAdmin:            return 3;
        case EdgeType::CanRDP:              return 2;
        case EdgeType::GPLink:              return 2;
        case EdgeType::MemberOf:            return 1;
        case EdgeType::Contains:            return 1;
        default:                            return 1;
    }
}

uint8_t get_default_detection_coverage(EdgeType type) {
    switch (type) {
        case EdgeType::DCSync:              return 4;
        case EdgeType::AdminTo:             return 3;
        case EdgeType::CanRDP:              return 3;
        case EdgeType::ReadLAPSPassword:    return 3;
        case EdgeType::GenericAll:          return 2;
        case EdgeType::WriteDACL:           return 2;
        case EdgeType::ForceChangePassword: return 2;
        case EdgeType::AddMember:           return 2;
        case EdgeType::AllExtendedRights:   return 2;
        case EdgeType::GenericWrite:        return 2;
        case EdgeType::ExecuteDCOM:         return 2;
        case EdgeType::SQLAdmin:            return 2;
        case EdgeType::HasSession:          return 1;
        case EdgeType::Owns:                return 1;
        case EdgeType::GPLink:              return 1;
        case EdgeType::WriteOwner:          return 1;
        case EdgeType::AllowedToDelegate:   return 1;
        case EdgeType::AddAllowedToAct:     return 1;
        case EdgeType::MemberOf:            return 0;
        case EdgeType::Contains:            return 0;
        default:                            return 0;
    }
}

uint8_t get_severity_with_profile(EdgeType type, WeightProfile profile) {
    uint8_t base = get_default_severity(type);
    switch (profile) {
        case WeightProfile::Conservative:
            // Structural hierarchy facts remain 1; privilege/lateral edges step up (+1, cap 5).
            if (type == EdgeType::MemberOf || type == EdgeType::Contains) return 1;
            return static_cast<uint8_t>(std::min<int>(5, static_cast<int>(base) + 1));
        case WeightProfile::Aggressive:
            // DCSync remains critical (5); intermediate transitions step down (-1, floor 1).
            if (type == EdgeType::DCSync) return 5;
            return static_cast<uint8_t>(std::max<int>(1, static_cast<int>(base) - 1));
        case WeightProfile::Flat:
            return 3;
        case WeightProfile::Default:
        default:
            return base;
    }
}

const char* weight_profile_to_string(WeightProfile p) {
    switch (p) {
        case WeightProfile::Conservative: return "conservative";
        case WeightProfile::Aggressive:   return "aggressive";
        case WeightProfile::Flat:         return "flat";
        case WeightProfile::Default:
        default:                          return "default";
    }
}

WeightProfile string_to_weight_profile(const std::string& s) {
    std::string low = to_lower(s);
    if (low == "conservative") return WeightProfile::Conservative;
    if (low == "aggressive")   return WeightProfile::Aggressive;
    if (low == "flat")         return WeightProfile::Flat;
    return WeightProfile::Default;
}

const char* get_attack_technique_id(EdgeType type) {
    switch (type) {
        case EdgeType::DCSync:              return "T1003.006";
        case EdgeType::GenericAll:          return "T1222.001";
        case EdgeType::WriteDACL:           return "T1222.001";
        case EdgeType::AdminTo:             return "T1078";
        case EdgeType::ForceChangePassword: return "T1098";
        case EdgeType::HasSession:          return "T1563";
        case EdgeType::CanRDP:              return "T1021.001";
        case EdgeType::Owns:                return "T1222";
        case EdgeType::ReadLAPSPassword:    return "T1552.004";
        case EdgeType::AddMember:           return "T1098";
        case EdgeType::AllExtendedRights:   return "T1003.006";
        case EdgeType::WriteOwner:          return "T1222.001";
        case EdgeType::GenericWrite:        return "T1222";
        case EdgeType::ExecuteDCOM:         return "T1021.003";
        case EdgeType::AllowedToDelegate:   return "T1550.003";
        case EdgeType::AddAllowedToAct:     return "T1550.003";
        case EdgeType::SQLAdmin:            return "T1505.001";
        default:                            return "";
    }
}

}  // namespace sopf
