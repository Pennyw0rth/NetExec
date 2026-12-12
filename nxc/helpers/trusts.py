# See: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c
TRUST_ATTRIBUTE_FLAGS = {
    0x1:    "Non-Transitive",
    0x2:    "Uplevel-Only",
    0x4:    "Quarantined Domain",
    0x8:    "Forest Transitive",
    0x10:   "Cross Organization",
    0x20:   "Within Forest",
    0x40:   "Treat as External",
    0x80:   "Uses RC4 Encryption",
    0x200:  "Cross Organization No TGT Delegation",
    0x800:  "Cross Organization Enable TGT Delegation",
    0x2000: "PAM Trust"
}

TRUST_DIRECTION = {
    0: "Disabled",
    1: "Inbound",
    2: "Outbound",
    3: "Bidirectional",
}

TRUST_TYPE = {
    1: "Windows NT",
    2: "Active Directory",
    3: "Kerberos",
    4: "Unknown",
    5: "Azure Active Directory",
}


def format_trust_attributes(trust_attributes):
    # Multiple flags can be set at once, like Uplevel-Only, Treat as External
    return ", ".join(text for flag, text in TRUST_ATTRIBUTE_FLAGS.items() if trust_attributes & flag) or "Other"
