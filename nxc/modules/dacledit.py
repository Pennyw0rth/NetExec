import binascii
import json
import datetime
from enum import Enum
from impacket.ldap import ldaptypes
from impacket.ldap.ldap import MODIFY_REPLACE, escape_filter_chars
from impacket.ldap.ldapasn1 import SDFlagsControl
from impacket.uuid import bin_to_string, string_to_bin
from nxc.helpers.misc import CATEGORY
from nxc.helpers.msada_guids import SCHEMA_OBJECTS, EXTENDED_RIGHTS
from nxc.helpers.path import sanitize_path_component
from nxc.parsers.ldap_results import parse_result_attributes
from nxc.paths import TMP_PATH
from nxc.protocols.ldap.constants import WELL_KNOWN_SIDS as NXC_WELL_KNOWN_SIDS
import traceback
from os.path import isfile, join


class NXCModule:
    """Read, backup and edit the Discretionary Access Control List of one or multiple objects.

    Inspired by Impacket's dacledit.py, adapted to an LDAPConnection session with multiple-target support.
    """

    OBJECT_TYPES_GUID = {}
    OBJECT_TYPES_GUID.update(SCHEMA_OBJECTS)
    OBJECT_TYPES_GUID.update(EXTENDED_RIGHTS)

    WELL_KNOWN_SIDS = NXC_WELL_KNOWN_SIDS

    # Extended-rights GUIDs used in object-specific ACEs
    # https://learn.microsoft.com/en-us/windows/win32/adschema/a-rightsguid
    class RIGHTS_GUID(Enum):
        WriteMembers = "bf9679c0-0de6-11d0-a285-00aa003049e2"
        ResetPassword = "00299570-246d-11d0-a768-00aa006e0529"
        DS_Replication_Get_Changes = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
        DS_Replication_Get_Changes_All = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

    # ACE flags enum
    # New ACE at the end of SACL for inheritance and access return system-audit
    # https://docs.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-addauditaccessobjectace
    class ACE_FLAGS(Enum):
        CONTAINER_INHERIT_ACE = ldaptypes.ACE.CONTAINER_INHERIT_ACE
        FAILED_ACCESS_ACE_FLAG = ldaptypes.ACE.FAILED_ACCESS_ACE_FLAG
        INHERIT_ONLY_ACE = ldaptypes.ACE.INHERIT_ONLY_ACE
        INHERITED_ACE = ldaptypes.ACE.INHERITED_ACE
        NO_PROPAGATE_INHERIT_ACE = ldaptypes.ACE.NO_PROPAGATE_INHERIT_ACE
        OBJECT_INHERIT_ACE = ldaptypes.ACE.OBJECT_INHERIT_ACE
        SUCCESSFUL_ACCESS_ACE_FLAG = ldaptypes.ACE.SUCCESSFUL_ACCESS_ACE_FLAG

    # ACE flags enum
    # For an ACE, flags that indicate if the ObjectType and the InheritedObjecType are set with a GUID
    # Since these two flags are the same for Allowed and Denied access, the same class will be used from 'ldaptypes'
    # https://docs.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-access_allowed_object_ace
    class OBJECT_ACE_FLAGS(Enum):
        ACE_OBJECT_TYPE_PRESENT = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
        ACE_INHERITED_OBJECT_TYPE_PRESENT = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_INHERITED_OBJECT_TYPE_PRESENT

    # Access Mask enum
    # Access mask permits to encode principal's rights to an object. This is the rights the principal behind the specified SID has
    # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b
    # https://docs.microsoft.com/en-us/windows/win32/api/iads/ne-iads-ads_rights_enum?redirectedfrom=MSDN
    class ACCESS_MASK(Enum):
        # Generic Rights
        GenericRead = 0x80000000  # ADS_RIGHT_GENERIC_READ
        GenericWrite = 0x40000000  # ADS_RIGHT_GENERIC_WRITE
        GenericExecute = 0x20000000  # ADS_RIGHT_GENERIC_EXECUTE
        GenericAll = 0x10000000  # ADS_RIGHT_GENERIC_ALL

        # Maximum Allowed access type
        MaximumAllowed = 0x02000000

        # Access System Acl access type
        AccessSystemSecurity = 0x01000000  # ADS_RIGHT_ACCESS_SYSTEM_SECURITY

        # Standard access types
        Synchronize = 0x00100000  # ADS_RIGHT_SYNCHRONIZE
        WriteOwner = 0x00080000  # ADS_RIGHT_WRITE_OWNER
        WriteDACL = 0x00040000  # ADS_RIGHT_WRITE_DAC
        ReadControl = 0x00020000  # ADS_RIGHT_READ_CONTROL
        Delete = 0x00010000  # ADS_RIGHT_DELETE

        # Specific rights
        AllExtendedRights = 0x00000100  # ADS_RIGHT_DS_CONTROL_ACCESS
        ListObject = 0x00000080  # ADS_RIGHT_DS_LIST_OBJECT
        DeleteTree = 0x00000040  # ADS_RIGHT_DS_DELETE_TREE
        WriteProperties = 0x00000020  # ADS_RIGHT_DS_WRITE_PROP
        ReadProperties = 0x00000010  # ADS_RIGHT_DS_READ_PROP
        Self = 0x00000008  # ADS_RIGHT_DS_SELF
        ListChildObjects = 0x00000004  # ADS_RIGHT_ACTRL_DS_LIST
        DeleteChild = 0x00000002  # ADS_RIGHT_DS_DELETE_CHILD
        CreateChild = 0x00000001  # ADS_RIGHT_DS_CREATE_CHILD

    # Simple permissions enum
    # Simple permissions are combinaisons of extended permissions
    # https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc783530(v=ws.10)?redirectedfrom=MSDN
    class SIMPLE_PERMISSIONS(Enum):
        FullControl = 0xF01FF
        Modify = 0x0301BF
        ReadAndExecute = 0x0200A9
        ReadAndWrite = 0x02019F
        Read = 0x20094
        Write = 0x200BC

    # Mask ObjectType field enum
    # Possible values for the Mask field in object-specific ACE (permitting to specify extended rights in the ObjectType field for example)
    # Since these flags are the same for Allowed and Denied access, the same class will be used from 'ldaptypes'
    # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/c79a383c-2b3f-4655-abe7-dcbb7ce0cfbe
    class ALLOWED_OBJECT_ACE_MASK_FLAGS(Enum):
        ControlAccess = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CONTROL_ACCESS
        CreateChild = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CREATE_CHILD
        DeleteChild = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_DELETE_CHILD
        ReadProperty = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_READ_PROP
        WriteProperty = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_WRITE_PROP
        Self = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_SELF

    name = "dacledit"
    description = "Read, backup and edit the Discretionary Access Control List of objects. Be careful, this module cannot read the DACLS recursively, see more explanation in the options."
    supported_protocols = ["ldap"]
    category = CATEGORY.PRIVILEGE_ESCALATION

    def __init__(self, context=None, module_options=None):
        self.context = context
        self.module_options = module_options

        # Initialize module variables
        self.principal_sAMAccountName = None
        self.principal_sid = None
        self.action = "read"
        self.ace_type = "allowed"
        self.rights = None
        self.backup_file = None
        self.inheritance = False
        self.sid_cache = {}

    def options(self, context, module_options):
        """
        Be careful, this module cannot read the DACLS recursively.
        For example, if an object has particular rights because it belongs to a group, the module will not be able to see it directly, you have to check the group rights manually.

        TARGET          The object to read or edit: sAMAccountName, distinguished name, or domain name
        PRINCIPAL       The trustee to read, add or remove, or the read filter; defaults to the authenticated account
        ACTION          The action to realise on the DACL (read, backup, write, remove, restore)
        ACE_TYPE        The type of ACE to read, add or remove (Allowed or Denied)
        RIGHTS          The right to read, add or remove ('FullControl', 'ResetPassword', 'WriteMembers', 'DCSync')
        INHERITANCE     Set CONTAINER_INHERIT_ACE and OBJECT_INHERIT_ACE on added ACEs
        FILE            Backup file to write, or the backup file to restore (required for restore)
        """
        context.log.debug(f"module_options: {module_options}")

        if not module_options:
            context.log.fail("Select an option, example: -M dacledit -o TARGET=Administrator ACTION=read")
            return False

        self.backup_file = None

        if "ACTION" in module_options:
            self.action = module_options["ACTION"].strip().lower()
        if self.action not in ("read", "backup", "write", "remove", "restore"):
            context.log.fail("ACTION must be one of: read, backup, write, remove, restore")
            return False

        for unsupported in ("TARGET_DN", "RIGHTS_GUID", "MASK"):
            if unsupported in module_options:
                context.log.fail(f"{unsupported} is not supported")
                return False

        if "PRINCIPAL" in module_options:
            self.principal_sAMAccountName = self.normalize_account_name(module_options["PRINCIPAL"].strip())
            if not self.principal_sAMAccountName:
                context.log.fail("PRINCIPAL cannot be empty")
                return False

        if "INHERITANCE" in module_options:
            inheritance = module_options["INHERITANCE"].strip().lower()
            if inheritance not in ("true", "false", "1", "0", "yes", "no"):
                context.log.fail("INHERITANCE must be true or false")
                return False
            self.inheritance = inheritance in ("true", "1", "yes")

        if "ACE_TYPE" in module_options:
            self.ace_type = module_options["ACE_TYPE"].strip().lower()
        if self.ace_type not in ("allowed", "denied"):
            context.log.fail("ACE_TYPE must be allowed or denied")
            return False

        if "RIGHTS" in module_options:
            self.rights = module_options["RIGHTS"].strip()
            for canonical in ("FullControl", "ResetPassword", "WriteMembers", "DCSync"):
                if self.rights.lower() == canonical.lower():
                    self.rights = canonical
        if self.rights is not None and self.rights not in ("FullControl", "ResetPassword", "WriteMembers", "DCSync"):
            context.log.fail("RIGHTS must be one of: FullControl, ResetPassword, WriteMembers, DCSync")
            return False
        if "FILE" in module_options:
            self.backup_file = module_options["FILE"]

        if self.action in ("write", "remove") and self.rights is None:
            self.rights = "FullControl"
        if self.action == "restore" and not self.backup_file:
            context.log.fail("FILE is required for the restore action")
            return False
        if self.action == "restore" and "TARGET" in module_options:
            context.log.fail("TARGET is not supported with the restore action; the backup file contains the target DN")
            return False

        self.targets = []

        if "TARGET" in module_options:
            target_option = module_options["TARGET"].strip()
            if not target_option:
                context.log.fail("TARGET cannot be empty")
                return False
            context.log.debug("There is a target specified!")
            if isfile(target_option):
                try:
                    with open(target_option, encoding="utf-8") as target_file:
                        for line in target_file:
                            if not line.strip():
                                continue
                            context.log.debug(f"Adding target from file: {line}")
                            self.targets.append(line.strip())
                except Exception as e:
                    context.log.fail(f"The file doesn't exist or cannot be opened: {e}")
            else:
                context.log.debug(f"Adding target: {target_option}")
                self.targets.append(target_option)

        if not self.targets and self.action != "restore":
            context.log.fail("No target specified, please specify at least one target with the TARGET option.")
            return False
        if self.backup_file and len(self.targets) > 1 and self.action in ("backup", "write", "remove"):
            context.log.fail("FILE can only be used with a single target")
            return False

        return True

    def normalize_account_name(self, value):
        if "\\" in value:
            value = value.rsplit("\\", 1)[1]
        if "@" in value:
            value = value.split("@", 1)[0]
        return value

    def target_filter(self, target):
        if "=" in target and ("," in target or target.upper().startswith(("CN=", "OU=", "DC="))):
            return f"(distinguishedName={escape_filter_chars(target)})"
        domain = (self.connection.domain or "").lower()
        if domain and target.lower() in (domain, domain.split(".")[0]) and self.connection.baseDN:
            return f"(distinguishedName={escape_filter_chars(self.connection.baseDN)})"
        return f"(sAMAccountName={escape_filter_chars(self.normalize_account_name(target))})"

    def on_login(self, context, connection):
        """On a successful LDAP login we search for the targets' distinguished names and security descriptors, and for the principal's SID if specified"""
        context.log.highlight("Be careful, this module cannot read the DACLS recursively.")
        self.context = context
        self.connection = connection

        if self.action == "restore":
            self.restore()
            return

        # Resolve the trustee: PRINCIPAL if set, otherwise the authenticated account for write/remove
        if self.principal_sAMAccountName is None and self.action in ("write", "remove"):
            self.principal_sAMAccountName = self.normalize_account_name(connection.username) if connection.username else None
            if not self.principal_sAMAccountName:
                context.log.fail("Cannot determine the authenticated account")
                return
        if self.principal_sAMAccountName is not None and self.action in ("read", "write", "remove"):
            try:
                resp = connection.search(
                    searchFilter=f"(sAMAccountName={escape_filter_chars(self.principal_sAMAccountName)})",
                    attributes=["objectSid"],
                )
                resp_parsed = parse_result_attributes(resp)[0]
                self.principal_sid = resp_parsed["objectSid"]
                context.log.highlight(f"Found principal SID: {self.principal_sid}")
            except Exception as e:
                context.log.fail(f"Principal SID not found in LDAP ({self.principal_sAMAccountName})")
                context.log.debug(f"Exception: {e}, {traceback.format_exc()}")
                return

        # Searching for the targets SID and their Security Descriptors
        for target in self.targets:
            try:
                # Searching for target account with its security descriptor
                resp = connection.search(
                    searchFilter=self.target_filter(target),
                    attributes=["distinguishedName", "nTSecurityDescriptor"],
                    searchControls=[SDFlagsControl(criticality=False, flags=0x04)],
                )
                resp_parsed = parse_result_attributes(resp)[0]

                # Extract security descriptor data
                target_principal_dn = resp_parsed["distinguishedName"]
                principal_raw_security_descriptor = resp_parsed["nTSecurityDescriptor"]
                principal_security_descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=principal_raw_security_descriptor)
                context.log.highlight(f"Target principal found in LDAP ({target_principal_dn})")
            except Exception as e:
                context.log.fail(f"Target SID not found in LDAP ({target})")
                context.log.debug(f"Exception: {e}, {traceback.format_exc()}")
                continue

            if self.action == "read":
                self.read(principal_security_descriptor)
            elif self.action == "backup":
                self.backup(target, target_principal_dn, principal_raw_security_descriptor)
            elif self.action == "write":
                self.write(target, target_principal_dn, principal_raw_security_descriptor, principal_security_descriptor)
            elif self.action == "remove":
                self.remove(target, target_principal_dn, principal_raw_security_descriptor, principal_security_descriptor)

    # Main read funtion
    # Prints the parsed DACL
    def read(self, principal_security_descriptor):
        dacl = self.get_dacl(principal_security_descriptor)
        if not isinstance(dacl, ldaptypes.ACL):
            self.context.log.fail("Target has no DACL")
            return
        parsed_dacl = self.parse_dacl(dacl)
        self.print_parsed_dacl(parsed_dacl)

    def get_dacl(self, security_descriptor):
        try:
            return security_descriptor["Dacl"]
        except (KeyError, TypeError) as e:
            self.context.log.debug(f"No DACL on target: {e}")
            return None

    # Permits to export the DACL of the targets
    # This function is called before any writing action (write, remove or restore)
    def backup(self, target, target_principal_dn, principal_raw_security_descriptor, filename=None):
        if not isinstance(principal_raw_security_descriptor, bytes):
            self.context.log.fail("Invalid security descriptor, cannot back it up")
            return False
        backup = {}
        backup["sd"] = binascii.hexlify(principal_raw_security_descriptor).decode("latin-1")
        backup["dn"] = str(target_principal_dn)

        timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        filename = filename or self.backup_file or join(TMP_PATH, f"dacledit-{timestamp}-{sanitize_path_component(target)}.bak")
        try:
            with open(filename, "w", encoding="latin-1") as outfile:
                json.dump(backup, outfile)
        except OSError as e:
            self.context.log.fail(f"Could not write the DACL backup {filename}: {e}")
            return False
        self.context.log.highlight(f"DACL backed up to {filename}")
        return True

    # Pushes a modified Security Descriptor to the target object
    def modify_security_descriptor(self, dn, security_descriptor):
        try:
            self.connection.ldap_connection.modify(
                dn,
                {"nTSecurityDescriptor": [(MODIFY_REPLACE, [security_descriptor.getData()])]},
                controls=[SDFlagsControl(criticality=False, flags=0x04)],
            )
        except Exception as e:
            self.context.log.fail(f"Could not modify the DACL on {dn}: {e}")
            return False
        self.context.log.success(f"DACL modified on {dn}")
        return True

    # Builds the ACEs matching the requested rights
    def build_aces(self):
        if not self.principal_sid:
            return []
        if self.rights == "FullControl":
            return [self.create_ace(self.SIMPLE_PERMISSIONS.FullControl.value, self.principal_sid, self.ace_type)]
        return [self.create_object_ace(guid, self.principal_sid, self.ace_type) for guid in self.build_guids_for_rights()]

    # Adds the requested ACEs to the target DACL
    def write(self, target, target_dn, raw_security_descriptor, security_descriptor):
        dacl = self.get_dacl(security_descriptor)
        if not isinstance(dacl, ldaptypes.ACL):
            self.context.log.fail(f"Target {target_dn} has no DACL, refusing to modify it")
            return
        try:
            aces = self.build_aces()
        except Exception as e:
            self.context.log.fail(f"Could not build the ACE: {e}")
            return
        if not aces:
            self.context.log.fail(f"No ACE could be built for the rights {self.rights}")
            return
        new_aces = [ace for ace in aces if not any(self.ace_matches(existing, ace) for existing in dacl.aces)]
        if not new_aces:
            self.context.log.display(f"The requested ACE(s) for {self.principal_sAMAccountName} are already present on {target_dn}")
            return
        if any(ace["AceType"] in (ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE, ldaptypes.ACCESS_DENIED_OBJECT_ACE.ACE_TYPE) for ace in new_aces):
            dacl["AclRevision"] = 4
        if self.ace_type == "denied":
            dacl.aces[0:0] = new_aces
        else:
            # Keep explicit ACEs before inherited ones
            inherited = next((index for index, ace in enumerate(dacl.aces) if ace["AceFlags"] & ldaptypes.ACE.INHERITED_ACE), len(dacl.aces))
            dacl.aces[inherited:inherited] = new_aces
        if not self.backup(target, target_dn, raw_security_descriptor):
            return
        if self.modify_security_descriptor(target_dn, security_descriptor):
            self.context.log.success(f"Added {len(new_aces)} ACE(s) for {self.principal_sAMAccountName} on {target_dn}")

    # Removes the ACEs matching the requested rights from the target DACL
    def remove(self, target, target_dn, raw_security_descriptor, security_descriptor):
        dacl = self.get_dacl(security_descriptor)
        if not isinstance(dacl, ldaptypes.ACL):
            self.context.log.fail(f"Target {target_dn} has no DACL, refusing to modify it")
            return
        try:
            templates = self.build_aces()
        except Exception as e:
            self.context.log.fail(f"Could not build the ACE: {e}")
            return
        if not templates:
            self.context.log.fail(f"No ACE could be built for the rights {self.rights}")
            return
        remaining = [ace for ace in dacl.aces if not any(self.ace_matches(ace, template) for template in templates)]
        removed = len(dacl.aces) - len(remaining)
        if removed == 0:
            self.context.log.fail(f"No matching ACE for {self.principal_sAMAccountName} on {target_dn}")
            return
        dacl.aces = remaining
        if not self.backup(target, target_dn, raw_security_descriptor):
            return
        if self.modify_security_descriptor(target_dn, security_descriptor):
            self.context.log.success(f"Removed {removed} ACE(s) for {self.principal_sAMAccountName} on {target_dn}")

    # Checks if an ACE matches a template ACE
    def ace_matches(self, ace, template):
        if ace["AceType"] != template["AceType"]:
            return False
        inherit_flags = ldaptypes.ACE.OBJECT_INHERIT_ACE | ldaptypes.ACE.CONTAINER_INHERIT_ACE
        if self.inheritance:
            if ace["AceFlags"] != template["AceFlags"]:
                return False
        elif (ace["AceFlags"] & ~inherit_flags) != (template["AceFlags"] & ~inherit_flags):
            return False
        if ace["Ace"]["Mask"]["Mask"] != template["Ace"]["Mask"]["Mask"]:
            return False
        if ace["Ace"]["Sid"].formatCanonical() != template["Ace"]["Sid"].formatCanonical():
            return False
        if ("Flags" in ace["Ace"].fields) != ("Flags" in template["Ace"].fields):
            return False
        if "Flags" in ace["Ace"].fields and ace["Ace"]["Flags"] != template["Ace"]["Flags"]:
            return False
        if ("InheritedObjectType" in ace["Ace"].fields) != ("InheritedObjectType" in template["Ace"].fields):
            return False
        if "InheritedObjectType" in ace["Ace"].fields and ace["Ace"]["InheritedObjectType"] != template["Ace"]["InheritedObjectType"]:
            return False
        if ("ObjectType" in ace["Ace"].fields) != ("ObjectType" in template["Ace"].fields):
            return False
        if "ObjectType" in ace["Ace"].fields:
            return ace["Ace"]["ObjectType"] == template["Ace"]["ObjectType"]
        return True

    # Builds a standard ACE for the requested access mask and principal
    def create_ace(self, access_mask, sid, ace_type):
        nace = ldaptypes.ACE()
        if ace_type == "allowed":
            nace["AceType"] = ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE
            acedata = ldaptypes.ACCESS_ALLOWED_ACE()
        else:
            nace["AceType"] = ldaptypes.ACCESS_DENIED_ACE.ACE_TYPE
            acedata = ldaptypes.ACCESS_DENIED_ACE()
        nace["AceFlags"] = ldaptypes.ACE.OBJECT_INHERIT_ACE + ldaptypes.ACE.CONTAINER_INHERIT_ACE if self.inheritance else 0x00
        acedata["Mask"] = ldaptypes.ACCESS_MASK()
        acedata["Mask"]["Mask"] = access_mask
        acedata["Sid"] = ldaptypes.LDAP_SID()
        acedata["Sid"].fromCanonical(sid)
        nace["Ace"] = acedata
        return nace

    # Builds an object-specific ACE for an extended right
    def create_object_ace(self, privguid, sid, ace_type):
        nace = ldaptypes.ACE()
        if ace_type == "allowed":
            nace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE
            acedata = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
        else:
            nace["AceType"] = ldaptypes.ACCESS_DENIED_OBJECT_ACE.ACE_TYPE
            acedata = ldaptypes.ACCESS_DENIED_OBJECT_ACE()
        nace["AceFlags"] = ldaptypes.ACE.OBJECT_INHERIT_ACE + ldaptypes.ACE.CONTAINER_INHERIT_ACE if self.inheritance else 0x00
        acedata["Mask"] = ldaptypes.ACCESS_MASK()
        if privguid == self.RIGHTS_GUID.WriteMembers.value:
            acedata["Mask"]["Mask"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_READ_PROP + ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_WRITE_PROP
        else:
            acedata["Mask"]["Mask"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CONTROL_ACCESS
        acedata["ObjectType"] = string_to_bin(privguid)
        acedata["InheritedObjectType"] = b""
        acedata["Sid"] = ldaptypes.LDAP_SID()
        acedata["Sid"].fromCanonical(sid)
        acedata["Flags"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
        nace["Ace"] = acedata
        return nace

    # Restores a DACL from a backup file
    def restore(self):
        try:
            with open(self.backup_file, encoding="latin-1") as infile:
                backup = json.load(infile)
            target_dn = backup["dn"]
            if not isinstance(target_dn, str) or not target_dn:
                raise ValueError("the backup has no target distinguishedName")
            security_descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=binascii.unhexlify(backup["sd"].encode("latin-1")))
        except Exception as e:
            self.context.log.fail(f"Could not read the DACL backup {self.backup_file}: {e}")
            return
        try:
            resp = self.connection.search(
                searchFilter=f"(distinguishedName={escape_filter_chars(target_dn)})",
                attributes=["nTSecurityDescriptor"],
                searchControls=[SDFlagsControl(criticality=False, flags=0x04)],
            )
            current_raw_security_descriptor = parse_result_attributes(resp)[0]["nTSecurityDescriptor"]
        except Exception as e:
            self.context.log.fail(f"Could not read the current DACL of {target_dn}, refusing to restore: {e}")
            return
        current_backup = join(TMP_PATH, f"dacledit-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')}-restore.bak")
        if not self.backup(target_dn, target_dn, current_raw_security_descriptor, current_backup):
            return
        if not self.modify_security_descriptor(target_dn, security_descriptor):
            return

    def resolveSID(self, sid):
        """Resolves a SID to its corresponding sAMAccountName."""
        if sid in self.sid_cache:
            return self.sid_cache[sid]
        # Tries to resolve the SID from the well known SIDs
        if sid in self.WELL_KNOWN_SIDS:
            self.sid_cache[sid] = self.WELL_KNOWN_SIDS[sid]
            return self.sid_cache[sid]

        # Tries to resolve the SID from the LDAP domain dump
        try:
            resp = self.connection.search(
                searchFilter=f"(objectSid={escape_filter_chars(sid)})",
                attributes=["sAMAccountName"],
            )
            self.sid_cache[sid] = parse_result_attributes(resp)[0]["sAMAccountName"]
        except Exception as e:
            self.context.log.debug(f"SID not found in LDAP: {sid} ({e})")
            return ""
        return self.sid_cache[sid]

    # Parses a full DACL
    #   - dacl : the DACL to parse, submitted in a Security Desciptor format
    def parse_dacl(self, dacl):
        parsed_dacl = []
        self.context.log.debug("Parsing DACL")
        for ace in dacl["Data"]:
            parsed_ace = self.parse_ace(ace)
            parsed_dacl.append(parsed_ace)
        return parsed_dacl

    # Parses an access mask to extract the different values from a simple permission
    # https://stackoverflow.com/questions/28029872/retrieving-security-descriptor-and-getting-number-for-filesystemrights
    def parse_perms(self, access_mask):
        matched = [PERM for PERM in self.SIMPLE_PERMISSIONS if (access_mask & PERM.value) == PERM.value]
        if any(PERM.name == "FullControl" for PERM in matched):
            matched = [PERM for PERM in matched if PERM.name == "FullControl"]
        perms = [PERM.name for PERM in matched]
        for PERM in matched:
            access_mask &= ~PERM.value
        perms += [PERM.name for PERM in self.ACCESS_MASK if access_mask & PERM.value]
        return perms

    # Parses a specified ACE and extract the different values (Flags, Access Mask, Trustee, ObjectType, InheritedObjectType)
    #   - ace : the ACE to parse
    def parse_ace(self, ace):
        # For the moment, only the Allowed and Denied Access ACE are supported
        if ace["TypeName"] in [
            "ACCESS_ALLOWED_ACE",
            "ACCESS_ALLOWED_OBJECT_ACE",
            "ACCESS_DENIED_ACE",
            "ACCESS_DENIED_OBJECT_ACE",
        ]:
            _ace_flags = [FLAG.name for FLAG in self.ACE_FLAGS if ace.hasFlag(FLAG.value)]
            parsed_ace = {"ACE Type": ace["TypeName"], "ACE flags": ", ".join(_ace_flags) or "None"}

            # For standard ACE
            # Extracts the access mask (by parsing the simple permissions) and the principal's SID
            if ace["TypeName"] in ["ACCESS_ALLOWED_ACE", "ACCESS_DENIED_ACE"]:
                access_mask = f"{', '.join(self.parse_perms(ace['Ace']['Mask']['Mask']))} (0x{ace['Ace']['Mask']['Mask']:x})"
                trustee_sid = f"{self.resolveSID(ace['Ace']['Sid'].formatCanonical()) or 'UNKNOWN'} ({ace['Ace']['Sid'].formatCanonical()})"
                parsed_ace.update({
                    "Access mask": access_mask,
                    "Trustee (SID)": trustee_sid
                })
            elif ace["TypeName"] in ["ACCESS_ALLOWED_OBJECT_ACE", "ACCESS_DENIED_OBJECT_ACE"]:  # for object-specific ACE
                # Extracts the mask values. These values will indicate the ObjectType purpose
                access_mask_flags = [FLAG.name for FLAG in self.ALLOWED_OBJECT_ACE_MASK_FLAGS if ace["Ace"]["Mask"].hasPriv(FLAG.value)]
                parsed_ace["Access mask"] = ", ".join(access_mask_flags)
                # Extracts the ACE flag values and the trusted SID
                object_flags = [FLAG.name for FLAG in self.OBJECT_ACE_FLAGS if ace["Ace"].hasFlag(FLAG.value)]
                parsed_ace["Flags"] = ", ".join(object_flags) or "None"
                # Extracts the ObjectType GUID values
                if ace["Ace"]["ObjectTypeLen"] != 0:
                    obj_type = bin_to_string(ace["Ace"]["ObjectType"]).lower()
                    parsed_ace["Object type (GUID)"] = f"{self.OBJECT_TYPES_GUID.get(obj_type, 'UNKNOWN')} ({obj_type})"
                # Extracts the InheritedObjectType GUID values
                if ace["Ace"]["InheritedObjectTypeLen"] != 0:
                    inh_obj_type = bin_to_string(ace["Ace"]["InheritedObjectType"]).lower()
                    parsed_ace["Inherited type (GUID)"] = f"{self.OBJECT_TYPES_GUID.get(inh_obj_type, 'UNKNOWN')} ({inh_obj_type})"
                # Extract the Trustee SID (the object that has the right over the DACL bearer)
                parsed_ace["Trustee (SID)"] = f"{self.resolveSID(ace['Ace']['Sid'].formatCanonical()) or 'UNKNOWN'} ({ace['Ace']['Sid'].formatCanonical()})"
        else:  # if the ACE is not an access allowed
            self.context.log.debug(f"ACE Type ({ace['TypeName']}) unsupported for parsing yet, feel free to contribute")
            _ace_flags = [FLAG.name for FLAG in self.ACE_FLAGS if ace.hasFlag(FLAG.value)]
            parsed_ace = {
                "ACE Type": ace["TypeName"],
                "ACE flags": ", ".join(_ace_flags) or "None",
                "DEBUG": "ACE type not supported for parsing by dacleditor.py, feel free to contribute",
            }
        return parsed_ace

    def print_parsed_dacl(self, parsed_dacl):
        """Prints a full DACL by printing each parsed ACE

        parsed_dacl : a parsed DACL from parse_dacl()
        """
        self.context.log.debug("Printing parsed DACL")
        dcsync_trustees = set()
        if self.rights == "DCSync":
            ace_prefix = "ACCESS_ALLOWED" if self.ace_type == "allowed" else "ACCESS_DENIED"
            guids_by_trustee = {}
            for parsed_ace in parsed_dacl:
                if ace_prefix not in parsed_ace.get("ACE Type", "") or "ControlAccess" not in parsed_ace.get("Access mask", ""):
                    continue
                trustee = parsed_ace.get("Trustee (SID)")
                guids = guids_by_trustee.setdefault(trustee, set())
                for guid in (self.RIGHTS_GUID.DS_Replication_Get_Changes.value, self.RIGHTS_GUID.DS_Replication_Get_Changes_All.value):
                    if guid in parsed_ace.get("Object type (GUID)", ""):
                        guids.add(guid)
            dcsync_trustees = {trustee for trustee, guids in guids_by_trustee.items() if len(guids) == 2}

        for i, parsed_ace in enumerate(parsed_dacl):
            self.context.log.debug(f"{parsed_ace=}, {self.rights=}, {self.ace_type=}")
            ace_type = parsed_ace.get("ACE Type", "")
            if self.ace_type == "allowed":
                print_ace = "ACCESS_ALLOWED_OBJECT_ACE" in ace_type or "ACCESS_ALLOWED_ACE" in ace_type
            else:
                print_ace = "ACCESS_DENIED_OBJECT_ACE" in ace_type or "ACCESS_DENIED_ACE" in ace_type
            if self.rights == "FullControl":
                print_ace = print_ace and "FullControl" in parsed_ace.get("Access mask", "")
            elif self.rights == "DCSync":
                print_ace = print_ace and parsed_ace.get("Trustee (SID)") in dcsync_trustees and any(guid in parsed_ace.get("Object type (GUID)", "") for guid in (self.RIGHTS_GUID.DS_Replication_Get_Changes.value, self.RIGHTS_GUID.DS_Replication_Get_Changes_All.value))
            elif self.rights == "WriteMembers":
                print_ace = print_ace and self.RIGHTS_GUID.WriteMembers.value in parsed_ace.get("Object type (GUID)", "")
            elif self.rights == "ResetPassword":
                print_ace = print_ace and self.RIGHTS_GUID.ResetPassword.value in parsed_ace.get("Object type (GUID)", "")
            if self.principal_sid is not None:
                print_ace = print_ace and parsed_ace.get("Trustee (SID)", "").endswith(f"({self.principal_sid})")
            if print_ace:
                self.context.log.highlight(f"ACE[{i}] info")
                self.print_parsed_ace(parsed_ace)

    # Prints properly a parsed ACE
    #   - parsed_ace : a parsed ACE from parse_ace()
    def print_parsed_ace(self, parsed_ace):
        elements_name = list(parsed_ace.keys())
        for attribute in elements_name:
            self.context.log.highlight(f"\t{attribute:<26}: {parsed_ace[attribute]}")

    # Retrieves the GUIDs for the specified rights
    def build_guids_for_rights(self):
        _rights_guids = []
        if self.rights == "WriteMembers":
            _rights_guids = [self.RIGHTS_GUID.WriteMembers.value]
        elif self.rights == "ResetPassword":
            _rights_guids = [self.RIGHTS_GUID.ResetPassword.value]
        elif self.rights == "DCSync":
            _rights_guids = [
                self.RIGHTS_GUID.DS_Replication_Get_Changes.value,
                self.RIGHTS_GUID.DS_Replication_Get_Changes_All.value,
            ]
        self.context.log.debug(f"Built GUID: {_rights_guids}")
        return _rights_guids
