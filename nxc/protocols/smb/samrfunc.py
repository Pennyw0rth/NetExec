# Majorly stolen from https://gist.github.com/ropnop/7a41da7aabb8455d0898db362335e139
# Which in turn stole from Impacket :)
# Code refactored and added to by @mjhallenbeck (Marshall-Hallenbeck on GitHub)

from functools import cached_property

from impacket.dcerpc.v5 import lsat, lsad, samr
from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED
from impacket.nmb import NetBIOSError
from impacket.smbconnection import SessionError
from nxc.helpers.rpc import NXCRPCConnection


class SamrFunc:
    def __init__(self, connection):
        self.logger = connection.logger
        self.connection = connection

        self.samr_query = SAMRQuery(connection=connection, logger=self.logger)

    @cached_property
    def lsa_query(self):
        # Opened on first use only: LSA may be denied to null sessions while SAMR enumeration still works
        return LSAQuery(connection=self.connection, logger=self.logger)

    def get_builtin_groups(self, group):
        domains = self.samr_query.get_domains()
        members = {}
        if "Builtin" not in domains:
            self.logger.error("No Builtin group to query locally on")
            return None

        domain_handle = self.samr_query.get_domain_handle("Builtin")
        builtin_groups = self.samr_query.get_domain_aliases(domain_handle, group)
        if group:
            members = self.get_local_users(builtin_groups, domain_handle)
        return builtin_groups, members

    def get_custom_groups(self, group=None):
        domains = self.samr_query.get_domains()
        custom_groups = {}
        members = {}
        for domain in domains:
            if domain == "Builtin":
                continue
            domain_handle = self.samr_query.get_domain_handle(domain)
            custom_groups.update(self.samr_query.get_domain_aliases(domain_handle, group))
            if group:
                members = self.get_local_users(custom_groups, domain_handle)
        return custom_groups, members

    def get_local_groups(self, group=None):
        if group:
            self.logger.display(f"Querying group: {group}")
        builtin_groups, builtin_groups_members = self.get_builtin_groups(group)
        custom_groups, custom_groups_members = self.get_custom_groups(group)
        return {**builtin_groups, **custom_groups}, builtin_groups_members | custom_groups_members

    def get_domain_groups(self, group=None):
        groups, members = {}, {}
        for domain in self.samr_query.get_domains():
            # Skip Builtin: it only holds aliases (local groups), already covered by --local-groups
            if domain == "Builtin":
                continue
            domain_handle = self.samr_query.get_domain_handle(domain)
            domain_groups = self.samr_query.get_domain_groups(domain_handle, group)
            groups.update({name: (rid, *self.samr_query.get_group_info(domain_handle, rid)) for name, rid in domain_groups.items()})
            if group:
                members.update(self.get_group_members(domain_groups, domain_handle))
        return groups, members

    def get_group_members(self, groups, domain_handle):
        users = {}
        for group_rid in groups.values():
            member_rids = self.samr_query.get_group_members(domain_handle, group_rid)
            member_names = self.samr_query.lookup_rids(domain_handle, member_rids)
            users.update(dict(zip(member_rids, member_names, strict=True)))
        return users

    def get_local_users(self, group, domain_handle):
        users = {}
        try:
            for alias_id in group.values():
                member_sids = self.samr_query.get_alias_members(domain_handle, alias_id)
                member_names = self.lsa_query.lookup_sids(member_sids)
                users = dict(zip(member_sids, member_names, strict=True))
        except Exception as e:
            self.logger.fail(f"Error enumerating members of {', '.join(group)}: {e}")
            return {}
        return users


class SAMRQuery:
    def __init__(self, connection=None, logger=None):
        self.connection = connection
        self.logger = logger
        self.dce = self.get_dce()
        self.server_handle = self.get_server_handle()

    def get_dce(self):
        try:
            return NXCRPCConnection(self.connection).connect(r"\samr", samr.MSRPC_UUID_SAMR)
        except NetBIOSError as e:
            self.logger.error(f"NetBIOSError on Connection: {e}")
            return None
        except SessionError as e:
            self.logger.error(f"SessionError on Connection: {e}")
            return None

    def get_server_handle(self):
        if self.dce:
            try:
                resp = samr.hSamrConnect(self.dce)
            except samr.DCERPCException as e:
                if "rpc_s_access_denied" in str(e):
                    raise
                self.logger.debug(f"Error while connecting with Samr: {e}")
                return None
            return resp["ServerHandle"]
        else:
            self.logger.debug("Error creating Samr handle")

    def get_domains(self):
        """Calls the hSamrEnumerateDomainsInSamServer() method directly with list comprehension and extracts the "Name" value from each element in the "Buffer" list."""
        if not self.dce or not self.server_handle:
            raise samr.DCERPCException("Unable to access SAMR: RPC connection or server handle unavailable")
        domains = samr.hSamrEnumerateDomainsInSamServer(self.dce, self.server_handle)["Buffer"]["Buffer"]
        return [domain["Name"] for domain in domains]

    def get_domain_handle(self, domain_name):
        resp = samr.hSamrLookupDomainInSamServer(self.dce, self.server_handle, domain_name)
        resp = samr.hSamrOpenDomain(self.dce, serverHandle=self.server_handle, domainId=resp["DomainId"])
        return resp["DomainHandle"]

    def get_domain_aliases(self, domain_handle, group=None):
        """Use a dictionary comprehension to generate the aliases dictionary.

        Calls the hSamrEnumerateAliasesInDomain() method directly in the dictionary comprehension and extracts the "Name" and "RelativeId" values from each element in the "Buffer" list
        """
        aliases = {alias["Name"]: alias["RelativeId"] for alias in samr.hSamrEnumerateAliasesInDomain(self.dce, domain_handle)["Buffer"]["Buffer"]}
        if group:
            aliases = {name: rid for name, rid in aliases.items() if name == group}
        return aliases

    def get_alias_handle(self, domain_handle, alias_id):
        resp = samr.hSamrOpenAlias(self.dce, domain_handle, desiredAccess=MAXIMUM_ALLOWED, aliasId=alias_id)
        return resp["AliasHandle"]

    def get_alias_members(self, domain_handle, alias_id):
        """Calls the hSamrGetMembersInAlias() method directly with list comprehension and extracts the "SidPointer" value from each element in the "Sids" list."""
        alias_handle = self.get_alias_handle(domain_handle, alias_id)
        return [member["SidPointer"].formatCanonical() for member in samr.hSamrGetMembersInAlias(self.dce, alias_handle)["Members"]["Sids"]]

    def get_domain_groups(self, domain_handle, group=None):
        groups = {item["Name"]: item["RelativeId"] for item in samr.hSamrEnumerateGroupsInDomain(self.dce, domain_handle)["Buffer"]["Buffer"]}
        return {name: rid for name, rid in groups.items() if not group or name == group}

    def get_group_info(self, domain_handle, group_id):
        """Returns the member count and description (AdminComment) of a group."""
        group_handle = samr.hSamrOpenGroup(self.dce, domain_handle, desiredAccess=MAXIMUM_ALLOWED, groupId=group_id)["GroupHandle"]
        try:
            info = samr.hSamrQueryInformationGroup(self.dce, group_handle)["Buffer"]["General"]
        finally:
            samr.hSamrCloseHandle(self.dce, group_handle)
        return info["MemberCount"], info["AdminComment"]

    def get_group_members(self, domain_handle, group_id):
        group_handle = samr.hSamrOpenGroup(self.dce, domain_handle, desiredAccess=MAXIMUM_ALLOWED, groupId=group_id)["GroupHandle"]
        # Unlike aliases, group members are returned as RIDs, not SIDs
        return [rid["Data"] for rid in samr.hSamrGetMembersInGroup(self.dce, group_handle)["Members"]["Members"]]

    def lookup_rids(self, domain_handle, rids):
        if not rids:
            return []
        return [name["Data"] for name in samr.hSamrLookupIdsInDomain(self.dce, domain_handle, rids)["Names"]["Element"]]


class LSAQuery:
    def __init__(self, connection=None, logger=None):
        self.connection = connection
        self.logger = logger
        self.dce = self.get_dce()
        self.policy_handle = self.get_policy_handle()

    def get_dce(self):
        try:
            return NXCRPCConnection(self.connection).connect(r"\lsarpc", lsat.MSRPC_UUID_LSAT)
        except NetBIOSError as e:
            self.logger.fail(f"NetBIOSError on Connection: {e}")
            return None

    def get_policy_handle(self):
        resp = lsad.hLsarOpenPolicy2(self.dce, MAXIMUM_ALLOWED | lsat.POLICY_LOOKUP_NAMES)
        return resp["PolicyHandle"]

    def lookup_sids(self, sids):
        """Use a list comprehension to generate the names list.

        It calls the hLsarLookupSids() method directly in the list comprehension and extracts the "Name" value from each element in the "Names" list.
        """
        return [translated_names["Name"] for translated_names in lsat.hLsarLookupSids(self.dce, self.policy_handle, sids, lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta)["TranslatedNames"]["Names"]]
