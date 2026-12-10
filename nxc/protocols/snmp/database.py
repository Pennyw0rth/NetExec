from sqlalchemy import Column, ForeignKeyConstraint, Integer, PrimaryKeyConstraint, String, select, delete
from sqlalchemy.dialects.sqlite import Insert
from sqlalchemy.orm import declarative_base

from nxc.database import BaseDB, format_host_query
from nxc.logger import nxc_logger

Base = declarative_base()


class database(BaseDB):
    def __init__(self, db_engine):
        self.CredentialsTable = None
        self.HostsTable = None
        self.LoggedinRelationsTable = None

        super().__init__(db_engine)

    class Credential(Base):
        __tablename__ = "credentials"
        id = Column(Integer)
        # "community" for SNMP v1/v2c, "v3" for USM user credentials
        credtype = Column(String)
        community = Column(String)
        username = Column(String)
        auth_protocol = Column(String)
        priv_protocol = Column(String)
        security_level = Column(String)
        # SNMPv3 passphrases (null for community credentials)
        password = Column(String)
        priv_password = Column(String)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
        )

    class Host(Base):
        __tablename__ = "hosts"
        id = Column(Integer)
        host = Column(String)
        port = Column(Integer)
        version = Column(String)
        engineid = Column(String)
        banner = Column(String)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
        )

    class LoggedInRelation(Base):
        __tablename__ = "loggedin_relations"
        id = Column(Integer)
        credid = Column(Integer)
        hostid = Column(Integer)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
            ForeignKeyConstraint(["credid"], ["credentials.id"]),
            ForeignKeyConstraint(["hostid"], ["hosts.id"]),
        )

    @staticmethod
    def db_schema(db_conn):
        Base.metadata.create_all(db_conn)

    def reflect_tables(self):
        self.CredentialsTable = self.reflect_table(self.Credential)
        self.HostsTable = self.reflect_table(self.Host)
        self.LoggedinRelationsTable = self.reflect_table(self.LoggedInRelation)

    def add_host(self, host, port, version=None, engineid=None, banner=None):
        """Add a host if new, otherwise update the columns that were supplied."""
        hosts = []
        updated_ids = []

        q = select(self.HostsTable).filter(self.HostsTable.c.host == host)
        results = self.db_execute(q).all()

        if not results:
            hosts = [{"host": host, "port": port, "version": version, "engineid": engineid, "banner": banner}]
        else:
            for host_result in results:
                host_data = host_result._asdict()
                if host is not None:
                    host_data["host"] = host
                if port is not None:
                    host_data["port"] = port
                if version is not None:
                    host_data["version"] = version
                if engineid is not None:
                    host_data["engineid"] = engineid
                if banner is not None:
                    host_data["banner"] = banner
                if host_data not in hosts:
                    hosts.append(host_data)
                    updated_ids.append(host_data["id"])

        q = Insert(self.HostsTable)
        update_columns = {col.name: col for col in q.excluded if col.name not in "id"}
        q = q.on_conflict_do_update(index_elements=self.HostsTable.primary_key, set_=update_columns)
        self.db_execute(q, hosts)

        if updated_ids:
            nxc_logger.debug(f"add_host() - Host IDs Updated: {updated_ids}")
            return updated_ids

    def add_credential(self, credtype, community=None, username=None, auth_protocol=None, priv_protocol=None, security_level=None, password=None, priv_password=None):
        """Add an SNMP credential (community string or v3 USM user) if not already present.

        The passphrases are part of the identity so distinct keys for the same
        user and protocols are stored as separate credentials, not merged.
        """
        q = select(self.CredentialsTable).filter(
            self.CredentialsTable.c.credtype == credtype,
            self.CredentialsTable.c.community == community,
            self.CredentialsTable.c.username == username,
            self.CredentialsTable.c.auth_protocol == auth_protocol,
            self.CredentialsTable.c.priv_protocol == priv_protocol,
            self.CredentialsTable.c.security_level == security_level,
            self.CredentialsTable.c.password == password,
            self.CredentialsTable.c.priv_password == priv_password,
        )
        results = self.db_execute(q).all()
        if results:
            return results[0].id

        new_cred = {
            "credtype": credtype,
            "community": community,
            "username": username,
            "auth_protocol": auth_protocol,
            "priv_protocol": priv_protocol,
            "security_level": security_level,
            "password": password,
            "priv_password": priv_password,
        }
        q = Insert(self.CredentialsTable)
        update_columns = {col.name: col for col in q.excluded if col.name not in "id"}
        q = q.on_conflict_do_update(index_elements=self.CredentialsTable.primary_key, set_=update_columns)
        self.db_execute(q, [new_cred])
        return self.get_credential(credtype, community, username, auth_protocol, priv_protocol, security_level, password, priv_password)

    def get_credential(self, credtype, community=None, username=None, auth_protocol=None, priv_protocol=None, security_level=None, password=None, priv_password=None):
        q = select(self.CredentialsTable).filter(
            self.CredentialsTable.c.credtype == credtype,
            self.CredentialsTable.c.community == community,
            self.CredentialsTable.c.username == username,
            self.CredentialsTable.c.auth_protocol == auth_protocol,
            self.CredentialsTable.c.priv_protocol == priv_protocol,
            self.CredentialsTable.c.security_level == security_level,
            self.CredentialsTable.c.password == password,
            self.CredentialsTable.c.priv_password == priv_password,
        )
        results = self.db_execute(q).first()
        if results is not None:
            return results.id

    def is_credential_valid(self, credential_id):
        q = select(self.CredentialsTable).filter(self.CredentialsTable.c.id == credential_id)
        return len(self.db_execute(q).all()) > 0

    def get_credentials(self, filter_term=None):
        if self.is_credential_valid(filter_term):
            q = select(self.CredentialsTable).filter(self.CredentialsTable.c.id == filter_term)
        else:
            q = select(self.CredentialsTable)
        return self.db_execute(q).all()

    def remove_credentials(self, creds_id):
        for cred_id in creds_id:
            q = delete(self.CredentialsTable).filter(self.CredentialsTable.c.id == cred_id)
            self.db_execute(q)

    def is_host_valid(self, host_id):
        q = select(self.HostsTable).filter(self.HostsTable.c.id == host_id)
        return len(self.db_execute(q).all()) > 0

    def get_hosts(self, filter_term=None):
        q = select(self.HostsTable)
        if self.is_host_valid(filter_term):
            q = q.filter(self.HostsTable.c.id == filter_term)
            return [self.db_execute(q).first()]
        elif filter_term and filter_term != "":
            q = format_host_query(q, filter_term, self.HostsTable)
        return self.db_execute(q).all()

    def add_loggedin_relation(self, cred_id, host_id):
        relation_query = select(self.LoggedinRelationsTable).filter(
            self.LoggedinRelationsTable.c.credid == cred_id,
            self.LoggedinRelationsTable.c.hostid == host_id,
        )
        results = self.db_execute(relation_query).all()
        if not results:
            relation = {"credid": cred_id, "hostid": host_id}
            try:
                q = Insert(self.LoggedinRelationsTable)
                self.db_execute(q, [relation])
                inserted = self.get_loggedin_relations(cred_id, host_id)
                return inserted[0].id
            except Exception as e:
                nxc_logger.debug(f"Error inserting LoggedinRelation: {e}")

    def get_loggedin_relations(self, cred_id=None, host_id=None):
        q = select(self.LoggedinRelationsTable)
        if cred_id:
            q = q.filter(self.LoggedinRelationsTable.c.credid == cred_id)
        if host_id:
            q = q.filter(self.LoggedinRelationsTable.c.hostid == host_id)
        return self.db_execute(q).all()

    def remove_loggedin_relations(self, cred_id=None, host_id=None):
        q = delete(self.LoggedinRelationsTable)
        if cred_id:
            q = q.filter(self.LoggedinRelationsTable.c.credid == cred_id)
        elif host_id:
            q = q.filter(self.LoggedinRelationsTable.c.hostid == host_id)
        self.db_execute(q)
