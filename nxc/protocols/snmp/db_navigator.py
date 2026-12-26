from nxc.nxcdb import DatabaseNavigator, print_table, print_help


def cred_label(cred):
    """Render a credentials row (community or v3 user) as a short string.

    Columns in order: id, credtype, community, username, auth_protocol,
    priv_protocol, security_level, password, priv_password.
    """
    credtype = cred[1]
    if credtype == "community":
        return cred[2] or ""
    parts = [cred[3] or ""]
    if cred[6]:
        parts.append(cred[6])
    if cred[4]:
        parts.append(f"auth={cred[4]}")
    if cred[5]:
        parts.append(f"priv={cred[5]}")
    if cred[7]:
        parts.append(f"pass={cred[7]}")
    if cred[8]:
        parts.append(f"privpass={cred[8]}")
    return " / ".join(parts)


class navigator(DatabaseNavigator):
    def display_creds(self, creds):
        data = [["CredID", "Total Logins", "Type", "Credential"]]
        for cred in creds:
            total = self.db.get_loggedin_relations(cred_id=cred[0])
            data.append([cred[0], f"{len(total)} Host(s)", cred[1], cred_label(cred)])
        print_table(data, title="Credentials")

    def display_hosts(self, hosts):
        data = [["HostID", "Total Creds", "Host", "Port", "Version", "Banner"]]
        for h in hosts:
            total = self.db.get_loggedin_relations(host_id=h[0])
            data.append([h[0], f"{len(total)} Cred(s)", h[1], h[2], h[3], h[5]])
        print_table(data, title="Hosts")

    def do_hosts(self, line):
        filter_term = line.strip()
        if filter_term == "":
            self.display_hosts(self.db.get_hosts())
        else:
            hosts = self.db.get_hosts(filter_term=filter_term)
            if len(hosts) > 1:
                self.display_hosts(hosts)
            elif len(hosts) == 1:
                data = [["HostID", "Host", "Port", "Version", "EngineID", "Banner"]]
                data += [[h[0], h[1], h[2], h[3], h[4], h[5]] for h in hosts]
                print_table(data, title="Host")

    @staticmethod
    def help_hosts(self):
        print_help("""
        hosts [filter_term]
        By default prints all hosts
        Table format:
        | 'HostID', 'Host', 'Port', 'Version', 'EngineID', 'Banner' |
        """)

    def do_creds(self, line):
        filter_term = line.strip()
        if filter_term == "":
            self.display_creds(self.db.get_credentials())
        elif filter_term.split()[0].lower() == "remove":
            args = filter_term.split()[1:]
            if len(args) != 1:
                print("[!] Format is 'remove <credID>'")
                return
            self.db.remove_credentials(args)
        else:
            self.display_creds(self.db.get_credentials(filter_term=filter_term))

    @staticmethod
    def help_creds(self):
        print_help("""
        creds [remove|filter_term]
        By default prints all creds
        Table format:
        | 'CredID', 'Total Logins', 'Type', 'Credential' |
        Subcommands:
            remove - format: "remove <credID>"
        """)

    def do_clear_database(self, line):
        if input("This will destroy all data in the current database, are you SURE you want to run this? (y/n): ") == "y":
            self.db.clear_database()

    @staticmethod
    def help_clear_database(self):
        print_help("""
        clear_database
        THIS COMPLETELY DESTROYS ALL DATA IN THE CURRENTLY CONNECTED DATABASE
        YOU CANNOT UNDO THIS COMMAND
        """)
