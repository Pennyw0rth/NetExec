from time import sleep
from nxc.helpers.misc import gen_random_string


class JOBEXEC:
    def __init__(self, mssql):
        self.mssql = mssql
        self.mssql_conn = mssql.conn
        self.logger = mssql.logger
        self.job_name = f"nxc_mssql_{gen_random_string(10)}"
        # Seconds between polls; --get-output-tries sizes how many polls wait for the job to finish
        self.poll_interval = 0.5

    def run_query(self, query):
        self.logger.debug(f"Running {query}")
        return self.mssql_conn.sql_query(query)

    def create_job(self, name, command, log_output=False):
        """Create a one-step CMDEXEC job, register it on the local server and start it."""
        flags_clause = ", @flags = 8" if log_output else ""
        queries = [
            f"EXEC msdb.dbo.sp_add_job @job_name = '{name}';",
            f"EXEC msdb.dbo.sp_add_jobstep @job_name = '{name}', @step_name = 'step', @subsystem = 'CMDEXEC', @command = '{command}'{flags_clause};",
            f"EXEC msdb.dbo.sp_add_jobserver @job_name = '{name}';",
            f"EXEC msdb.dbo.sp_start_job @job_name = '{name}';",
        ]
        for query in queries:
            self.run_query(query)
            if self.mssql_conn.lastError:
                return self.mssql_conn.lastError
        return None

    def job_activity(self, name):
        """Return the latest activity row for the job in the current session, or None."""
        rows = self.run_query(f"""
        SELECT TOP 1 a.start_execution_date, a.stop_execution_date
        FROM msdb.dbo.sysjobactivity a
        JOIN msdb.dbo.sysjobs j ON a.job_id = j.job_id
        WHERE j.name = '{name}'
        AND a.session_id = (SELECT MAX(session_id) FROM msdb.dbo.syssessions)
        ORDER BY a.run_requested_date DESC;
        """)
        return rows[0] if rows and not self.mssql_conn.lastError else None

    def wait_job(self, name):
        """Poll until the job reports a stop date. Returns True if it finished in time."""
        for _ in range(self.mssql.args.get_output_tries):
            row = self.job_activity(name)
            if self.mssql_conn.lastError:
                return False
            if row and row.get("stop_execution_date") is not None:
                return True
            sleep(self.poll_interval)
        return False

    def stop_job(self, name):
        """Stop the job if it is still running, then wait for it to settle."""
        row = self.job_activity(name)
        if row and row.get("start_execution_date") is not None and row.get("stop_execution_date") is None:
            self.run_query(f"EXEC msdb.dbo.sp_stop_job @job_name = '{name}';")
            if not self.mssql_conn.lastError:
                self.wait_job(name)

    def delete_job(self, name):
        """Delete the step log and the job; sp_delete_jobsteplog runs first, while the job still resolves."""
        self.run_query(f"""
        IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = '{name}')
        BEGIN
            EXEC msdb.dbo.sp_delete_jobsteplog @job_name = '{name}';
            EXEC msdb.dbo.sp_delete_job @job_name = '{name}';
        END;
        """)
        if self.mssql_conn.lastError:
            self.logger.fail(f"Error deleting job {name}: {self.mssql_conn.lastError}")

    def read_output(self, name):
        read_output_query = f"""
        SELECT l.log
        FROM msdb.dbo.sysjobstepslogs l
        JOIN msdb.dbo.sysjobsteps s ON l.step_uid = s.step_uid
        JOIN msdb.dbo.sysjobs j ON s.job_id = j.job_id
        WHERE j.name = '{name}' AND s.step_id = 1;
        """
        rows = self.run_query(read_output_query)
        if self.mssql_conn.lastError:
            self.logger.fail(f"Error retrieving job output: {self.mssql_conn.lastError}")
            return None
        # A successful step with no stdout writes no log row; treat the absence as empty output.
        log = (rows[0]["log"] or "") if rows else ""
        if not log:
            return ""
        try:
            # SQL Agent decodes the UTF-8 output as ANSI (cp1252 assumed), reverse it to get the original text back
            raw = b"".join(bytes([ord(char)]) if ord(char) < 256 else char.encode("cp1252") for char in log)
        except UnicodeEncodeError:
            return log

        lines = []
        for line in raw.splitlines():
            try:
                lines.append(line.decode("utf-8"))
            except UnicodeDecodeError:
                # Some programs (ping) ignore chcp and still write in the OEM codepage
                lines.append(line.decode("cp850"))
        return "\n".join(lines)

    def failure_message(self, name):
        """Agent status message when the step is marked failed (run_status != 1), else None; used when no step log was written."""
        rows = self.run_query(f"""
        SELECT TOP 1 run_status, message
        FROM msdb.dbo.sysjobhistory h
        JOIN msdb.dbo.sysjobs j ON h.job_id = j.job_id
        WHERE j.name = '{name}' AND h.step_id = 1
        ORDER BY h.instance_id DESC;
        """)
        if not self.mssql_conn.lastError and rows and rows[0]["run_status"] != 1:
            return rows[0]["message"]
        return None

    def execute(self, command, get_output) -> str | None:
        escaped_command = command.replace("'", "''")

        try:
            # The output comes in the target's OEM codepage: switch it to UTF-8, see read_output()
            if self.create_job(self.job_name, f'cmd.exe /c "chcp 65001 > nul & {escaped_command}"', get_output):
                self.logger.fail(f"Error executing jobexec: {self.mssql_conn.lastError}")
                return None

            if not self.wait_job(self.job_name):
                self.logger.fail("Job execution timed out.")
                return None

            # A non-zero exit code marks the Agent step as failed but still writes its output to the step log,
            # so read and return it like the other methods instead of treating the exit code as a jobexec error.
            if not get_output:
                return ""

            output = self.read_output(self.job_name)
            if output == "":
                # No step log: a launch failure writes none, so surface the Agent status message instead
                return self.failure_message(self.job_name) or ""
            return output

        finally:
            self.stop_job(self.job_name)
            self.delete_job(self.job_name)
