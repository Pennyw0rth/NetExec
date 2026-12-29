# MSSQL CLR command-execution assembly

`default_cmd_assembly.dll` is the SQL CLR assembly used by the `clrexec` MSSQL
execution method (`nxc/protocols/mssql/clrexec.py`). It exposes a single
procedure, `StoredProcedures.ExecuteCommand`, bound as:

```sql
CREATE PROCEDURE [<name>] @cmd NVARCHAR(4000)
    AS EXTERNAL NAME [<assembly>].[StoredProcedures].[ExecuteCommand];
```

`ExecuteCommand.cs` is the source for that binary.

## Build

The assembly targets the .NET Framework CLR hosted by SQL Server, so it must be
built with the .NET Framework compiler (on Windows, or with Mono's `mcs`), not
the .NET Core/5+ SDK, which does not ship `Microsoft.SqlServer.Server`.

Windows, .NET Framework 4.x:

```
%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:library /r:System.Data.dll /out:default_cmd_assembly.dll ExecuteCommand.cs
```

Mono:

```
mcs -target:library -r:System.Data.dll -out:default_cmd_assembly.dll ExecuteCommand.cs
```

A rebuilt binary will not be byte-identical (timestamps/versioning differ); this
does not matter, because `clrexec.py` recomputes the SHA-512 hash and calls
`sp_add_trusted_assembly` on every run.
