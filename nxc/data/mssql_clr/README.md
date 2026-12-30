# MSSQL CLR command-execution assembly

`default_cmd_assembly.dll` is the SQL CLR assembly used by the `clrexec` MSSQL
execution method (`nxc/protocols/mssql/clrexec.py`). It exposes a single
procedure, `StoredProcedures.ExecuteCommand`, bound as:

```sql
CREATE PROCEDURE [<name>] @cmd NVARCHAR(MAX)
    AS EXTERNAL NAME [<assembly>].[StoredProcedures].[ExecuteCommand];
```

`ExecuteCommand.cs` is the source for that binary.

The assembly is trusted with `sp_add_trusted_assembly`, which requires SQL Server 2017 or later.

## Build

Windows, .NET Framework 4.x:

```
%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:library /r:System.Data.dll /out:default_cmd_assembly.dll ExecuteCommand.cs
```
