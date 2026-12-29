using System;
using System.Data;
using System.Data.SqlTypes;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.SqlServer.Server;

public class StoredProcedures
{
    [DllImport("kernel32.dll")]
    private static extern uint GetOEMCP();

    [SqlProcedure]
    public static void ExecuteCommand(SqlString command)
    {
        // cmd.exe writes in the console OEM code page (e.g. 850), not ANSI; decode with it so accents survive.
        Encoding oem = Encoding.GetEncoding((int)GetOEMCP());

        Process process = new Process();
        process.StartInfo.FileName = "cmd.exe";
        // 2>&1 folds stderr into stdout so command errors are returned too.
        process.StartInfo.Arguments = "/c " + command.Value + " 2>&1";
        process.StartInfo.RedirectStandardOutput = true;
        process.StartInfo.StandardOutputEncoding = oem;
        process.StartInfo.UseShellExecute = false;
        process.StartInfo.CreateNoWindow = true;
        process.Start();

        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        // NVarChar max instead of a fixed 4000 so long output is not truncated.
        SqlDataRecord record = new SqlDataRecord(new SqlMetaData("output", SqlDbType.NVarChar, -1));
        SqlPipe pipe = SqlContext.Pipe;
        pipe.SendResultsStart(record);
        record.SetString(0, output);
        pipe.SendResultsRow(record);
        pipe.SendResultsEnd();
    }
}
