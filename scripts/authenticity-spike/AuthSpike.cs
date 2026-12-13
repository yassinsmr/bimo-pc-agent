// Authenticity spike (council 202 condition 2 / idea S1, cycle 389;
// hardened cycle 390 under council 204 conditions 2-4; cycle 394
// under council 206 conditions 1-3: raw result evidence, forced
// unknown-image cell with independent counter, creation-stamp gate,
// RevertToSelf verification, no WMI under impersonation).
//
// MECHANISM-PROVEN / DEVICE-UNPROVEN: this proves the Windows mechanisms
// (virtual service account, journal ACL, named-pipe client identity,
// DPAPI-sealed HMAC, first-instance pipe, caller authorization, bound
// seal chain) work on a CI runner. It is NEVER arrival evidence: the
// Legion, its session, and the installer origin remain unproven until
// the arrival T1-T5 tests run on the real device.
//
// CLAIM LIMIT (council 204 condition 4, see README.md): PID + token SID
// distinguish a PROCESS and a USER, not code identity. Image-path
// authorization adds installed-location identity only when the OS lets
// the service read it; injected code inside the legitimate process is
// NOT distinguished by any check here. Admin / take-ownership is out of
// scope by declaration (arrival package fence S10).
//
// Modes:
//   AuthSpike.exe service <journalDir> <exportDir> <expectedSid>
//   AuthSpike.exe client [verb]        default verb: ping
//   AuthSpike.exe squat <readyFile>    adversarial pipe squatter (test)
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal static class Program
{
    internal const string PipeName = "bimo-auth-spike";
    internal static string JournalDir;
    internal static string ExportDir;
    internal static string ExpectedSid;

    private static int Main(string[] args)
    {
        if (args.Length >= 1 && args[0] == "client")
            return RunClient(args.Length >= 2 ? args[1] : "ping");
        if (args.Length >= 2 && args[0] == "squat") return RunSquat(args[1]);
        if (args.Length >= 4 && args[0] == "service")
        {
            JournalDir = args[1];
            ExportDir = args[2];
            ExpectedSid = args[3];
            ServiceBase.Run(new SpikeService());
            return 0;
        }
        Console.Error.WriteLine("usage: AuthSpike.exe service <journal> <export> <expectedSid> | client [verb] | squat <readyFile>");
        return 2;
    }

    private static int RunClient(string verb)
    {
        using (var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Impersonation))
        {
            try { pipe.Connect(60000); }
            catch (Exception ex) { Console.Error.WriteLine("connect-failed: " + ex.GetType().Name + " " + ex.Message); return 1; }
            WriteLineRaw(pipe, verb);
            string reply = ReadLineRaw(pipe);
            // Ack before close: server Disconnect discards unread
            // pipe data (proven cycle 390 run 13: reply truncated
            // to "r"), so the server waits for this ack first.
            try { WriteLineRaw(pipe, "ack"); } catch { }
            Console.WriteLine("client-reply: " + reply);
            if (reply == null) return 1;
            return (reply.StartsWith("identity-recorded") || reply.StartsWith("refused:")) ? 0 : 1;
        }
    }

    // Adversarial squatter: grabs the pipe name first with a generous
    // instance cap, exactly what a same-user attacker would do to steal
    // client connections (and impersonate clients) before the service
    // starts. The service must refuse by name, never share the pipe.
    private static int RunSquat(string readyFile)
    {
        using (var server = new NamedPipeServerStream(
            PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
            PipeOptions.None, 4096, 4096))
        {
            File.WriteAllText(readyFile, "squatting\n", new UTF8Encoding(false));
            Thread.Sleep(180000);
        }
        return 0;
    }

    internal static string JsonEscape(string s)
    {
        if (s == null) return "";
        return s.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private static void WriteLineRaw(Stream s, string line)
    {
        byte[] b = Encoding.UTF8.GetBytes(line + "\n");
        s.Write(b, 0, b.Length);
        s.Flush();
    }

    private static string ReadLineRaw(Stream s)
    {
        var buf = new List<byte>();
        int c;
        while (buf.Count < 1024 && (c = s.ReadByte()) != -1)
        {
            if (c == '\n') break;
            if (c != '\r') buf.Add((byte)c);
        }
        if (buf.Count == 0) return null;
        return Encoding.UTF8.GetString(buf.ToArray());
    }

    // First-instance pipe creation (the anti-squat mechanism): if any
    // other process already created this pipe name, CreateNamedPipe
    // with FILE_FLAG_FIRST_PIPE_INSTANCE fails instead of silently
    // adding a second server instance clients might land on.
    private static NamedPipeServerStream CreateFirstInstancePipe()
    {
        IntPtr sd;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                "D:(A;;GRGW;;;AU)", 1, out sd, IntPtr.Zero))
            throw new InvalidOperationException("pipe-sddl-failed:" + Marshal.GetLastWin32Error());
        try
        {
            var sa = new SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
            sa.lpSecurityDescriptor = sd;
            sa.bInheritHandle = false;
            const uint PIPE_ACCESS_DUPLEX = 0x00000003;
            const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
            const uint PIPE_REJECT_REMOTE_CLIENTS = 0x00000008;
            IntPtr h = CreateNamedPipe(
                @"\\.\pipe\" + PipeName,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS, // byte type/readmode/wait = 0
                1, 4096, 4096, 0, ref sa);
            if (h == new IntPtr(-1))
            {
                int err = Marshal.GetLastWin32Error();
                // 5 = ERROR_ACCESS_DENIED (name already exists under
                // first-instance), 231 = ERROR_PIPE_BUSY.
                if (err == 5 || err == 231)
                    throw new InvalidOperationException("pipe-squat-refused:win32-" + err);
                throw new InvalidOperationException("pipe-create-failed:win32-" + err);
            }
            return new NamedPipeServerStream(
                PipeDirection.InOut, false, false, new SafePipeHandle(h, true));
        }
        finally { LocalFree(sd); }
    }

    // Identity record verification with PID-reuse binding: a record is
    // only the same process if PID *and* creation stamp *and* SID all
    // match. A reused PID (same number, later creation) refuses.
    internal static string VerifyIdentityRecord(
        uint pid, string creation, string sid,
        uint recordedPid, string recordedCreation, string recordedSid)
    {
        if (pid != recordedPid) return "pid-mismatch";
        if (creation != recordedCreation) return "pid-reuse-creation-mismatch";
        if (sid != recordedSid) return "sid-mismatch";
        return "ok";
    }

    private sealed class Attempt
    {
        public uint Pid;
        public string Sid = "", Name = "", Image = "", ImageSource = "";
        public string Creation = "", Verb = "", Verdict = "";
        public bool RevertOk = false;
        public string RealImage = "";
    }

    internal static void RunSpikeWork()
    {
        var result = new StringBuilder();
        bool ok = true;
        string error = "";
        string serviceIdentity = WindowsIdentity.GetCurrent().Name;
        string expectedImage = Assembly.GetExecutingAssembly().Location;
        var attempts = new List<Attempt>();
        bool dpapiRoundtrip = false, journalWritten = false;
        bool legitAccepted = false;
        uint legitPid = 0;
        string legitCreation = "", legitSid = "";
        bool pidReuseRefused = false, pidReuseSameAccepted = false;
        bool chainVerifies = false;
        var tamper = new Dictionary<string, bool>();
        string nonceHex = "";
        try
        {
            // 1) DPAPI-sealed HMAC key (CurrentUser scope = the service
            //    account's scope when running as the virtual account).
            //    Signer/verifier separation: the key exists only inside
            //    this service account; see README.md for the limit.
            byte[] key = new byte[32];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(key);
            byte[] entropy = Encoding.UTF8.GetBytes("bimo-auth-spike-v1");
            byte[] sealedKey = ProtectedData.Protect(key, entropy, DataProtectionScope.CurrentUser);
            byte[] unsealed = ProtectedData.Unprotect(sealedKey, entropy, DataProtectionScope.CurrentUser);
            dpapiRoundtrip = FixedTimeEquals(unsealed, key);

            // 2) First-instance pipe; authorize every caller by OS
            //    identity (SID, then installed image path), never by
            //    payload. Non-ping verbs refuse: no sealing oracle.
            using (var server = CreateFirstInstancePipe())
            {
                for (int i = 0; i < 8 && !legitAccepted; i++)
                {
                    server.WaitForConnection();
                    var a = new Attempt();
                    uint pid;
                    if (!GetNamedPipeClientProcessId(
                            server.SafePipeHandle.DangerousGetHandle(), out pid))
                        throw new InvalidOperationException("GetNamedPipeClientProcessId failed");
                    a.Pid = pid;
                    // Query the caller's image WHILE impersonating it:
                    // the virtual service account cannot OpenProcess an
                    // elevated client (CircleCI pipeline 3, 2026-12-13:
                    // image unavailable, copied client fell through to
                    // accept). Under the caller's own token the query is
                    // of its own process; identity still comes from the
                    // OS, never the payload. Nothing else runs under
                    // impersonation, and revert is unconditional.
                    bool impersonating = ImpersonateNamedPipeClient(
                        server.SafePipeHandle.DangerousGetHandle());
                    bool reverted = false;
                    try
                    {
                        if (impersonating)
                        {
                            using (var id = WindowsIdentity.GetCurrent())
                            {
                                a.Sid = id.User != null ? id.User.Value : "";
                                a.Name = id.Name;
                            }
                        }
                        // Council 206 condition 3: under impersonation
                        // ONLY the OpenProcess query runs. WMI never
                        // runs under the caller's token (it is a
                        // SYSTEM-mediated query; running it while
                        // impersonating mixes trust contexts).
                        QueryProcessIdentityOpenProcess(pid, out a.Image, out a.ImageSource, out a.Creation);
                    }
                    finally
                    {
                        if (impersonating) reverted = RevertToSelf();
                    }
                    // Revert verification (206-3): the return value
                    // alone is not evidence; the thread identity
                    // after revert must be the service identity.
                    if (impersonating)
                    {
                        using (var id = WindowsIdentity.GetCurrent())
                            a.RevertOk = reverted && id.Name == serviceIdentity;
                    }
                    else a.RevertOk = true; // never impersonated
                    // WMI fallback runs only AFTER revert, as the
                    // service account (206-3).
                    if (a.Image.Length == 0 || a.Creation.Length == 0)
                        QueryProcessIdentityWmi(pid, ref a.Image, ref a.ImageSource, ref a.Creation);
                    if (a.Image.Length == 0) a.Image = "unavailable:OpenProcessAndWmi";
                    if (a.ImageSource.Length == 0) a.ImageSource = "none";
                    a.Verb = ReadLineRaw(server) ?? "";
                    // Forced unknown-image cell (206-2): fault
                    // injection at the decision point. The real
                    // query above succeeded (recorded as real_image);
                    // this verb makes the decision layer see an
                    // unavailable image, exercising the exact
                    // fail-closed branch pipeline 3 hit naturally.
                    // Labelled forced-cell, never claimed as a
                    // natural query failure.
                    if (a.Verb == "cell-unknown-image")
                    {
                        a.RealImage = a.Image;
                        a.Image = "unavailable:ForcedCell";
                        a.ImageSource = "forced-cell";
                    }
                    // Forced unknown-creation cell (council 208
                    // condition): same fault-injection honesty —
                    // decision layer sees an empty creation stamp
                    // and must refuse by exact verdict.
                    if (a.Verb == "cell-unknown-creation")
                        a.Creation = "";
                    bool imageKnown = !a.Image.StartsWith("unavailable:");
                    if (a.Sid != ExpectedSid)
                        a.Verdict = "refused:unauthorized-caller-sid";
                    else if (!imageKnown)
                        // Fail closed: unknown image is never an accept.
                        a.Verdict = "refused:unauthorized-caller-image-unknown";
                    else if (!string.Equals(a.Image, expectedImage, StringComparison.OrdinalIgnoreCase))
                        a.Verdict = "refused:unauthorized-caller-image";
                    else if (a.Creation.Length == 0)
                        // Creation-stamp gate (206-3): no live
                        // creation stamp, no accept. PID-reuse
                        // binding is meaningless without it.
                        a.Verdict = "refused:unauthorized-caller-creation-unknown";
                    else if (a.Verb != "ping")
                        a.Verdict = "refused:seal-oracle-refused";
                    else
                    {
                        a.Verdict = "identity-recorded";
                        legitAccepted = true;
                        legitPid = a.Pid;
                        legitCreation = a.Creation;
                        legitSid = a.Sid;
                    }
                    attempts.Add(a);
                    WriteLineRaw(server, a.Verdict + " pid=" + a.Pid);
                    // Wait (bounded, single-threaded peek poll) for
                    // the client ack before Disconnect, which
                    // discards unread pipe data. A blocked reader
                    // thread could consume the next client's verb,
                    // so poll PeekNamedPipe instead.
                    for (int wait = 0; wait < 60; wait++)
                    {
                        uint avail;
                        if (!PeekNamedPipe(server.SafePipeHandle.DangerousGetHandle(),
                                IntPtr.Zero, 0, IntPtr.Zero, out avail, IntPtr.Zero))
                            break; // client gone
                        if (avail > 0) { ReadLineRaw(server); break; }
                        Thread.Sleep(50);
                    }
                    server.Disconnect();
                }
            }
            if (!legitAccepted)
                throw new InvalidOperationException("no-authorized-caller-in-matrix");

            // 3) PID-reuse binding check. Live creation stamp is
            //    recorded when the OS exposes it; the refusal logic is
            //    exercised with a fabricated later creation stamp for
            //    the same PID (the OS will not reuse a PID on demand,
            //    so this half is a logic proof, labelled as such).
            string liveCreation = legitCreation.Length > 0 ? legitCreation : "unavailable";
            pidReuseRefused = VerifyIdentityRecord(
                legitPid, liveCreation + "-reused-later", legitSid,
                legitPid, liveCreation, legitSid) == "pid-reuse-creation-mismatch";
            pidReuseSameAccepted = VerifyIdentityRecord(
                legitPid, liveCreation, legitSid,
                legitPid, liveCreation, legitSid) == "ok";

            // 4) Bound seal chain (council 204 condition 3): type,
            //    provenance, shadow/non-consumable, nonce, monotonic
            //    seq and previous seal are all inside the MAC. Two
            //    records chain; mutating any bound field refuses.
            byte[] nonce = new byte[16];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(nonce);
            nonceHex = ToHex(nonce);
            string attemptsDigest = Sha256Hex(AttemptsJson(attempts));
            string rec1 = BuildRecord(1, "genesis", nonceHex, serviceIdentity, attemptsDigest);
            string seal1 = SealHex(unsealed, rec1);
            string rec2 = BuildRecord(2, seal1, nonceHex, serviceIdentity, attemptsDigest);
            string seal2 = SealHex(unsealed, rec2);
            chainVerifies = VerifySeal(unsealed, rec1, seal1) &&
                            VerifySeal(unsealed, rec2, seal2) &&
                            rec2.Contains("prev=" + seal1);
            string[][] mutations = new string[][]
            {
                new string[] { "type", "type=auth-spike-journal-v2", "type=production-journal" },
                new string[] { "provenance", "provenance=service:", "provenance=user:" },
                new string[] { "shadow", "shadow=true", "shadow=false" },
                new string[] { "consumable", "consumable=false", "consumable=true" },
                new string[] { "nonce", "nonce=" + nonceHex, "nonce=00000000000000000000000000000000" },
                new string[] { "seq", "seq=2", "seq=3" },
                new string[] { "prev", "prev=" + seal1, "prev=genesis" },
            };
            foreach (string[] m in mutations)
            {
                string mutated = rec2.Replace(m[1], m[2]);
                tamper[m[0]] = mutated != rec2 && !VerifySeal(unsealed, mutated, seal2);
            }

            // 5) Write the journal (only the service account may: ACL).
            Directory.CreateDirectory(JournalDir);
            File.WriteAllText(Path.Combine(JournalDir, "journal.log"),
                rec1 + "\nseal=" + seal1 + "\n" + rec2 + "\nseal=" + seal2 + "\n",
                new UTF8Encoding(false));
            journalWritten = true;
        }
        catch (Exception ex)
        {
            ok = false;
            error = ex.GetType().Name + ": " + ex.Message;
        }

        bool sidRefused = attempts.Exists(a => a.Verdict == "refused:unauthorized-caller-sid");
        // Independent counters (206-2): exact verdicts, no
        // StartsWith umbrella that lets the copied cell mask a
        // missing unknown-image cell (or vice versa).
        bool imageRefused = attempts.Exists(a => a.Verdict == "refused:unauthorized-caller-image");
        bool unknownImageRefused = attempts.Exists(a =>
            a.Verdict == "refused:unauthorized-caller-image-unknown" &&
            a.ImageSource == "forced-cell");
        bool oracleRefused = attempts.Exists(a => a.Verdict == "refused:seal-oracle-refused");
        bool revertAllOk = attempts.Count > 0 && attempts.TrueForAll(a => a.RevertOk);
        bool creationGateHeld = legitCreation.Length > 0;
        bool unknownCreationRefused = attempts.Exists(a =>
            a.Verdict == "refused:unauthorized-caller-creation-unknown");
        bool tamperAll = tamper.Count == 7;
        foreach (KeyValuePair<string, bool> kv in tamper) tamperAll = tamperAll && kv.Value;
        ok = ok && dpapiRoundtrip && journalWritten && legitAccepted &&
             sidRefused && imageRefused && unknownImageRefused && oracleRefused &&
             revertAllOk && creationGateHeld && unknownCreationRefused &&
             pidReuseRefused && pidReuseSameAccepted && chainVerifies && tamperAll;

        result.Append("{\n");
        result.Append("  \"label\": \"mechanism-proven/device-unproven\",\n");
        result.Append("  \"ok\": ").Append(ok ? "true" : "false").Append(",\n");
        result.Append("  \"error\": \"").Append(JsonEscape(error)).Append("\",\n");
        result.Append("  \"service_identity\": \"").Append(JsonEscape(serviceIdentity)).Append("\",\n");
        result.Append("  \"expected_image\": \"").Append(JsonEscape(expectedImage)).Append("\",\n");
        result.Append("  \"attempts\": ").Append(AttemptsJson(attempts)).Append(",\n");
        result.Append("  \"unauthorized_sid_refused\": ").Append(sidRefused ? "true" : "false").Append(",\n");
        result.Append("  \"copied_image_refused\": ").Append(imageRefused ? "true" : "false").Append(",\n");
        result.Append("  \"unknown_image_refused\": ").Append(unknownImageRefused ? "true" : "false").Append(",\n");
        result.Append("  \"revert_to_self_verified\": ").Append(revertAllOk ? "true" : "false").Append(",\n");
        result.Append("  \"wmi_under_impersonation_by_construction\": false,\n");
        result.Append("  \"unknown_creation_refused\": ").Append(unknownCreationRefused ? "true" : "false").Append(",\n");
        result.Append("  \"creation_gate_held\": ").Append(creationGateHeld ? "true" : "false").Append(",\n");
        result.Append("  \"seal_oracle_refused\": ").Append(oracleRefused ? "true" : "false").Append(",\n");
        result.Append("  \"legit_accepted\": ").Append(legitAccepted ? "true" : "false").Append(",\n");
        result.Append("  \"legit_creation_recorded\": ").Append(legitCreation.Length > 0 ? "true" : "false").Append(",\n");
        result.Append("  \"pid_reuse_refused\": ").Append(pidReuseRefused ? "true" : "false").Append(",\n");
        result.Append("  \"pid_reuse_same_accepted\": ").Append(pidReuseSameAccepted ? "true" : "false").Append(",\n");
        result.Append("  \"dpapi_roundtrip\": ").Append(dpapiRoundtrip ? "true" : "false").Append(",\n");
        result.Append("  \"chain_verifies\": ").Append(chainVerifies ? "true" : "false").Append(",\n");
        result.Append("  \"nonce\": \"").Append(nonceHex).Append("\",\n");
        result.Append("  \"tamper_matrix\": {");
        bool first = true;
        foreach (KeyValuePair<string, bool> kv in tamper)
        {
            if (!first) result.Append(", ");
            first = false;
            result.Append("\"").Append(kv.Key).Append("\": ").Append(kv.Value ? "true" : "false");
        }
        result.Append("},\n");
        result.Append("  \"journal_written\": ").Append(journalWritten ? "true" : "false").Append("\n");
        result.Append("}\n");
        try
        {
            Directory.CreateDirectory(JournalDir);
            File.WriteAllText(Path.Combine(JournalDir, "result.json"),
                result.ToString(), new UTF8Encoding(false));
            // Evidence export by the service itself: the journal stays
            // sealed; only the summary leaves, through the service.
            Directory.CreateDirectory(ExportDir);
            File.WriteAllText(Path.Combine(ExportDir, "result.json"),
                result.ToString(), new UTF8Encoding(false));
            string logSrc = Path.Combine(JournalDir, "journal.log");
            if (File.Exists(logSrc))
                File.Copy(logSrc, Path.Combine(ExportDir, "journal.log"), true);
        }
        catch { /* orchestrator reports the missing result by name */ }
    }

    private static string AttemptsJson(List<Attempt> attempts)
    {
        var sb = new StringBuilder("[");
        for (int i = 0; i < attempts.Count; i++)
        {
            Attempt a = attempts[i];
            if (i > 0) sb.Append(", ");
            sb.Append("{\"pid\": ").Append(a.Pid)
              .Append(", \"sid\": \"").Append(JsonEscape(a.Sid)).Append("\"")
              .Append(", \"name\": \"").Append(JsonEscape(a.Name)).Append("\"")
              .Append(", \"image\": \"").Append(JsonEscape(a.Image)).Append("\"")
              .Append(", \"image_source\": \"").Append(JsonEscape(a.ImageSource)).Append("\"")
              .Append(", \"creation\": \"").Append(JsonEscape(a.Creation)).Append("\"")
              .Append(", \"revert_ok\": ").Append(a.RevertOk ? "true" : "false")
              .Append(", \"real_image\": \"").Append(JsonEscape(a.RealImage)).Append("\"")
              .Append(", \"verb\": \"").Append(JsonEscape(a.Verb)).Append("\"")
              .Append(", \"verdict\": \"").Append(JsonEscape(a.Verdict)).Append("\"}");
        }
        sb.Append("]");
        return sb.ToString();
    }

    private static string BuildRecord(int seq, string prev, string nonceHex,
        string serviceIdentity, string attemptsDigest)
    {
        return "type=auth-spike-journal-v2" +
               "|provenance=service:" + serviceIdentity +
               "|shadow=true|consumable=false" +
               "|nonce=" + nonceHex +
               "|seq=" + seq +
               "|prev=" + prev +
               "|attempts_sha256=" + attemptsDigest;
    }

    private static string SealHex(byte[] key, string record)
    {
        using (var hmac = new HMACSHA256(key))
            return ToHex(hmac.ComputeHash(Encoding.UTF8.GetBytes(record)));
    }

    private static bool VerifySeal(byte[] key, string record, string sealHex)
    {
        return FixedTimeEquals(
            Encoding.UTF8.GetBytes(SealHex(key, record)),
            Encoding.UTF8.GetBytes(sealHex));
    }

    private static string Sha256Hex(string s)
    {
        using (var sha = SHA256.Create())
            return ToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(s)));
    }

    private static string ToHex(byte[] b)
    {
        var sb = new StringBuilder(b.Length * 2);
        foreach (byte x in b) sb.Append(x.ToString("x2"));
        return sb.ToString();
    }

    private static bool FixedTimeEquals(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        int diff = 0;
        for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }

    // Client image + creation stamp, split by trust context
    // (council 206 condition 3). OpenProcess with
    // PROCESS_QUERY_LIMITED_INFORMATION runs UNDER the caller's
    // impersonated token (own-process query). WMI Win32_Process runs
    // only AFTER RevertToSelf, as the service account; it never runs
    // under impersonation. Either way the source is recorded;
    // unavailable stays unavailable and refuses fail-closed.
    private static void QueryProcessIdentityOpenProcess(uint pid,
        out string image, out string source, out string creation)
    {
        image = ""; source = ""; creation = "";
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h != IntPtr.Zero)
        {
            try
            {
                var sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                if (QueryFullProcessImageName(h, 0, sb, ref size))
                {
                    image = sb.ToString();
                    source = "openprocess";
                }
                long c, e, k, u;
                if (GetProcessTimes(h, out c, out e, out k, out u))
                    creation = "filetime:" + c;
            }
            finally { CloseHandle(h); }
        }
    }

    private static void QueryProcessIdentityWmi(uint pid,
        ref string image, ref string source, ref string creation)
    {
        try
        {
            using (var searcher = new ManagementObjectSearcher(
                "SELECT ExecutablePath, CreationDate FROM Win32_Process WHERE ProcessId=" + pid))
            using (ManagementObjectCollection rows = searcher.Get())
            {
                foreach (ManagementObject row in rows)
                {
                    if (image.Length == 0 && row["ExecutablePath"] != null)
                    {
                        image = row["ExecutablePath"].ToString();
                        source = "wmi";
                    }
                    if (creation.Length == 0 && row["CreationDate"] != null)
                        creation = "wmi:" + row["CreationDate"].ToString();
                }
            }
        }
        catch (Exception ex)
        {
            if (image.Length == 0) image = "unavailable:Wmi" + ex.GetType().Name;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateNamedPipe(string name, uint openMode,
        uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer,
        uint defaultTimeout, ref SECURITY_ATTRIBUTES securityAttributes);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor, uint stringSDRevision,
        out IntPtr securityDescriptor, IntPtr securityDescriptorSize);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr mem);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool PeekNamedPipe(IntPtr pipe, IntPtr buffer, uint bufferSize,
        IntPtr bytesRead, out uint totalBytesAvail, IntPtr bytesLeftThisMessage);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr proc, uint flags, StringBuilder path, ref uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr proc, out long creation, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ImpersonateNamedPipeClient(IntPtr pipe);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool RevertToSelf();
}

internal sealed class SpikeService : ServiceBase
{
    public SpikeService() { ServiceName = "BimoAuthSpike"; }

    protected override void OnStart(string[] args)
    {
        var t = new Thread(() =>
        {
            Program.RunSpikeWork();
            Stop();
        });
        t.IsBackground = true;
        t.Start();
    }

    protected override void OnStop() { }
}
