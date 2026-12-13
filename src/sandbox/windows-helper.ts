/**
 * Windows sandbox helper (item 39): launches a command inside an AppContainer, in a job object that kills the whole
 * tree when the helper exits. No native module: Windows PowerShell 5.1 compiles the C# below with Add-Type (it ships
 * with every supported Windows), so this runs unprivileged on a stock machine.
 *
 * The launch spec arrives as JSON in the CT_SANDBOX_SPEC environment variable (no command-line quoting):
 *   { name, cmdline, cwd, grants: [{ path, access: "rw" | "rx" }], capabilities: ["internetClient", ...] }
 * AppContainer processes can only open files whose ACL grants their SID or ALL APPLICATION PACKAGES: the user's home,
 * ~/.ssh and other projects stay out of reach. Grants are added with icacls and removed after the run.
 */
export const WINDOWS_HELPER_PS1 = String.raw`$ErrorActionPreference = 'Stop'
$spec = $env:CT_SANDBOX_SPEC | ConvertFrom-Json
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CtSandbox {
  [StructLayout(LayoutKind.Sequential)] public struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
  [StructLayout(LayoutKind.Sequential)] public struct SECURITY_CAPABILITIES { public IntPtr AppContainerSid; public IntPtr Capabilities; public uint CapabilityCount; public uint Reserved; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct STARTUPINFO {
    public int cb; public string lpReserved; public string lpDesktop; public string lpTitle; public int dwX; public int dwY; public int dwXSize; public int dwYSize;
    public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2;
    public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError; }
  [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
  [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }
  [StructLayout(LayoutKind.Sequential)] public struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }
  [StructLayout(LayoutKind.Sequential)] public struct IO_COUNTERS { public ulong a, b, c, d, e, f; }
  [StructLayout(LayoutKind.Sequential)] public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }
  [DllImport("userenv.dll", CharSet = CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string desc, IntPtr caps, uint count, out IntPtr sid);
  [DllImport("userenv.dll", CharSet = CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertSidToStringSid(IntPtr sid, out string s);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr retSize);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcess(string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetStdHandle(int n);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr CreateJobObject(IntPtr a, string name);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int len);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr proc);
  [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr t);
  [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  public static string Sid(string name) {
    IntPtr sid;
    int hr = CreateAppContainerProfile(name, name, "CorteXtrace sandbox", IntPtr.Zero, 0, out sid);
    if (hr != 0 && DeriveAppContainerSidFromAppContainerName(name, out sid) != 0) throw new Exception("AppContainer profile failed: 0x" + hr.ToString("x"));
    string s; ConvertSidToStringSid(sid, out s); return s;
  }
  public static int Run(string sidString, string[] capSids, string cmd, string cwd) {
    IntPtr sid; ConvertStringSidToSid(sidString, out sid);
    var caps = new SECURITY_CAPABILITIES(); caps.AppContainerSid = sid;
    if (capSids.Length > 0) {
      int sz = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));
      IntPtr arr = Marshal.AllocHGlobal(sz * capSids.Length);
      for (int i = 0; i < capSids.Length; i++) { IntPtr c; ConvertStringSidToSid(capSids[i], out c); var sa = new SID_AND_ATTRIBUTES(); sa.Sid = c; sa.Attributes = 4; Marshal.StructureToPtr(sa, arr + i * sz, false); }
      caps.Capabilities = arr; caps.CapabilityCount = (uint)capSids.Length;
    }
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) throw new Exception("attribute list " + Marshal.GetLastWin32Error());
    IntPtr capsPtr = Marshal.AllocHGlobal(Marshal.SizeOf(caps)); Marshal.StructureToPtr(caps, capsPtr, false);
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, capsPtr, (IntPtr)Marshal.SizeOf(caps), IntPtr.Zero, IntPtr.Zero)) throw new Exception("security capabilities " + Marshal.GetLastWin32Error());
    var si = new STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(si); si.lpAttributeList = list;
    si.StartupInfo.dwFlags = 0x100; si.StartupInfo.hStdInput = GetStdHandle(-10); si.StartupInfo.hStdOutput = GetStdHandle(-11); si.StartupInfo.hStdError = GetStdHandle(-12);
    IntPtr job = CreateJobObject(IntPtr.Zero, null);
    var lim = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION(); lim.BasicLimitInformation.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE
    SetInformationJobObject(job, 9, ref lim, Marshal.SizeOf(lim));
    PROCESS_INFORMATION pi;
    // EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT
    if (!CreateProcess(null, cmd, IntPtr.Zero, IntPtr.Zero, true, 0x00080000 | 0x4 | 0x400, IntPtr.Zero, cwd, ref si, out pi)) throw new Exception("CreateProcess failed: " + Marshal.GetLastWin32Error());
    AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
    uint code; GetExitCodeProcess(pi.hProcess, out code); return (int)code;
  }
}
'@
$sid = [CtSandbox]::Sid($spec.name)
$granted = @()
try {
  foreach ($g in $spec.grants) {
    $perm = if ($g.access -eq 'rw') { 'M' } else { 'RX' }
    $null = & icacls.exe $g.path /grant ("*" + $sid + ":(OI)(CI)" + $perm) /Q /C
    if ($LASTEXITCODE -ne 0) { throw ("could not grant the sandbox access to " + $g.path) }
    $granted += $g.path
  }
  # well-known capability SIDs: internetClient S-1-15-3-1, privateNetworkClientServer S-1-15-3-3
  $map = @{ internetClient = 'S-1-15-3-1'; privateNetworkClientServer = 'S-1-15-3-3' }
  $caps = @($spec.capabilities | Where-Object { $map.ContainsKey($_) } | ForEach-Object { $map[$_] })
  [Console]::Error.WriteLine("cortextrace-sandbox: appcontainer " + $sid)
  $code = [CtSandbox]::Run($sid, [string[]]$caps, $spec.cmdline, $spec.cwd)
} finally {
  foreach ($p in $granted) { $null = & icacls.exe $p /remove ("*" + $sid) /Q /C }
}
exit $code
`;
