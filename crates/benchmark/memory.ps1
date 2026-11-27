param(
  [Parameter(Mandatory)][int]$ProcessId
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class AddressSpace {
  [StructLayout(LayoutKind.Sequential)]
  struct Region {
    public ulong BaseAddress;
    public ulong AllocationBase;
    public uint AllocationProtect;
    public ushort PartitionId;
    public ulong RegionSize;
    public uint State;
    public uint Protect;
    public uint Type;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct WorkingSetPage {
    public ulong VirtualAddress;
    public ulong Attributes;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct ProcessBasic {
    public IntPtr ExitStatus;
    public ulong PebBaseAddress;
    public IntPtr AffinityMask;
    public IntPtr BasePriority;
    public IntPtr UniqueProcessId;
    public IntPtr InheritedFromUniqueProcessId;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct ThreadBasic {
    public IntPtr ExitStatus;
    public ulong TebBaseAddress;
    public IntPtr ClientProcess;
    public IntPtr ClientThread;
    public IntPtr AffinityMask;
    public int Priority;
    public int BasePriority;
  }

  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int id);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenThread(uint access, bool inherit, int id);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr process, ulong address, out Region region, UIntPtr length);
  [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr process, ulong address, byte[] buffer, UIntPtr size, out UIntPtr read);
  [DllImport("psapi.dll")] static extern bool QueryWorkingSetEx(IntPtr process, [In, Out] WorkingSetPage[] pages, uint size);
  [DllImport("psapi.dll", CharSet = CharSet.Unicode)] static extern uint GetMappedFileNameW(IntPtr process, ulong address, StringBuilder name, uint size);
  [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr process, int kind, out ProcessBasic information, int length, out int returned);
  [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr thread, int kind, out ThreadBasic information, int length, out int returned);

  const uint Committed = 0x1000;
  const uint Image = 0x1000000;
  const uint Mapped = 0x40000;
  const ulong Page = 4096;

  static ulong ReadPointer(IntPtr process, ulong address) {
    byte[] buffer = new byte[8];
    UIntPtr read;
    if (!ReadProcessMemory(process, address, buffer, (UIntPtr)8, out read)) { return 0; }
    return BitConverter.ToUInt64(buffer, 0);
  }

  static uint ReadUnsigned(IntPtr process, ulong address) {
    byte[] buffer = new byte[4];
    UIntPtr read;
    if (!ReadProcessMemory(process, address, buffer, (UIntPtr)4, out read)) { return 0; }
    return BitConverter.ToUInt32(buffer, 0);
  }

  static bool IsCopyOnWrite(uint protect) {
    return (protect & 0x08) != 0 || (protect & 0x80) != 0;
  }

  public static List<string[]> Owners(int processId, int[] threadIds) {
    IntPtr process = OpenProcess(0x0410, false, processId);
    if (process == IntPtr.Zero) { throw new Exception("OpenProcess failed: " + Marshal.GetLastWin32Error()); }
    var owners = new Dictionary<ulong, string>();
    ProcessBasic basic;
    int returned;
    NtQueryInformationProcess(process, 0, out basic, Marshal.SizeOf(typeof(ProcessBasic)), out returned);
    uint heapCount = ReadUnsigned(process, basic.PebBaseAddress + 0xE8);
    ulong heapList = ReadPointer(process, basic.PebBaseAddress + 0xF0);
    for (uint index = 0; index < heapCount; index++) {
      ulong heap = ReadPointer(process, heapList + 8 * index);
      if (heap != 0) { owners[heap] = index == 0 ? "heap: the process heap" : "heap: heap " + index; }
    }
    foreach (int threadId in threadIds) {
      IntPtr thread = OpenThread(0x0040, false, threadId);
      if (thread == IntPtr.Zero) { continue; }
      ThreadBasic threadBasic;
      if (NtQueryInformationThread(thread, 0, out threadBasic, Marshal.SizeOf(typeof(ThreadBasic)), out returned) == 0) {
        ulong deallocation = ReadPointer(process, threadBasic.TebBaseAddress + 0x1478);
        if (deallocation != 0) { owners[deallocation] = "stack: thread " + threadId; }
      }
      CloseHandle(thread);
    }
    var rows = new List<string[]>();
    ulong address = 0;
    Region region;
    var name = new StringBuilder(1024);
    while (VirtualQueryEx(process, address, out region, (UIntPtr)Marshal.SizeOf(typeof(Region))) != UIntPtr.Zero) {
      ulong next = region.BaseAddress + region.RegionSize;
      if (next <= address) { break; }
      address = next;
      if (region.State != Committed) { continue; }
      string owner;
      if (region.Type == Image || region.Type == Mapped) {
        name.Length = 0;
        GetMappedFileNameW(process, region.BaseAddress, name, (uint)name.Capacity);
        string file = name.ToString();
        int slash = file.LastIndexOf('\\');
        owner = (region.Type == Image ? "image: " : "mapped: ") + (file.Length == 0 ? "unnamed" : file.Substring(slash + 1));
      } else if (!owners.TryGetValue(region.AllocationBase, out owner)) {
        owner = "private: other";
      }
      ulong pages = region.RegionSize / Page;
      var query = new WorkingSetPage[pages];
      for (ulong page = 0; page < pages; page++) { query[page].VirtualAddress = region.BaseAddress + page * Page; }
      ulong resident = 0;
      ulong residentPrivate = 0;
      if (QueryWorkingSetEx(process, query, (uint)(pages * 16))) {
        foreach (var page in query) {
          if ((page.Attributes & 1) == 0) { continue; }
          resident += Page;
          if ((page.Attributes & 0x8000) == 0) { residentPrivate += Page; }
        }
      }
      ulong commit = region.Type == Image || region.Type == Mapped
        ? (IsCopyOnWrite(region.Protect) ? region.RegionSize : 0)
        : region.RegionSize;
      rows.Add(new string[] {
        owner,
        region.BaseAddress.ToString("x"),
        region.AllocationBase.ToString("x"),
        region.RegionSize.ToString(),
        commit.ToString(),
        resident.ToString(),
        residentPrivate.ToString()
      });
    }
    CloseHandle(process);
    return rows;
  }
}
'@

$process = Get-Process -Id $ProcessId
$process.Refresh()
$threadIds = [int[]]@($process.Threads | ForEach-Object { $_.Id })
$rows = [AddressSpace]::Owners($ProcessId, $threadIds) | ForEach-Object {
  [pscustomobject]@{
    owner = $_[0]
    base = $_[1]
    allocation = $_[2]
    committed = [long]$_[3]
    commit = [long]$_[4]
    working_set = [long]$_[5]
    private_working_set = [long]$_[6]
  }
}
$process.Refresh()
$totals = [ordered]@{
  process = 'totals'
  private_bytes = $process.PrivateMemorySize64
  working_set = $process.WorkingSet64
  committed = ($rows | Measure-Object committed -Sum).Sum
  commit = ($rows | Measure-Object commit -Sum).Sum
  measured_working_set = ($rows | Measure-Object working_set -Sum).Sum
  measured_private_working_set = ($rows | Measure-Object private_working_set -Sum).Sum
  threads = $threadIds.Count
}
[pscustomobject]$totals | ConvertTo-Json -Compress
$rows | Group-Object owner | ForEach-Object {
  [pscustomobject]@{
    owner = $_.Name
    regions = $_.Count
    committed = ($_.Group | Measure-Object committed -Sum).Sum
    commit = ($_.Group | Measure-Object commit -Sum).Sum
    working_set = ($_.Group | Measure-Object working_set -Sum).Sum
    private_working_set = ($_.Group | Measure-Object private_working_set -Sum).Sum
  }
} | Sort-Object commit -Descending | ForEach-Object { $_ | ConvertTo-Json -Compress }
$rows | Where-Object { $_.owner -eq 'private: other' -and $_.committed -ge 262144 } |
  Sort-Object committed -Descending | ForEach-Object { $_ | ConvertTo-Json -Compress }
