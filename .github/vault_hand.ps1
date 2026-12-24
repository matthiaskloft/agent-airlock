# The administrator's window of .github/vault_hand.py, a test by hand. It attaches the test's own
# copy of the practice disk read-only, gives it a drive letter, waits, takes the letter away and
# lets the disk go. It formats, locks, dismounts and deletes nothing, takes no path, and names no
# disk by a letter. The attachment is tied to this window: closing the window ends it.
# It writes no file. What it has to say goes into the pipe of the ordinary window.
# No Add-Type: the calls into virtdisk.dll are declared by reflection, in memory.
param(
    [Parameter(Mandatory = $true)][string]$Sid,
    [Parameter(Mandatory = $true)][int]$Launcher,
    [Parameter(Mandatory = $true)][ValidatePattern("^airlock-hand-[0-9a-f]{32}$")][string]$Pipe
)
$env:PSModulePath = [IO.Path]::Combine([Environment]::GetFolderPath("System"), "WindowsPowerShell\v1.0\Modules")

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$modules = $env:PSModulePath
$folder = [IO.Path]::Combine([Environment]::GetFolderPath("UserProfile"), "airlock-hand-test")
$image = [IO.Path]::Combine($folder, "practice.vhdx")
$stop = [IO.Path]::Combine($folder, "stop")
$writer = $null
$native = $null
$handle = [IntPtr]::Zero
$assigned = $null
$number = $null
$partition = $null
$reason = $null
$step = "pipe"

function Write-Line([string]$Key, [string]$Value) {
    if ($writer) { $writer.Write("$Key=$Value`n") }
}

try {
    # Anonymous: the other end cannot act in the name of this window.
    $client = [IO.Pipes.NamedPipeClientStream]::new(".", $Pipe, [IO.Pipes.PipeDirection]::Out,
        [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Anonymous)
    $client.Connect(30000)
    $writer = [IO.StreamWriter]::new($client, [Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true
    [Console]::WriteLine("Airlock vault hand test. Only the test's own practice disk is used.")

    $step = "other_account"
    # Another account would see other WSL instances and another folder.
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $Sid) { throw $step }

    $step = "modules"
    Import-Module ([IO.Path]::Combine($modules, "Storage\Storage.psd1"))

    $step = "declare"
    $name = [Reflection.AssemblyName]::new("VaultHandNative")
    $access = [Reflection.Emit.AssemblyBuilderAccess]::Run
    $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly($name, $access)
    $type = $assembly.DefineDynamicModule("VaultHandNative").DefineType("Native", "Public,Class")
    function Add-Call([string]$Entry, [string]$Library, [Type]$Returns, [Type[]]$Takes) {
        $method = $type.DefinePInvokeMethod(
            $Entry, $Library, [Reflection.MethodAttributes]"Public,Static,PinvokeImpl",
            [Reflection.CallingConventions]::Standard, $Returns, $Takes,
            [Runtime.InteropServices.CallingConvention]::Winapi,
            [Runtime.InteropServices.CharSet]::Unicode)
        $method.SetImplementationFlags(
            $method.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
    }
    $pointer = [IntPtr]
    Add-Call "OpenVirtualDisk" "virtdisk.dll" ([uint32]) @(
        [byte[]], [string], [uint32], [uint32], $pointer, $pointer.MakeByRefType())
    Add-Call "AttachVirtualDisk" "virtdisk.dll" ([uint32]) @(
        $pointer, $pointer, [uint32], [uint32], [byte[]], $pointer)
    Add-Call "GetVirtualDiskPhysicalPath" "virtdisk.dll" ([uint32]) @(
        $pointer, [uint32].MakeByRefType(), [byte[]])
    Add-Call "CloseHandle" "kernel32.dll" ([bool]) @($pointer)
    $native = $type.CreateType()

    $step = "attach"
    # VIRTUAL_STORAGE_TYPE: VHDX (3) of the vendor Microsoft.
    $storage = [byte[]]([BitConverter]::GetBytes([uint32]3) +
        ([guid]"EC984AEC-A0F9-47e9-901F-71415A66345B").ToByteArray())
    # ATTACH_RO and GET_INFO only: this handle cannot write.
    $code = $native::OpenVirtualDisk($storage, $image, [uint32]0x90000, 0, [IntPtr]::Zero, [ref]$handle)
    if ($code -ne 0) { throw "OpenVirtualDisk $code" }
    $version = [byte[]]([BitConverter]::GetBytes([uint32]1) + [BitConverter]::GetBytes([uint32]0))
    # READ_ONLY and NO_DRIVE_LETTER, no permanent lifetime.
    $code = $native::AttachVirtualDisk($handle, [IntPtr]::Zero, [uint32]3, 0, $version, [IntPtr]::Zero)
    if ($code -ne 0) { throw "AttachVirtualDisk $code" }
    Write-Line "attached" "1"

    $step = "disk_number"
    $size = [uint32]520
    $buffer = [byte[]]::new(520)
    $code = $native::GetVirtualDiskPhysicalPath($handle, [ref]$size, $buffer)
    if ($code -ne 0) { throw "GetVirtualDiskPhysicalPath $code" }
    $physical = [Text.Encoding]::Unicode.GetString($buffer).Split([char]0)[0]
    # No match must end here: an empty number would read as disk 0.
    if ($physical -notmatch "PhysicalDrive(\d+)$") { throw "no disk number" }
    $number = [int]$Matches[1]

    $step = "volume"
    for ($try = 0; $try -lt 30 -and -not $partition; $try++) {
        foreach ($candidate in (Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue)) {
            foreach ($path in $candidate.AccessPaths) {
                if ($path -like "\\?\Volume*" -and $candidate.Type -eq "Basic") { $partition = $candidate }
            }
        }
        if (-not $partition) { [Threading.Thread]::Sleep(500) }
    }
    if (-not $partition) { throw $step }

    $step = "disk_not_read_only"
    $disk = Get-Disk -Number $number
    Write-Line "read_only" ([string][bool]$disk.IsReadOnly)
    if (-not $disk.IsReadOnly) { throw $step }

    $step = "label_or_size"
    $label = (Get-Volume -Partition $partition).FileSystemLabel
    if ($disk.Size -ne 256MB -or $label -cne "HANDTEST") { throw $step }

    $step = "letter"
    $letters = "V", "W", "X", "Y", "T", "R"
    $letter = $null
    if ([int][char]$partition.DriveLetter -ne 0) {
        # Windows may remember a letter from an earlier attach: use it, and leave it alone.
        if ($letters -notcontains [string]$partition.DriveLetter) { throw "another letter" }
        $letter = [string]$partition.DriveLetter
    } else {
        $used = foreach ($drive in [IO.DriveInfo]::GetDrives()) { $drive.Name.Substring(0, 1).ToUpperInvariant() }
        foreach ($candidate in $letters) {
            if ($used -notcontains $candidate) { $letter = $candidate; break }
        }
        if (-not $letter) { throw "no free letter" }
        Add-PartitionAccessPath -DiskNumber $number -PartitionNumber $partition.PartitionNumber `
            -AccessPath "${letter}:\"
        $assigned = "${letter}:\"
    }
    Write-Line "letter" $letter
    Write-Line "ready" "1"
    [Console]::WriteLine("The practice disk is attached. Leave this window open until you are asked to close it.")

    $step = "wait"
    $end = [DateTime]::UtcNow.AddMinutes(45)
    while ([DateTime]::UtcNow -lt $end -and -not [IO.File]::Exists($stop)) {
        try { [void][Diagnostics.Process]::GetProcessById($Launcher) } catch { break }
        [Threading.Thread]::Sleep(500)
    }
} catch {
    $reason = "Stopped at the step $step. $($_.Exception.Message)"
} finally {
    if ($assigned) {
        try {
            Remove-PartitionAccessPath -DiskNumber $number -PartitionNumber $partition.PartitionNumber `
                -AccessPath $assigned
        } catch {
            [Console]::WriteLine("The drive letter could not be taken away. $($_.Exception.Message)")
        }
    }
    if ($handle -ne [IntPtr]::Zero) { [void]$native::CloseHandle($handle) }
}

if ($reason) {
    # Shown here, also when the ordinary window cannot be reached. The reason may name a path.
    try { Write-Line "error" $step } catch { }
    [Console]::WriteLine($reason)
    [Console]::WriteLine("Press a key to close this window.")
    [void][Console]::ReadKey($true)
    exit 1
}
Write-Line "done" "1"
