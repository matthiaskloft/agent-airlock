# CI only (.github/vault_probe2.py): opens the probe's throwaway disk the way the planned vault
# helper would, on GitHub's disposable machine. The password is of that disk only, which holds
# invented files, and comes through the environment: the real prompt is not measured here.
# No Add-Type: the calls into virtdisk.dll are declared by reflection, in memory.
param(
    [Parameter(Mandatory = $true)][string]$Image,
    [Parameter(Mandatory = $true)][string]$Log,
    [Parameter(Mandatory = $true)][string]$Stop,
    [string]$Letter = "V",
    [switch]$Permanent,
    [switch]$ReadWrite
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Write-Line([string]$Key, $Value) {
    $text = ([string]$Value) -replace "[\r\n]+", " "
    [IO.File]::AppendAllText($Log, "$Key=$text`n")
}

try {
    $env:PSModulePath = "$PSHOME\Modules"
    Import-Module "$PSHOME\Modules\Storage\Storage.psd1"
    Import-Module "$PSHOME\Modules\BitLocker\BitLocker.psd1"

    $name = New-Object Reflection.AssemblyName "VaultProbeNative"
    $access = [Reflection.Emit.AssemblyBuilderAccess]::Run
    $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly($name, $access)
    $type = $assembly.DefineDynamicModule("VaultProbeNative").DefineType("Native", "Public,Class")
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
    Add-Call "GetConsoleWindow" "kernel32.dll" $pointer @()
    $native = $type.CreateType()
    Write-Line "declared" 1
    Write-Line "window" ($native::GetConsoleWindow().ToInt64())

    # VIRTUAL_STORAGE_TYPE: VHDX (3) of the vendor Microsoft.
    $storage = [byte[]]([BitConverter]::GetBytes([uint32]3) +
        ([guid]"EC984AEC-A0F9-47e9-901F-71415A66345B").ToByteArray())
    $mask = [uint32]0x90000          # ATTACH_RO, GET_INFO
    $flags = [uint32]3               # READ_ONLY, NO_DRIVE_LETTER
    if ($ReadWrite) { $mask = [uint32]0xA0000; $flags = [uint32]2 }
    if ($Permanent) { $flags = $flags -bor 4 }
    $handle = [IntPtr]::Zero
    $code = $native::OpenVirtualDisk($storage, $Image, $mask, 0, [IntPtr]::Zero, [ref]$handle)
    if ($code -ne 0) { throw "OpenVirtualDisk $code" }
    $version = [byte[]]([BitConverter]::GetBytes([uint32]1) + [BitConverter]::GetBytes([uint32]0))
    $code = $native::AttachVirtualDisk($handle, [IntPtr]::Zero, $flags, 0, $version, [IntPtr]::Zero)
    if ($code -ne 0) { throw "AttachVirtualDisk $code" }
    Write-Line "attached" 1
    $size = [uint32]520
    $buffer = New-Object byte[] 520
    $code = $native::GetVirtualDiskPhysicalPath($handle, [ref]$size, $buffer)
    if ($code -ne 0) { throw "GetVirtualDiskPhysicalPath $code" }
    $physical = [Text.Encoding]::Unicode.GetString($buffer).Split([char]0)[0]
    $number = [int]($physical -replace "^.*PhysicalDrive", "")
    Write-Line "disk" $number

    $partition = $null
    $volume = $null
    for ($try = 0; $try -lt 30 -and -not $volume; $try++) {
        foreach ($candidate in (Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue)) {
            $path = $candidate.AccessPaths | Where-Object { $_ -like "\\?\Volume*" } |
                Select-Object -First 1
            if ($path -and $candidate.Type -eq "Basic") { $partition = $candidate; $volume = $path }
        }
        if (-not $volume) { Start-Sleep -Milliseconds 500 }
    }
    if (-not $volume) { throw "no volume on disk $number" }
    Write-Line "volume" $volume
    Write-Line "disk_read_only" (Get-Disk -Number $number).IsReadOnly
    Write-Line "letter_at_attach" ([int]$partition.DriveLetter)

    $secret = ConvertTo-SecureString $env:VAULT_PROBE_SECRET -AsPlainText -Force
    $unlockedByVolume = $false
    try {
        Write-Line "locked_before" (Get-BitLockerVolume -MountPoint $volume).LockStatus
        Unlock-BitLocker -MountPoint $volume -Password $secret | Out-Null
        $unlockedByVolume = $true
    } catch {
        Write-Line "unlock_by_volume_error" $_.Exception.Message
    }
    Write-Line "unlock_by_volume" $unlockedByVolume

    $drive = "${Letter}:"
    try {
        Add-PartitionAccessPath -DiskNumber $number -PartitionNumber $partition.PartitionNumber `
            -AccessPath "$drive\"
        Write-Line "letter_by" "Add-PartitionAccessPath"
    } catch {
        Write-Line "add_access_path_error" $_.Exception.Message
        $said = & "$env:SystemRoot\System32\mountvol.exe" "$drive\" $volume
        Write-Line "letter_by" "mountvol, exit $LASTEXITCODE $said"
    }
    Start-Sleep -Seconds 1
    if (-not $unlockedByVolume) { Unlock-BitLocker -MountPoint $drive -Password $secret | Out-Null }
    $state = Get-BitLockerVolume -MountPoint $drive
    Write-Line "volume_status" $state.VolumeStatus
    Write-Line "protection" $state.ProtectionStatus
    Write-Line "lock_status" $state.LockStatus
    Write-Line "auto_unlock" $state.AutoUnlockEnabled
    Write-Line "letter_volume" (& "$env:SystemRoot\System32\mountvol.exe" "$drive\" /L)
    Write-Line "drive_reads" (Test-Path "$drive\vault.id")
    Write-Line "ready" 1

    for ($try = 0; $try -lt 480 -and -not (Test-Path $Stop); $try++) { Start-Sleep -Milliseconds 500 }

    try {
        Lock-BitLocker -MountPoint $drive | Out-Null
        Write-Line "lock_unforced" "ok"
    } catch {
        Write-Line "lock_unforced" $_.Exception.Message
        try {
            Lock-BitLocker -MountPoint $drive -ForceDismount | Out-Null
            Write-Line "lock_forced" "ok"
        } catch {
            Write-Line "lock_forced" $_.Exception.Message
        }
    }
    Write-Line "lock_status_at_end" (Get-BitLockerVolume -MountPoint $volume -ErrorAction SilentlyContinue).LockStatus
    if ($Permanent) { Dismount-DiskImage -ImagePath $Image | Out-Null }
    Write-Line "closed_handle" ($native::CloseHandle($handle))
    Start-Sleep -Seconds 2
    Write-Line "attached_after_close" (Get-DiskImage -ImagePath $Image).Attached
    Write-Line "done" 1
} catch {
    Write-Line "error" "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    exit 1
}
