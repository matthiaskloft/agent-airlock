# The elevated window of .github/vault_hand.py, a test by hand. It makes and opens a practice
# disk of invented files in the test's own folder and nothing else. It takes a mode, never a path.
# The password is made here, is used here and is never written or shown.
# No Add-Type: the calls into virtdisk.dll are declared by reflection, in memory.
# It writes no file by name in the test folder, which the ordinary account can change: what it
# has to say goes into the pipe of the ordinary window, and it only looks whether files exist.
param(
    [Parameter(Mandatory = $true)][ValidateSet("run", "check", "clean")][string]$Mode,
    [Parameter(Mandatory = $true)][string]$Sid,
    [Parameter(Mandatory = $true)][int]$Launcher,
    [Parameter(Mandatory = $true)][ValidatePattern("^airlock-hand-[0-9a-f]{32}$")][string]$Pipe
)

# First of all: the account's own module folders must not be searched by this window.
$env:PSModulePath = "$PSHOME\Modules"

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$distro = "airlock-hand-test"
$folder = [IO.Path]::Combine($env:USERPROFILE, "airlock-hand-test")
$image = [IO.Path]::Combine($folder, "vault.vhdx")
$stop = [IO.Path]::Combine($folder, "stop")
$request = [IO.Path]::Combine($folder, "request")
$writer = $null
$step = "start"

function Write-Line([string]$Key, $Value) {
    $text = ([string]$Value) -replace "[\r\n]+", " "
    if ($writer) { $writer.Write("$Key=$text`n") }
}

try {
    $step = "modules"
    foreach ($module in "Microsoft.PowerShell.Management", "Microsoft.PowerShell.Utility") {
        Import-Module "$PSHOME\Modules\$module\$module.psd1"
    }
    $step = "pipe"
    # Anonymous: the other end cannot act in the name of this window.
    $client = New-Object IO.Pipes.NamedPipeClientStream(".", $Pipe, [IO.Pipes.PipeDirection]::Out,
        [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Anonymous)
    $client.Connect(30000)
    $writer = New-Object IO.StreamWriter($client, (New-Object Text.UTF8Encoding $false))
    $writer.AutoFlush = $true
    $step = "other_account"
    # Another account would see other WSL instances and another folder.
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $Sid) { throw $step }
    $step = "modules"
    Import-Module "$PSHOME\Modules\Storage\Storage.psd1"
    Import-Module "$PSHOME\Modules\BitLocker\BitLocker.psd1"
    Write-Host "Airlock vault hand test, mode $Mode. Only the practice disk is used."

    if ($Mode -eq "clean") {
        $step = "detach"
        if ((Get-DiskImage -ImagePath $image).Attached) { Dismount-DiskImage -ImagePath $image | Out-Null }
        Write-Line "done" 1
        exit 0
    }

    $step = "declare"
    $name = New-Object Reflection.AssemblyName "VaultHandNative"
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

    if ($Mode -eq "run") {
        $step = "no_free_letter"
        $letter = $null
        foreach ($candidate in "V", "W", "X", "Y", "T", "R") {
            if (-not (Test-Path "${candidate}:\")) { $letter = $candidate; break }
        }
        if (-not $letter) { throw $step }
        $drive = "${letter}:"
        $bytes = New-Object byte[] 24
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $secret = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force

        $step = "disk_not_made"
        if (Test-Path $image) { throw $step }
        # On its input, never in a file that could be changed before diskpart reads it.
        $OutputEncoding = [Text.Encoding]::GetEncoding(
            [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
        @(
            "create vdisk file=`"$image`" maximum=256 type=expandable",
            "attach vdisk",
            "convert gpt",
            "create partition primary",
            "format fs=ntfs label=HANDTEST quick",
            "assign letter=$letter",
            "exit"
        ) | & "$env:SystemRoot\System32\diskpart.exe" | Out-Null
        # diskpart's exit code says little, and another disk may have taken the letter. Encrypting
        # the wrong one with a password nobody keeps would destroy it: every look must agree.
        $disk = Get-DiskImage -ImagePath $image | Get-Disk
        $partition = Get-Partition -DriveLetter $letter
        if (@($disk).Count -ne 1 -or $disk.Size -ne 256MB -or $partition.DiskNumber -ne $disk.Number -or
            (Get-Volume -DriveLetter $letter).FileSystemLabel -cne "HANDTEST") { throw $step }

        $step = "bitlocker_refused"
        Enable-BitLocker -MountPoint $drive -EncryptionMethod XtsAes256 -UsedSpaceOnly `
            -PasswordProtector -Password $secret | Out-Null
        for ($try = 0; $try -lt 120; $try++) {
            if ((Get-BitLockerVolume -MountPoint $drive).VolumeStatus -eq "FullyEncrypted") { break }
            Start-Sleep -Seconds 1
        }
        if ((Get-BitLockerVolume -MountPoint $drive).VolumeStatus -ne "FullyEncrypted") { throw $step }

        $step = "write"
        New-Item -ItemType Directory -Path "$drive\data" | Out-Null
        [IO.File]::WriteAllText("$drive\data\invented.txt", "invented data of the airlock hand test`n")
        Dismount-DiskImage -ImagePath $image | Out-Null
    }

    $step = "attach"
    # VIRTUAL_STORAGE_TYPE: VHDX (3) of the vendor Microsoft.
    $storage = [byte[]]([BitConverter]::GetBytes([uint32]3) +
        ([guid]"EC984AEC-A0F9-47e9-901F-71415A66345B").ToByteArray())
    $handle = [IntPtr]::Zero
    $code = $native::OpenVirtualDisk($storage, $image, [uint32]0x90000, 0, [IntPtr]::Zero, [ref]$handle)
    if ($code -ne 0) { throw $step }
    $version = [byte[]]([BitConverter]::GetBytes([uint32]1) + [BitConverter]::GetBytes([uint32]0))
    # READ_ONLY and NO_DRIVE_LETTER, no permanent lifetime: tied to this window's handle.
    $code = $native::AttachVirtualDisk($handle, [IntPtr]::Zero, [uint32]3, 0, $version, [IntPtr]::Zero)
    if ($code -ne 0) { throw $step }
    $size = [uint32]520
    $buffer = New-Object byte[] 520
    if ($native::GetVirtualDiskPhysicalPath($handle, [ref]$size, $buffer) -ne 0) { throw $step }
    $physical = [Text.Encoding]::Unicode.GetString($buffer).Split([char]0)[0]
    $number = [int]($physical -replace "^.*PhysicalDrive", "")

    $step = "volume"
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
    if (-not $volume) { throw $step }

    if ($Mode -eq "check") {
        Write-Line "locked" (Get-BitLockerVolume -MountPoint $volume).LockStatus
        $native::CloseHandle($handle) | Out-Null
        Write-Line "done" 1
        exit 0
    }

    $step = "unlock"
    Unlock-BitLocker -MountPoint $volume -Password $secret | Out-Null
    Add-PartitionAccessPath -DiskNumber $number -PartitionNumber $partition.PartitionNumber `
        -AccessPath "$drive\"
    Write-Line "letter" $letter
    Write-Line "ready" 1
    Write-Host "The practice disk is open. Leave this window until the other one asks you to close it."

    $step = "wait"
    $end = (Get-Date).AddMinutes(60)
    $started = $false
    while ((Get-Date) -lt $end -and -not (Test-Path $stop) -and
        (Get-Process -Id $Launcher -ErrorAction SilentlyContinue)) {
        if (-not $started -and (Test-Path $request)) {
            # The one request: start WSL from this elevated window, and Podman in the test instance.
            $started = $true
            & "$env:SystemRoot\System32\wsl.exe" -d $distro --exec /bin/true
            Start-Sleep -Seconds 15
            & "$env:SystemRoot\System32\wsl.exe" -d $distro -u airlockhand --exec sh -c `
                'XDG_RUNTIME_DIR=/run/user/$(id -u) podman ps --all' | Out-Null
            Write-Line "started" 1
        }
        Start-Sleep -Milliseconds 500
    }

    $step = "close"
    Lock-BitLocker -MountPoint $drive -ForceDismount | Out-Null
    $native::CloseHandle($handle) | Out-Null
    Write-Line "done" 1
} catch {
    Write-Line "error" $step
    # The message may name a path: it is shown here only, never written.
    Write-Host "Stopped at the step $step. $($_.Exception.Message)"
    Start-Sleep -Seconds 20
    exit 1
}
