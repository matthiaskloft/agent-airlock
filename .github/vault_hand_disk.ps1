# CI only: makes the practice disk of the vault hand test on GitHub's disposable machine, checks
# it, and prints its SHA-256. It formats a disk, so it refuses to run anywhere else.
param([Parameter(Mandatory = $true)][string]$Out)

if ($env:GITHUB_ACTIONS -ne "true") { throw "only on GitHub's disposable machine" }
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Path $Out | Out-Null
$image = Join-Path $Out "practice.vhdx"
if (Test-Path "V:\") { throw "the letter V is taken" }
@(
    "create vdisk file=`"$image`" maximum=256 type=expandable",
    "attach vdisk",
    "convert gpt",
    "create partition primary",
    "format fs=ntfs label=HANDTEST quick",
    "assign letter=V",
    "exit"
) | diskpart.exe
$disk = Get-DiskImage -ImagePath $image | Get-Disk
if ((Get-Partition -DriveLetter V).DiskNumber -ne $disk.Number) { throw "V is not the new disk" }
New-Item -ItemType Directory -Path "V:\data" | Out-Null
[IO.File]::WriteAllText("V:\data\invented.txt", "invented data of the airlock hand test`n")
Dismount-DiskImage -ImagePath $image | Out-Null

# The check: attached read-only, as the test will have it.
Mount-DiskImage -ImagePath $image -Access ReadOnly | Out-Null
$disk = Get-DiskImage -ImagePath $image | Get-Disk
$partition = Get-Partition -DiskNumber $disk.Number | Where-Object Type -eq "Basic"
$volume = $partition | Get-Volume
"size $($disk.Size), label $($volume.FileSystemLabel), read-only $($disk.IsReadOnly)"
if ($disk.Size -ne 256MB -or $volume.FileSystemLabel -cne "HANDTEST") { throw "wrong size or label" }
$letter = $partition.DriveLetter
if ([int][char]$letter -eq 0) {
    Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber `
        -AccessPath "W:\"
    $letter = "W"
}
$read = [IO.File]::ReadAllText("$($letter):\data\invented.txt")
if ($read -cne "invented data of the airlock hand test`n") { throw "the file differs" }
Dismount-DiskImage -ImagePath $image | Out-Null
"practice disk SHA-256 $((Get-FileHash $image -Algorithm SHA256).Hash.ToLower())"
