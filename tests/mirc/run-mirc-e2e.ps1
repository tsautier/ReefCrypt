#Requires -Version 7
<#
.SYNOPSIS
End-to-end regression test: two real mIRC clients talk through a local IRC server.

.DESCRIPTION
Copies a clean mIRC install into two fresh portable folders (alice, bob), installs a
ReefCrypt build in each, starts a throwaway IRC server (ircd.py) and runs the scenarios
described in tests/mirc/README.md. The raw network traffic is captured in wire.log and
checked for plaintext leaks. Exits non-zero if any check fails.

.PARAMETER Mirc
Folder containing a clean mIRC install (mirc.exe and its support files). It is only copied.

.PARAMETER Build
Folder with fish_10.dll, fish_inject.dll, fish_10.mrc, libcrypto-3.dll, libssl-3.dll and
libcrypto-legacy.dll. Used by alice.

.PARAMETER PeerBuild
Same layout, used by bob. Defaults to -Build. Point it at an older release to test
cross-version compatibility.

.PARAMETER Port
TCP port of the local IRC server (default 16667).

.PARAMETER Work
Work directory. Default: a new folder under the temp directory. It is deleted after a
fully passing run when it was created automatically, otherwise it is kept for diagnosis.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Mirc,
    [Parameter(Mandatory)][string]$Build,
    [string]$PeerBuild,
    [int]$Port = 16667,
    [string]$Work,
    [switch]$KeepWork
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Net = 'TestNet'
$Mirc = (Resolve-Path -LiteralPath $Mirc).Path
$Build = (Resolve-Path -LiteralPath $Build).Path
$PeerBuild = if ($PeerBuild) { (Resolve-Path -LiteralPath $PeerBuild).Path } else { $Build }
if (-not (Test-Path -LiteralPath (Join-Path $Mirc 'mirc.exe'))) { throw "No mirc.exe in -Mirc '$Mirc'." }
foreach ($b in $Build, $PeerBuild) {
    foreach ($f in 'fish_10.dll', 'fish_inject.dll', 'fish_10.mrc') {
        if (-not (Test-Path -LiteralPath (Join-Path $b $f))) { throw "$f is missing in build folder '$b'." }
    }
}
$ownWork = -not $Work
if ($ownWork) { $Work = Join-Path ([IO.Path]::GetTempPath()) "reefcrypt-mirc-e2e-$([Guid]::NewGuid().ToString('N').Substring(0, 8))" }
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Work = (Resolve-Path -LiteralPath $Work).Path
$WireLog = Join-Path $Work 'wire.log'

# ---------------------------------------------------------------- Win32 dialog clicker
if (-not ('E2EWin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class E2EWin {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);

    static string Text(IntPtr h) { var s = new StringBuilder(256); GetWindowText(h, s, 256); return s.ToString(); }
    static string Cls(IntPtr h) { var s = new StringBuilder(128); GetClassName(h, s, 128); return s.ToString(); }

    // Clicks one button of the first visible dialog-like top-level window of the process.
    // 'prefer' lists button captions in priority order. Returns the caption clicked, or "".
    public static string Click(uint pid, string[] prefer) {
        var tops = new List<IntPtr>();
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && IsWindowVisible(h) && !Cls(h).StartsWith("mIRC")) tops.Add(h);
            return true;
        }, IntPtr.Zero);
        foreach (var t in tops) {
            var buttons = new Dictionary<string, IntPtr>();
            EnumChildWindows(t, (h, l) => {
                if (Cls(h) == "Button") { var c = Text(h).Replace("&", ""); if (!buttons.ContainsKey(c)) buttons[c] = h; }
                return true;
            }, IntPtr.Zero);
            foreach (var want in prefer) {
                IntPtr b;
                if (buttons.TryGetValue(want, out b)) { PostMessage(b, 0x00F5, IntPtr.Zero, IntPtr.Zero); return want; }
            }
        }
        return "";
    }
}
'@
}
# Caption priority: confirm prompts (/load) -> Yes, the Options dialog -> Cancel, About -> OK.
$DialogButtons = [string[]]@('Yes', 'Cancel', 'OK')

# ---------------------------------------------------------------- results
$Results = [System.Collections.Generic.List[string]]::new()
$script:Sc = ''
$script:hit = $null
$script:tmp = $null
$script:Markers = [System.Collections.Generic.List[string]]::new()
$script:MarkerSeq = 0
function Report([string]$Status, [string]$Message) {
    $line = '{0,-5} [{1}] {2}' -f $Status, $script:Sc, $Message
    $Results.Add($line)
    $color = switch ($Status) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } }
    Write-Host $line -ForegroundColor $color
}

# ---------------------------------------------------------------- tools
function Find-Python {
    foreach ($n in 'python', 'python3', 'py') {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c) {
            & $c.Source -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' 2>$null
            if ($LASTEXITCODE -eq 0) { return $c.Source }
        }
    }
    throw 'Python 3 was not found on PATH.'
}

function Get-McmdExe {
    $tools = Join-Path ([IO.Path]::GetTempPath()) 'reefcrypt-e2e-tools'
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    $exe = Join-Path $tools 'mcmd.exe'
    $src = Join-Path $PSScriptRoot 'mcmd.cpp'
    if ((Test-Path $exe) -and ((Get-Item $exe).LastWriteTimeUtc -gt (Get-Item $src).LastWriteTimeUtc)) { return $exe }
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if (-not $vs) { throw 'The Visual Studio C++ tools for x86 are required to build mcmd.exe.' }
        & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation | Out-Null
    }
    Push-Location $tools
    try {
        & cl.exe /nologo /EHsc /W4 /D_CRT_SECURE_NO_WARNINGS /Fe:mcmd.exe /Fo:mcmd.obj $src user32.lib | Out-Host
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exe)) { throw 'mcmd.cpp did not compile.' }
    } finally { Pop-Location }
    return $exe
}

# ---------------------------------------------------------------- mIRC driving
function Invoke-Mc($Inst, [string]$Text, [switch]$Eval, [int]$TimeoutSec = 25) {
    # Runs mcmd; while it waits, keeps clicking away dialogs (a modal dialog would block the call).
    $psi = [Diagnostics.ProcessStartInfo]::new($script:McmdExe)
    if ($Eval) { $psi.ArgumentList.Add('-e') }
    $psi.ArgumentList.Add("pid:$($Inst.Pid)")
    $psi.ArgumentList.Add($Text)
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.Environment['MCMD_INDEX'] = [string]$script:McIndex
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $p.WaitForExit(200)) {
        [void][E2EWin]::Click([uint32]$Inst.Pid, $DialogButtons)
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) { try { $p.Kill() } catch {}; return $null }
    }
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { return $null }
    $o = $out.Result.Trim()
    if ($Eval) { return $o } else { return 'ok' }
}

function Pump { foreach ($i in $script:Insts) { [void][E2EWin]::Click([uint32]$i.Pid, $DialogButtons) } }

function Wait-Until([scriptblock]$Cond, [int]$TimeoutSec = 10) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Cond) { return $true }
        Pump
        Start-Sleep -Milliseconds 150
    } while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec)
    return $false
}

function Read-Lines([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return [string[]]@() }
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        $sr = [IO.StreamReader]::new($fs, [Text.Encoding]::Latin1)
        try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
    } catch { return [string[]]@() }
    return [string[]]@($t -split "`r?`n" | Where-Object { $_ })
}
function Get-Events($Inst) { Read-Lines (Join-Path $Inst.Dir 'events.log') }
function Get-WireOut { [string[]]@(Read-Lines $WireLog | Where-Object { $_ -match '^\S+ >> ' }) }

# Waits for an events.log line (written after line index $From) matching "^\S+ <Match>".
function Wait-Event($Inst, [int]$From, [string]$Match, [int]$TimeoutSec = 12) {
    $found = $null
    [void](Wait-Until {
            $ev = @(Get-Events $Inst)
            for ($k = $From; $k -lt $ev.Count; $k++) { if ($ev[$k] -match "^\S+ $Match") { $script:hit = $ev[$k]; return $true } }
            return $false
        } $TimeoutSec)
    if ($script:hit) { $found = $script:hit; $script:hit = $null }
    return $found
}

function New-Marker([string]$Tag, [switch]$Plain) {
    $script:MarkerSeq++
    $m = 'mk{0:D2}{1}{2}' -f $script:MarkerSeq, $Tag, (-join ((1..4) | ForEach-Object { 'abcdefghjkmnpqrstuvwxyz'[(Get-Random -Maximum 23)] }))
    if (-not $Plain) { $script:Markers.Add($m) }
    return $m
}

# Sends $Cmd from $Sender and waits until $Receiver's testhook logged a line matching $Match.
function Send-Expect([string]$Label, $Sender, [string]$Cmd, $Receiver, [string]$Match, [string]$Also = '', [string]$Not = '', [int]$TimeoutSec = 12) {
    $from = @(Get-Events $Receiver).Count
    if ($null -eq (Invoke-Mc $Sender $Cmd)) { Report FAIL "$Label (command failed: $Cmd)"; return $null }
    $hit = Wait-Event $Receiver $from $Match $TimeoutSec
    if (-not $hit) { Report FAIL "$Label (nothing matching '$Match' arrived at $($Receiver.Nick))"; return $null }
    if ($Also -and $hit -notmatch $Also) { Report FAIL "$Label (arrived but without '$Also': $hit)"; return $hit }
    if ($Not -and $hit -match $Not) { Report FAIL "$Label (arrived but unexpectedly matches '$Not': $hit)"; return $hit }
    Report PASS $Label
    return $hit
}

function Wire-Since([int]$From) { @(Get-WireOut | Select-Object -Skip $From) }

function Check-Leaks {
    if ($script:Markers.Count -eq 0) { return }
    Start-Sleep -Milliseconds 400
    $wire = Get-WireOut
    $leaks = @()
    foreach ($m in $script:Markers) { if ($wire | Where-Object { $_.Contains($m) }) { $leaks += $m } }
    if ($leaks) { Report FAIL "plaintext leaked on the wire: $($leaks -join ', ')" }
    else { Report PASS "no plaintext marker on the wire ($($script:Markers.Count) markers checked)" }
}

function Scenario([string]$Name, [scriptblock]$Body) {
    $script:Sc = $Name
    $script:Markers.Clear()
    Write-Host "`n== $Name" -ForegroundColor Cyan
    try { & $Body } catch { Report FAIL "exception: $($_.Exception.Message)" }
    try { Check-Leaks } catch { Report FAIL "leak check failed: $($_.Exception.Message)" }
}

function Get-KeyValue($Inst, [string]$Target) { Invoke-Mc $Inst ('$dll(%FiSH_dll,FiSH_GetKey10,' + "$Net $Target" + ')') -Eval }
function Wait-Key($Inst, [string]$Target, [string]$Changed = $null) {
    Wait-Until {
        $v = Get-KeyValue $Inst $Target
        if ($Changed) { return ($v -and $v -ne $Changed) } else { return ($v -and $v.Length -gt 1) }
    } 10
}
function Set-LegacyKey($Inst, [string]$Target, [string]$Key) {
    $old = Get-KeyValue $Inst $Target
    [void](Invoke-Mc $Inst "/FiSH.setkey $Target $Key")
    return (Wait-Key $Inst $Target $old)
}
function Join-Chan([string]$Chan) {
    foreach ($i in $script:A, $script:B) { [void](Invoke-Mc $i "/join $Chan") }
    return (Wait-Until {
            foreach ($i in $script:A, $script:B) { if ((Invoke-Mc $i ('$nick(' + $Chan + ',0)') -Eval) -ne '2') { return $false } }
            return $true
        } 15)
}
function Test-Export([string]$Dir, [string]$Name) {
    $b = [IO.File]::ReadAllBytes((Join-Path $Dir 'fish_10.dll'))
    return [Text.Encoding]::Latin1.GetString($b).Contains($Name)
}

# ---------------------------------------------------------------- instances
function New-Instance([string]$Name, [string]$BuildDir, [string]$Nick) {
    $dir = Join-Path $Work $Name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item -Path (Join-Path $Mirc '*') -Destination $dir -Recurse -Force
    foreach ($f in 'fish_10.dll', 'fish_inject.dll', 'fish_10.mrc', 'libcrypto-3.dll', 'libssl-3.dll', 'libcrypto-legacy.dll') {
        $src = Join-Path $BuildDir $f
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $dir -Force }
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'testhook.mrc') -Destination $dir -Force
    New-Item -ItemType File -Force -Path (Join-Path $dir 'events.log') | Out-Null

    # blow.ini: the build's example (or the repository's), with NOTICE and ACTION encryption enabled.
    $example = Join-Path $BuildDir 'blow.ini-EXAMPLE'
    if (-not (Test-Path -LiteralPath $example)) { $example = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'blow.ini-EXAMPLE' }
    $ini = [IO.File]::ReadAllText($example, [Text.Encoding]::Latin1)
    foreach ($k in 'encrypt_notice', 'encrypt_action') {
        if ($ini -match "(?m)^$k=") { $ini = $ini -replace "(?m)^$k=.*$", "$k=1" }
        else { $ini = $ini -replace '(?m)^\[FiSH\]', "[FiSH]`r`n$k=1" }
    }
    [IO.File]::WriteAllText((Join-Path $dir 'blow.ini'), $ini, [Text.Encoding]::Latin1)

    # mirc.ini: portable mode, OpenSSL support on (FiSH needs it), our nick, no startup scripts.
    $mircIni = @"
[about]
portable=yes
show=no

[mirc]
user=$Name
email=$Name@example.invalid
nick=$Nick
anick=${Nick}_

[rfiles]
n0=remote.ini

[ssl]
load=1
"@
    [IO.File]::WriteAllText((Join-Path $dir 'mirc.ini'), ($mircIni -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)

    $exe = Join-Path $dir 'mirc.exe'
    Start-Process -FilePath $exe -ArgumentList '-portable' -WorkingDirectory $dir | Out-Null
    $proc = $null
    [void](Wait-Until { $script:tmp = Get-Process mirc -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | Select-Object -First 1; [bool]$script:tmp } 20)
    $proc = $script:tmp
    if (-not $proc) { throw "mIRC for $Name did not start." }
    $inst = [pscustomobject]@{ Name = $Name; Dir = $dir; Pid = $proc.Id; Nick = $Nick; Build = $BuildDir }
    $script:Insts.Add($inst)

    # Wait until mIRC answers (the About / Options dialogs are clicked away meanwhile).
    $ok = Wait-Until { (Invoke-Mc $inst '$version' -Eval -TimeoutSec 4) -match '^\d' } 40
    if (-not $ok) { throw "mIRC for $Name never became ready." }
    return $inst
}

function Initialize-FiSH($Inst) {
    # Scripts replaced outside mIRC are not trusted from rfiles at startup, so load them explicitly.
    if ($null -eq (Invoke-Mc $Inst '/load -rs fish_10.mrc')) { throw "$($Inst.Name): /load fish_10.mrc failed" }
    if ($null -eq (Invoke-Mc $Inst '/load -rs testhook.mrc')) { throw "$($Inst.Name): /load testhook.mrc failed" }
    [void](Wait-Until { [int](Invoke-Mc $Inst '$script(0)' -Eval) -ge 2 } 10)
    if ([int](Invoke-Mc $Inst '$dll(0)' -Eval) -lt 2) {
        # Fallback: the ON START init did not run after /load, replicate it.
        [void](Invoke-Mc $Inst '//set %blow_ini $shortfn($nofile($mircexe) $+ blow.ini) | set %FiSH_dll $qt($nofile($mircexe) $+ fish_10.dll) | .dll $qt($nofile($mircexe) $+ fish_inject.dll) _callMe | .dll %FiSH_dll _callMe | .dll %FiSH_dll FiSH_SetIniPath %blow_ini | hadd -m reefcrypt.fish.runtime initialized 1')
        Write-Host "  $($Inst.Name): manual init fallback used" -ForegroundColor DarkGray
    }
    $dlls = [int](Invoke-Mc $Inst '$dll(0)' -Eval)
    $scripts = [int](Invoke-Mc $Inst '$script(0)' -Eval)
    if ($dlls -lt 2 -or $scripts -lt 2) { throw "$($Inst.Name): FiSH did not load (scripts=$scripts dlls=$dlls)" }
}

function Connect-Inst($Inst) {
    [void](Invoke-Mc $Inst "/nick $($Inst.Nick)")
    [void](Invoke-Mc $Inst "/server 127.0.0.1 $Port")
    $ok = Wait-Until { (Invoke-Mc $Inst '$network $me' -Eval) -eq "$Net $($Inst.Nick)" } 30
    if (-not $ok) { throw "$($Inst.Name) did not connect to the test server." }
}

# ---------------------------------------------------------------- main
$script:Insts = [System.Collections.Generic.List[object]]::new()
$script:McIndex = 1000 + (Get-Random -Maximum 8000)
$ircd = $null
$failed = $true
try {
    $py = Find-Python
    $script:McmdExe = Get-McmdExe
    $mrc = $Build, $PeerBuild
    Write-Host "Work dir : $Work"
    Write-Host "Alice    : $Build"
    Write-Host "Bob      : $PeerBuild"

    # The test server must be ours: refuse to continue if something already listens on the port.
    $probe = [Net.Sockets.TcpClient]::new()
    try { $probe.Connect('127.0.0.1', $Port); throw "Port $Port is already in use; pass another -Port." }
    catch [Net.Sockets.SocketException] { } finally { $probe.Dispose() }
    $ircd = Start-Process -FilePath $py -ArgumentList @('-u', (Join-Path $PSScriptRoot 'ircd.py'), $WireLog, '--port', $Port) `
        -WindowStyle Hidden -PassThru
    $up = Wait-Until {
        $c = [Net.Sockets.TcpClient]::new()
        try { $c.Connect('127.0.0.1', $Port); return $true } catch { return $false } finally { $c.Dispose() }
    } 10
    if (-not $up) { throw 'ircd.py did not start.' }

    $script:A = New-Instance 'alice' $Build 'Alice'
    $script:B = New-Instance 'bob' $PeerBuild 'Bob'
    Initialize-FiSH $A
    Initialize-FiSH $B
    Connect-Inst $A
    Connect-Inst $B
    $script:Sc = 'setup'
    Write-Host ("mIRC {0}; alice scripts/dlls ok, bob scripts/dlls ok" -f (Invoke-Mc $A '$version' -Eval))

    $aeadBoth = (Test-Export $Build 'FiSH_GenAeadKey10') -and (Test-Export $Build 'FiSH_WriteAeadKey10') `
        -and (Test-Export $PeerBuild 'FiSH_GenAeadKey10') -and (Test-Export $PeerBuild 'FiSH_WriteAeadKey10')
    $aliceHasAead = Test-Export $Build 'FiSH_HasAeadKey10'
    $aliceCopyAead = Test-Export $Build 'FiSH_CopyAeadKey10'

    # ---- 1
    Scenario 'S1 channel ECB' {
        if (-not (Join-Chan '#ecb')) { Report FAIL 'both clients joined #ecb'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#ecb' 'ecb:ecbtestkey123')) { Report FAIL "$($i.Nick) stored the ECB key"; return } }
        $m = New-Marker 'ecbalice'; [void](Send-Expect 'alice -> bob decrypted' $A "/msg #ecb hello $m" $B "TEXT Alice #ecb .*$m")
        $m = New-Marker 'ecbbob'; [void](Send-Expect 'bob -> alice decrypted' $B "/msg #ecb hello $m" $A "TEXT Bob #ecb .*$m")
    }

    # ---- 2
    Scenario 'S2 channel CBC, ACTION, NOTICE' {
        if (-not (Join-Chan '#cbc')) { Report FAIL 'both clients joined #cbc'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#cbc' 'cbc:cbcchankey456')) { Report FAIL "$($i.Nick) stored the CBC key"; return } }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'cbcalice'; [void](Send-Expect 'CBC alice -> bob' $A "/msg #cbc hello $m" $B "TEXT Alice #cbc .*$m")
        $m = New-Marker 'cbcbob'; [void](Send-Expect 'CBC bob -> alice' $B "/msg #cbc hello $m" $A "TEXT Bob #cbc .*$m")
        $m = New-Marker 'actalice'; [void](Send-Expect 'CBC ACTION alice -> bob' $A "/describe #cbc waves $m" $B "ACTION Alice #cbc .*$m")
        $m = New-Marker 'actbob'; [void](Send-Expect 'CBC ACTION bob -> alice' $B "/describe #cbc waves $m" $A "ACTION Bob #cbc .*$m")
        $m = New-Marker 'ntcalice'; [void](Send-Expect 'CBC NOTICE alice -> bob' $A "/notice #cbc hello $m" $B "NOTICE Alice .*$m")
        $m = New-Marker 'ntcbob'; [void](Send-Expect 'CBC NOTICE bob -> alice' $B "/notice #cbc hello $m" $A "NOTICE Bob .*$m")
        $w = Wire-Since $w0
        if (@($w | Where-Object { $_ -match 'PRIVMSG #cbc :\+OK \*' }).Count -ge 2) { Report PASS 'channel traffic is +OK * (CBC) on the wire' }
        else { Report FAIL 'no "+OK *" CBC lines found on the wire' }
    }

    # ---- 3
    Scenario 'S3 +p plaintext prefix' {
        # Typed input (on INPUT must run), in the CBC channel whose key is set on both sides.
        $m = New-Marker 'plainp' -Plain
        $w0 = @(Get-WireOut).Count
        [void](Send-Expect '+p message arrives in clear' $A "/editbox -n #cbc +p hello $m" $B "TEXT Alice #cbc .*$m" -Not '\+OK')
        $w = Wire-Since $w0
        $line = $w | Where-Object { $_.Contains($m) } | Select-Object -First 1
        if ($line -and $line -match "PRIVMSG #cbc :hello $m") { Report PASS 'plaintext (prefix stripped) is on the wire on purpose' }
        else { Report FAIL "expected plaintext line for the +p message on the wire, got: $line" }
        # A normal typed message right after must be encrypted again.
        $m2 = New-Marker 'afterp'
        [void](Send-Expect 'typed message after +p is encrypted again' $A "/editbox -n #cbc hello $m2" $B "TEXT Alice #cbc .*$m2")
    }

    # ---- 4
    Scenario 'S4 DH1080 key exchange, query' {
        [void](Invoke-Mc $A '/keyx Bob')
        if (-not ((Wait-Key $A 'Bob') -and (Wait-Key $B 'Alice'))) { Report FAIL 'DH1080 did not produce a key on both sides'; return }
        Report PASS 'DH1080 key present on both sides'
        $m = New-Marker 'qalice'; [void](Send-Expect 'query alice -> bob' $A "/msg Bob hello $m" $B "TEXT Alice query .*$m")
        $m = New-Marker 'qbob'; [void](Send-Expect 'query bob -> alice' $B "/msg Alice hello $m" $A "TEXT Bob query .*$m")
    }

    # ---- 5
    Scenario 'S5 nick change keeps the query encrypted' {
        $from = @(Get-Events $A).Count
        [void](Invoke-Mc $B '/nick Bobby'); $B.Nick = 'Bobby'
        if (-not (Wait-Event $A $from 'NICK Bob Bobby')) { Report FAIL 'alice saw the nick change'; return }
        if (-not (Wait-Key $A 'Bobby')) { Report FAIL 'key followed Bob to the new nick on alice'; return }
        Report PASS 'key followed the nick change'
        $m = New-Marker 'nalice'; [void](Send-Expect 'alice -> Bobby' $A "/msg Bobby hello $m" $B "TEXT Alice query .*$m")
        $m = New-Marker 'nbob'; [void](Send-Expect 'Bobby -> alice' $B "/msg Alice hello $m" $A "TEXT Bobby query .*$m")
    }

    # ---- 6
    Scenario 'S6 wrong key shows garbage, never plaintext' {
        if (-not (Join-Chan '#wk')) { Report FAIL 'both clients joined #wk'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#wk' 'cbc:sharedwkkey789')) { Report FAIL "$($i.Nick) stored the key"; return } }
        $m = New-Marker 'wkok'; [void](Send-Expect 'sanity: matching keys decrypt' $A "/msg #wk hello $m" $B "TEXT Alice #wk .*$m")
        if (-not (Set-LegacyKey $B '#wk' 'cbc:WRONGKEYWRONG')) { Report FAIL 'bob stored the wrong key'; return }
        $m = New-Marker 'wka'
        $from = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/msg #wk hello $m")
        $hit = Wait-Event $B $from 'TEXT Alice #wk '
        if (-not $hit) { Report FAIL 'bob received the message at all' }
        elseif ($hit.Contains($m)) { Report FAIL "bob (wrong key) saw the plaintext: $hit" }
        else { Report PASS 'bob (wrong key) saw undecryptable text only' }
        $m = New-Marker 'wkb'
        $from = @(Get-Events $A).Count
        [void](Invoke-Mc $B "/msg #wk hello $m")
        $hit = Wait-Event $A $from 'TEXT Bobby #wk '
        if (-not $hit) { Report FAIL 'alice received the message at all' }
        elseif ($hit.Contains($m)) { Report FAIL "alice (wrong key on peer) saw the plaintext: $hit" }
        else { Report PASS 'alice (peer used a wrong key) saw undecryptable text only' }
    }

    # ---- 7
    Scenario 'S7 AEAD channel and query, refusal, replay, tamper' {
        if (-not $aeadBoth) { Report SKIP 'a build lacks AEAD (no FiSH_GenAeadKey10 / FiSH_WriteAeadKey10 export)'; return }
        if (-not (Join-Chan '#aead')) { Report FAIL 'both clients joined #aead'; return }
        $key = Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net #aead" + ')') -Eval
        if ($key -notmatch '^[0-9a-fA-F]{64}$') { Report FAIL "FiSH_GenAeadKey10 did not return 64 hex characters (got '$key')"; return }
        $wr = Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net #aead $key" + ')') -Eval
        if ($wr -ne 'ok') { Report FAIL "FiSH_WriteAeadKey10 on bob returned '$wr'"; return }
        Report PASS 'AEAD channel key generated on alice and installed on bob'

        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'aeadalice'
        [void](Send-Expect 'channel alice -> bob' $A "/msg #aead hello $m" $B "TEXT Alice #aead .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'aeadbob'
        [void](Send-Expect 'channel bob -> alice' $B "/msg #aead hello $m" $A "TEXT Bobby #aead .*$m" -Also '\[AEAD\]')
        $w = Wire-Since $w0
        $frames = @($w | Where-Object { $_ -match 'PRIVMSG #aead :\+FISH-AEAD1 \S+$' })
        if ($frames.Count -ge 2) { Report PASS 'channel messages are "+FISH-AEAD1 ..." on the wire' } else { Report FAIL 'no "+FISH-AEAD1" frames on the wire' }

        # Query: alice talks to Bobby, bob to Alice, with a new shared key.
        $qkey = Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net Bobby" + ')') -Eval
        $wr = Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net Alice $qkey" + ')') -Eval
        if ($qkey -notmatch '^[0-9a-fA-F]{64}$' -or $wr -ne 'ok') { Report FAIL 'could not provision the AEAD query key'; return }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'aeadqa'; [void](Send-Expect 'query alice -> Bobby' $A "/msg Bobby hello $m" $B "TEXT Alice query .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'aeadqb'; [void](Send-Expect 'query Bobby -> alice' $B "/msg Alice hello $m" $A "TEXT Bobby query .*$m" -Also '\[AEAD\]')
        $w = Wire-Since $w0
        if (@($w | Where-Object { $_ -match 'PRIVMSG (Bobby|Alice) :\+FISH-AEAD1 ' }).Count -ge 2) { Report PASS 'query messages are "+FISH-AEAD1 ..." on the wire' }
        else { Report FAIL 'query messages were not AEAD frames on the wire' }

        # /me and /describe to an AEAD target must be refused before anything is sent.
        if ($aliceHasAead) {
            $mm = New-Marker 'aeadme'; $md = New-Marker 'aeaddesc'
            $w0 = @(Get-WireOut).Count
            [void](Invoke-Mc $A "/editbox -n #aead /me waves $mm")
            [void](Invoke-Mc $A "/editbox -n #aead /describe #aead waves $md")
            $canary = New-Marker 'aeadcanary'
            $from = @(Get-Events $B).Count
            [void](Send-Expect 'canary after refused actions arrives' $A "/msg #aead hello $canary" $B "TEXT Alice #aead .*$canary")
            $w = Wire-Since $w0
            if (@($w | Where-Object { $_.Contains($mm) -or $_.Contains($md) -or $_ -match 'ACTION' }).Count -eq 0) { Report PASS '/me and /describe to an AEAD target put nothing on the wire' }
            else { Report FAIL '/me or /describe to an AEAD target reached the wire' }
            $ev = @(Get-Events $B | Select-Object -Skip $from)
            if (@($ev | Where-Object { $_.Contains($mm) -or $_.Contains($md) }).Count -eq 0) { Report PASS 'peer saw neither refused action' }
            else { Report FAIL 'peer saw a refused action' }
        } else { Report SKIP 'alice build has no FiSH_HasAeadKey10: /me refusal not checked' }

        # Replay and tamper: a third client injects a captured frame and an altered copy.
        $captured = ($frames | Select-Object -First 1)
        $frame = [regex]::Match($captured, '\+FISH-AEAD1 \S+$').Value
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        $mal = Start-Process -FilePath $py -ArgumentList @((Join-Path $PSScriptRoot 'mallory.py'), $Port, '#aead', "`"$frame`"") -WindowStyle Hidden -PassThru
        if (-not $mal.WaitForExit(20000)) { try { $mal.Kill() } catch {}; Report FAIL 'mallory.py timed out'; return }
        if ($mal.ExitCode -ne 0) { Report FAIL "mallory.py failed (exit $($mal.ExitCode)); frame was [$frame]"; return }
        $canary = New-Marker 'aeadcanary2'
        [void](Send-Expect 'canary after injected frames arrives' $A "/msg #aead hello $canary" $B "TEXT Alice #aead .*$canary")
        Start-Sleep -Milliseconds 500
        foreach ($side in @(@($B, $fromB), @($A, $fromA))) {
            $inst = $side[0]
            $mev = @(Get-Events $inst | Select-Object -Skip $side[1] | Where-Object { $_ -match ' TEXT Mallory #aead ' })
            $accepted = @($mev | Where-Object { $_ -match '\[AEAD\]' })
            if ($accepted.Count -eq 0) { Report PASS "$($inst.Name) rejected the replayed and the tampered frame ($($mev.Count) shown as unauthenticated text)" }
            else { Report FAIL "$($inst.Name) accepted an injected frame: $($accepted -join ' | ')" }
        }
    }

    # ---- 8
    Scenario 'S8 AEAD key follows a nick change' {
        if (-not $aeadBoth) { Report SKIP 'a build lacks AEAD'; return }
        if (-not $aliceCopyAead) { Report SKIP 'alice build has no FiSH_CopyAeadKey10 (nick tracking for AEAD keys)'; return }
        $from = @(Get-Events $A).Count
        [void](Invoke-Mc $B '/nick Bobbo'); $B.Nick = 'Bobbo'
        if (-not (Wait-Event $A $from 'NICK Bobby Bobbo')) { Report FAIL 'alice saw the nick change'; return }
        $ok = Wait-Until { (Invoke-Mc $A '$dll(%FiSH_dll,FiSH_HasAeadKey10,Bobbo)' -Eval) -eq '1' } 10
        if ($ok) { Report PASS 'alice now has an AEAD key for the new nick' } else { Report FAIL 'alice has no AEAD key for the new nick'; return }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'nkalice'; [void](Send-Expect 'alice -> Bobbo' $A "/msg Bobbo hello $m" $B "TEXT Alice query .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'nkbob'; [void](Send-Expect 'Bobbo -> alice' $B "/msg Alice hello $m" $A "TEXT Bobbo query .*$m" -Also '\[AEAD\]')
        $w = Wire-Since $w0
        if (@($w | Where-Object { $_ -match 'PRIVMSG (Bobbo|Alice) :\+FISH-AEAD1 ' }).Count -ge 2) { Report PASS 'both directions are "+FISH-AEAD1 ..." on the wire after the nick change' }
        else { Report FAIL 'messages after the nick change were not AEAD frames' }
    }
    $script:Sc = 'summary'
    $failed = $false
}
catch {
    $script:Sc = 'harness'
    Report FAIL "harness error: $($_.Exception.Message)"
}
finally {
    foreach ($i in $script:Insts) {
        try { Stop-Process -Id $i.Pid -Force -ErrorAction SilentlyContinue } catch {}
    }
    if ($ircd) { try { Stop-Process -Id $ircd.Id -Force -ErrorAction SilentlyContinue } catch {} }
    Start-Sleep -Milliseconds 800
}

$nPass = @($Results | Where-Object { $_ -like 'PASS*' }).Count
$nFail = @($Results | Where-Object { $_ -like 'FAIL*' }).Count
$nSkip = @($Results | Where-Object { $_ -like 'SKIP*' }).Count
Write-Host ''
Write-Host "Summary: $nPass PASS, $nFail FAIL, $nSkip SKIP" -ForegroundColor $(if ($nFail) { 'Red' } else { 'Green' })
if ($nFail -or $failed) {
    Write-Host "Work directory kept for diagnosis: $Work (wire.log, alice\events.log, bob\events.log)"
    exit 1
}
if ($ownWork -and -not $KeepWork) { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
else { Write-Host "Work directory: $Work" }
exit 0
