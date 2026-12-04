;**************
;* FiSH 10 mIRC Script - Hugely based on FiSH v1.30 *
;**************
; "FiSH 10" by the way means "FiSH 2" in binary, and the year is 2010, therefore "FiSH 10".
; FiSH 1.30 was written by RXD. FiSH 10 is by flakes: https://github.com/flakes/mirc_fish_10
; This script is derived from the FiSH 10 script and adapted for ReefCrypt.
;
; ReefCrypt mIRC control script. The DLLs handle IRC encryption and decryption.
; The script manages keys, preferences, DH1080 notices and local display.

on *:START:fish10.start

alias -l fish10.start {
  if ($hget(reefcrypt.fish.runtime,initialized)) return
  ; Nick tracking keeps keys with a renamed contact. Without it, messages to the new nick go out in plaintext.
  if (%NickTrack == $null) set %NickTrack On
  ; fish_inject hooks mIRC's OpenSSL, which mIRC only loads at startup with [ssl] load=1.
  if ($readini($mircini,n,ssl,load) != 1) {
    writeini -n $qt($mircini) ssl load 1
    echo -s ReefCrypt enabled OpenSSL loading in mirc.ini. Restart mIRC to start ReefCrypt.
    return
  }
  var %exe.dir = $nofile($mircexe)
  var %engine = %exe.dir $+ fish_inject.dll
  set %FiSH_dll $qt(%exe.dir $+ fish_10.dll)
  set %blow_ini $iif($portable,%exe.dir,$mircdir) $+ blow.ini
  if (!$isfile(%engine)) || (!$isfile($noqt(%FiSH_dll))) {
    echo -s ReefCrypt could not find its DLLs next to mIRC.
    return
  }
  .dll $qt(%engine) _callMe
  .dll %FiSH_dll _callMe
  .dll %FiSH_dll FiSH_SetIniPath %blow_ini
  hadd -m reefcrypt.fish.runtime initialized 1
  fish10.warn.connected
}

; Connections opened before the DLLs were loaded are not hooked, so nothing on them is encrypted.
alias -l fish10.warn.connected {
  var %i = 1, %open = 0
  while (%i <= $scon(0)) {
    if ($scon(%i).status != disconnected) inc %open
    inc %i
  }
  if (%open > 0) echo -s ReefCrypt was loaded while connected. Reconnect to each server to encrypt messages on it.
}

on *:UNLOAD:{
  if ($hget(reefcrypt.fish.runtime)) hfree reefcrypt.fish.runtime
  if ($hget(reefcrypt.fish.pending)) hfree reefcrypt.fish.pending
  if ($window(@FiSH-Key)) window -c @FiSH-Key
}

; Use the same NETWORK token as the DLL when mIRC normalizes its display name.
raw 005:*:{
  var %entry = $wildtok($1-,NETWORK=*,1,32)
  if ($len(%entry) > 8) hadd -m reefcrypt.fish.runtime $+(network.,$cid) $mid(%entry,9)
}

on *:DISCONNECT:{
  if ($hget(reefcrypt.fish.runtime)) hdel reefcrypt.fish.runtime $+(network.,$cid)
  if ($hget(reefcrypt.fish.pending)) hdel -w reefcrypt.fish.pending $+($cid,:*)
}

alias -l fish10.network {
  var %name = $hget(reefcrypt.fish.runtime,$+(network.,$cid))
  return $iif(%name != $null,%name,$network)
}

alias -l fish10.ready {
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($fish10.network != $null) return $true
  echo -a ReefCrypt requires its DLLs and an IRC network name for this operation.
  return $false
}

alias -l fish10.context {
  if ($1 != $null) && ($1 != /query) return $1
  if ($query($active)) return $active
  if ($1 == $null) && ($chan($active)) return $active
}

alias -l fish10.target.valid {
  if ($1 == $null) return $false
  return $iif($regex($1,/^[^\x00-\x20\x7f\x2c:]+$/),$true,$false)
}

alias -l fish10.contact.key {
  if ($1 != $null) return $dll(%FiSH_dll,FiSH_GetKey10,$fish10.network $1 hex)
}

alias FiSH.setkey {
  if ($1 == $null) || ($2 == $null) {
    echo -a Usage $+ $chr(58) /FiSH.setkey <target> <key>
    return
  }
  var %target = $fish10.context($1)
  if ($fish10.target.valid(%target)) fish10.store.manual decode_utf8 %target $2-
}

alias FiSH.setkey_utf8 {
  if ($1 == $null) || ($2 == $null) {
    echo -a Usage $+ $chr(58) /FiSH.setkey_utf8 <target> <key>
    return
  }
  var %target = $fish10.context($1)
  if ($fish10.target.valid(%target)) fish10.store.manual raw_bytes %target $2-
}

alias -l fish10.store.manual {
  if (!$fish10.target.valid($2)) || ($3 == $null) return
  if (!$fish10.ready) return
  if ($dll(%FiSH_dll,FiSH_WriteKey10,$1 $fish10.network $2 $3-) == ok) {
    echo -a ReefCrypt saved the key for $2 $+ .
  }
  else echo -a ReefCrypt could not save the key for $2 $+ .
}

alias FiSH.showkey {
  var %target = $fish10.context($1)
  if (!$fish10.target.valid(%target)) || (!$fish10.ready) return
  if (!$fish10.contact.key(%target)) {
    echo -a ReefCrypt has no key for %target $+ .
    return
  }
  var %key = $dll(%FiSH_dll,FiSH_GetKey10,$fish10.network %target)
  if (!$window(@FiSH-Key)) window @FiSH-Key
  clear @FiSH-Key
  echo -g @FiSH-Key Key for %target on $fish10.network
  echo -g @FiSH-Key %key
  window -a @FiSH-Key
}

alias FiSH.removekey {
  var %target = $fish10.context($1)
  if (!$fish10.target.valid(%target)) || (!$fish10.ready) return
  .dll %FiSH_dll FiSH_DelKey10 $fish10.network %target
  if (!$fish10.contact.key(%target)) {
    if ($window(@FiSH-Key)) window -c @FiSH-Key
    echo -a ReefCrypt has no key for %target $+ .
  }
  else echo -a ReefCrypt could not remove the key for %target $+ .
}

alias FiSH.usechankey {
  var %target = $fish10.context($1)
  var %source = $fish10.context($2)
  if ($2 == $null) || (!$fish10.target.valid(%target)) || (!$fish10.target.valid(%source)) {
    echo -a Usage $+ $chr(58) /FiSH.usechankey <target> <source>
    return
  }
  if (!$fish10.ready) return
  var %result = $dll(%FiSH_dll,FiSH_WriteAlias10,$fish10.network %target %source)
  if (%result == ok) echo -a ReefCrypt linked the key for %target to %source $+ .
  elseif (%result == no_key) echo -a ReefCrypt could not find a key for %source $+ .
  else echo -a ReefCrypt could not link %target to %source $+ .
}

; AEAD keys are stored per network as mIRC reports it ($network), like the DLL expects.
alias -l fish10.aead.ready {
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($network != $null) && ($fish10.target.valid($1)) return $true
  echo -a Usage $+ $chr(58) /FiSH. $+ $2 <channel or nick> (on the intended IRC network)
  return $false
}

alias FiSH.setaeadkey {
  var %target = $fish10.context($1)
  if (!$fish10.aead.ready(%target,setaeadkey)) return
  var %aead_key = $input(Enter the 64 hexadecimal characters of the shared AEAD key.,ep,$active,ReefCrypt)
  if (%aead_key == $null) return
  var %result = $dll(%FiSH_dll,FiSH_WriteAeadKey10,$network %target %aead_key)
  unset %aead_key
  if (%result == ok) echo -a ReefCrypt saved the AEAD key for %target on $network $+ .
  else echo -a ReefCrypt could not save the AEAD key for %target $+ . It needs 64 hexadecimal characters and a writable blow.ini.
}

alias FiSH.genaeadkey {
  var %target = $fish10.context($1)
  if (!$fish10.aead.ready(%target,genaeadkey)) return
  var %aead_key = $dll(%FiSH_dll,FiSH_GenAeadKey10,$network %target)
  if ($len(%aead_key) != 64) {
    unset %aead_key
    echo -a ReefCrypt could not generate an AEAD key for %target $+ . Check that blow.ini is writable.
    return
  }
  echo -ag ReefCrypt generated a new AEAD key for %target on $network $+ : %aead_key
  echo -ag Give this key to the other participants over a separate secure channel. It is not shown again.
  unset %aead_key
}

alias FiSH.removeaeadkey {
  var %target = $fish10.context($1)
  if (!$fish10.aead.ready(%target,removeaeadkey)) return
  if ($dll(%FiSH_dll,FiSH_DelAeadKey10,$network %target) == ok) echo -a ReefCrypt removed the AEAD key for %target on $network $+ .
  else echo -a ReefCrypt could not remove the AEAD key for %target $+ .
}

alias -l fish10.plain.prefix {
  var %prefix = $readini(%blow_ini,n,FiSH,plain_prefix)
  if (%prefix == $null) return $+(+p,$chr(32))
  return $noqt(%prefix)
}

alias FiSH.prefix {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($1 == $null) {
    echo -a ReefCrypt plaintext prefix is $qt($fish10.plain.prefix) $+ .
    return
  }
  ; Quote the value so Windows' INI API preserves the trailing separator.
  writeini -n $qt(%blow_ini) FiSH plain_prefix $qt($noqt($1-) $+ $chr(32))
}

alias FiSH.showmyip {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  var %public.ip = $dll(%FiSH_dll,FiSH_GetMyIP,$null)
  if (%public.ip != $null) echo -a ReefCrypt public IP $+ $chr(58) %public.ip
  else echo -a ReefCrypt could not look up the public IP. Check MyIP_service in blow.ini.
}

alias -l fish10.enabled {
  return $iif($remove($1,$chr(91),$chr(93)) == On,$true,$false)
}

on *:CONNECT:{
  if ($fish10.enabled(%autoset_localip)) && ($hget(reefcrypt.fish.runtime,initialized)) {
    var %public.ip = $dll(%FiSH_dll,FiSH_GetMyIP,$null)
    if (%public.ip != $null) localinfo $iif($host != $null,$host,%public.ip) %public.ip
  }
}

alias -l fish10.pending.item {
  return $+($cid,:,$sha256($lower($1)))
}

alias -l fish10.cbc.offer {
  return $dll(%FiSH_dll,INI_GetSectionBool,$fish10.network $1 dh1080_cbc 1)
}

alias -l fish10.dh.public.valid {
  if ($len($1) == 181) && ($right($1,1) !== A) return $false
  if ($len($1) != 180) && ($len($1) != 181) return $false
  return $iif($regex($1,/^[A-Za-z0-9+\/]+$/),$true,$false)
}

alias -l fish10.dh.peer.valid {
  if (($1 == $me) || ($1 == $null)) return $false
  var %types = $iif($chantypes != $null,$chantypes,$chr(35) $+ $chr(38))
  if ($left($1,1) isin %types) return $false
  return $iif($regex($1,/^[^!@=+%~#&$:\x2c*?\x00-\x20\x7f]+$/),$true,$false)
}

alias -l fish10.dh.timer {
  return $+(fish10dh.,$cid,.,$sha256($lower($1)))
}

alias -l fish10.dh.expire {
  if ($hget(reefcrypt.fish.pending,$1)) return
  echo -a ReefCrypt key exchange with $2 timed out.
}

alias keyx FiSH.DH1080_INIT $1

alias FiSH.DH1080_INIT {
  var %peer = $fish10.context($1)
  if ($status != connected) || (!$fish10.dh.peer.valid(%peer)) {
    echo -a Usage $+ $chr(58) /keyx <nick> or /keyx in a connected query
    return
  }
  if (!$fish10.ready) return
  var %item = $fish10.pending.item(%peer)
  if ($hget(reefcrypt.fish.pending,%item)) {
    echo -a ReefCrypt already has an exchange pending with %peer $+ .
    return
  }
  var %pair = $dll(%FiSH_dll,DH1080_gen,$null)
  if (!$fish10.dh.public.valid($gettok(%pair,2,32))) {
    echo -a ReefCrypt could not generate a DH1080 key pair.
    return
  }
  var %cbc = $fish10.cbc.offer(%peer)
  ; Pending private keys live for 120 seconds in memory and are never written to disk.
  hadd -mu120 reefcrypt.fish.pending %item $gettok(%pair,1,32) %cbc
  .timer $+ $fish10.dh.timer(%peer) 1 121 fish10.dh.expire %item %peer
  .notice %peer DH1080_INIT $gettok(%pair,2,32) $iif(%cbc == 1,CBC)
  echo -a ReefCrypt started a key exchange with %peer $+ .
}

on ^*:NOTICE:DH1080_*:?:{
  if (($1 !== DH1080_INIT) && ($1 !== DH1080_FINISH)) return
  if (!$fish10.dh.peer.valid($nick)) return
  if (!$regex($1-,/^DH1080_(?:INIT|FINISH) [A-Za-z0-9+\/]+(?: CBC)?\z/)) || (!$fish10.dh.public.valid($2)) {
    echo -a ReefCrypt ignored an invalid DH1080 public key from $nick $+ .
    return
  }
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($fish10.network == $null) return
  haltdef
  fish10.dh.receive $nick $1 $2 $iif($3 === CBC,1,0)
}

alias -l fish10.dh.receive {
  var %item = $fish10.pending.item($1)
  var %pending = $hget(reefcrypt.fish.pending,%item)
  if ($2 === DH1080_FINISH) {
    if (%pending == $null) {
      echo -a ReefCrypt ignored an unexpected DH1080 reply from $1 $+ .
      return
    }
    if ($4 == 1) && ($gettok(%pending,2,32) != 1) {
      echo -a ReefCrypt ignored a DH1080 reply from $1 $+ : unexpected CBC mode.
      return
    }
    var %private = $gettok(%pending,1,32)
  }
  else {
    ; If both peers initiated, the attempt from the first sorted nick wins.
    if (%pending != $null) && ($gettok($sorttok($me $1,32),1,32) == $me) return
    var %pair = $dll(%FiSH_dll,DH1080_gen,$null)
    var %private = $gettok(%pair,1,32), %public = $gettok(%pair,2,32)
    if (!$fish10.dh.public.valid(%public)) return
  }
  var %secret = $dll(%FiSH_dll,DH1080_comp,%private $3)
  if (%secret == $null) {
    echo -a ReefCrypt could not complete the key exchange with $1 $+ : invalid public key.
    return
  }
  var %key = $iif($4 == 1,cbc:) $+ %secret
  if ($dll(%FiSH_dll,FiSH_WriteKey10,raw_bytes $fish10.network $1 %key) != ok) {
    echo -a ReefCrypt could not save the exchanged key for $1 $+ .
    return
  }
  if (%pending != $null) hdel reefcrypt.fish.pending %item
  .timer $+ $fish10.dh.timer($1) off
  if ($2 === DH1080_INIT) .notice $1 DH1080_FINISH %public $iif($4 == 1,CBC)
  echo -a ReefCrypt established an $iif($4 == 1,CBC,ECB) key with $1 $+ .
}

on *:OPEN:?:*:{
  if (!$fish10.enabled(%autokeyx)) || (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($fish10.network == $null) || (!$fish10.dh.peer.valid($target)) return
  if (!$fish10.contact.key($target)) FiSH.DH1080_INIT $target
}

on ^*:NICK:{
  if (%NickTrack != $null) && (!$fish10.enabled(%NickTrack)) return
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($fish10.network == $null) return
  if ($nick == $me) || ($upper($newnick) == $upper($nick)) return
  ; Never replace a key the new nick already has.
  if ($fish10.contact.key($nick)) && (!$fish10.contact.key($newnick)) {
    .dll %FiSH_dll FiSH_WriteAlias10 $fish10.network $newnick $nick nick
  }
  if ($network != $null) .dll %FiSH_dll FiSH_CopyAeadKey10 $network $newnick $nick
}

; The optional outgoing marker changes the local echo only. A quiet /msg still
; passes through the DLL's normal outgoing encryption hook.
on *:INPUT:*:{
  if ($fish10.aead.ctcp($1,$2)) {
    echo $color(Info text) -a *** ReefCrypt AEAD: $1 is not supported for $iif($1 == $+($comchar,describe),$2,$target) $+ . The message was not sent.
    halt
  }
  if (!$fish10.enabled(%mark_outgoing)) || ($status != connected) || ($1 == $null) return
  if ($left($1,1) == $comchar) || ($ctrlenter) || ($inpaste) return
  if (($chan($target) == $null) && ($query($target) == $null)) return
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($fish10.network == $null) return
  if (!$dll(%FiSH_dll,INI_GetBool,process_outgoing 1)) || (!$fish10.contact.key($target)) return
  var %prefix = $fish10.plain.prefix
  var %pfx = $fish10.echo.prefix($target)
  var %line
  if (%prefix != $null) && ($left($1-,$len(%prefix)) === %prefix) {
    ; Plain-prefix message: show the text without the prefix, like the original script.
    var %plain = $mid($1-,$calc($len(%prefix) + 1))
    %line = $chr(60) $+ %pfx $+ $me $+ $chr(62) %plain
  }
  else {
    var %mark = $fish10.marker
    if (%mark_style == 1) %line = $chr(60) $+ %pfx $+ $me $+ $chr(62) $1- $+ $chr(32) $+ %mark
    elseif (%mark_style == 3) %line = $+($chr(2),$chr(3),12,$chr(60),$chr(3),$chr(2)) $+ %pfx $+ $me $+ $+($chr(2),$chr(3),12,$chr(62),$chr(3),$chr(2)) $1-
    else %line = $chr(60) $+ %pfx $+ $me $+ $chr(62) $+ %mark $1-
  }
  .msg $target $1-
  echo $color(Own text) -tlbfm $target %line
  halt
}

; True for /me, /action or /describe aimed at an AEAD target: AEAD v1 carries no CTCP.
alias -l fish10.aead.ctcp {
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($left($1,1) != $comchar) return $false
  var %cmd = $mid($1,2)
  if (%cmd == me) || (%cmd == action) var %target = $target
  elseif (%cmd == describe) var %target = $2
  else return $false
  if (%target == $null) return $false
  return $iif($dll(%FiSH_dll,FiSH_HasAeadKey10,%target) == 1,$true,$false)
}

; Op/voice symbol for the own nick, shown when mIRC's nick prefix option is on.
alias -l fish10.echo.prefix {
  if ($1 !ischan) return
  if (!$gettok($readini($mircini,n,options,n2),30,44)) return
  if ($me isop $1) || ($me isvoice $1) return $left($nick($1,$me).pnick,1)
}

alias -l fish10.marker {
  var %mark = $noqt($readini(%blow_ini,n,FiSH,mark_encrypted))
  ; Expand the documented marker syntax without evaluating arbitrary INI text.
  while ($regex(%mark,/\$chr\(([0-9]+)\)/i)) {
    var %char = $regml(1)
    var %start = $calc($regml(1).pos - 5)
    var %end = $calc($regml(1).pos + $len(%char) + 1)
    var %replacement = $null
    if (%char isnum 1-65535) %replacement = $chr(%char)
    var %mark = $left(%mark,$calc(%start - 1)) $+ %replacement $+ $mid(%mark,%end)
  }
  var %mark = $replace(%mark,$+($chr(36),$chr(43)),$null)
  var %mark = $regsubex(%mark,/^\x20+|\x20+$/g,$null)
  return $iif(%mark != $null,%mark,$+($chr(2),$chr(3),12,$chr(183),$chr(3),$chr(2)))
}

alias -l fish10.debug.line {
  echo -s ReefCrypt $1-
  if ($1- != $null) aline @FiSH-Debug ReefCrypt $1-
}

; Run a DLL debug export (it echoes to the active window) and copy the echoed
; "Sockets"/"Active networks" lines into @FiSH-Debug so that "fishdebug copy" includes them.
alias -l fish10.debug.capture {
  var %win = $active, %before = $line(%win,0)
  .dll $1 $2 0
  var %i = $calc(%before + 1), %max = $line(%win,0)
  while (%i <= %max) {
    var %text = $strip($line(%win,%i))
    if (*** Sockets* iswm %text) || (*** Active networks* iswm %text) aline @FiSH-Debug ReefCrypt $remove(%text,***)
    inc %i
  }
}

alias fishdebug {
  if (!$window(@FiSH-Debug)) window -h @FiSH-Debug
  clear @FiSH-Debug
  var %exe.dir = $nofile($mircexe)
  var %f10dll = %exe.dir $+ fish_10.dll
  var %f10inj = %exe.dir $+ fish_inject.dll
  fish10.debug.line mIRC $version on Windows $os
  fish10.debug.line mIRC dir $mircdir
  fish10.debug.line mIRC exe $mircexe
  fish10.debug.line mIRC ini $mircini
  fish10.debug.line Portable $iif($readini($mircini,n,about,portable),$v1,NotFound)
  fish10.debug.line Startup initialized $iif($hget(reefcrypt.fish.runtime,initialized),yes,no)
  fish10.debug.line Configuration %blow_ini - exists $isfile(%blow_ini)
  fish10.debug.line Engine %f10dll - exists $isfile(%f10dll)
  fish10.debug.line Injector %f10inj - exists $isfile(%f10inj)
  fish10.debug.line md5 fish_10.dll $iif($md5(%f10dll,2),$v1,NotFound)
  fish10.debug.line md5 fish_inject.dll $iif($md5(%f10inj,2),$v1,NotFound)
  fish10.debug.line md5 fish_10.mrc $iif($md5($script,2),$v1,NotFound)
  fish10.debug.line Variables blow_ini= $+ %blow_ini FiSH_dll= $+ %FiSH_dll
  fish10.debug.line SSL ready $sslready
  fish10.debug.line SSL mode $iif($readini($mircini,n,ssl,load),$v1,default)
  fish10.debug.line SSL version $sslversion
  fish10.debug.line Connection $status $fish10.network SSL $ssl
  if ($hget(reefcrypt.fish.runtime,initialized)) {
    fish10.debug.line $dll(%FiSH_dll,FiSH_GetVersion,$null)
    fish10.debug.line $dll($qt(%f10inj),FiSH_GetInjectVersion,$null)
    fish10.debug.capture %FiSH_dll NetworkDebugInfo
    fish10.debug.capture $qt(%f10inj) InjectDebugInfo
    ; Self-test: write a temporary key to blow.ini, read it back, then delete it.
    var %f1 = fishdebug, %f2 = $rand(0,9999)
    var %written = $dll(%FiSH_dll,FiSH_WriteKey10,NULL %f1 %f2 HelloWorld)
    fish10.debug.line Test write key to blow.ini $iif(%written == ok,ok,failed)
    var %readback = $dll(%FiSH_dll,FiSH_GetKey10,%f1 %f2)
    fish10.debug.line Test read back, expecting HelloWorld $+ $chr(58) $iif(%readback != $null,%readback,NotFound)
    var %removed = $dll(%FiSH_dll,FiSH_DelKey10,%f1 %f2)
    fish10.debug.line Test key removed from blow.ini $iif($dll(%FiSH_dll,FiSH_GetKey10,%f1 %f2) == $null,ok,failed)
    fish10.debug.line Test result $iif(%readback == HelloWorld,passed,FAILED)
  }
  if ($1 == copy) {
    clipboard -n $line(@FiSH-Debug,1)
    var %i = 2
    while (%i <= $line(@FiSH-Debug,0)) {
      clipboard -an $line(@FiSH-Debug,%i)
      inc %i
    }
  }
  window -c @FiSH-Debug
}

alias -l fish10.menu.target {
  if ($menu == nicklist) return $1
  if ($menu == channel) return $chan
  if ($menu == query) return $fish10.context($1)
}

alias -l fish10.menu.setkey {
  if (!$fish10.target.valid($1)) return
  var %key = $input(Enter a key. Use cbc: at the beginning for CBC.,ep,$active,ReefCrypt)
  if (%key != $null) FiSH.setkey_utf8 $1 %key
}

alias -l fish10.menu.setkey.ansi {
  if (!$fish10.target.valid($1)) return
  var %key = $input(Enter a key. Use cbc: at the beginning for CBC.,ep,$active,ReefCrypt)
  if (%key != $null) FiSH.setkey $1 %key
}

alias -l fish10.menu.alias {
  if (!$fish10.target.valid($1)) return
  var %source = $input(Use the key from which channel or nick?,e,$active,ReefCrypt)
  if (%source != $null) FiSH.usechankey $1 %source
}

alias -l fish10.menu.prefix {
  var %prefix = $input(Enter the plaintext prefix.,e,$active,ReefCrypt,$regsubex($fish10.plain.prefix,/\x20+$/,$null))
  if (%prefix != $null) FiSH.prefix %prefix
}

alias -l fish10.menu.prefix.off {
  if ($hget(reefcrypt.fish.runtime,initialized)) writeini -n $qt(%blow_ini) FiSH plain_prefix $qt($null)
}

alias -l fish10.menu.marker {
  var %mark = $input(Enter a marker for encrypted messages.,e,$active,ReefCrypt,$noqt($readini(%blow_ini,n,FiSH,mark_encrypted)))
  if (%mark != $null) writeini -n $qt(%blow_ini) FiSH mark_encrypted $qt(%mark)
}

; [On]/[Off] labels for menu items.
alias -l fish10.flag {
  return $iif($fish10.enabled($1),[On],[Off])
}

alias -l fish10.opt.state {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  return $iif($dll(%FiSH_dll,INI_GetBool,$1 $2) == 1,[On],[Off])
}

alias -l fish10.contact.state {
  if (!$fish10.target.valid($1)) || (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($fish10.network == $null) return
  return $iif($dll(%FiSH_dll,INI_GetSectionBool,$fish10.network $1 $2 $3) == 1,[On],[Off])
}

alias -l fish10.mark.default {
  return $iif($readini(%blow_ini,n,FiSH,mark_encrypted),1,0)
}

alias -l fish10.option.toggle {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  var %current = $dll(%FiSH_dll,INI_GetBool,$1 $2)
  .dll %FiSH_dll INI_SetBool $1 $iif(%current == 1,0,1)
}

alias -l fish10.contact.toggle {
  if (!$fish10.target.valid($1)) || (!$fish10.ready) return
  var %current = $dll(%FiSH_dll,INI_GetSectionBool,$fish10.network $1 $2 $3)
  .dll %FiSH_dll INI_SetSectionBool $fish10.network $1 $2 $iif(%current == 1,0,1)
}

menu status,channel,query,nicklist {
  ReefCrypt
  .$iif($fish10.menu.target($1),Set key (UTF-8)):fish10.menu.setkey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Set key (ANSI)):fish10.menu.setkey.ansi $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Show the key):FiSH.showkey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Remove the key):FiSH.removekey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Use another contact's key):fish10.menu.alias $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),AEAD)
  ..Set AEAD key:FiSH.setaeadkey $fish10.menu.target($1)
  ..Generate AEAD key:FiSH.genaeadkey $fish10.menu.target($1)
  ..Remove AEAD key:FiSH.removeaeadkey $fish10.menu.target($1)
  .$iif($fish10.dh.peer.valid($fish10.menu.target($1)),Start key exchange):keyx $fish10.menu.target($1)
  .$iif($fish10.dh.peer.valid($fish10.menu.target($1)),CBC key exchange $fish10.contact.state($fish10.menu.target($1),dh1080_cbc,1)):fish10.contact.toggle $fish10.menu.target($1) dh1080_cbc 1
  .$iif($menu == channel,Topic encryption $fish10.contact.state($fish10.menu.target($1),encrypt_topic,0)):fish10.contact.toggle $fish10.menu.target($1) encrypt_topic 0
  .$iif($fish10.menu.target($1),Incoming marker for this contact $fish10.contact.state($fish10.menu.target($1),mark_encrypted,$fish10.mark.default)):fish10.contact.toggle $fish10.menu.target($1) mark_encrypted $fish10.mark.default
  .Preferences
  ..Decrypt incoming $fish10.opt.state(process_incoming,1):fish10.option.toggle process_incoming 1
  ..Encrypt outgoing $fish10.opt.state(process_outgoing,1):fish10.option.toggle process_outgoing 1
  ..Encrypt ACTION $fish10.opt.state(encrypt_action,0):fish10.option.toggle encrypt_action 0
  ..Encrypt NOTICE $fish10.opt.state(encrypt_notice,0):fish10.option.toggle encrypt_notice 0
  ..Auto-KeyXchange $fish10.flag(%autokeyx):set %autokeyx $iif($fish10.enabled(%autokeyx),Off,On)
  ..NickTracker $fish10.flag(%NickTrack):set %NickTrack $iif($fish10.enabled(%NickTrack),Off,On)
  ..Set local IP after connecting $fish10.flag(%autoset_localip):set %autoset_localip $iif($fish10.enabled(%autoset_localip),Off,On)
  ..Set plaintext prefix:fish10.menu.prefix
  ..Disable plaintext prefix:fish10.menu.prefix.off
  ..Set encryption marker:fish10.menu.marker
  ..Incoming marker
  ...After message:writeini -n $qt(%blow_ini) FiSH mark_position 1
  ...Before message:writeini -n $qt(%blow_ini) FiSH mark_position 2
  ...Off:writeini -n $qt(%blow_ini) FiSH mark_position 0
  ..Outgoing marker $fish10.flag(%mark_outgoing)
  ...After message:set %mark_outgoing On | set %mark_style 1
  ...Before message:set %mark_outgoing On | set %mark_style 2
  ...Bold nickname:set %mark_outgoing On | set %mark_style 3
  ...Off:set %mark_outgoing Off
  .Show public IP:FiSH.showmyip
  .Open blow.ini:run $qt(%blow_ini)
  .Show diagnostics:fishdebug
  .Copy diagnostics:fishdebug copy
  .-
  .About ReefCrypt - based on FiSH 10 by flakes and FiSH 1.30 by RXD:run https://github.com/flakes/mirc_fish_10
}
