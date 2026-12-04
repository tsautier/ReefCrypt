; Test instrumentation: records what this mIRC instance sees, after ReefCrypt
; decryption, in events.log next to mirc.exe. Loaded by run-mirc-e2e.ps1.
alias -l tlog write $qt($mircdir $+ events.log) $asctime(HH:nn:ss) $1-

on *:CONNECT:{ tlog CONNECT $me $network }
on *:TEXT:*:*:{ tlog TEXT $nick $iif($chan,$chan,query) $1- }
on *:ACTION:*:*:{ tlog ACTION $nick $iif($chan,$chan,query) $1- }
on *:NOTICE:*:*:{ tlog NOTICE $nick $1- }
on *:NICK:{ tlog NICK $nick $newnick }
