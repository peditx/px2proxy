; px2proxy NSIS installer hooks (Tauri `bundle.windows.nsis.installerHooks`).
;
; Why this exists: upgrading while the old px2proxy is running - or even
; after it closed, while the WinDivert kernel driver service is still
; loaded - locks windivert\WinDivert64.sys (and WinDivert.dll / wintun.dll /
; px2proxy.exe), and NSIS extraction dies with
;   "Error opening file for writing: ...\windivert\WinDivert64.sys"
; Abort/Retry/Ignore.
;
; This installer is per-user (currentUser) and usually NOT elevated, while
; px2proxy itself runs elevated for WinDivert. So taskkill/sc may be denied.
; The sequence below is therefore layered, each step best-effort:
;   1. Ask the running px2proxy to close, then force-kill its tree.
;      Verify with tasklist that it is actually gone; if it is still
;      alive (e.g. elevated while this installer is not, so taskkill
;      was denied) Abort instead of extracting over a running app.
;   2. Stop (and, when the stop worked, delete) the WinDivert driver
;      service so the .sys unloads. Works when the installer is elevated.
;   3. Whatever is still locked gets renamed aside (*.px2old<N>) - Windows
;      allows renaming a loaded driver/DLL/exe - so extraction always has a
;      free target path. Leftovers are deleted, or scheduled for deletion
;      silently left for the next installer run / app startup to delete.
;      NEVER /REBOOTOK: that sets the NSIS reboot flag and the installer
;      prompts the user to reboot after an upgrade (reported on v0.3.33).
;      A leftover .px2old file is harmless; a reboot prompt is not.
; All external tools run via nsExec (hidden, no console flash; plain
; ExecWait on a console exe opens a visible CMD window - reported v0.4.1).
; The tasklist checks invoke tasklist.exe directly via nsExec and parse
; its captured output - no cmd.exe pipe, so no CMD window can flash.
; The next WinDivertOpen reinstalls the driver service from the fresh
; WinDivert64.sys, so deleting the service here is safe.

; NOTE on labels: never use ${__LINE__} for label uniqueness inside a
; macro - it expands to a different value on the jump lines than on the
; label definition line, so makensis cannot resolve the label (builder
; runs #50/#51). Every macro below takes an explicit unique suffix.
;
; Rename $0 aside if it exists and cannot be deleted outright.
; Uses $R8/$R9; preserves $0.
!macro PX2_RENAME_ASIDE UNIQ
  IfFileExists "$0" 0 px2_aside_done_${UNIQ}
  ClearErrors
  Delete "$0"
  IfFileExists "$0" 0 px2_aside_done_${UNIQ}
  StrCpy $R9 0
  px2_aside_loop_${UNIQ}:
    IntOp $R9 $R9 + 1
    StrCpy $R8 "$0.px2old$R9"
    IfFileExists "$R8" px2_aside_loop_${UNIQ} 0
    ClearErrors
    Rename "$0" "$R8"
    IfErrors 0 px2_aside_done_${UNIQ}
    ; Rename failed too (should not happen for user-owned files): give up
    ; after a few tries and let NSIS surface its own error.
    IntCmp $R9 20 px2_aside_done_${UNIQ} px2_aside_loop_${UNIQ} px2_aside_done_${UNIQ}
  px2_aside_done_${UNIQ}:
!macroend

; Stop one driver service by name in $0; delete it only when the stop
; actually worked (exit 0) or it was already stopped (1062), so we never
; mark a service another program is actively using for deletion.
!macro PX2_STOP_SERVICE UNIQ
  nsExec::ExecToStack '"$SYSDIR\sc.exe" stop "$0"'
  Pop $1
  Pop $2
  IntCmp $1 0 px2_svc_delete_${UNIQ} px2_svc_check_${UNIQ} px2_svc_check_${UNIQ}
  px2_svc_check_${UNIQ}:
  IntCmp $1 1062 px2_svc_delete_${UNIQ} px2_svc_done_${UNIQ} px2_svc_done_${UNIQ}
  px2_svc_delete_${UNIQ}:
  nsExec::ExecToStack '"$SYSDIR\sc.exe" delete "$0"'
  Pop $1
  Pop $2
  px2_svc_done_${UNIQ}:
!macroend

; Set $R7 to 1 when px2proxy.exe is running, else 0. tasklist runs
; directly under nsExec (hidden, output captured - no cmd.exe, no
; console flash). With /FO CSV /NH a match starts with the quoted
; image name ("px2proxy.exe",...); no match prints an INFO line
; instead and still exits 0. StrCmp is case-insensitive by default,
; matching taskkill /IM. Uses $1/$2/$3; preserves $0.
!macro PX2_IS_RUNNING UNIQ
  StrCpy $R7 0
  nsExec::ExecToStack '"$SYSDIR\tasklist.exe" /FI "IMAGENAME eq px2proxy.exe" /FO CSV /NH'
  Pop $1
  Pop $2
  IntCmp $1 0 px2_checkname_${UNIQ} px2_notrun_${UNIQ} px2_notrun_${UNIQ}
  px2_checkname_${UNIQ}:
  StrCpy $3 $2 14
  StrCmp $3 '"px2proxy.exe"' px2_isrun_${UNIQ} px2_notrun_${UNIQ}
  px2_isrun_${UNIQ}:
  StrCpy $R7 1
  px2_notrun_${UNIQ}:
!macroend

; Close the old app, unload the driver, free every file extraction writes.
!macro PX2_RELEASE_LOCKS PREFIX
  DetailPrint "Stopping running px2proxy and the WinDivert driver..."
  ; Graceful close first (WM_CLOSE), give it a moment to disconnect and
  ; close its WinDivert handles, then force-kill the whole tree (cores
  ; included). The installer itself is px2proxy_<ver>_x64-setup.exe, so
  ; /IM px2proxy.exe can never match us.
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /IM px2proxy.exe /T'
  Pop $1
  Pop $2
  Sleep 1500
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /IM px2proxy.exe /T'
  Pop $1
  Pop $2
  Sleep 500
  ; Verify the kill actually worked. An elevated px2proxy survives a
  ; non-elevated installer's taskkill, and extracting over it (even
  ; with the rename-aside fallback) would leave the old elevated
  ; process running against half-replaced files. Poll tasklist for
  ; up to ~5 s while it dies, then Abort and tell the user to close
  ; it manually / re-run elevated. /SD IDOK keeps silent runs from
  ; hanging on the message; the Abort still happens.
  StrCpy $R6 0
  px2_verify_loop_${PREFIX}:
    !insertmacro PX2_IS_RUNNING ${PREFIX}_verify
    IntCmp $R7 0 px2_verify_dead_${PREFIX} px2_verify_dead_${PREFIX} px2_verify_wait_${PREFIX}
    px2_verify_wait_${PREFIX}:
    IntOp $R6 $R6 + 1
    IntCmp $R6 10 px2_verify_abort_${PREFIX} px2_verify_sleep_${PREFIX} px2_verify_abort_${PREFIX}
    px2_verify_sleep_${PREFIX}:
    Sleep 500
    Goto px2_verify_loop_${PREFIX}
  px2_verify_abort_${PREFIX}:
    DetailPrint "px2proxy is still running and could not be closed - aborting."
    MessageBox MB_OK|MB_ICONSTOP "px2proxy is still running and could not be closed (it may be running as administrator). Close px2proxy manually, or run this installer as administrator, then try again." /SD IDOK
    Abort
  px2_verify_dead_${PREFIX}:
  ; WinDivert 2.2 registers its driver service as "WinDivert"; some builds
  ; use "WinDivert64". Try both; failures (not elevated / not present) are
  ; fine because of the rename-aside fallback below.
  StrCpy $0 "WinDivert"
  !insertmacro PX2_STOP_SERVICE ${PREFIX}_svc_windivert
  StrCpy $0 "WinDivert64"
  !insertmacro PX2_STOP_SERVICE ${PREFIX}_svc_windivert64
  ; Give the kernel a moment to unload the driver and release the .sys.
  Sleep 1500
  ; Clean leftovers from a previous upgrade, then free the targets.
  Delete "$INSTDIR\*.px2old*"
  Delete "$INSTDIR\windivert\*.px2old*"
  Delete "$INSTDIR\wintun\*.px2old*"
  StrCpy $0 "$INSTDIR\px2proxy.exe"
  !insertmacro PX2_RENAME_ASIDE ${PREFIX}_aside_exe
  StrCpy $0 "$INSTDIR\windivert\WinDivert.dll"
  !insertmacro PX2_RENAME_ASIDE ${PREFIX}_aside_dll
  StrCpy $0 "$INSTDIR\windivert\WinDivert64.sys"
  !insertmacro PX2_RENAME_ASIDE ${PREFIX}_aside_sys
  StrCpy $0 "$INSTDIR\wintun\wintun.dll"
  !insertmacro PX2_RENAME_ASIDE ${PREFIX}_aside_wintun
!macroend

!macro PX2_CLEAN_LEFTS
  Delete "$INSTDIR\*.px2old*"
  Delete "$INSTDIR\windivert\*.px2old*"
  Delete "$INSTDIR\wintun\*.px2old*"
!macroend

!macro NSIS_HOOK_PREINSTALL
  SetRebootFlag false
  ; Warn before closing a running px2proxy (silent force-kill surprised
  ; users and dropped live tunnels without notice). /SD IDOK keeps
  ; silent installs non-interactive.
  !insertmacro PX2_IS_RUNNING install_precheck
  IntCmp $R7 0 px2_not_running_install px2_not_running_install px2_running_install
  px2_running_install:
  MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "px2proxy is currently running and will be closed to install the update. Your tunnel will disconnect. Continue?" /SD IDOK IDOK px2_not_running_install
  Abort
  px2_not_running_install:
  !insertmacro PX2_RELEASE_LOCKS install
!macroend

!macro NSIS_HOOK_POSTINSTALL
  SetRebootFlag false
  !insertmacro PX2_CLEAN_LEFTS
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  SetRebootFlag false
  !insertmacro PX2_RELEASE_LOCKS uninstall
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  SetRebootFlag false
  !insertmacro PX2_CLEAN_LEFTS
!macroend
