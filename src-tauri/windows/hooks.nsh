; px2proxy NSIS installer hooks (Tauri `bundle.windows.nsis.installerHooks`).
;
; Why this exists: upgrading while the old px2proxy is running — or even
; after it closed, while the WinDivert kernel driver service is still
; loaded — locks windivert\WinDivert64.sys (and WinDivert.dll / wintun.dll /
; px2proxy.exe), and NSIS extraction dies with
;   "Error opening file for writing: ...\windivert\WinDivert64.sys"
; Abort/Retry/Ignore.
;
; This installer is per-user (currentUser) and usually NOT elevated, while
; px2proxy itself runs elevated for WinDivert. So taskkill/sc may be denied.
; The sequence below is therefore layered, each step best-effort:
;   1. Ask the running px2proxy to close, then force-kill its tree.
;   2. Stop (and, when the stop worked, delete) the WinDivert driver
;      service so the .sys unloads. Works when the installer is elevated.
;   3. Whatever is still locked gets renamed aside (*.px2old<N>) — Windows
;      allows renaming a loaded driver/DLL/exe — so extraction always has a
;      free target path. Leftovers are deleted, or scheduled for deletion
;      on reboot, in POSTINSTALL/POSTUNINSTALL.
; The next WinDivertOpen reinstalls the driver service from the fresh
; WinDivert64.sys, so deleting the service here is safe.

; Rename $0 aside if it exists and cannot be deleted outright.
; Uses $R8/$R9; preserves $0.
!macro PX2_RENAME_ASIDE
  IfFileExists "$0" 0 px2_aside_done_${__LINE__}
  ClearErrors
  Delete "$0"
  IfFileExists "$0" 0 px2_aside_done_${__LINE__}
  StrCpy $R9 0
  px2_aside_loop_${__LINE__}:
    IntOp $R9 $R9 + 1
    StrCpy $R8 "$0.px2old$R9"
    IfFileExists "$R8" px2_aside_loop_${__LINE__} 0
    ClearErrors
    Rename "$0" "$R8"
    IfErrors 0 px2_aside_done_${__LINE__}
    ; Rename failed too (should not happen for user-owned files): give up
    ; after a few tries and let NSIS surface its own error.
    IntCmp $R9 20 px2_aside_done_${__LINE__} px2_aside_loop_${__LINE__} px2_aside_done_${__LINE__}
  px2_aside_done_${__LINE__}:
!macroend

; Stop one driver service by name in $0; delete it only when the stop
; actually worked (exit 0) or it was already stopped (1062), so we never
; mark a service another program is actively using for deletion.
!macro PX2_STOP_SERVICE
  ExecWait '"$SYSDIR\sc.exe" stop "$0"' $1
  IntCmp $1 0 px2_svc_delete_${__LINE__} px2_svc_check_${__LINE__} px2_svc_check_${__LINE__}
  px2_svc_check_${__LINE__}:
  IntCmp $1 1062 px2_svc_delete_${__LINE__} px2_svc_done_${__LINE__} px2_svc_done_${__LINE__}
  px2_svc_delete_${__LINE__}:
  ExecWait '"$SYSDIR\sc.exe" delete "$0"' $1
  px2_svc_done_${__LINE__}:
!macroend

; Close the old app, unload the driver, free every file extraction writes.
!macro PX2_RELEASE_LOCKS
  DetailPrint "Stopping running px2proxy and the WinDivert driver..."
  ; Graceful close first (WM_CLOSE), give it a moment to disconnect and
  ; close its WinDivert handles, then force-kill the whole tree (cores
  ; included). The installer itself is px2proxy_<ver>_x64-setup.exe, so
  ; /IM px2proxy.exe can never match us.
  ExecWait '"$SYSDIR\taskkill.exe" /IM px2proxy.exe /T' $1
  Sleep 1500
  ExecWait '"$SYSDIR\taskkill.exe" /F /IM px2proxy.exe /T' $1
  Sleep 500
  ; WinDivert 2.2 registers its driver service as "WinDivert"; some builds
  ; use "WinDivert64". Try both; failures (not elevated / not present) are
  ; fine because of the rename-aside fallback below.
  StrCpy $0 "WinDivert"
  !insertmacro PX2_STOP_SERVICE
  StrCpy $0 "WinDivert64"
  !insertmacro PX2_STOP_SERVICE
  ; Give the kernel a moment to unload the driver and release the .sys.
  Sleep 1500
  ; Clean leftovers from a previous upgrade, then free the targets.
  Delete /REBOOTOK "$INSTDIR\*.px2old*"
  Delete /REBOOTOK "$INSTDIR\windivert\*.px2old*"
  Delete /REBOOTOK "$INSTDIR\wintun\*.px2old*"
  StrCpy $0 "$INSTDIR\px2proxy.exe"
  !insertmacro PX2_RENAME_ASIDE
  StrCpy $0 "$INSTDIR\windivert\WinDivert.dll"
  !insertmacro PX2_RENAME_ASIDE
  StrCpy $0 "$INSTDIR\windivert\WinDivert64.sys"
  !insertmacro PX2_RENAME_ASIDE
  StrCpy $0 "$INSTDIR\wintun\wintun.dll"
  !insertmacro PX2_RENAME_ASIDE
!macroend

!macro PX2_CLEAN_LEFTS
  Delete /REBOOTOK "$INSTDIR\*.px2old*"
  Delete /REBOOTOK "$INSTDIR\windivert\*.px2old*"
  Delete /REBOOTOK "$INSTDIR\wintun\*.px2old*"
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro PX2_RELEASE_LOCKS
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro PX2_CLEAN_LEFTS
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro PX2_RELEASE_LOCKS
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  !insertmacro PX2_CLEAN_LEFTS
!macroend
