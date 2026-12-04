; Native guard maintenance gate. Never stop/delete a service or remove
; firewall rules from NSIS. The qualified app performs exact native
; maintenance first. This also protects an upgrade from an older package.
!macro PredatorGuardMaintenanceCheck
  Push $0
  Push $1
  Push $2
  Push $3
  System::Call 'advapi32::OpenSCManagerW(p 0, p 0, i 1) p .r0'
  ${If} $0 == 0
    Goto predator_guard_maintenance_block
  ${EndIf}
  System::Call 'advapi32::OpenServiceW(p r0, w "PredatorVPNGuard", i 4) p .r1 ?e'
  Pop $2
  ${If} $1 != 0
    System::Call 'advapi32::CloseServiceHandle(p r1)'
    System::Call 'advapi32::CloseServiceHandle(p r0)'
    Goto predator_guard_maintenance_block
  ${EndIf}
  System::Call 'advapi32::CloseServiceHandle(p r0)'
  ; ERROR_SERVICE_DOES_NOT_EXIST only. Access denied, marked for deletion,
  ; SCM failure and every unknown state must abort before files are touched.
  ${If} $2 != 1060
    Goto predator_guard_maintenance_block
  ${EndIf}
  ; Check the native 64-bit HKLM view without following registry links.
  System::Call 'advapi32::RegOpenKeyExW(p 0x80000002, w "SOFTWARE\PredatorVPN.Guard.v1", i 8, i 0x101, *p .r1) i .r2'
  ${If} $2 == 2
    Goto predator_guard_maintenance_ok
  ${ElseIf} $2 != 0
    Goto predator_guard_maintenance_block
  ${EndIf}
  System::Call 'advapi32::RegQueryValueExW(p r1, w "SymbolicLinkValue", p 0, p 0, p 0, *i 0) i .r2'
  ${If} $2 != 2
    System::Call 'advapi32::RegCloseKey(p r1)'
    Goto predator_guard_maintenance_block
  ${EndIf}
  System::Call 'advapi32::RegQueryValueExW(p r1, w "Session", p 0, p 0, p 0, *i 0) i .r3'
  System::Call 'advapi32::RegCloseKey(p r1)'
  ${If} $3 != 2
    Goto predator_guard_maintenance_block
  ${EndIf}
  Goto predator_guard_maintenance_ok
  predator_guard_maintenance_block:
    MessageBox MB_OK|MB_ICONSTOP "Predator VPN guard service or retained firewall state requires maintenance. Disable Kill Switch in Predator VPN before installing, upgrading or uninstalling." /SD IDOK
    SetErrorLevel 2
    Quit
  predator_guard_maintenance_ok:
  Pop $3
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro customInit
  !insertmacro PredatorGuardMaintenanceCheck
!macroend

!macro customInstall
  FileOpen $0 "$INSTDIR\.foxvpn-installed" w
  FileWrite $0 "Predator VPN installer"
  FileClose $0
!macroend

!macro customUnInstall
  !insertmacro PredatorGuardMaintenanceCheck
  Delete "$INSTDIR\.foxvpn-installed"
!macroend
