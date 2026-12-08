; 安装后自动创建桌面快捷方式，卸载时删除。
; 由 tauri.conf.json 的 bundle.windows.nsis.installerHooks 引用。

!macro NSIS_HOOK_POSTINSTALL
  CreateShortcut "$DESKTOP\iHBUT Login.lnk" "$INSTDIR\ihbut-login.exe" "" "$INSTDIR\ihbut-login.exe" 0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; /UPDATE 由升级流程传递；升级不删除用户的自启设置。
  ${If} $UpdateMode <> 1
    ; 安装模式保持 currentUser；不提权，不枚举或删除其他任务。
    nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /Delete /TN "iHBUT Login" /F'
    Pop $0
    Pop $1
    ${If} $0 != 0
      DetailPrint "计划任务不存在或无法删除：$1"
    ${EndIf}
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "iHBUT Login"
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    Delete "$DESKTOP\iHBUT Login.lnk"
  ${EndIf}
!macroend
