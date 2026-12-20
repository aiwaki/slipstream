Unicode true
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma
CRCCheck force

!include "MUI2.nsh"
!include "x64.nsh"

!define PRODUCT "Slipstream Desktop Private"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\SlipstreamDesktopPrivate"
!define CLIENT "slipstream-windows-desktop.exe"
!define ARCH "x64"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define REMOVE "Uninstall.exe"
!define LINK "$SMPROGRAMS\${PRODUCT}.lnk"
!define STAGE "$INSTDIR\.setup"

Name "${PRODUCT}"
OutFile "Slipstream-Desktop-Private-${ARCH}-setup.exe"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${PRODUCT}"
VIAddVersionKey "FileDescription" "${PRODUCT} (${ARCH})"
VIAddVersionKey "LegalCopyright" "Slipstream contributors"
VIAddVersionKey "FileVersion" "${VERSION}"

!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_WELCOMEPAGE_TEXT "$(Welcome)"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TEXT "$(Complete)"
!define MUI_FINISHPAGE_NOREBOOTSUPPORT
!define MUI_FINISHPAGE_RUN "$INSTDIR\${CLIENT}"
!define MUI_FINISHPAGE_RUN_TEXT "$(OpenTray)"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchTray
!define MUI_PAGE_CUSTOMFUNCTION_SHOW PrepareFinish
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

LangString Welcome ${LANG_ENGLISH} "Setup installs Slipstream for your account and leaves network settings unchanged.$\r$\n$\r$\nBoth modes need administrator approval and temporarily change IPv4 routing for the whole PC. Discord mode can also use WinDivert for media.$\r$\n$\r$\nClose Slipstream before updating. To launch Discord from Slipstream, quit Discord from the tray first."
LangString Welcome ${LANG_RUSSIAN} "Slipstream установится для твоей учётной записи. Сеть останется без изменений.$\r$\n$\r$\nОба режима требуют прав администратора и временно меняют маршруты IPv4 на всём ПК. Для загрузки медиа в Discord может использоваться WinDivert.$\r$\n$\r$\nПеред обновлением закрой Slipstream. Для запуска Discord через Slipstream сначала выйди из Discord через трей."
LangString Complete ${LANG_ENGLISH} "Open Slipstream now or from Start. Use the tray icon to enable system mode with or without Discord."
LangString Complete ${LANG_RUSSIAN} "Открой Slipstream сейчас или через «Пуск». В трее можно включить системный режим отдельно или вместе с Discord."
LangString OpenTray ${LANG_ENGLISH} "Open Slipstream in the system tray"
LangString OpenTray ${LANG_RUSSIAN} "Открыть Slipstream в трее"
LangString StartManually ${LANG_ENGLISH} "Open ${PRODUCT} from Start as a regular user. Choose a mode from the tray icon."
LangString StartManually ${LANG_RUSSIAN} "Открой ${PRODUCT} через «Пуск» от обычного пользователя. Выбери режим в меню значка в трее."
LangString LaunchFailed ${LANG_ENGLISH} "Slipstream is installed, but the tray icon could not start.$\r$\n$\r$\n$(StartManually)"
LangString LaunchFailed ${LANG_RUSSIAN} "Slipstream установлен, но открыть значок в трее не удалось.$\r$\n$\r$\n$(StartManually)"
LangString WrongCPU ${LANG_ENGLISH} "This installer requires Windows on ${ARCH}."
LangString WrongCPU ${LANG_RUSSIAN} "Эта сборка предназначена для Windows на ${ARCH}."
LangString Conflict ${LANG_ENGLISH} "Cannot confirm ownership of the installation folder, files, Start menu shortcut or uninstall entry. Check $INSTDIR before trying again."
LangString Conflict ${LANG_RUSSIAN} "Не удалось подтвердить, что папка, файлы, ярлык или запись удаления принадлежат приложению. Проверь $INSTDIR перед повторной попыткой."
LangString Busy ${LANG_ENGLISH} "Files are in use or unavailable. Close ${PRODUCT} and other copies of this installer, then try again."
LangString Busy ${LANG_RUSSIAN} "Файлы заняты или недоступны. Закрой ${PRODUCT} и другие копии установщика, затем повтори попытку."
LangString Failed ${LANG_ENGLISH} "Could not finish writing files or the uninstall entry. Check access to $INSTDIR and free disk space."
LangString Failed ${LANG_RUSSIAN} "Не удалось записать файлы или сведения об удалении. Проверь доступ к $INSTDIR и свободное место на диске."
LangString LoginFailed ${LANG_ENGLISH} "Could not check or remove Slipstream's startup entry. Check access to your startup settings and try uninstalling again."
LangString LoginFailed ${LANG_RUSSIAN} "Не удалось проверить или удалить запись автозапуска Slipstream. Проверь доступ к настройкам автозапуска и повтори удаление."

Var Existing
Var ExistingDriver
Var CreatedDriver
Var LinkID
Var FilesID
Var CreatedLink
Var SetupMutex
Var InstalledID

!macro Stop reason
  MessageBox MB_ICONSTOP|MB_OK "$(${reason})" /SD IDOK
  SetErrorLevel 2
  Abort
!macroend

; Only these private files are owned. Keep the startable app last so
; its dependencies are installed before the executable becomes visible.
!macro Files action with_driver
  !insertmacro ${action} "slipstream-windows-system.exe" 1
  !insertmacro ${action} "slipstream-windows-preview.exe" 2
  !insertmacro ${action} "wintun.dll" 3
  !insertmacro ${action} "wintun-0.14.1.zip" 4
  !insertmacro ${action} "LICENSE.txt" 5
  !insertmacro ${action} "SLIPSTREAM-LICENSE.txt" 6
  !insertmacro ${action} "THIRD_PARTY_NOTICES.md" 7
  !insertmacro ${action} "zapret-LICENSE.txt" 8
  ; Previous desktop packages contained only the root files, in this order.
  ${If} ${with_driver} == 1
    !insertmacro ${action} "media-driver\WinDivert.dll" 9
    !insertmacro ${action} "media-driver\WinDivert64.sys" 10
    !insertmacro ${action} "media-driver\LICENSE" 11
  ${EndIf}
  !insertmacro ${action} "${REMOVE}" 12
  !insertmacro ${action} "${CLIENT}" 13
!macroend

!macro AddIdentity name index
  Push "$R0\${name}"
  Call ${ID_PREFIX}Identity
  IfErrors ${ID_FAIL}
  StrCpy $FilesID "$FilesID|$0"
!macroend

!macro CheckFiles prefix dir fail with_driver
  StrCpy $R0 "${dir}"
  ${If} ${with_driver} == 1
    ; Check the parent too. FILE_FLAG_OPEN_REPARSE_POINT protects only a leaf.
    StrCpy $0 "$R0\media-driver"
    System::Call 'kernel32::GetFileAttributesW(w r0) i.r0'
    IntOp $0 $0 & 0x410
    ${IfNot} $0 = 0x10
      Goto ${fail}
    ${EndIf}
  ${EndIf}
  StrCpy $FilesID ""
  !define ID_PREFIX "${prefix}"
  !define ID_FAIL "${fail}"
  !insertmacro Files AddIdentity ${with_driver}
  ; Never accept a truncated identity with the longer package.
  StrLen $0 $FilesID
  IntOp $0 $0 + 1
  ${If} $0 >= ${NSIS_MAX_STRLEN}
    Goto ${fail}
  ${EndIf}
  !undef ID_PREFIX
  !undef ID_FAIL
!macroend

; Check file identity and exclusive write/delete access without changing the file.
; The caller passes a filename on the stack and receives an identity in $0.
!macro Common prefix
Function ${prefix}Identity
  Pop $0
  ; OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT. A running image denies write access.
  System::Call 'kernel32::CreateFileW(w r0, i 0xC0010000, i 0, p 0, i 3, i 0x200000, p 0) p.r1'
  ${If} $1 == -1
    Goto unavailable
  ${EndIf}
  System::Alloc 52
  Pop $2
  System::Call 'kernel32::GetFileInformationByHandle(p r1, p r2) i.r3'
  System::Call 'kernel32::CloseHandle(p r1)'
  ${If} $3 == 0
    System::Free $2
    Goto unavailable
  ${EndIf}
  ; BY_HANDLE_FILE_INFORMATION: attributes, skip creation/access, last write,
  ; volume serial, size, link count and file index. Never follow a reparse point.
  System::Call '*$2(i.r1, &v16, i.r3, i.r4, i.r5, i.r6, i.r7, i.r8, i.r9, i.r0)'
  System::Free $2
  IntOp $1 $1 & 0x410
  ${If} $1 != 0
  ${OrIf} $8 != 1
    Goto unavailable
  ${EndIf}
  StrCpy $0 "$5:$9:$0:$3:$4:$6:$7"
  ClearErrors
  Return
unavailable:
  SetErrors
FunctionEnd

Function ${prefix}Check
  ; Override /D= and _?=. Never obtain a destination from the registry.
  SetShellVarContext current
  SetRegView 64
  StrCpy $INSTDIR "$LOCALAPPDATA\${PRODUCT}"
  ${If} $LOCALAPPDATA == ""
  ${OrIf} $SMPROGRAMS == ""
    !insertmacro Stop Failed
  ${EndIf}
  ; The tray, setup and uninstaller share the same per-session mutex.
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\Slipstream-Desktop-x64") p.r0 ?e'
  Pop $1
  ${If} $0 == 0
  ${OrIf} $1 == 183
    !insertmacro Stop Busy
  ${EndIf}

  StrCpy $SetupMutex $0
  StrCpy $ExistingDriver 0
  StrCpy $CreatedDriver 0

  ; Distinguish a missing key from an unreadable or unrelated one.
  System::Call 'advapi32::RegOpenKeyExW(p 0x80000001, w "${KEY}", i 0, i 0x20119, *p .r1) i.r0'
  ${If} $0 == 2
    StrCpy $Existing 0
  ${ElseIf} $0 == 0
    System::Call 'advapi32::RegCloseKey(p r1)'
    StrCpy $Existing 1
    ReadRegStr $0 HKCU "${KEY}" "InstallLocation"
    ReadRegStr $1 HKCU "${KEY}" "DisplayName"
    ReadRegStr $2 HKCU "${KEY}" "UninstallString"
    ${If} $0 != $INSTDIR
    ${OrIf} $1 != "${PRODUCT}"
    ${OrIf} $2 != '"$INSTDIR\${REMOVE}"'
      !insertmacro Stop Conflict
    ${EndIf}
    StrCpy $0 $INSTDIR
    System::Call 'kernel32::GetFileAttributesW(w r0) i.r0'
    IntOp $0 $0 & 0x410
    ; LogicLib != compares strings. IntOp renders FILE_ATTRIBUTE_DIRECTORY as 16.
    ${IfNot} $0 = 0x10
      !insertmacro Stop Conflict
    ${EndIf}
    ; A legacy installation is eligible only when its ten original identities
    ; match and the new directory is absent. Never adopt a pre-existing tree.
    StrCpy $0 "$INSTDIR\media-driver"
    System::Call 'kernel32::GetFileAttributesW(w r0) i.r0 ?e'
    Pop $1
    ${If} $0 != -1
      StrCpy $ExistingDriver 1
    ${ElseIf} $1 != 2
      !insertmacro Stop Conflict
    ${EndIf}
    !insertmacro CheckFiles "${prefix}" "$INSTDIR" busy $ExistingDriver
    ReadRegStr $0 HKCU "${KEY}" "FilesID"
    ${If} $0 != $FilesID
      !insertmacro Stop Conflict
    ${EndIf}
  ${Else}
    !insertmacro Stop Conflict
  ${EndIf}

  StrCpy $LinkID ""
  StrCpy $0 "${LINK}"
  System::Call 'kernel32::GetFileAttributesW(w r0) i.r1 ?e'
  Pop $2
  ${If} $1 != -1
    ${If} $Existing == 0
      !insertmacro Stop Conflict
    ${EndIf}
    Push "$0"
    Call ${prefix}Identity
    IfErrors busy
    ReadRegStr $LinkID HKCU "${KEY}" "LinkID"
    ${If} $0 != $LinkID
      !insertmacro Stop Conflict
    ${EndIf}
  ${ElseIf} $2 != 2
  ${AndIf} $2 != 3
    !insertmacro Stop Conflict
  ${EndIf}
  Return
busy:
  !insertmacro Stop Busy
FunctionEnd
!macroend
!insertmacro Common ""
!insertmacro Common "un."

Function PrepareFinish
  ; An inherited elevated token is unsuitable for a per-user tray.
  StrCpy $0 1
  System::Call 'shell32::IsUserAnAdmin() i.r0'
  StrCmp $0 0 done
  ${NSD_Uncheck} $mui.FinishPage.Run
  ShowWindow $mui.FinishPage.Run ${SW_HIDE}
  ${NSD_SetText} $mui.FinishPage.Text "$(StartManually)"
  ${NSD_SetFocus} $mui.Button.Next
done:
FunctionEnd

Function LaunchTray
  ; Called only for a checked box on Finish. Recheck the installed files
  ; in case the wizard was left open, then hand the mutex to the tray.
  IfSilent done
  StrCmp $InstalledID "" done
  StrCpy $0 1
  System::Call 'shell32::IsUserAnAdmin() i.r0'
  StrCmp $0 0 0 failed
  !insertmacro CheckFiles "" "$INSTDIR" failed 1
  StrCmp $FilesID $InstalledID 0 failed
  StrCpy $0 $SetupMutex
  System::Call 'kernel32::CloseHandle(p r0) i.r1'
  StrCpy $SetupMutex ""
  StrCmp $1 1 0 failed
  ClearErrors
  Exec '"$INSTDIR\${CLIENT}"'
  IfErrors failed done
failed:
  ; Opening the tray is optional. Leave the accepted installation intact.
  MessageBox MB_ICONEXCLAMATION|MB_OK "$(LaunchFailed)" /SD IDOK
  ClearErrors
done:
FunctionEnd

Function .onInit
  ${IfNot} ${IsNativeAMD64}
    !insertmacro Stop WrongCPU
  ${EndIf}
FunctionEnd

Function un.onInit
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\${PRODUCT}"
FunctionEnd

!macro RemoveRegistration
  DeleteRegValue HKCU "${KEY}" "DisplayName"
  DeleteRegValue HKCU "${KEY}" "DisplayVersion"
  DeleteRegValue HKCU "${KEY}" "InstallLocation"
  DeleteRegValue HKCU "${KEY}" "UninstallString"
  DeleteRegValue HKCU "${KEY}" "QuietUninstallString"
  DeleteRegValue HKCU "${KEY}" "DisplayIcon"
  DeleteRegValue HKCU "${KEY}" "NoModify"
  DeleteRegValue HKCU "${KEY}" "NoRepair"
  DeleteRegValue HKCU "${KEY}" "LinkID"
  DeleteRegValue HKCU "${KEY}" "FilesID"
  DeleteRegKey /ifempty HKCU "${KEY}"
!macroend

!macro Extract name index
  !if "${name}" == "${REMOVE}"
    WriteUninstaller "${STAGE}\${name}"
  !else
    File "/oname=${name}" "${name}"
  !endif
  IfErrors cleanup
!macroend

!macro Backup name index
  Rename "$INSTDIR\${name}" "${STAGE}\old-${index}"
  IfErrors restore
!macroend

Var Moved
Var PreviousVersion
Var PreviousLink

!macro Place name index
  Rename "${STAGE}\${name}" "$INSTDIR\${name}"
  IfErrors undo
  StrCpy $Moved ${index}
!macroend

!macro Undo name index
  ${If} $Moved >= ${index}
    Rename "$INSTDIR\${name}" "${STAGE}\${name}"
  ${EndIf}
!macroend

!macro Restore name index
  ; A failed rename leaves the backup intact for recovery.
  Rename "${STAGE}\old-${index}" "$INSTDIR\${name}"
!macroend

!macro DiscardOld name index
  Delete "${STAGE}\old-${index}"
!macroend

!macro DiscardNew name index
  Delete "${STAGE}\${name}"
!macroend

Section
  Call Check
  ${If} $Existing == 0
    ; Atomic creation refuses even an empty foreign directory or junction.
    StrCpy $0 "$INSTDIR"
    System::Call 'kernel32::CreateDirectoryW(w r0, p 0) i.r1'
    ${If} $1 == 0
      !insertmacro Stop Conflict
    ${EndIf}
  ${EndIf}
  StrCpy $0 "${STAGE}"
  System::Call 'kernel32::CreateDirectoryW(w r0, p 0) i.r1'
  StrCmp $1 0 failed
  ClearErrors
  SetOutPath "${STAGE}"
  IfErrors cleanup_stage
  StrCpy $0 "${STAGE}\media-driver"
  System::Call 'kernel32::CreateDirectoryW(w r0, p 0) i.r1'
  StrCmp $1 0 cleanup_stage
  SetOverwrite off
  !insertmacro Files Extract 1
  !insertmacro CheckFiles "" "${STAGE}" cleanup 1
  SetOutPath "$INSTDIR"
  IfErrors cleanup
  ${If} $ExistingDriver == 0
    StrCpy $0 "$INSTDIR\media-driver"
    System::Call 'kernel32::CreateDirectoryW(w r0, p 0) i.r1'
    StrCmp $1 0 cleanup
    StrCpy $CreatedDriver 1
  ${EndIf}
  StrCpy $Moved 0
  ${If} $Existing == 1
    ReadRegStr $PreviousVersion HKCU "${KEY}" "DisplayVersion"
    ReadRegStr $PreviousLink HKCU "${KEY}" "LinkID"
    ClearErrors
    !insertmacro Files Backup $ExistingDriver
  ${EndIf}
  !insertmacro Files Place 1
  ${If} $LinkID == ""
    CreateShortcut "${LINK}" "$INSTDIR\${CLIENT}" "" "$INSTDIR\${REMOVE}" 0 SW_SHOWNORMAL "" "${PRODUCT}"
    IfErrors undo
    StrCpy $CreatedLink 1
    Push "${LINK}"
    Call Identity
    IfErrors undo_link
    StrCpy $LinkID $0
  ${EndIf}

  ClearErrors
  ${If} $Existing == 0
    WriteRegStr HKCU "${KEY}" "DisplayName" "${PRODUCT}"
    WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${KEY}" "DisplayIcon" '"$INSTDIR\${REMOVE}",0'
    WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\${REMOVE}"'
    WriteRegStr HKCU "${KEY}" "QuietUninstallString" '"$INSTDIR\${REMOVE}" /S'
    WriteRegDWORD HKCU "${KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
  ${EndIf}
  ${If} $CreatedLink == 1
    WriteRegStr HKCU "${KEY}" "LinkID" "$LinkID"
  ${EndIf}
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "${VERSION} (${ARCH})"
  IfErrors undo_registration
  WriteRegStr HKCU "${KEY}" "FilesID" "$FilesID"
  IfErrors undo_registration
  ${If} $Existing == 1
    !insertmacro Files DiscardOld $ExistingDriver
  ${EndIf}
  RMDir "${STAGE}\media-driver"
  RMDir "${STAGE}"
  StrCpy $InstalledID $FilesID
  Goto done

undo_registration:
  ${If} $Existing == 0
    !insertmacro RemoveRegistration
  ${Else}
    WriteRegStr HKCU "${KEY}" "DisplayVersion" "$PreviousVersion"
    WriteRegStr HKCU "${KEY}" "LinkID" "$PreviousLink"
  ${EndIf}
undo_link:
  ${If} $CreatedLink == 1
    Delete "${LINK}"
  ${EndIf}
undo:
  !insertmacro Files Undo 1
restore:
  ${If} $Existing == 1
    !insertmacro Files Restore $ExistingDriver
  ${EndIf}
cleanup:
  SetOutPath "$LOCALAPPDATA"
  !insertmacro Files DiscardNew 1
  RMDir "${STAGE}\media-driver"
  ${If} $CreatedDriver == 1
    RMDir "$INSTDIR\media-driver"
  ${EndIf}
cleanup_stage:
  SetOutPath "$LOCALAPPDATA"
  RMDir "${STAGE}"
failed:
  ${If} $Existing == 0
    RMDir "$INSTDIR"
  ${EndIf}
  !insertmacro Stop Failed
done:
SectionEnd

Function un.RemoveLogin
  ; Keep the 64-bit Run key open for the check, deletion and confirmation.
  ; A read-only key is fine when the value is absent or belongs to someone else.
  System::Call 'advapi32::RegOpenKeyExW(p 0x80000001, w "${RUN_KEY}", i 0, i 0x103, *p .r1) i.r0'
  ${If} $0 == 5
    System::Call 'advapi32::RegOpenKeyExW(p 0x80000001, w "${RUN_KEY}", i 0, i 0x101, *p .r1) i.r0'
  ${EndIf}
  StrCmp $0 2 done
  StrCmp $0 0 0 failed
  ; ReadRegStr alone also accepts REG_EXPAND_SZ and stops at embedded NULs.
  ; Match the tray's REG_SZ type and full UTF-16 byte count, including NUL.
  System::Call 'advapi32::RegQueryValueExW(p r1, w "SlipstreamDesktop", p 0, *i .r2, p 0, *i .r3) i.r0'
  StrCmp $0 2 close
  StrCmp $0 0 0 close_failed
  StrCmp $2 1 0 close
  StrCpy $4 '"$INSTDIR\${CLIENT}" --login'
  StrLen $5 $4
  IntOp $5 $5 + 1
  IntOp $5 $5 * 2
  StrCmp $3 $5 0 close
  ClearErrors
  ReadRegStr $0 HKCU "${RUN_KEY}" "SlipstreamDesktop"
  IfErrors close_failed
  StrCmpS $0 $4 0 close
  System::Call 'advapi32::RegDeleteValueW(p r1, w "SlipstreamDesktop") i.r0'
  StrCmp $0 0 0 close_failed
  System::Call 'advapi32::RegQueryValueExW(p r1, w "SlipstreamDesktop", p 0, p 0, p 0, *i .r3) i.r0'
  StrCmp $0 2 close close_failed
close_failed:
  System::Call 'advapi32::RegCloseKey(p r1)'
failed:
  SetErrors
  Return
close:
  System::Call 'advapi32::RegCloseKey(p r1)'
done:
  ClearErrors
FunctionEnd

Section "Uninstall"
  Call un.Check
  ${If} $Existing != 1
  ${OrIf} $ExistingDriver != 1
    !insertmacro Stop Conflict
  ${EndIf}
  SetOutPath "$LOCALAPPDATA"
  StrCpy $0 "${STAGE}"
  System::Call 'kernel32::CreateDirectoryW(w r0, p 0) i.r1'
  StrCmp $1 0 busy
  ClearErrors
  !insertmacro Files Backup $ExistingDriver
  ${If} $LinkID != ""
    Rename "${LINK}" "${STAGE}\old-link"
    IfErrors restore
  ${EndIf}
  Call un.RemoveLogin
  IfErrors restore_login
  !insertmacro RemoveRegistration
  ClearErrors
  ${If} $LinkID != ""
    Delete "${STAGE}\old-link"
  ${EndIf}
  !insertmacro Files DiscardOld $ExistingDriver
  IfErrors busy
  RMDir "${STAGE}"
  RMDir "$INSTDIR\media-driver"
  RMDir "$INSTDIR"
  ClearErrors
  ReadRegStr $0 HKCU "${KEY}" "InstallLocation"
  ${If} $0 != ""
    !insertmacro Stop Failed
  ${EndIf}
  ClearErrors
  Goto done
restore_login:
  ${If} $LinkID != ""
    Rename "${STAGE}\old-link" "${LINK}"
  ${EndIf}
  !insertmacro Files Restore $ExistingDriver
  RMDir "${STAGE}"
  !insertmacro Stop LoginFailed
restore:
  !insertmacro Files Restore $ExistingDriver
  RMDir "${STAGE}"
busy:
  !insertmacro Stop Busy
done:
SectionEnd
