Unicode true
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma
CRCCheck force

!include "MUI2.nsh"
!include "x64.nsh"

!define PRODUCT "Slipstream Browser Preview"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\SlipstreamBrowserPreview"
!define CLIENT "slipstream-windows-preview.exe"
!define STATUS "slipstream-windows-status.exe"
!define REMOVE "Uninstall.exe"
!define LINK "$SMPROGRAMS\${PRODUCT}.lnk"
!define STAGE "$INSTDIR\.setup"

Name "${PRODUCT}"
OutFile "Slipstream-Browser-Preview-${ARCH}-setup.exe"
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
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

LangString Welcome ${LANG_ENGLISH} "Install a separate browser test mode for your account. This preview does not install a service or change system network settings.$\r$\n$\r$\nClose the preview and diagnostics before reinstalling."
LangString Welcome ${LANG_RUSSIAN} "Ты установишь отдельный тестовый режим для браузера только для своей учётной записи. Службы и системные настройки сети останутся без изменений.$\r$\n$\r$\nПеред повторной установкой закрой приложение и окно диагностики."
LangString Complete ${LANG_ENGLISH} "Open ${PRODUCT} from the Start menu to try the browser test mode."
LangString Complete ${LANG_RUSSIAN} "Открой ${PRODUCT} в меню «Пуск», чтобы проверить работу сайтов в тестовом режиме."
LangString WrongCPU ${LANG_ENGLISH} "This installer requires Windows on ${ARCH}."
LangString WrongCPU ${LANG_RUSSIAN} "Эта сборка предназначена для Windows на ${ARCH}."
LangString Conflict ${LANG_ENGLISH} "Cannot confirm ownership of the installation folder, files, Start menu shortcut or uninstall entry. Check $INSTDIR before trying again."
LangString Conflict ${LANG_RUSSIAN} "Не удалось подтвердить, что папка, файлы, ярлык или запись удаления принадлежат приложению. Проверь $INSTDIR перед повторной попыткой."
LangString Busy ${LANG_ENGLISH} "Files are in use or unavailable. Close ${PRODUCT}, diagnostics and other copies of this installer, then try again."
LangString Busy ${LANG_RUSSIAN} "Файлы заняты или недоступны. Закрой ${PRODUCT}, диагностику и другие копии установщика, затем повтори попытку."
LangString Failed ${LANG_ENGLISH} "Could not finish writing files or the uninstall entry. Check access to $INSTDIR and free disk space."
LangString Failed ${LANG_RUSSIAN} "Не удалось записать файлы или сведения об удалении. Проверь доступ к $INSTDIR и свободное место на диске."

Var Existing
Var LinkID
Var FilesID
Var CreatedLink

!macro Stop reason
  MessageBox MB_ICONSTOP|MB_OK "$(${reason})" /SD IDOK
  SetErrorLevel 2
  Abort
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
  ; Hold this mutex until the installer process exits.
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\SlipstreamBrowserPreviewSetup") p.r0 ?e'
  Pop $1
  ${If} $0 == 0
  ${OrIf} $1 == 183
    !insertmacro Stop Busy
  ${EndIf}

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
    Push "$INSTDIR\${CLIENT}"
    Call ${prefix}Identity
    IfErrors busy
    StrCpy $FilesID $0
    Push "$INSTDIR\${STATUS}"
    Call ${prefix}Identity
    IfErrors busy
    StrCpy $FilesID "$FilesID|$0"
    Push "$INSTDIR\${REMOVE}"
    Call ${prefix}Identity
    IfErrors busy
    StrCpy $FilesID "$FilesID|$0"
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

Function .onInit
  !if "${ARCH}" == "arm64"
    ${IfNot} ${IsNativeARM64}
  !else
    ${IfNot} ${IsNativeAMD64}
  !endif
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
  IfErrors cleanup
  SetOverwrite off
  File "${CLIENT}"
  File "${STATUS}"
  WriteUninstaller "${STAGE}\${REMOVE}"
  IfErrors cleanup
  Push "${STAGE}\${CLIENT}"
  Call Identity
  IfErrors cleanup
  StrCpy $FilesID $0
  Push "${STAGE}\${STATUS}"
  Call Identity
  IfErrors cleanup
  StrCpy $FilesID "$FilesID|$0"
  Push "${STAGE}\${REMOVE}"
  Call Identity
  IfErrors cleanup
  StrCpy $FilesID "$FilesID|$0"

  ; The staging folder is private to this setup and on the same volume.
  ; Rename never overwrites a destination. Keep old files until registration succeeds.
  SetOutPath "$INSTDIR"
  IfErrors cleanup
  ${If} $Existing == 1
    Rename "$INSTDIR\${CLIENT}" "${STAGE}\old-client"
    IfErrors cleanup
    Rename "$INSTDIR\${STATUS}" "${STAGE}\old-status"
    IfErrors restore_client
    Rename "$INSTDIR\${REMOVE}" "${STAGE}\old-remove"
    IfErrors restore_status
  ${EndIf}
  Rename "${STAGE}\${CLIENT}" "$INSTDIR\${CLIENT}"
  IfErrors restore_old
  Rename "${STAGE}\${STATUS}" "$INSTDIR\${STATUS}"
  IfErrors undo_client
  Rename "${STAGE}\${REMOVE}" "$INSTDIR\${REMOVE}"
  IfErrors undo_status
  ${If} $LinkID == ""
    CreateShortcut "${LINK}" "$INSTDIR\${CLIENT}" "" "$INSTDIR\${REMOVE}" 0 SW_SHOWNORMAL "" "${PRODUCT}"
    IfErrors undo_remove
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
  Delete "${STAGE}\old-client"
  Delete "${STAGE}\old-status"
  Delete "${STAGE}\old-remove"
  RMDir "${STAGE}"
  Goto done

undo_registration:
  ${If} $Existing == 0
    !insertmacro RemoveRegistration
  ${EndIf}
undo_link:
  ${If} $CreatedLink == 1
    Delete "${LINK}"
  ${EndIf}
undo_remove:
  Rename "$INSTDIR\${REMOVE}" "${STAGE}\${REMOVE}"
undo_status:
  Rename "$INSTDIR\${STATUS}" "${STAGE}\${STATUS}"
undo_client:
  Rename "$INSTDIR\${CLIENT}" "${STAGE}\${CLIENT}"
restore_old:
  ${If} $Existing == 1
    Rename "${STAGE}\old-remove" "$INSTDIR\${REMOVE}"
restore_status:
    Rename "${STAGE}\old-status" "$INSTDIR\${STATUS}"
restore_client:
    Rename "${STAGE}\old-client" "$INSTDIR\${CLIENT}"
  ${EndIf}
cleanup:
  SetOutPath "$LOCALAPPDATA"
  Delete "${STAGE}\${CLIENT}"
  Delete "${STAGE}\${STATUS}"
  Delete "${STAGE}\${REMOVE}"
  RMDir "${STAGE}"
failed:
  ${If} $Existing == 0
    RMDir "$INSTDIR"
  ${EndIf}
  !insertmacro Stop Failed
done:
SectionEnd

Section "Uninstall"
  Call un.Check
  ${If} $Existing != 1
    !insertmacro Stop Conflict
  ${EndIf}
  ClearErrors
  SetOutPath "$LOCALAPPDATA"
  ${If} $LinkID != ""
    Delete "${LINK}"
  ${EndIf}
  IfErrors unavailable
  Delete "$INSTDIR\${CLIENT}"
  IfErrors unavailable
  Delete "$INSTDIR\${STATUS}"
  IfErrors unavailable
  Delete "$INSTDIR\${REMOVE}"
  IfErrors unavailable
  !insertmacro RemoveRegistration
  ClearErrors
  ReadRegStr $0 HKCU "${KEY}" "InstallLocation"
  ${If} $0 != ""
    !insertmacro Stop Failed
  ${EndIf}
  ; Leave all other files, including any user-created data, untouched.
  RMDir "$INSTDIR"
  ClearErrors
  Goto done
unavailable:
  !insertmacro Stop Busy
done:
SectionEnd
