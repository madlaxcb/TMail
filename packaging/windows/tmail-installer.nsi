Unicode true

!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "0.1.0-rc1"
!endif

!ifndef STAGE_DIR
  !define STAGE_DIR "..\..\.cache\pkg-stage\win-nsis"
!endif

!ifndef OUT_FILE
  !define OUT_FILE "..\..\dist\tmail-v0.1.0-rc1-windows-amd64-setup.exe"
!endif

!ifndef ICON_FILE
  !define ICON_FILE "tmail.ico"
!endif

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Tmail"
!define APP_KEY "Software\Tmail"

Name "Tmail ${VERSION}"
Icon "${ICON_FILE}"
UninstallIcon "${ICON_FILE}"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Tmail"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
ShowInstDetails show
ShowUnInstDetails show

Page directory
Page instfiles

UninstPage uninstConfirm
UninstPage instfiles

; Extracts the installation directory from a legacy UninstallString such as:
;   "D:\Apps\Tmail\Uninstall.exe"
;   "D:\Apps\Tmail\Uninstall.exe" /S
;   D:\Apps\Tmail\Uninstall.exe
Function ExtractDirFromUninstallString
  Exch $0
  Push $1
  Push $2
  StrCpy $1 $0 1
  ${If} $1 == '"'
    StrCpy $0 $0 "" 1
    StrCpy $2 0
    ${Do}
      StrCpy $1 $0 1 $2
      ${If} $1 == ""
        ${ExitDo}
      ${EndIf}
      ${If} $1 == '"'
        StrCpy $0 $0 $2
        ${ExitDo}
      ${EndIf}
      IntOp $2 $2 + 1
    ${Loop}
  ${EndIf}
  ${If} $0 != ""
    ${GetParent} $0 $0
  ${EndIf}
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

Function .onInit
  ; Respect explicit /D=<dir> command-line override above all registry history.
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/D=" $1
  ${Unless} ${Errors}
    Return
  ${EndUnless}

  ; If InstallLocation already exists in HKCU, NSIS InstallDirRegKey populated $INSTDIR.
  ReadRegStr $0 HKCU "${UNINST_KEY}" "InstallLocation"
  ${If} $0 != ""
    Return
  ${EndIf}

  ; Legacy fallback 1: HKCU Software\Tmail\InstallDir
  ReadRegStr $0 HKCU "${APP_KEY}" "InstallDir"

  ; Legacy fallback 2: HKCU UninstallString from v0.1.0-rc1 through v2.1.0
  ${If} $0 == ""
    ReadRegStr $0 HKCU "${UNINST_KEY}" "UninstallString"
    ${If} $0 != ""
      Push $0
      Call ExtractDirFromUninstallString
      Pop $0
    ${EndIf}
  ${EndIf}

  ; Legacy fallback 3: HKLM InstallLocation / UninstallString
  ${If} $0 == ""
    ReadRegStr $0 HKLM "${UNINST_KEY}" "InstallLocation"
  ${EndIf}
  ${If} $0 == ""
    ReadRegStr $0 HKLM "${UNINST_KEY}" "UninstallString"
    ${If} $0 != ""
      Push $0
      Call ExtractDirFromUninstallString
      Pop $0
    ${EndIf}
  ${EndIf}

  ; Normalize trailing backslash (except drive root like C:\)
  ${If} $0 != ""
    StrLen $1 $0
    ${If} $1 > 3
      StrCpy $2 $0 1 -1
      ${If} $2 == "\"
        StrCpy $0 $0 -1
      ${EndIf}
    ${EndIf}
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd

Section "Tmail Core" SecCore
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\tmail-desktop.exe"
!ifdef PACKAGE_ICED
  File "${STAGE_DIR}\tmail-desktop-iced.exe"
!endif
  File "${STAGE_DIR}\tmail-content-worker.exe"
  File "${STAGE_DIR}\LICENSE"
  File "${STAGE_DIR}\THIRD_PARTY_NOTICES.md"
  File "${STAGE_DIR}\RELEASE-NOTES.md"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\Tmail"
  CreateShortCut "$SMPROGRAMS\Tmail\Tmail.lnk" "$INSTDIR\tmail-desktop.exe"
!ifdef PACKAGE_ICED
  CreateShortCut "$SMPROGRAMS\Tmail\Tmail (Software CPU).lnk" "$INSTDIR\tmail-desktop-iced.exe"
!endif
  CreateShortCut "$SMPROGRAMS\Tmail\Uninstall Tmail.lnk" "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "${APP_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "Tmail ${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\tmail-desktop.exe,0"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "Tmail Project"
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$SMPROGRAMS\Tmail\Tmail.lnk"
  Delete "$SMPROGRAMS\Tmail\Tmail (Software CPU).lnk"
  Delete "$SMPROGRAMS\Tmail\Uninstall Tmail.lnk"
  RMDir "$SMPROGRAMS\Tmail"

  Delete "$INSTDIR\tmail-desktop.exe"
  Delete "$INSTDIR\tmail-desktop-iced.exe"
  Delete "$INSTDIR\tmail-content-worker.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\RELEASE-NOTES.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${UNINST_KEY}"
  DeleteRegValue HKCU "${APP_KEY}" "InstallDir"
  DeleteRegKey /ifempty HKCU "${APP_KEY}"
SectionEnd
