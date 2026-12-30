!define MUI_WELCOMEFINISHPAGE_BITMAP_STRETCH AspectFitHeight
!define MUI_HEADERIMAGE_BITMAP_STRETCH AspectFitHeight

; Останавливаем службу и ждём: `net stop` возвращается, только когда она завершилась
; и сама сняла туннель. Затем добиваем ТОЛЬКО ядра из папки установки — sing-box.exe
; других VPN-клиентов не трогаем.
!macro CLONET_STOP_ALL
  nsExec::ExecToLog 'net stop ClonetVpnService /y'
  Pop $0
  nsExec::ExecToLog 'net stop "AmneziaWGTunnel$$clonet-awg" /y'
  Pop $0
  nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-Process clonet-service,sing-box,awg-wireproxy,amneziawg -ErrorAction SilentlyContinue | Where-Object { $$_.Path -like '$INSTDIR\*' } | Stop-Process -Force"`
  Pop $0
  Sleep 400
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro CLONET_STOP_ALL
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Удалять и сразу создавать службу нельзя: Windows помечает её «на удаление» и
  ; создание молча не срабатывает. Поэтому существующую только перенастраиваем.
  ; Код 1072 — старый удалятор ещё не отпустил службу: ждём и повторяем.
  StrCpy $1 0
  ${DoWhile} $1 < 15
    nsExec::ExecToLog 'sc query ClonetVpnService'
    Pop $0
    ${If} $0 == 0
      StrCpy $2 "config"
    ${Else}
      StrCpy $2 "create"
    ${EndIf}
    nsExec::ExecToLog 'sc $2 ClonetVpnService binPath= "\"$INSTDIR\cores\clonet-service.exe\"" start= auto DisplayName= "Clonet One Service"'
    Pop $0
    ${If} $0 == 0
      ${ExitDo}
    ${EndIf}
    Sleep 1000
    IntOp $1 $1 + 1
  ${Loop}
  nsExec::ExecToLog 'sc description ClonetVpnService "Фоновая служба Clonet One для запуска туннеля без запроса прав администратора"'
  Pop $0
  ; Если служба упала — Windows поднимет её сама.
  nsExec::ExecToLog 'sc failure ClonetVpnService reset= 86400 actions= restart/2000/restart/5000/restart/15000'
  Pop $0
  nsExec::ExecToLog 'sc failureflag ClonetVpnService 1'
  Pop $0
  nsExec::ExecToLog 'sc start ClonetVpnService'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CLONET_STOP_ALL
  nsExec::ExecToLog 'sc delete "AmneziaWGTunnel$$clonet-awg"'
  Pop $0
  nsExec::ExecToLog 'sc delete ClonetVpnService'
  Pop $0
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Clonet One"
  ; Конфиги с ключами и журналы службы не должны оставаться после удаления.
  ReadEnvStr $0 PROGRAMDATA
  ${If} $0 != ""
    RMDir /r "$0\ClonetVpn"
  ${EndIf}
!macroend
