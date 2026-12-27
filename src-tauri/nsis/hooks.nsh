!macro NSIS_HOOK_PREINSTALL
  nsExec::ExecToLog 'sc stop ClonetVpnService'
  nsExec::ExecToLog 'sc stop AmneziaWGTunnel$clonet-awg'
  nsExec::ExecToLog 'taskkill /F /IM sing-box.exe'
  nsExec::ExecToLog 'taskkill /F /IM clonet-service.exe'
  Sleep 500
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog 'sc stop ClonetVpnService'
  nsExec::ExecToLog 'sc delete ClonetVpnService'
  Sleep 300
  nsExec::ExecToLog 'sc create ClonetVpnService binPath= "\"$INSTDIR\cores\clonet-service.exe\"" start= auto DisplayName= "Clonet One Service"'
  nsExec::ExecToLog 'sc description ClonetVpnService "Фоновая служба Clonet One для запуска туннеля без запроса прав администратора"'
  nsExec::ExecToLog 'sc start ClonetVpnService'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'sc stop ClonetVpnService'
  nsExec::ExecToLog 'sc delete ClonetVpnService'
  nsExec::ExecToLog 'sc stop AmneziaWGTunnel$clonet-awg'
  nsExec::ExecToLog 'sc delete AmneziaWGTunnel$clonet-awg'
  nsExec::ExecToLog 'taskkill /F /IM sing-box.exe'
  nsExec::ExecToLog 'taskkill /F /IM clonet-service.exe'
  Sleep 400
!macroend
