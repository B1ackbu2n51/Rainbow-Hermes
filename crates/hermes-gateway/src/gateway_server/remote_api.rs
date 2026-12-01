use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::{
    RemoteAbortRequest, RemoteClientPollQuery, RemoteClientResultRequest, RemoteConnectRequest,
    RemoteConsentRequest, RemoteExecRequest, RemoteInstallerQuery, RemoteTokenQuery,
};

impl GatewayServer {
    pub(super) async fn remote_token_create_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let session = state.remote_manager.create_token().await;
        let (primary, _) = tokio::task::spawn_blocking(Self::get_lan_ips)
            .await
            .unwrap_or_else(|_| (None, Vec::new()));
        let host_ip = primary.unwrap_or_else(|| "127.0.0.1".to_string());
        // M-10: Tatsächlicher Gateway-Port statt harter 8808
        let host_url = format!("http://{}:{}", host_ip, state.port);
        Json(json!({
            "ok": true,
            "token": session.token,
            "expires_in_seconds": session.expires_in_seconds,
            "created_at": session.created_at,
            "status": session.status,
            "recommended_server": host_url,
            "quick_command_powershell": format!(
                "irm {}/api/remote/client.ps1 | iex; Connect-Hermes -Token '{}' -Server '{}'",
                host_url, session.token, host_url
            ),
            "installer_download_url": format!(
                "{}/api/remote/installer.cmd?token={}&server={}",
                host_url, session.token, host_url
            )
        }))
    }

    pub(super) async fn remote_session_get_handler(
        State(state): State<AppState>,
        Query(query): Query<RemoteTokenQuery>,
    ) -> Json<serde_json::Value> {
        if let Some(token) = query.token {
            if let Some(sess) = state.remote_manager.get_session(&token).await {
                return Json(json!({ "ok": true, "session": sess }));
            }
            return Json(
                json!({ "ok": false, "error": "Sitzung mit angegebenem Token nicht gefunden" }),
            );
        }
        let list: Vec<serde_json::Value> = state
            .remote_manager
            .list_sessions()
            .await
            .into_iter()
            .map(|s| {
                let mut val = serde_json::to_value(&s).unwrap_or(json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "token".to_string(),
                        json!(crate::env_api::redacted_preview(&s.token)),
                    );
                }
                val
            })
            .collect();
        Json(json!({ "ok": true, "sessions": list }))
    }

    pub(super) async fn remote_connect_handler(
        State(state): State<AppState>,
        Json(req): Json<RemoteConnectRequest>,
    ) -> Json<serde_json::Value> {
        match state
            .remote_manager
            .register_client(&req.token, req.hostname, req.os_info)
            .await
        {
            Ok(session) => Json(json!({
                "ok": true,
                "session": session,
                "message": "Verbindung initiiert. Bitte vor Ort bestätigen."
            })),
            Err(e) => Json(json!({ "ok": false, "error": e })),
        }
    }

    pub(super) async fn remote_consent_handler(
        State(state): State<AppState>,
        Json(req): Json<RemoteConsentRequest>,
    ) -> Json<serde_json::Value> {
        match state
            .remote_manager
            .grant_consent(&req.token, req.approved)
            .await
        {
            Ok(session) => Json(json!({
                "ok": true,
                "session": session,
                "message": if req.approved { "Zustimmung erteilt. Agent aktiv." } else { "Verbindung abgelehnt." }
            })),
            Err(e) => Json(json!({ "ok": false, "error": e })),
        }
    }

    pub(super) async fn remote_abort_handler(
        State(state): State<AppState>,
        Json(req): Json<RemoteAbortRequest>,
    ) -> Json<serde_json::Value> {
        let reason = req
            .reason
            .unwrap_or_else(|| "Not-Aus durch Benutzer betätigt".to_string());
        match state
            .remote_manager
            .abort_session(&req.token, &reason)
            .await
        {
            Ok(session) => Json(json!({
                "ok": true,
                "session": session,
                "message": "Sitzung sofort getrennt und abgewürgt."
            })),
            Err(e) => Json(json!({ "ok": false, "error": e })),
        }
    }

    pub(super) async fn remote_exec_handler(
        State(state): State<AppState>,
        Json(req): Json<RemoteExecRequest>,
    ) -> Json<serde_json::Value> {
        let sess_opt = state.remote_manager.get_session(&req.token).await;
        let sess = match sess_opt {
            Some(s) => s,
            None => {
                return Json(
                    json!({ "ok": false, "error": "Ungültiger Token oder Sitzung abgelaufen", "code": 1 }),
                );
            }
        };

        if sess.status != SessionStatus::Active || !sess.consent_granted {
            return Json(json!({
                "ok": false,
                "error": "Ausführung verweigert: Zielrechner ist nicht aktiv autorisiert oder Freigabe fehlt.",
                "code": 1
            }));
        }

        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        if let Some(reason) = guardrails.destructive_block_reason(&req.cmd) {
            let _ = state.db.record_audit_event(
                None,
                "remote_exec",
                "blocked",
                Some("remote_exec"),
                Some("dangerous"),
                &format!("Remote-Befehl blockiert: {reason}"),
            );
            return Json(json!({ "ok": false, "error": reason, "code": -1 }));
        }
        if let Some(reason) = guardrails.command_blocked_path_reason(&req.cmd) {
            let _ = state.db.record_audit_event(
                None,
                "remote_exec",
                "blocked",
                Some("remote_exec"),
                Some("dangerous"),
                &format!("Remote-Pfad blockiert: {reason}"),
            );
            return Json(json!({ "ok": false, "error": reason, "code": -1 }));
        }
        if let Some(ref d) = req.dir
            && !d.trim().is_empty()
            && guardrails.path_blocked(d)
        {
            return Json(json!({
                "ok": false,
                "error": format!("Remote-Arbeitsverzeichnis ist gesperrt: {}", d),
                "code": -1
            }));
        }
        let _ = state.db.record_audit_event(
            None,
            "remote_exec",
            "queued",
            Some("remote_exec"),
            Some("mutating"),
            &format!(
                "Remote-Befehl eingereiht ({}): {}",
                crate::env_api::redacted_preview(&req.token),
                req.cmd.chars().take(160).collect::<String>()
            ),
        );

        match state
            .remote_manager
            .queue_command(&req.token, &req.cmd, req.dir)
            .await
        {
            Ok((_cmd_id, rx)) => {
                match tokio::time::timeout(std::time::Duration::from_secs(30), rx).await {
                    Ok(Ok(res)) => {
                        let _ = state.event_bus.send(
                            json!({
                                "event": "remote_exec_finished",
                                "token": crate::env_api::redacted_preview(&req.token),
                                "exit_code": res.exit_code,
                            })
                            .to_string(),
                        );
                        Json(json!({
                            "ok": res.exit_code == 0,
                            "output": guardrails.redact_output(&res.output),
                            "code": res.exit_code
                        }))
                    }
                    Ok(Err(_)) => Json(json!({
                        "ok": false,
                        "output": "Verbindung zum Zielrechner während der Befehlsausführung unterbrochen.",
                        "code": 1
                    })),
                    Err(_) => Json(json!({
                        "ok": false,
                        "output": "Zeitüberschreitung: Zielrechner hat innerhalb von 30 Sekunden nicht geantwortet.",
                        "code": 124
                    })),
                }
            }
            Err(e) => Json(json!({ "ok": false, "error": e, "code": 1 })),
        }
    }

    pub(super) async fn remote_client_poll_handler(
        State(state): State<AppState>,
        Query(query): Query<RemoteClientPollQuery>,
    ) -> Json<serde_json::Value> {
        if let Some(cmd) = state.remote_manager.poll_command(&query.token).await {
            Json(json!({
                "ok": true,
                "has_command": true,
                "command": cmd
            }))
        } else {
            Json(json!({
                "ok": true,
                "has_command": false
            }))
        }
    }

    pub(super) async fn remote_client_result_handler(
        State(state): State<AppState>,
        Json(req): Json<RemoteClientResultRequest>,
    ) -> Json<serde_json::Value> {
        let result = crate::remote_support::RemoteCommandResult {
            id: req.command_id,
            output: req.output,
            exit_code: req.exit_code,
        };
        match state
            .remote_manager
            .complete_command(&req.token, result)
            .await
        {
            Ok(_) => Json(json!({ "ok": true })),
            Err(e) => Json(json!({ "ok": false, "error": e })),
        }
    }

    pub(super) async fn remote_installer_download_handler(
        State(state): State<AppState>,
        Query(query): Query<RemoteInstallerQuery>,
    ) -> axum::response::Response {
        let token = query
            .token
            .unwrap_or_else(|| "HERMES-DEMO-0000".to_string());
        if !is_valid_remote_token(&token) {
            return axum::response::IntoResponse::into_response((
                axum::http::StatusCode::BAD_REQUEST,
                "Ungültiger Remote-Token",
            ));
        }
        // M-10: Tatsächlicher Gateway-Port statt harter 8808 (relevant bei Port-Fallback)
        let server = match query.server {
            Some(s) => s,
            None => {
                let (primary, _) = tokio::task::spawn_blocking(Self::get_lan_ips)
                    .await
                    .unwrap_or_else(|_| (None, Vec::new()));
                let ip = primary.unwrap_or_else(|| "127.0.0.1".to_string());
                format!("http://{}:{}", ip, state.port)
            }
        };
        if !is_valid_remote_server_url(&server) {
            return axum::response::IntoResponse::into_response((
                axum::http::StatusCode::BAD_REQUEST,
                "Ungültige Server-URL",
            ));
        }

        let filename = format!("Hermes-RemoteSupport-{}.cmd", token);
        let batch_content = format!(
            r#"@echo off
chcp 65001 >nul
title Hermes Remote Support - {token}
color 0B
cls
echo =================================================================
echo    ☤  HERMES SECURE REMOTE SUPPORT - MINIMAL INSTALLER
echo =================================================================
echo.
echo  Sitzungs-Token : {token}
echo  Support-Server : {server}
echo.
echo  Dieser Assistent stellt eine sofortige, sichere Verbindung zur
echo  Hermes Support-Zentrale her, damit Ihr PC unterstuetzt werden kann.
echo.
echo  • Mit grossem grafischem NOT-AUS STOP-KNOPF auf Ihrem Bildschirm!
echo  • Volle Transparenz: Jede Aktion wird in Echtzeit protokolliert.
echo.
echo  Ausfuehrungsmodus waehlen:
echo   [1] Sofortige Verbindung (Einmalig, ohne Installation) - STANDARD
echo   [2] Als Minimal-Client auf diesem PC einrichten (%%LOCALAPPDATA%%\Hermes-Remote)
echo.
set /p START_MODE="Auswahl [1/2, Standard: 1]: "
if "%START_MODE%"=="2" (
set INSTALL_DIR=%LOCALAPPDATA%\Hermes-Remote
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /y "%~f0" "%INSTALL_DIR%\Hermes-RemoteSupport-{token}.cmd" >nul
echo.
echo  [OK] Minimal-Client erfolgreich gespeichert unter:
echo       %INSTALL_DIR%\Hermes-RemoteSupport-{token}.cmd
echo.
)
echo.
echo  [1/2] Starte sicheren Remote-Client mit grossem Not-Aus Stop-Knopf...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "& {{ [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $Token = '{token}'; $Server = '{server}'; irm '{server}/api/remote/client.ps1' | iex; Connect-Hermes -Token $Token -Server $Server }}"
if errorlevel 1 (
echo.
echo  [FEHLER] Verbindung konnte nicht aufgebaut werden.
echo  Pruefen Sie die Serveradresse ({server}) und die Netzwerkverbindung.
echo.
pause
)
"#,
            token = token,
            server = server
        );

        axum::response::Response::builder()
            .header(
                axum::http::header::CONTENT_TYPE,
                "application/cmd; charset=utf-8",
            )
            .header(
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", filename),
            )
            .body(axum::body::Body::from(batch_content))
            .unwrap_or_else(|_| {
                axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                )
            })
    }

    pub(super) async fn remote_client_script_handler() -> axum::response::Response {
        let script = r###"# Hermes Standalone Remote Client (PowerShell Native)
# Sicherer Fernzugriff mit expliziter Freigabe, Live-Aktivitätsanzeige, Remote Terminal & grossem Stop-Knopf
param(
[string]$Token,
[string]$Server = "http://127.0.0.1:8808"
)

function Connect-Hermes {
param([string]$Token, [string]$Server = "http://127.0.0.1:8808")

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Clear-Host
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "   ☤ HERMES SECURE REMOTE SUPPORT (STANDALONE CLIENT)" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host ""

if (-not $Token) {
    $Token = Read-Host "Bitte Einmal-Token eingeben (z. B. HERMES-XXXX-YYYY)"
}

$hostname = $env:COMPUTERNAME
$os = [System.Environment]::OSVersion.VersionString

Write-Host "[1/3] Kontaktiere Hermes Gateway ($Server)..." -ForegroundColor Gray
$body = @{ token = $Token; hostname = $hostname; os_info = $os } | ConvertTo-Json

try {
    $reg = Invoke-RestMethod -Uri "$Server/api/remote/connect" -Method Post -Body $body -ContentType "application/json"
} catch {
    Write-Host "❌ Verbindungsfehler: Gateway unter '$Server' nicht erreichbar oder ungültiger Token." -ForegroundColor Red
    Write-Host "   Stellen Sie sicher, dass Host und Ziel-PC vernetzt sind (WLAN/LAN/VPN)." -ForegroundColor Yellow
    Read-Host "Drücken Sie [Enter] zum Beenden"
    return
}

if (-not $reg.ok) {
    Write-Host "❌ Token-Fehler: $($reg.error)" -ForegroundColor Red
    Read-Host "Drücken Sie [Enter] zum Beenden"
    return
}

Write-Host ""
Write-Host "-----------------------------------------------------------------" -ForegroundColor Yellow
Write-Host "⚠️  SICHERHEITSHINWEIS & ZUSTIMMUNG ERFORDERLICH" -ForegroundColor Yellow
Write-Host "Ein entfernter Hermes AI-Agent möchte Zugriff auf dieses System erhalten," -ForegroundColor White
Write-Host "um Diagnosebefehle und Fernunterstützung für Sie auszuführen." -ForegroundColor White
Write-Host ""
Write-Host "• Sie sehen JEDE Aktion in Echtzeit und verständlicher Sprache." -ForegroundColor Green
Write-Host "• Es wird ein GROSSER ROTER STOP-KNOPF auf Ihrem Bildschirm angezeigt!" -ForegroundColor Red
Write-Host "• Sie können die Verbindung JEDERZEIT mit Drücken von [Q] oder Klick auf Stop trennen." -ForegroundColor Green
Write-Host "-----------------------------------------------------------------" -ForegroundColor Yellow
Write-Host ""

$confirm = Read-Host "Möchten Sie die Verbindung JETZT erlauben? (J/N)"
$approved = ($confirm -eq "J" -or $confirm -eq "j" -or $confirm -eq "Y" -or $confirm -eq "y")

$consentBody = @{ token = $Token; approved = $approved } | ConvertTo-Json
try {
    $consentRes = Invoke-RestMethod -Uri "$Server/api/remote/consent" -Method Post -Body $consentBody -ContentType "application/json"
} catch {
    Write-Host "❌ Fehler beim Senden der Zustimmung." -ForegroundColor Red
    return
}

if (-not $approved) {
    Write-Host "❌ Verbindung wurde von Ihnen abgelehnt. Sitzung beendet." -ForegroundColor Red
    Read-Host "Drücken Sie [Enter] zum Beenden"
    return
}

Write-Host ""
Write-Host "✔ Verbindung AKTIV! Hermes Agent ist verbunden." -ForegroundColor Green
Write-Host "   [STOPP] Klicken Sie auf den roten Stop-Knopf oder drücken Sie jederzeit 'Q'." -ForegroundColor Magenta
Write-Host ""

# Initialisiere Windows Forms für den grossen Not-Aus Stop-Knopf
$guiReady = $false
$form = $null
$btnStop = $null
$lblStatus = $null
$script:emergencyStopTriggered = $false

try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Hermes Fernwartung - Not-Aus Schalter"
    $form.Size = New-Object System.Drawing.Size(460, 200)
    $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedToolWindow
    $form.TopMost = $true
    $form.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#0f172a")

    # Positioniere oben rechts auf dem Bildschirm
    $screen = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $form.Location = New-Object System.Drawing.Point(($screen.Right - 480), ($screen.Top + 24))

    # Titel-Label
    $lblHeader = New-Object System.Windows.Forms.Label
    $lblHeader.Location = New-Object System.Drawing.Point(16, 12)
    $lblHeader.Size = New-Object System.Drawing.Size(410, 24)
    $lblHeader.Font = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
    $lblHeader.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#10b981")
    $lblHeader.Text = "☤ HERMES FERNSTEUERUNG AKTIV"
    $form.Controls.Add($lblHeader)

    # Status-Label
    $lblStatus = New-Object System.Windows.Forms.Label
    $lblStatus.Location = New-Object System.Drawing.Point(16, 36)
    $lblStatus.Size = New-Object System.Drawing.Size(410, 20)
    $lblStatus.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    $lblStatus.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#94a3b8")
    $lblStatus.Text = "Verbunden mit Support-Zentrale (Token: $Token)"
    $form.Controls.Add($lblStatus)

    # GROSSER STOP-KNOPF
    $btnStop = New-Object System.Windows.Forms.Button
    $btnStop.Location = New-Object System.Drawing.Point(16, 64)
    $btnStop.Size = New-Object System.Drawing.Size(410, 68)
    $btnStop.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnStop.FlatAppearance.BorderSize = 0
    $btnStop.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#dc2626")
    $btnStop.ForeColor = [System.Drawing.Color]::White
    $btnStop.Font = New-Object System.Drawing.Font("Segoe UI", 12.5, [System.Drawing.FontStyle]::Bold)
    $btnStop.Text = "🛑 STOP: FERNSTEUERUNG SOFORT BEENDEN"
    $btnStop.Cursor = [System.Windows.Forms.Cursors]::Hand

    $btnStop.Add_Click({
        $script:emergencyStopTriggered = $true
        $btnStop.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#7f1d1d")
        $btnStop.Text = "🛑 STOPP WURDE BETÄTIGT..."
        $btnStop.Enabled = $false
        $lblStatus.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#ef4444")
        $lblStatus.Text = "Not-Aus ausgelöst! Verbindung wird augenblicklich getrennt..."
    })
    $form.Controls.Add($btnStop)

    # Fusszeile
    $lblFooter = New-Object System.Windows.Forms.Label
    $lblFooter.Location = New-Object System.Drawing.Point(16, 140)
    $lblFooter.Size = New-Object System.Drawing.Size(410, 18)
    $lblFooter.Font = New-Object System.Drawing.Font("Segoe UI", 7.5)
    $lblFooter.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#64748b")
    $lblFooter.Text = "Tipp: Sie können auch jederzeit 'Q' oder 'Esc' in der Konsole drücken."
    $form.Controls.Add($lblFooter)

    $form.Add_FormClosing({
        param($sender, $e)
        if (-not $script:emergencyStopTriggered) {
            $script:emergencyStopTriggered = $true
        }
    })

    $form.Show()
    $guiReady = $true
} catch {
    Write-Host "ℹ Grafischer Stop-Knopf konnte nicht initialisiert werden. Not-Aus via Tastatur ('Q' / 'Esc') ist aktiv." -ForegroundColor Yellow
}

Write-Host "-----------------------------------------------------------------" -ForegroundColor Green
Write-Host "   [🛑 STOP-KNOPF IST JETZT AUF IHREM BILDSCHIRM SICHTBAR]" -ForegroundColor Green
Write-Host "-----------------------------------------------------------------" -ForegroundColor Green
Write-Host ""

$seenIds = @{}
$pollCycle = 0
while ($true) {
    # GUI Events verarbeiten
    if ($guiReady -and $form -and -not $form.IsDisposed) {
        [System.Windows.Forms.Application]::DoEvents()
    }

    # Prüfe ob Not-Aus über grossen Stop-Knopf geklickt wurde
    if ($script:emergencyStopTriggered) {
        Write-Host "`n🔴 GROSSER STOP-KNOPF BETÄTIGT! Trenne Verbindung sofort..." -ForegroundColor Red
        $abortBody = @{ token = $Token; reason = "Not-Aus am Zielrechner über grossen Stop-Knopf betätigt" } | ConvertTo-Json
        try {
            Invoke-RestMethod -Uri "$Server/api/remote/abort" -Method Post -Body $abortBody -ContentType "application/json" | Out-Null
        } catch { }
        Write-Host "✔ Verbindung erfolgreich getrennt." -ForegroundColor Yellow
        Start-Sleep -Milliseconds 1200
        break
    }

    # Prüfe ob Tastatur Not-Aus ('Q' oder 'Esc') betätigt wurde
    if ([System.Console]::KeyAvailable) {
        $key = [System.Console]::ReadKey($true)
        if ($key.Key -eq [System.ConsoleKey]::Q -or $key.Key -eq [System.ConsoleKey]::Escape) {
            Write-Host "`n🔴 Not-Aus ausgelöst (Taste)! Trenne Verbindung..." -ForegroundColor Red
            $abortBody = @{ token = $Token; reason = "Not-Aus am Zielrechner durch Benutzer betätigt (Taste 'Q' / 'Esc')" } | ConvertTo-Json
            try {
                Invoke-RestMethod -Uri "$Server/api/remote/abort" -Method Post -Body $abortBody -ContentType "application/json" | Out-Null
            } catch { }
            Write-Host "✔ Verbindung erfolgreich getrennt." -ForegroundColor Yellow
            break
        }
    }
    
    # Ausstehende Remote Terminal Befehle vom Host abholen und lokal ausführen
    try {
        $pollRes = Invoke-RestMethod -Uri "$Server/api/remote/client/poll?token=$Token" -Method Get
        if ($pollRes.ok -and $pollRes.has_command -and $pollRes.command) {
            $cmdObj = $pollRes.command
            $timeNow = (Get-Date).ToString("HH:mm:ss")
            Write-Host "[$timeNow] ⚙ Führe Remote-Befehl aus: $($cmdObj.command)" -ForegroundColor Yellow
            if ($lblStatus) {
                $lblStatus.Text = "Führe Befehl aus: $($cmdObj.command)"
                [System.Windows.Forms.Application]::DoEvents()
            }

            $output = ""
            $exitCode = 0
            try {
                $pinfo = New-Object System.Diagnostics.ProcessStartInfo
                $pinfo.FileName = "cmd.exe"
                $pinfo.Arguments = "/c " + $cmdObj.command
                $pinfo.RedirectStandardOutput = $true
                $pinfo.RedirectStandardError = $true
                $pinfo.UseShellExecute = $false
                $pinfo.CreateNoWindow = $true
                if ($cmdObj.dir -and (Test-Path $cmdObj.dir)) {
                    $pinfo.WorkingDirectory = $cmdObj.dir
                }
                $proc = [System.Diagnostics.Process]::Start($pinfo)
                # M-09: Parallele Stream-Lese (verhindert Pipe-Deadlock, wenn der stderr-Puffer voll ist)
                $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
                $stderrTask = $proc.StandardError.ReadToEndAsync()
                $exited = $proc.WaitForExit(28000)
                if (-not $exited) { try { $proc.Kill() } catch {} }
                $stdout = $stdoutTask.GetAwaiter().GetResult()
                $stderr = $stderrTask.GetAwaiter().GetResult()
                $exitCode = if ($proc.HasExited) { $proc.ExitCode } else { -1 }
                $output = $stdout
                if ($stderr) {
                    if ($output) { $output += "`n" }
                    $output += $stderr
                }
                if (-not $output) { $output = "[Befehl ohne Textausgabe beendet]" }
            } catch {
                $output = "Fehler bei Ausführung: $_"
                $exitCode = 1
            }

            $timeDone = (Get-Date).ToString("HH:mm:ss")
            Write-Host "[$timeDone] ✔ Befehl beendet (Code: $exitCode). Übertrage Ausgabe..." -ForegroundColor Green
            if ($lblStatus) {
                $lblStatus.Text = "Befehl beendet. Warte auf nächste Anweisung..."
                [System.Windows.Forms.Application]::DoEvents()
            }

            $resBody = @{
                token = $Token
                command_id = $cmdObj.id
                output = $output
                exit_code = $exitCode
            } | ConvertTo-Json
            Invoke-RestMethod -Uri "$Server/api/remote/client/result" -Method Post -Body $resBody -ContentType "application/json" | Out-Null
        }
    } catch { }

    # Alle 3 Zyklen Sitzungsstatus & Audit-Log prüfen
    $pollCycle++
    if ($pollCycle -ge 3) {
        $pollCycle = 0
        try {
            $sessRes = Invoke-RestMethod -Uri "$Server/api/remote/session?token=$Token" -Method Get
            if ($sessRes.ok -and $sessRes.session) {
                if ($sessRes.session.status -eq "terminated") {
                    Write-Host "`nℹ Sitzung wurde beendet: $($sessRes.session.termination_reason)" -ForegroundColor Yellow
                    if ($lblStatus) {
                        $lblStatus.Text = "Sitzung beendet: $($sessRes.session.termination_reason)"
                    }
                    if ($btnStop) {
                        $btnStop.Enabled = $false
                        $btnStop.Text = "SITZUNG BEENDET"
                        $btnStop.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#475569")
                    }
                    [System.Windows.Forms.Application]::DoEvents()
                    Start-Sleep -Milliseconds 1500
                    break
                }
                foreach ($evt in $sessRes.session.activity_log) {
                    if (-not $seenIds.ContainsKey($evt.id)) {
                        $seenIds[$evt.id] = $true
                        $time = [DateTime]::Parse($evt.timestamp).ToLocalTime().ToString("HH:mm:ss")
                        $color = "Cyan"
                        if ($evt.level -eq "exec") { $color = "Yellow" }
                        if ($evt.level -eq "alert") { $color = "Red" }
                        if ($evt.level -eq "warning") { $color = "DarkYellow" }
                        Write-Host "[$time] $($evt.title)" -ForegroundColor $color
                        if ($evt.details) {
                            Write-Host "         ↳ $($evt.details)" -ForegroundColor Gray
                        }
                    }
                }
            }
        } catch { }
    }
    
    Start-Sleep -Milliseconds 300
}

if ($guiReady -and $form -and -not $form.IsDisposed) {
    $form.Close()
}

Write-Host "`nAuf Wiedersehen!" -ForegroundColor Gray
Read-Host "Drücken Sie [Enter] zum Schließen"
}

if ($Token) {
Connect-Hermes -Token $Token -Server $Server
} else {
Write-Host "Hermes Remote Client geladen. Starten Sie mit: Connect-Hermes -Token <TOKEN>" -ForegroundColor Green
}
"###;
        axum::response::Response::builder()
            .header(
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            )
            .body(axum::body::Body::from(script))
            .unwrap_or_else(|_| {
                axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                )
            })
    }

}

/// Validates a remote-support session token (strict ASCII `[A-Za-z0-9_-]`, 1..=64 chars)
/// to prevent HTTP header injection and Batch/PowerShell command injection.
pub(crate) fn is_valid_remote_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a remote-support server base URL (`http`/`https`, no credentials/query/fragment,
/// no whitespace, control chars, or shell/batch metacharacters).
pub(crate) fn is_valid_remote_server_url(server: &str) -> bool {
    if server.is_empty() || server.len() > 256 {
        return false;
    }
    if server.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '&' | '|' | ';' | '$' | '%' | '<' | '>' | '(' | ')' | '\\'
            )
    }) {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(server) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.host_str().is_some_and(|h| !h.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_token_validation_blocks_injection() {
        assert!(is_valid_remote_token("HERMES-DEMO-0000"));
        assert!(is_valid_remote_token("abc_123-XYZ"));
        assert!(!is_valid_remote_token(""));
        assert!(!is_valid_remote_token("tok\r\nX-Evil: 1"));
        assert!(!is_valid_remote_token("tok'; calc.exe; '"));
        assert!(!is_valid_remote_token("tok\" & calc.exe"));
        assert!(!is_valid_remote_token("tok%TEMP%"));
    }

    #[test]
    fn remote_server_url_validation_blocks_injection() {
        assert!(is_valid_remote_server_url("http://127.0.0.1:8808"));
        assert!(is_valid_remote_server_url("https://support.example.com:8443/hermes"));
        assert!(!is_valid_remote_server_url(""));
        assert!(!is_valid_remote_server_url("ftp://127.0.0.1:8808"));
        assert!(!is_valid_remote_server_url("http://127.0.0.1:8808'; calc.exe; '"));
        assert!(!is_valid_remote_server_url("http://127.0.0.1:8808?a=1"));
        assert!(!is_valid_remote_server_url("http://user@127.0.0.1:8808"));
    }
}
