#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::Engine;
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::{Emitter, State};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Device {
    instance_id: String,
    name: String,
    manufacturer: String,
    class: String,
    status: String,
    problem_code: u32,
    present: bool,
    parent_instance_id: Option<String>,
    location: Option<String>,
    driver_version: Option<String>,
    service: Option<String>,
    vid: Option<String>,
    pid: Option<String>,
    is_usb: bool,
    is_keyboard: bool,
    is_focus: bool,
    is_hub: bool,
    is_controller: bool,
    power_saving: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogEvent {
    timestamp: String,
    level: String,
    source: String,
    event_id: Option<u32>,
    category: String,
    message: String,
    instance_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PowerStatus {
    ac_enabled: Option<bool>,
    dc_enabled: Option<bool>,
    raw: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Finding {
    severity: String,
    title: String,
    details: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnosis {
    scanned_at: String,
    total_devices: usize,
    keyboard_count: usize,
    problem_device_count: usize,
    devices: Vec<Device>,
    events: Vec<LogEvent>,
    power: PowerStatus,
    findings: Vec<Finding>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportResult {
    path: String,
    content: String,
}

struct MonitorState {
    running: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<LogEvent>>>,
}

const SCAN_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = [Console]::OutputEncoding
function Get-DeviceValue($instanceId, $keyName) {
    try {
        $item = Get-PnpDeviceProperty -InstanceId $instanceId -KeyName $keyName -ErrorAction Stop
        return $item.Data
    } catch {
        return $null
    }
}
$all = @(Get-PnpDevice -ErrorAction SilentlyContinue)
$cimMap = @{}
foreach ($item in @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction SilentlyContinue)) {
    if ($item.PNPDeviceID) {
        $cimMap[[string]$item.PNPDeviceID] = $item
    }
}
$keyboardMap = @{}
foreach ($item in @(Get-CimInstance -ClassName Win32_Keyboard -ErrorAction SilentlyContinue)) {
    if ($item.PNPDeviceID) {
        $keyboardMap[[string]$item.PNPDeviceID] = $true
    }
}
$allMap = @{}
foreach ($item in $all) {
    if ($item.InstanceId) {
        $allMap[[string]$item.InstanceId] = $item
    }
}
$needed = @{}
$direct = @($all | Where-Object {
    $_.InstanceId -match '^(?i:USB|HID)\\' -or
    $_.Class -match '^(?i:USB|HIDClass|Keyboard)$' -or
    $_.FriendlyName -match '(?i)A4Tech|KR-3|USB Input Device|keyboard|клавиат'
})
foreach ($item in $direct) {
    $id = [string]$item.InstanceId
    $needed[$id] = $true
    $current = $id
    for ($depth = 0; $depth -lt 8; $depth++) {
        $parent = Get-DeviceValue $current 'DEVPKEY_Device_Parent'
        if ([string]::IsNullOrWhiteSpace([string]$parent)) {
            break
        }
        $parent = [string]$parent
        if ($allMap.ContainsKey($parent)) {
            $needed[$parent] = $true
        }
        $current = $parent
    }
}
$result = @()
foreach ($item in $all) {
    $id = [string]$item.InstanceId
    if (!$needed.ContainsKey($id)) {
        continue
    }
    $cim = $null
    if ($cimMap.ContainsKey($id)) {
        $cim = $cimMap[$id]
    }
    $parent = Get-DeviceValue $id 'DEVPKEY_Device_Parent'
    $location = Get-DeviceValue $id 'DEVPKEY_Device_LocationInfo'
    $driverVersion = Get-DeviceValue $id 'DEVPKEY_Device_DriverVersion'
    $manufacturer = [string]$item.Manufacturer
    if ($cim -and $cim.Manufacturer) {
        $manufacturer = [string]$cim.Manufacturer
    }
    if ([string]::IsNullOrWhiteSpace($manufacturer)) {
        $manufacturer = [string](Get-DeviceValue $id 'DEVPKEY_Device_Manufacturer')
    }
    $problem = 0
    if ($cim -and $null -ne $cim.ConfigManagerErrorCode) {
        $problem = [int]$cim.ConfigManagerErrorCode
    }
    $problemValue = Get-DeviceValue $id 'DEVPKEY_Device_ProblemCode'
    if ($null -ne $problemValue -and [int]$problemValue -gt 0) {
        $problem = [int]$problemValue
    }
    $present = $true
    if ($null -ne $item.Present) {
        $present = [bool]$item.Present
    }
    $name = [string]$item.FriendlyName
    if ([string]::IsNullOrWhiteSpace($name)) {
        $name = $id
    }
    $class = [string]$item.Class
    $isKeyboard = $keyboardMap.ContainsKey($id) -or $class -match '^(?i:Keyboard)$' -or $name -match '(?i)A4Tech|KR-3|keyboard|клавиат'
    $isFocus = $name -match '(?i)A4Tech|KR-3|USB Input Device' -or $manufacturer -match '(?i)A4Tech'
    $isUsb = $id -match '^(?i:USB)\\' -or $class -match '^(?i:USB)$'
    $isHub = $isUsb -and $name -match '(?i)hub|root|концентратор'
    $isController = $name -match '(?i)host controller|USB controller|xHCI|EHCI|OHCI|контроллер USB'
    $powerSaving = $null
    $registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $id + '\Device Parameters'
    if (Test-Path -LiteralPath $registryPath) {
        $registryData = Get-ItemProperty -LiteralPath $registryPath -ErrorAction SilentlyContinue
        $powerFlags = @()
        if ($null -ne $registryData.SelectiveSuspendEnabled) {
            $powerFlags += [int]$registryData.SelectiveSuspendEnabled
        }
        if ($null -ne $registryData.EnhancedPowerManagementEnabled) {
            $powerFlags += [int]$registryData.EnhancedPowerManagementEnabled
        }
        if ($powerFlags.Count -gt 0) {
            $powerSaving = [bool]($powerFlags -contains 1)
        }
    }
    $status = 'OK'
    if ($problem -eq 43) {
        $status = 'Code 43'
    } elseif ($problem -eq 22) {
        $status = 'Отключено'
    } elseif ($problem -gt 0) {
        $status = 'Ошибка'
    } elseif (!$present) {
        $status = 'Отключено'
    } elseif ([string]$item.Status -ne 'OK' -and ![string]::IsNullOrWhiteSpace([string]$item.Status)) {
        $status = 'Ошибка'
    }
    $vid = $null
    $pid = $null
    if ($id -match '(?i)VID_([0-9A-F]{4})') {
        $vid = $Matches[1].ToUpperInvariant()
    }
    if ($id -match '(?i)PID_([0-9A-F]{4})') {
        $pid = $Matches[1].ToUpperInvariant()
    }
    $result += [PSCustomObject]@{
        instanceId = $id
        name = $name
        manufacturer = $manufacturer
        class = $class
        status = $status
        problemCode = $problem
        present = $present
        parentInstanceId = if ($parent) { [string]$parent } else { $null }
        location = if ($location) { [string]$location } else { $null }
        driverVersion = if ($driverVersion) { [string]$driverVersion } else { $null }
        service = if ($item.Service) { [string]$item.Service } else { $null }
        vid = $vid
        pid = $pid
        isUsb = [bool]$isUsb
        isKeyboard = [bool]$isKeyboard
        isFocus = [bool]$isFocus
        isHub = [bool]$isHub
        isController = [bool]$isController
        powerSaving = $powerSaving
    }
}
$result = @($result | Sort-Object @{Expression={if ($_.isFocus) {0} elseif ($_.isKeyboard) {1} elseif ($_.isHub) {2} else {3}}}, name)
ConvertTo-Json -InputObject $result -Depth 6 -Compress
"#;

const EVENTS_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = [Console]::OutputEncoding
$items = @(Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 800 -ErrorAction SilentlyContinue | Where-Object {
    $_.ProviderName -match '(?i)Kernel-PnP|DriverFrameworks-UserMode|USB|Kernel-USB' -or
    $_.Message -match '(?i)USB|HID|A4Tech|VID_[0-9A-F]{4}|PID_[0-9A-F]{4}'
} | Select-Object -First 120)
$result = @()
foreach ($item in $items) {
    $message = [string]$item.Message
    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = [string]$item.ToXml()
    }
    $message = $message -replace '\r?\n', ' '
    if ($message.Length -gt 1800) {
        $message = $message.Substring(0, 1800)
    }
    $level = switch ([int]$item.Level) {
        1 { 'Критическая' }
        2 { 'Ошибка' }
        3 { 'Предупреждение' }
        default { 'Информация' }
    }
    $category = 'Событие USB/PnP'
    if ($message -match '(?i)descriptor|дескриптор') {
        $category = 'Ошибка дескриптора'
    } elseif ($message -match '(?i)reset|resetting|сброс') {
        $category = 'Сброс USB'
    } elseif ($message -match '(?i)not started|failed to start|не удалось запустить|не запущено') {
        $category = 'Сбой запуска устройства'
    } elseif ($message -match '(?i)disconnect|removed|отключ') {
        $category = 'Отключение устройства'
    } elseif ($item.ProviderName -match '(?i)DriverFrameworks') {
        $category = 'Сбой HID/драйвера'
    }
    $matched = [regex]::Match($message, '(?i)(?:USB|HID)\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}[^\\s,;]*')
    $result += [PSCustomObject]@{
        timestamp = $item.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff')
        level = $level
        source = [string]$item.ProviderName
        eventId = [int]$item.Id
        category = $category
        message = $message
        instanceId = if ($matched.Success) { $matched.Value } else { $null }
        recordId = [long]$item.RecordId
    }
}
ConvertTo-Json -InputObject @($result) -Depth 5 -Compress
"#;

const POWER_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = [Console]::OutputEncoding
$text = (powercfg.exe /query SCHEME_CURRENT SUB_USB USBSELECTIVESETTING 2>&1 | Out-String)
$numbers = @([regex]::Matches($text, '0x([0-9a-fA-F]{8})') | ForEach-Object { [Convert]::ToInt32($_.Groups[1].Value, 16) })
$ac = $null
$dc = $null
if ($numbers.Count -ge 2) {
    $ac = [bool]($numbers[$numbers.Count - 2] -eq 1)
    $dc = [bool]($numbers[$numbers.Count - 1] -eq 1)
}
$result = [PSCustomObject]@{
    acEnabled = $ac
    dcEnabled = $dc
    raw = $text.Trim()
}
ConvertTo-Json -InputObject $result -Depth 3 -Compress
"#;

const MONITOR_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = [Console]::OutputEncoding
$devices = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceId -match '^(?i:USB|HID)\\' -or
    $_.Class -match '^(?i:USB|HIDClass|Keyboard)$' -or
    $_.FriendlyName -match '(?i)A4Tech|KR-3|USB Input Device|keyboard|клавиат'
} | ForEach-Object {
    [PSCustomObject]@{
        instanceId = [string]$_.InstanceId
        name = [string]$_.FriendlyName
        status = [string]$_.Status
        problem = [string]$_.Problem
    }
})
$items = @(Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddMinutes(-5)} -MaxEvents 100 -ErrorAction SilentlyContinue | Where-Object {
    $_.ProviderName -match '(?i)Kernel-PnP|DriverFrameworks-UserMode|USB|Kernel-USB' -or
    $_.Message -match '(?i)USB|HID|A4Tech|VID_[0-9A-F]{4}|PID_[0-9A-F]{4}'
})
$events = @()
foreach ($item in $items) {
    $message = [string]$item.Message
    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = [string]$item.ToXml()
    }
    $message = $message -replace '\r?\n', ' '
    if ($message.Length -gt 1200) {
        $message = $message.Substring(0, 1200)
    }
    $level = switch ([int]$item.Level) {
        1 { 'Критическая' }
        2 { 'Ошибка' }
        3 { 'Предупреждение' }
        default { 'Информация' }
    }
    $category = 'Событие USB/PnP'
    if ($message -match '(?i)descriptor|дескриптор') {
        $category = 'Ошибка дескриптора'
    } elseif ($message -match '(?i)reset|resetting|сброс') {
        $category = 'Сброс USB'
    } elseif ($message -match '(?i)not started|failed to start|не удалось запустить|не запущено') {
        $category = 'Сбой запуска устройства'
    } elseif ($message -match '(?i)disconnect|removed|отключ') {
        $category = 'Отключение устройства'
    } elseif ($item.ProviderName -match '(?i)DriverFrameworks') {
        $category = 'Сбой HID/драйвера'
    }
    $matched = [regex]::Match($message, '(?i)(?:USB|HID)\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}[^\\s,;]*')
    $events += [PSCustomObject]@{
        timestamp = $item.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff')
        level = $level
        source = [string]$item.ProviderName
        eventId = [int]$item.Id
        recordId = [long]$item.RecordId
        category = $category
        message = $message
        instanceId = if ($matched.Success) { $matched.Value } else { $null }
    }
}
$result = [PSCustomObject]@{
    devices = @($devices)
    events = @($events)
}
ConvertTo-Json -InputObject $result -Depth 6 -Compress
"#;

fn now_string() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

fn run_powershell(script: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .output()
            .map_err(|error| format!("Не удалось запустить PowerShell: {error}"))?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if error.is_empty() {
                format!("PowerShell завершился с кодом {}.", output.status)
            } else {
                error
            });
        }
        let value = String::from_utf8_lossy(&output.stdout).trim().trim_start_matches('\u{feff}').to_string();
        if value.is_empty() {
            return Err("Windows не вернула данные диагностики.".to_string());
        }
        Ok(value)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = script;
        Err("Диагностика USB доступна только в Windows.".to_string())
    }
}

fn collect_devices() -> Result<Vec<Device>, String> {
    let output = run_powershell(SCAN_SCRIPT)?;
    serde_json::from_str::<Vec<Device>>(&output)
        .map_err(|error| format!("Не удалось разобрать список PnP-устройств: {error}. Ответ: {}", output.chars().take(500).collect::<String>()))
}

fn collect_events() -> Result<Vec<LogEvent>, String> {
    let output = run_powershell(EVENTS_SCRIPT)?;
    let value: Value = serde_json::from_str(&output)
        .map_err(|error| format!("Не удалось разобрать журнал событий: {error}"))?;
    let mut result = Vec::new();
    if let Some(items) = value.as_array() {
        for item in items {
            if let Ok(event) = serde_json::from_value::<LogEvent>(item.clone()) {
                result.push(event);
            }
        }
    }
    Ok(result)
}

fn collect_power() -> Result<PowerStatus, String> {
    let output = run_powershell(POWER_SCRIPT)?;
    serde_json::from_str::<PowerStatus>(&output)
        .map_err(|error| format!("Не удалось прочитать параметры энергосбережения USB: {error}"))
}

fn build_diagnosis() -> Result<Diagnosis, String> {
    let devices = collect_devices()?;
    let events = collect_events().unwrap_or_default();
    let power = collect_power().unwrap_or(PowerStatus {
        ac_enabled: None,
        dc_enabled: None,
        raw: "Не удалось получить данные powercfg.".to_string(),
    });
    let keyboard_count = devices.iter().filter(|device| device.is_keyboard || device.is_focus).count();
    let problem_devices = devices
        .iter()
        .filter(|device| device.present && device.problem_code > 0)
        .collect::<Vec<_>>();
    let mut findings = Vec::new();

    for device in &problem_devices {
        let (title, details) = match device.problem_code {
            43 => (
                "Windows остановила устройство (Code 43)".to_string(),
                format!("{} сообщает о проблеме. Возможны сбой дескриптора, нестабильный контакт, неисправность устройства или сбой USB-порта/хаба. Сам код 43 не определяет, какая из причин верна.", device.name),
            ),
            10 => (
                "Устройство не удалось запустить (Code 10)".to_string(),
                format!("{} не запустилось. Проверьте драйвер, контроллер и журнал Kernel-PnP.", device.name),
            ),
            31 => (
                "Windows не может загрузить драйвер (Code 31)".to_string(),
                format!("Для {} вероятна проблема загрузки или конфигурации драйвера.", device.name),
            ),
            22 => (
                "Устройство отключено".to_string(),
                format!("{} отключено в системе устройств Windows.", device.name),
            ),
            code => (
                format!("Ошибка устройства: код {code}"),
                format!("{} возвращает код конфигурации {code}.", device.name),
            ),
        };
        findings.push(Finding {
            severity: if device.problem_code == 22 { "Внимание" } else { "Ошибка" }.to_string(),
            title,
            details,
        });
    }

    if power.ac_enabled == Some(true) || power.dc_enabled == Some(true) {
        let ac = match power.ac_enabled {
            Some(true) => "включено",
            Some(false) => "выключено",
            None => "не определено",
        };
        let dc = match power.dc_enabled {
            Some(true) => "включено",
            Some(false) => "выключено",
            None => "не определено",
        };
        findings.push(Finding {
            severity: "Внимание".to_string(),
            title: "Активно выборочное приостановление USB".to_string(),
            details: format!("По текущей схеме питания: от сети — {ac}, от батареи — {dc}. Это возможный фактор отключений, но не доказательство причины конкретного сбоя."),
        });
    }

    let power_devices = devices
        .iter()
        .filter(|device| device.present && device.power_saving == Some(true) && (device.is_keyboard || device.is_hub || device.is_focus))
        .collect::<Vec<_>>();
    if !power_devices.is_empty() {
        let names = power_devices.iter().take(8).map(|device| device.name.as_str()).collect::<Vec<_>>().join(", ");
        findings.push(Finding {
            severity: "Внимание".to_string(),
            title: "Найдены параметры энергосбережения устройств".to_string(),
            details: format!("В реестре включены соответствующие параметры у: {names}. Проверьте, не совпадает ли время их активности с отключением клавиатуры."),
        });
    }

    let critical_events = events.iter().filter(|event| event.level == "Критическая" || event.level == "Ошибка").collect::<Vec<_>>();
    if !critical_events.is_empty() {
        let details = critical_events.iter().take(5).map(|event| format!("{} · {} · {}", event.timestamp, event.source, event.message)).collect::<Vec<_>>().join("\n");
        findings.push(Finding {
            severity: "Ошибка".to_string(),
            title: format!("В журнале Windows найдено ошибок: {}", critical_events.len()),
            details,
        });
    }

    if events.iter().any(|event| event.category == "Ошибка дескриптора") {
        findings.push(Finding {
            severity: "Ошибка".to_string(),
            title: "Зафиксированы ошибки USB-дескриптора".to_string(),
            details: "Такие события обычно связаны с перечислением устройства по USB. Проверьте кабель, разъём, хаб и само устройство; точную физическую причину можно установить только сравнительными проверками.".to_string(),
        });
    }

    if !devices.iter().any(|device| device.is_focus || device.is_keyboard) {
        findings.push(Finding {
            severity: "Внимание".to_string(),
            title: "Клавиатура не обнаружена среди текущих PnP-устройств".to_string(),
            details: "Проверьте подключение и выполните повторное сканирование. Устройство может отображаться под общим именем HID или отсутствовать в текущем дереве PnP.".to_string(),
        });
    }

    if findings.is_empty() {
        findings.push(Finding {
            severity: "Информация".to_string(),
            title: "Явных неисправностей не обнаружено".to_string(),
            details: "В доступных данных Windows не найдено активных кодов ошибок и явных ошибок USB/PnP за последние 24 часа. Это не исключает кратковременный обрыв, неисправность кабеля, порта или питания.".to_string(),
        });
    }

    findings.push(Finding {
        severity: "Информация".to_string(),
        title: "Ограничение диагностики питания".to_string(),
        details: "Windows не предоставляет универсальное измерение фактического напряжения и тока каждого USB-порта. Состояние питания оценивается по PnP, журналам и настройкам энергосбережения.".to_string(),
    });

    Ok(Diagnosis {
        scanned_at: now_string(),
        total_devices: devices.len(),
        keyboard_count,
        problem_device_count: problem_devices.len(),
        devices,
        events,
        power,
        findings,
    })
}

fn append_event(store: &Arc<Mutex<Vec<LogEvent>>>, event: LogEvent) {
    if let Ok(mut events) = store.lock() {
        events.push(event);
        if events.len() > 2500 {
            let excess = events.len() - 2500;
            events.drain(0..excess);
        }
    }
}

fn synthetic_event(level: &str, category: &str, message: String, instance_id: Option<String>) -> LogEvent {
    LogEvent {
        timestamp: now_string(),
        level: level.to_string(),
        source: "USB Diagnostics".to_string(),
        event_id: None,
        category: category.to_string(),
        message,
        instance_id,
    }
}

fn value_string(value: &Value, key: &str) -> String {
    value.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn monitor_loop(app: tauri::AppHandle, running: Arc<AtomicBool>, store: Arc<Mutex<Vec<LogEvent>>>) {
    let mut previous = HashMap::<String, String>::new();
    let mut seen_records = HashSet::<String>::new();
    let mut initialized = false;

    while running.load(Ordering::Relaxed) {
        let mut next = HashMap::<String, String>::new();
        if let Ok(output) = run_powershell(MONITOR_SCRIPT) {
            if let Ok(value) = serde_json::from_str::<Value>(&output) {
                if let Some(devices) = value.get("devices").and_then(Value::as_array) {
                    for device in devices {
                        let id = value_string(device, "instanceId");
                        if !id.is_empty() {
                            let name = value_string(device, "name");
                            let status = value_string(device, "status");
                            next.insert(id, format!("{name} · {status}"));
                        }
                    }
                }
                if let Some(events) = value.get("events").and_then(Value::as_array) {
                    for item in events {
                        let record_id = item.get("recordId").map(Value::to_string).unwrap_or_default();
                        if record_id.is_empty() || !seen_records.insert(record_id) {
                            continue;
                        }
                        if let Ok(event) = serde_json::from_value::<LogEvent>(item.clone()) {
                            append_event(&store, event.clone());
                            let _ = app.emit("usb-event", event);
                        }
                    }
                }
            }
        }

        if initialized {
            for (id, description) in &next {
                if !previous.contains_key(id) {
                    let event = synthetic_event("Информация", "Подключение", format!("Обнаружено устройство: {description}"), Some(id.clone()));
                    append_event(&store, event.clone());
                    let _ = app.emit("usb-event", event);
                }
            }
            for (id, description) in &previous {
                if !next.contains_key(id) {
                    let event = synthetic_event("Предупреждение", "Отключение", format!("Устройство исчезло из текущего списка PnP: {description}"), Some(id.clone()));
                    append_event(&store, event.clone());
                    let _ = app.emit("usb-event", event);
                }
            }
            for (id, description) in &next {
                if let Some(old) = previous.get(id) {
                    if old != description && description.contains("Error") {
                        let event = synthetic_event("Ошибка", "Изменение статуса", format!("Изменился статус устройства: {description}"), Some(id.clone()));
                        append_event(&store, event.clone());
                        let _ = app.emit("usb-event", event);
                    }
                }
            }
        } else {
            let event = synthetic_event("Информация", "Мониторинг", "Мониторинг USB/PnP запущен.".to_string(), None);
            append_event(&store, event.clone());
            let _ = app.emit("usb-event", event);
            initialized = true;
        }

        previous = next;
        thread::sleep(Duration::from_millis(1400));
    }

    let event = synthetic_event("Информация", "Мониторинг", "Мониторинг остановлен.".to_string(), None);
    append_event(&store, event.clone());
    let _ = app.emit("usb-event", event);
}

#[tauri::command]
fn scan_devices() -> Result<Vec<Device>, String> {
    collect_devices()
}

#[tauri::command]
fn run_diagnostics() -> Result<Diagnosis, String> {
    build_diagnosis()
}

#[tauri::command]
fn start_monitor(app: tauri::AppHandle, state: State<'_, MonitorState>) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let running = state.running.clone();
    let events = state.events.clone();
    thread::spawn(move || monitor_loop(app, running, events));
    Ok(())
}

#[tauri::command]
fn stop_monitor(state: State<'_, MonitorState>) {
    state.running.store(false, Ordering::SeqCst);
}

#[tauri::command]
fn recent_events(state: State<'_, MonitorState>) -> Vec<LogEvent> {
    state.events.lock().map(|events| events.clone()).unwrap_or_default()
}

fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

fn encode_powershell(script: &str) -> String {
    let bytes = script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[tauri::command]
fn apply_quick_fixes(instance_id: String) -> Result<String, String> {
    let devices = collect_devices()?;
    let by_id = devices.iter().map(|device| (device.instance_id.as_str(), device)).collect::<HashMap<_, _>>();
    let target = by_id.get(instance_id.as_str()).ok_or_else(|| "Выбранное устройство больше не найдено. Выполните сканирование.".to_string())?;
    if !(target.is_keyboard || target.is_focus) {
        return Err("Быстрое исправление разрешено только для обнаруженной клавиатуры.".to_string());
    }
    let mut ids = vec![instance_id.clone()];
    let mut parent = target.parent_instance_id.clone();
    for _ in 0..8 {
        let Some(parent_id) = parent else {
            break;
        };
        if let Some(device) = by_id.get(parent_id.as_str()) {
            if device.is_hub || device.is_usb {
                ids.push(parent_id.clone());
            }
            parent = device.parent_instance_id.clone();
        } else {
            break;
        }
    }
    ids.sort();
    ids.dedup();
    let ids_json = serde_json::to_string(&ids).map_err(|error| error.to_string())?;
    let encoded_ids = base64::engine::general_purpose::STANDARD.encode(ids_json.as_bytes());
    let encoded_target = base64::engine::general_purpose::STANDARD.encode(instance_id.as_bytes());
    let output_path = std::env::temp_dir().join(format!("usb-diagnostics-fix-{}.txt", Local::now().timestamp_millis()));
    let output_path_ps = ps_quote(&output_path.to_string_lossy());
    let script = format!(
        "$ErrorActionPreference='Stop'; $ids=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded_ids}')) | ConvertFrom-Json; $target=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded_target}')); $log=New-Object System.Collections.Generic.List[string]; try {{ foreach($id in $ids) {{ $path='HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\'+[string]$id+'\\Device Parameters'; if(Test-Path -LiteralPath $path) {{ New-ItemProperty -LiteralPath $path -Name 'SelectiveSuspendEnabled' -Value 0 -PropertyType DWord -Force | Out-Null; New-ItemProperty -LiteralPath $path -Name 'EnhancedPowerManagementEnabled' -Value 0 -PropertyType DWord -Force | Out-Null; $log.Add('Энергосбережение отключено: '+[string]$id) }} }}; powercfg.exe /SETACVALUEINDEX SCHEME_CURRENT SUB_USB USBSELECTIVESETTING 0 | Out-Null; $ac=$LASTEXITCODE; powercfg.exe /SETDCVALUEINDEX SCHEME_CURRENT SUB_USB USBSELECTIVESETTING 0 | Out-Null; $dc=$LASTEXITCODE; powercfg.exe /SETACTIVE SCHEME_CURRENT | Out-Null; $log.Add('Выборочное приостановление USB отключено для сети и батареи.'); if($ac -ne 0 -or $dc -ne 0) {{ $log.Add('Не удалось изменить один из параметров powercfg.') }}; $restart=& pnputil.exe /restart-device $target 2>&1 | Out-String; $log.Add('Перезапуск клавиатуры: '+$restart.Trim()); [IO.File]::WriteAllText('{output_path_ps}', ($log -join [Environment]::NewLine), (New-Object Text.UTF8Encoding $false)); }} catch {{ [IO.File]::WriteAllText('{output_path_ps}', $_.ToString(), (New-Object Text.UTF8Encoding $false)); exit 1 }}",
    );
    let encoded_script = encode_powershell(&script);
    let launcher = format!(
        "$p=Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded_script}'; exit $p.ExitCode"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &launcher])
        .output()
        .map_err(|error| format!("Не удалось запросить права администратора: {error}"))?;
    if !output.status.success() {
        let _ = std::fs::remove_file(&output_path);
        let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if error.is_empty() {
            "Операция отменена или PowerShell завершился с ошибкой. Проверьте запрос UAC.".to_string()
        } else {
            error
        });
    }
    let result = std::fs::read_to_string(&output_path).map_err(|error| format!("Не удалось прочитать результат исправления: {error}"))?;
    let _ = std::fs::remove_file(&output_path);
    Ok(result)
}

fn build_report(diagnosis: &Diagnosis, history: &[LogEvent]) -> String {
    let mut lines = Vec::new();
    lines.push("USB DIAGNOSTICS — ПОДРОБНЫЙ ОТЧЁТ".to_string());
    lines.push(format!("Время формирования: {}", now_string()));
    lines.push(format!("Устройств в дереве PnP: {}", diagnosis.total_devices));
    lines.push(format!("Клавиатур и HID-кандидатов: {}", diagnosis.keyboard_count));
    lines.push(format!("Устройств с кодами ошибок: {}", diagnosis.problem_device_count));
    lines.push(format!("Выборочное приостановление USB от сети: {}", diagnosis.power.ac_enabled.map(|value| if value { "включено" } else { "выключено" }).unwrap_or("не определено")));
    lines.push(format!("Выборочное приостановление USB от батареи: {}", diagnosis.power.dc_enabled.map(|value| if value { "включено" } else { "выключено" }).unwrap_or("не определено")));
    lines.push(String::new());
    lines.push("ВЫВОДЫ".to_string());
    for finding in &diagnosis.findings {
        lines.push(format!("[{}] {}", finding.severity, finding.title));
        lines.push(finding.details.clone());
        lines.push(String::new());
    }
    lines.push("ДЕРЕВО USB / HID / КЛАВИАТУР".to_string());
    for device in &diagnosis.devices {
        lines.push(format!(
            "[{}] {} | {} | VID:{} PID:{} | класс:{} | производитель:{} | код:{} | присутствует:{} | энергосбережение:{} | порт:{} | родитель:{} | драйвер:{} | служба:{} | ID:{}",
            device.status,
            device.name,
            if device.is_keyboard || device.is_focus { "КЛАВИАТУРА/HID" } else if device.is_hub { "USB-ХАБ" } else if device.is_controller { "КОНТРОЛЛЕР" } else { "УСТРОЙСТВО" },
            device.vid.as_deref().unwrap_or("—"),
            device.pid.as_deref().unwrap_or("—"),
            if device.class.is_empty() { "—" } else { &device.class },
            if device.manufacturer.is_empty() { "—" } else { &device.manufacturer },
            device.problem_code,
            if device.present { "да" } else { "нет" },
            device.power_saving.map(|value| if value { "включено" } else { "выключено" }).unwrap_or("неизвестно"),
            device.location.as_deref().unwrap_or("—"),
            device.parent_instance_id.as_deref().unwrap_or("—"),
            device.driver_version.as_deref().unwrap_or("—"),
            device.service.as_deref().unwrap_or("—"),
            device.instance_id
        ));
    }
    lines.push(String::new());
    lines.push("СОБЫТИЯ WINDOWS ЗА 24 ЧАСА".to_string());
    for event in &diagnosis.events {
        lines.push(format!("[{}] {} | {} | {} | {}", event.timestamp, event.level, event.source, event.category, event.message));
    }
    lines.push(String::new());
    lines.push("СОБЫТИЯ ЖИВОГО МОНИТОРИНГА".to_string());
    for event in history {
        lines.push(format!("[{}] {} | {} | {} | {}", event.timestamp, event.level, event.source, event.category, event.message));
    }
    lines.push(String::new());
    lines.push("ПАРАМЕТРЫ POWERCFG".to_string());
    lines.push(diagnosis.power.raw.clone());
    lines.push(String::new());
    lines.push("ОГРАНИЧЕНИЕ: Windows не предоставляет универсальное измерение фактического напряжения и тока каждого USB-порта.".to_string());
    lines.join("\r\n")
}

#[tauri::command]
fn export_report(state: State<'_, MonitorState>) -> Result<ReportResult, String> {
    let diagnosis = build_diagnosis()?;
    let history = state.events.lock().map(|events| events.clone()).unwrap_or_default();
    let content = build_report(&diagnosis, &history);
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let directory = executable.parent().ok_or_else(|| "Не удалось определить папку приложения.".to_string())?;
    let path = directory.join("USB-Diagnostics-Report.txt");
    std::fs::write(&path, content.as_bytes()).map_err(|error| format!("Не удалось сохранить отчёт рядом с программой: {error}"))?;
    Ok(ReportResult {
        path: path.to_string_lossy().to_string(),
        content,
    })
}

fn main() {
    tauri::Builder::default()
        .manage(MonitorState {
            running: Arc::new(AtomicBool::new(false)),
            events: Arc::new(Mutex::new(Vec::new())),
        })
        .invoke_handler(tauri::generate_handler![
            scan_devices,
            run_diagnostics,
            start_monitor,
            stop_monitor,
            recent_events,
            apply_quick_fixes,
            export_report
        ])
        .run(tauri::generate_context!())
        .expect("Не удалось запустить USB Diagnostics");
}
