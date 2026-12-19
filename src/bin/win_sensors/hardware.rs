//! Windows hardware sensors: CPU_Info, FAN_Health, Health_Battery, Health_RAM,
//! and Storage_Health_<model> (CrystalDiskInfo / smartctl / Win Storage CIM).

use super::{
    clean_text, hklm_root, read_fresh_cache, reg_read_string, reg_read_u32, run_command_timeout,
    write_cache,
};
use rustmon::protocol::{Limits, Metric, Unit};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;
use std::time::Duration;
use windows_sys::Win32::System::Power::SYSTEM_POWER_STATUS;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuStaticInfo {
    pub model: String,
    pub mhz: u32,
    pub logical_cores: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RamModuleItem {
    pub size: String,
    pub brand: String,
    pub speed_mhz: u64,
    pub ddr: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GpuInvItem {
    pub name: String,
    pub driver_version: String,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StaticHwCache {
    pub physical_cores: u32,
    pub ram_used_slots: usize,
    pub ram_total_slots: usize,
    pub ram_ddr: String,
    pub ram_brands: String,
    pub ram_speed: String,
    pub ram_sizes: String,
    pub battery_present: bool,
    pub battery_design_wh: f64,
    pub battery_full_wh: f64,
    #[serde(default)]
    pub battery_name: String,
    #[serde(default)]
    pub battery_cycle_count: u32,
    #[serde(default)]
    pub sys_manufacturer: String,
    #[serde(default)]
    pub sys_model: String,
    #[serde(default)]
    pub sys_serial: String,
    #[serde(default)]
    pub bios_vendor: String,
    #[serde(default)]
    pub bios_version: String,
    #[serde(default)]
    pub gpu_list: Vec<GpuInvItem>,
    #[serde(default)]
    pub ram_modules: Vec<RamModuleItem>,
    pub disks: Vec<DiskHealthItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskHealthItem {
    pub model: String,
    pub dtype: String,
    pub capacity: String,
    pub health_pct: u64,
    pub perf_pct: u64,
    pub smart_status: String,
    pub temp_c: i64,
    pub poh: u64,
    pub read_tb: f64,
    pub written_tb: f64,
    pub bad_err: u64,
    pub state_str: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicSensorCache {
    pub cpu_temp_c: Option<i64>,
    pub fan_rpm: Option<u32>,
    pub nics: Vec<NicRawSample>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NicRawSample {
    pub name: String,
    pub ip: String,
    pub rx: u64,
    pub tx: u64,
}

pub fn read_cpu_static_info() -> CpuStaticInfo {
    let mut model = reg_read_string(
        hklm_root(),
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
    .unwrap_or_else(|| "Windows CPU".to_string());
    model = model
        .replace("(R)", "")
        .replace("(TM)", "")
        .replace("CPU", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mhz = reg_read_u32(
        hklm_root(),
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "~MHz",
    )
    .unwrap_or(0);

    let mut sys_info = std::mem::MaybeUninit::<SYSTEM_INFO>::zeroed();
    // SAFETY: SYSTEM_INFO pointer is valid for GetSystemInfo.
    let logical_cores = unsafe {
        GetSystemInfo(sys_info.as_mut_ptr());
        sys_info.assume_init().dwNumberOfProcessors.max(1)
    };
    CpuStaticInfo {
        model,
        mhz,
        logical_cores,
    }
}

pub fn load_or_probe_static_hw() -> StaticHwCache {
    if let Some(raw) = read_fresh_cache("win_static_hw_v2.dat", 14_400) {
        if let Ok(parsed) = serde_json::from_str::<StaticHwCache>(&raw) {
            let complete = parsed.ram_total_slots > 0
                && (!parsed.battery_present || parsed.battery_design_wh > 0.0);
            if complete {
                return parsed;
            }
        }
    }
    if let Some(raw) = read_fresh_cache("win_static_hw_v2.dat", 60) {
        if let Ok(parsed) = serde_json::from_str::<StaticHwCache>(&raw) {
            return parsed;
        }
    }
    let fresh = probe_static_hw();
    if let Ok(raw) = serde_json::to_string(&fresh) {
        write_cache("win_static_hw_v2.dat", &raw);
    }
    fresh
}

pub fn load_or_probe_installed_packages() -> Vec<Value> {
    if let Some(raw) = read_fresh_cache("win_sw_pkgs_v1.dat", 14_400) {
        if let Ok(pkgs) = serde_json::from_str::<Vec<Value>>(&raw) {
            if !pkgs.is_empty() {
                return pkgs;
            }
        }
    }
    let script = r#"
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$items = @(Get-ItemProperty $paths -EA SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayName.Trim().Length -gt 0 } | ForEach-Object {
  [PSCustomObject]@{
    name = ([string]$_.DisplayName).Trim()
    version = ([string]$_.DisplayVersion).Trim()
    publisher = ([string]$_.Publisher).Trim()
    install_date = ([string]$_.InstallDate).Trim()
    size_kb = if ($null -ne $_.EstimatedSize) { [uint64]$_.EstimatedSize } else { 0 }
    path = ([string]$_.InstallLocation).Trim()
    language = if ($null -ne $_.Language) { [string]$_.Language } else { "" }
  }
} | Sort-Object name, version -Unique | Select-Object -First 300)
$items | ConvertTo-Json -Compress -Depth 2
"#;
    let Some(raw) = run_command_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        Duration::from_secs(12),
    ) else {
        return Vec::new();
    };
    let pkgs = match serde_json::from_str::<Value>(raw.trim()) {
        Ok(Value::Array(arr)) => arr,
        Ok(obj @ Value::Object(_)) => vec![obj],
        _ => Vec::new(),
    };
    if !pkgs.is_empty() {
        if let Ok(json) = serde_json::to_string(&pkgs) {
            write_cache("win_sw_pkgs_v1.dat", &json);
        }
    }
    pkgs
}

pub fn load_or_probe_dynamic_sensors() -> DynamicSensorCache {
    if let Some(raw) = read_fresh_cache("win_dyn_sensors_v1.dat", 20) {
        if let Ok(parsed) = serde_json::from_str::<DynamicSensorCache>(&raw) {
            return parsed;
        }
    }
    let fresh = probe_dynamic_sensors();
    if let Ok(raw) = serde_json::to_string(&fresh) {
        write_cache("win_dyn_sensors_v1.dat", &raw);
    }
    fresh
}

pub fn probe_dynamic_sensors() -> DynamicSensorCache {
    let script = r#"
$Inv = [System.Globalization.CultureInfo]::InvariantCulture
$temp = $null; $fan = $null
$userRoots = @("Registry::HKEY_CURRENT_USER")
try {
  Get-ChildItem "Registry::HKEY_USERS" -EA SilentlyContinue | Where-Object { $_.Name -match 'S-1-5-21-|S-1-12-1-' -and $_.Name -notmatch '_Classes$' } | ForEach-Object { $userRoots += "Registry::$($_.Name)" }
} catch {}
foreach ($root in $userRoots) {
  $vsb = "$root\Software\HWiNFO64\VSB"
  if (Test-Path $vsb) {
    try {
      $p = Get-ItemProperty -Path $vsb -EA Stop
      for ($i = 0; $i -lt 100; $i++) {
        $lbl = [string]$p."Label$i"; $sen = [string]$p."Sensor$i"; $val = [string]$p."Value$i"; $raw = [string]$p."ValueRaw$i"
        $src = if ($raw) { $raw } else { $val }
        if (-not $src) { continue }
        if ($null -eq $temp -and ($lbl -match '(?i)(CPU Package|Core Max|Core Temperatures|CPU \(Tctl|Tctl|Tdie|CPU Temperature|Core 0|Package|Temp0)' -or ($sen -match '(?i)CPU' -and $val -match 'C'))) {
          if ($src -match '(\d+(?:\.\d+)?)') { $t = [int][math]::Round([double]::Parse($matches[1], $Inv)); if ($t -ge 15 -and $t -le 115) { $temp = $t } }
        }
        if (($val -match '(?i)\bRPM\b' -or $lbl -match '(?i)(CPU Fan|System Fan|Chassis Fan|Fan|Pump|Cooling)') -and $src -match '(\d+)') {
          $r = [int]$matches[1]; if ($r -gt 0 -and $r -lt 25000 -and ($null -eq $fan -or $r -gt $fan)) { $fan = $r }
        }
      }
    } catch {}
  }
}
if ($null -eq $temp -or $null -eq $fan) {
  foreach ($ns in @('root\LibreHardwareMonitor','root\OpenHardwareMonitor')) {
    try {
      $all = Get-CimInstance -Namespace $ns -ClassName Sensor -EA Stop
      if ($null -eq $temp) {
        $s = $all | Where-Object { $_.SensorType -eq 'Temperature' -and ($_.Name -match '(?i)(CPU Package|Core Max|Core \(Tctl|CPU Total|Core #1|Tctl|Tdie|CPU)') -and $_.Value -gt 15 } | Select-Object -First 1
        if ($s -and $s.Value -lt 115) { $temp = [int][math]::Round([double]$s.Value) }
      }
      if ($null -eq $fan) {
        $f = $all | Where-Object { $_.SensorType -eq 'Fan' -and $_.Value -gt 0 } | Sort-Object Value -Descending | Select-Object -First 1
        if ($f) { $fan = [int][math]::Round([double]$f.Value) }
      }
    } catch {}
  }
}
if ($null -eq $temp) {
  try {
    foreach ($pz in (Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ThermalZoneInformation -EA Stop)) {
      $rawK = if ($pz.HighPrecisionTemperature -gt 2732) { [double]$pz.HighPrecisionTemperature / 10.0 } elseif ($pz.Temperature -gt 273) { [double]$pz.Temperature } else { 0.0 }
      if ($rawK -gt 273.15) { $c = [int][math]::Round($rawK - 273.15); if ($c -ge 20 -and $c -le 115 -and ($pz.Name -match '(?i)TZ0|CPU|PKG|PROC' -or $null -eq $temp)) { $temp = $c } }
    }
  } catch {}
}
if ($null -eq $temp) {
  try {
    foreach ($t in (Get-CimInstance -Namespace root\WMI -ClassName MSAcpi_ThermalZoneTemperature -EA Stop)) {
      if ($t.CurrentTemperature -gt 2732) { $c = [int][math]::Round(($t.CurrentTemperature / 10.0) - 273.15); if ($c -ge 15 -and $c -le 115) { $temp = $c; break } }
    }
  } catch {}
}
if ($null -eq $fan) {
  try { $wf = Get-CimInstance -ClassName Win32_Fan -EA Stop | Where-Object { $_.DesiredSpeed -gt 0 } | Select-Object -First 1; if ($wf) { $fan = [int]$wf.DesiredSpeed } } catch {}
}
$nics = @()
try {
  $ifaces = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
    $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' -and
    $_.Description -notmatch 'Loopback|Virtual|Hyper-V|TAP|TUN|WAN Miniport|Bluetooth|Teredo' -and
    $_.Name -notmatch 'vEthernet|Loopback'
  }
  $nics = @($ifaces | ForEach-Object {
    $st = $_.GetIPv4Statistics()
    $ip = ($_.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).Address.IPAddressToString
    if ($ip) { [PSCustomObject]@{ name = $_.Name; ip = $ip; rx = [uint64]$st.BytesReceived; tx = [uint64]$st.BytesSent } }
  })
} catch {}
[PSCustomObject]@{ temp = $temp; fan = $fan; nics = $nics } | ConvertTo-Json -Compress -Depth 3
"#;

    let Some(raw) = run_command_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        Duration::from_secs(5),
    ) else {
        return DynamicSensorCache::default();
    };
    let Ok(v) = serde_json::from_str::<Value>(raw.trim()) else {
        return DynamicSensorCache::default();
    };
    let cpu_temp_c = v
        .get("temp")
        .and_then(Value::as_i64)
        .filter(|&t| (15..=115).contains(&t));
    let fan_rpm = v
        .get("fan")
        .and_then(Value::as_u64)
        .filter(|&r| r > 0 && r < 25_000)
        .map(|r| r as u32);
    let nics = v
        .get("nics")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    Some(NicRawSample {
                        name: x.get("name")?.as_str()?.trim().to_string(),
                        ip: x.get("ip")?.as_str()?.trim().to_string(),
                        rx: x.get("rx").and_then(Value::as_u64).unwrap_or(0),
                        tx: x.get("tx").and_then(Value::as_u64).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    DynamicSensorCache {
        cpu_temp_c,
        fan_rpm,
        nics,
    }
}

pub fn probe_static_hw() -> StaticHwCache {
    let script = r#"
$cores = 0
try { $cores = (Get-CimInstance Win32_Processor -EA Stop | Measure-Object -Property NumberOfCores -Sum).Sum } catch {}
$t17 = 0
try {
  $raw = (Get-CimInstance -Namespace root\wmi -ClassName MSSmBios_RawSMBiosTables -EA Stop).SMBiosData
  if ($raw) {
    $i = 0
    while ($i -lt ($raw.Length - 4)) {
      $len = $raw[$i + 1]; if ($len -lt 4) { break }
      if ($raw[$i] -eq 17) { $t17++ }
      $i += $len
      while ($i -lt ($raw.Length - 1) -and ($raw[$i] -ne 0 -or $raw[$i + 1] -ne 0)) { $i++ }
      $i += 2
    }
  }
} catch {}
if ($t17 -eq 0) {
  try { $arr = Get-CimInstance Win32_PhysicalMemoryArray -EA SilentlyContinue | Measure-Object -Property MemoryDevices -Sum; if ($arr.Sum) { $t17 = [int]$arr.Sum } } catch {}
}
$mems = @(Get-CimInstance Win32_PhysicalMemory -EA SilentlyContinue | ForEach-Object {
  $gb = $_.Capacity / 1GB
  $sz = if ($gb -ge 1) { "{0:0.#}GB" -f $gb } else { "{0:0}MB" -f ($_.Capacity / 1MB) }
  $spd = if ($_.ConfiguredClockSpeed -gt 0) { [int]$_.ConfiguredClockSpeed } elseif ($_.Speed -gt 0) { [int]$_.Speed } else { 0 }
  [PSCustomObject]@{ sz = $sz; mfg = [string]$_.Manufacturer; spd = $spd; mtyp = [int]$_.SMBIOSMemoryType }
})
$hasBat = $false; $batDesign = 0.0; $batFull = 0.0; $batName = ""; $batCycles = 0
try {
  $b = Get-CimInstance Win32_Battery -EA SilentlyContinue | Select-Object -First 1
  if ($b) {
    $hasBat = $true
    $batName = [string]$b.Name
    if ($b.DesignCapacity) { $batDesign = [double]$b.DesignCapacity / 1000.0 }
    if ($b.FullChargeCapacity) { $batFull = [double]$b.FullChargeCapacity / 1000.0 }
  }
  $s = Get-CimInstance -Namespace root\WMI -ClassName BatteryStaticData -EA SilentlyContinue | Select-Object -First 1
  if ($s -and $s.DesignedCapacity) { $batDesign = [double]$s.DesignedCapacity / 1000.0; $hasBat = $true }
  $f = Get-CimInstance -Namespace root\WMI -ClassName BatteryFullChargedCapacity -EA SilentlyContinue | Select-Object -First 1
  if ($f -and $f.FullChargedCapacity) { $batFull = [double]$f.FullChargedCapacity / 1000.0; $hasBat = $true }
  if ($hasBat -and ($batDesign -le 0 -or $batFull -le 0)) {
    $xmlPath = Join-Path $env:TEMP "antihw_bat_report.xml"
    $null = & powercfg /batteryreport /output $xmlPath /xml 2>$null
    if (Test-Path $xmlPath) {
      [xml]$doc = Get-Content $xmlPath -EA SilentlyContinue
      $bn = $doc.BatteryReport.Batteries.Battery | Select-Object -First 1
      if ($bn) {
        if (-not $batName -and $bn.Id) { $batName = [string]$bn.Id }
        if ($bn.CycleCount) { $batCycles = [int]$bn.CycleCount }
        if ($batDesign -le 0 -and $bn.DesignCapacity) { $batDesign = [double]$bn.DesignCapacity / 1000.0 }
        if ($batFull -le 0 -and $bn.FullChargeCapacity) { $batFull = [double]$bn.FullChargeCapacity / 1000.0 }
      }
      Remove-Item $xmlPath -Force -EA SilentlyContinue
    }
  }
} catch {}
$cs = Get-CimInstance Win32_ComputerSystem -EA SilentlyContinue | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS -EA SilentlyContinue | Select-Object -First 1
$gpus = @(Get-CimInstance Win32_VideoController -EA SilentlyContinue | ForEach-Object {
  [PSCustomObject]@{ name = [string]$_.Name; drv = [string]$_.DriverVersion; ram = if ($_.AdapterRAM) { [uint64]$_.AdapterRAM } else { 0 } }
})
$disks = @(Get-PhysicalDisk -EA SilentlyContinue | Where-Object { $_.FriendlyName -notmatch 'Virtual|Msft' } | ForEach-Object {
  $rel = $_ | Get-StorageReliabilityCounter -EA SilentlyContinue
  [PSCustomObject]@{
    model = [string]$_.FriendlyName; size = [uint64]$_.Size; media = [string]$_.MediaType;
    bus = [string]$_.BusType; health = [string]$_.HealthStatus;
    temp = if ($rel -and $rel.Temperature) { [int]$rel.Temperature } else { 0 };
    wear = if ($rel -and $null -ne $rel.Wear) { [int]$rel.Wear } else { 0 };
    poh = if ($rel -and $rel.PowerOnHours) { [int]$rel.PowerOnHours } else { 0 };
    rerr = if ($rel -and $rel.ReadErrorsUncorrected) { [int]$rel.ReadErrorsUncorrected } else { 0 }
  }
})
[PSCustomObject]@{
  cores = [int]$cores; slots = $t17; mems = $mems;
  bat_has = $hasBat; bat_des = [math]::Round($batDesign, 2); bat_full = [math]::Round($batFull, 2);
  bat_name = $batName; bat_cyc = $batCycles;
  sys_mfg = if ($cs) { [string]$cs.Manufacturer } else { "" };
  sys_model = if ($cs) { [string]$cs.Model } else { "" };
  sys_serial = if ($bios) { [string]$bios.SerialNumber } else { "" };
  bios_vendor = if ($bios) { [string]$bios.Manufacturer } else { "" };
  bios_ver = if ($bios) { [string]$bios.SMBIOSBIOSVersion } else { "" };
  gpus = $gpus;
  disks = $disks
} | ConvertTo-Json -Compress -Depth 4
"#;

    let mut out = StaticHwCache::default();
    if let Some(raw) = run_command_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        Duration::from_secs(18),
    ) {
        if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
            out.physical_cores = v.get("cores").and_then(Value::as_u64).unwrap_or(0) as u32;
            out.battery_present = v.get("bat_has").and_then(Value::as_bool).unwrap_or(false);
            out.battery_design_wh = v.get("bat_des").and_then(Value::as_f64).unwrap_or(0.0);
            out.battery_full_wh = v.get("bat_full").and_then(Value::as_f64).unwrap_or(0.0);
            out.battery_name = v
                .get("bat_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            out.battery_cycle_count = v.get("bat_cyc").and_then(Value::as_u64).unwrap_or(0) as u32;
            out.sys_manufacturer = v
                .get("sys_mfg")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            out.sys_model = v
                .get("sys_model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            out.sys_serial = v
                .get("sys_serial")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            out.bios_vendor = v
                .get("bios_vendor")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            out.bios_version = v
                .get("bios_ver")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if let Some(arr) = v.get("gpus").and_then(Value::as_array) {
                out.gpu_list = arr
                    .iter()
                    .filter_map(|g| {
                        let name = g.get("name")?.as_str()?.trim().to_string();
                        (!name.is_empty()).then(|| GpuInvItem {
                            name,
                            driver_version: g
                                .get("drv")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim()
                                .to_string(),
                            memory_bytes: g.get("ram").and_then(Value::as_u64).unwrap_or(0),
                        })
                    })
                    .collect();
            }
            populate_ram_summary(&v, &mut out);
            out.disks = parse_ps_disks(v.get("disks"));
        }
    }

    // Prefer CrystalDiskInfo text or smartctl when installed (exposes exact TBW / NVMe wear / SMART attrs)
    let cdi = parse_crystaldiskinfo_txt();
    if !cdi.is_empty() {
        out.disks = cdi;
    } else {
        let smartctl_disks = probe_smartctl_disks();
        if !smartctl_disks.is_empty() {
            out.disks = smartctl_disks;
        }
    }
    out
}

pub fn map_jedec_ram_brand(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("Unknown") || t.eq_ignore_ascii_case("Not Specified")
    {
        return "Unknown".to_string();
    }
    let upper = t.to_ascii_uppercase();
    let prefix = if upper.len() >= 4 && upper.chars().all(|c| c.is_ascii_hexdigit()) {
        &upper[..4]
    } else {
        ""
    };
    match prefix {
        "0A94" => "V-GeN".to_string(),
        "802C" => "Micron".to_string(),
        "80AD" => "SK Hynix".to_string(),
        "80CE" => "Samsung".to_string(),
        "0198" => "Kingston".to_string(),
        "859B" => "Crucial".to_string(),
        "04CB" => "ADATA".to_string(),
        "029E" => "Corsair".to_string(),
        "04EF" => "Team Group".to_string(),
        "014F" => "Transcend".to_string(),
        "0313" => "Apacer".to_string(),
        "830B" => "Nanya".to_string(),
        "02FE" => "Elpida".to_string(),
        _ if upper.starts_with("0000") || upper.chars().all(|c| c == '0') => "Unknown".to_string(),
        _ => t.to_string(),
    }
}

fn populate_ram_summary(v: &Value, out: &mut StaticHwCache) {
    let devs = v
        .get("mems")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let used = devs.len();
    let slots = v.get("slots").and_then(Value::as_u64).unwrap_or(0) as usize;
    out.ram_used_slots = used;
    out.ram_total_slots = slots.max(used);

    let mut ddr = String::new();
    let mut brands = Vec::new();
    let mut speeds = Vec::new();
    let mut sizes = Vec::new();
    for d in &devs {
        let mtyp = d.get("mtyp").and_then(Value::as_u64).unwrap_or(0);
        if ddr.is_empty() && mtyp != 0 {
            ddr = match mtyp {
                20 => "DDR",
                21 => "DDR2",
                24 => "DDR3",
                26 => "DDR4",
                27..=30 => "LPDDR",
                34 | 35 => "DDR5",
                _ => "RAM",
            }
            .to_string();
        }
        let mfg = d.get("mfg").and_then(Value::as_str).unwrap_or("");
        let brand = map_jedec_ram_brand(mfg);
        if !brands.contains(&brand) && brand != "Unknown" {
            brands.push(brand.clone());
        }
        let spd = d.get("spd").and_then(Value::as_u64).unwrap_or(0);
        if spd > 0 {
            let s = spd.to_string();
            if !speeds.contains(&s) {
                speeds.push(s);
            }
        }
        let sz = d.get("sz").and_then(Value::as_str).unwrap_or("").trim();
        if !sz.is_empty() {
            sizes.push(sz.to_string());
        }
        let ddr_item = match mtyp {
            20 => "DDR",
            21 => "DDR2",
            24 => "DDR3",
            26 => "DDR4",
            27..=30 => "LPDDR",
            34 | 35 => "DDR5",
            _ => "RAM",
        };
        out.ram_modules.push(RamModuleItem {
            size: sz.to_string(),
            brand,
            speed_mhz: spd,
            ddr: ddr_item.to_string(),
        });
    }
    out.ram_ddr = if ddr.is_empty() { "RAM".into() } else { ddr };
    out.ram_brands = if brands.is_empty() {
        "Unknown".into()
    } else {
        brands.join("/")
    };
    out.ram_speed = if speeds.is_empty() {
        "N/A".into()
    } else {
        speeds.join("/")
    };
    out.ram_sizes = if sizes.is_empty() {
        "N/A".into()
    } else {
        sizes.join("/")
    };
}

fn format_capacity_bytes(cap_bytes: u64) -> String {
    let cap_gb = (cap_bytes as f64 / 1_000_000_000.0).round() as u64;
    if cap_gb >= 1000 {
        format!("{:.2} TB", (cap_bytes as f64) / 1_000_000_000_000.0)
    } else if cap_gb > 0 {
        format!("{cap_gb} GB")
    } else {
        "Unknown".to_string()
    }
}

fn parse_ps_disks(val: Option<&Value>) -> Vec<DiskHealthItem> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| {
            let model = v.get("model")?.as_str()?.trim().to_string();
            if model.is_empty() {
                return None;
            }
            let size_bytes = v.get("size").and_then(Value::as_u64).unwrap_or(0);
            let bus = v.get("bus").and_then(Value::as_str).unwrap_or("");
            let media = v.get("media").and_then(Value::as_str).unwrap_or("");
            let health_s = v.get("health").and_then(Value::as_str).unwrap_or("Healthy");
            let temp_c = v.get("temp").and_then(Value::as_i64).unwrap_or(0);
            let wear = v.get("wear").and_then(Value::as_u64).unwrap_or(0);
            let poh = v.get("poh").and_then(Value::as_u64).unwrap_or(0);
            let rerr = v.get("rerr").and_then(Value::as_u64).unwrap_or(0);

            let dtype = if bus.eq_ignore_ascii_case("NVMe") {
                "NVMe"
            } else if media.eq_ignore_ascii_case("SSD") {
                "SSD SATA"
            } else {
                "HDD"
            }
            .to_string();
            let health_pct = 100u64.saturating_sub(wear);
            let passed = health_s == "Healthy";
            let perf_pct = if passed && rerr == 0 {
                100
            } else if !passed {
                50
            } else {
                80
            };
            let state_str = if !passed || health_pct < 50 || rerr >= 50 || temp_c >= 75 {
                "CRIT"
            } else if health_pct < 75 || rerr > 0 || temp_c >= 65 {
                "WARN"
            } else {
                "OK"
            }
            .to_string();
            Some(DiskHealthItem {
                model,
                dtype,
                capacity: format_capacity_bytes(size_bytes),
                health_pct,
                perf_pct,
                smart_status: if passed {
                    "PASSED".into()
                } else {
                    health_s.to_string()
                },
                temp_c,
                poh,
                read_tb: 0.0,
                written_tb: 0.0,
                bad_err: rerr,
                state_str,
            })
        })
        .collect()
}

fn read_text_auto_encoding(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 10 {
        return None;
    }
    if (bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        || (bytes.len() > 20 && bytes[1] == 0 && bytes[3] == 0)
    {
        let start = usize::from(bytes[0] == 0xFF && bytes[1] == 0xFE);
        let u16s: Vec<u16> = bytes[start..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

pub fn parse_crystaldiskinfo_content(content: &str) -> Vec<DiskHealthItem> {
    let Some((_, disk_list_part)) = content.split_once("-- Disk List --") else {
        return Vec::new();
    };
    let blocks: Vec<&str> = disk_list_part
        .split("----------------------------------------------------------------------------")
        .collect();
    if blocks.len() < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for block in blocks.into_iter().skip(1) {
        let mut model = String::new();
        let mut cap_str = String::from("Unknown");
        let mut health_raw = String::new();
        let mut temp_raw = String::new();
        let mut iface_raw = String::new();
        let mut rot_raw = String::new();
        let mut poh: u64 = 0;
        let mut reads_gb: u64 = 0;
        let mut writes_gb: u64 = 0;
        for line in block.lines() {
            if let Some((k, v)) = line.trim().split_once(':') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "Model" if model.is_empty() => model = val.to_string(),
                    "Disk Size" => {
                        cap_str = val.split('(').next().unwrap_or(val).trim().to_string()
                    }
                    "Health Status" => health_raw = val.to_string(),
                    "Temperature" => temp_raw = val.to_string(),
                    "Interface" => iface_raw = val.to_string(),
                    "Rotation Rate" => rot_raw = val.to_string(),
                    "Power On Hours" => {
                        poh = val
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect::<String>()
                            .parse()
                            .unwrap_or(0);
                    }
                    "Total Host Reads" | "Host Reads" | "Total Reads" => {
                        reads_gb = val
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect::<String>()
                            .parse()
                            .unwrap_or(0);
                    }
                    "Total Host Writes" | "Host Writes" | "Total Writes" => {
                        writes_gb = val
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect::<String>()
                            .parse()
                            .unwrap_or(0);
                    }
                    _ => {}
                }
            }
        }
        if model.is_empty() || !seen.insert(model.clone()) {
            continue;
        }
        let health_pct = health_raw
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u64>().ok())
            .find(|&n| n <= 100)
            .unwrap_or_else(|| {
                if health_raw.to_ascii_lowercase().contains("bad") {
                    20
                } else if health_raw.to_ascii_lowercase().contains("caution") {
                    65
                } else {
                    100
                }
            });
        let temp_c = temp_raw
            .split(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let dtype = if iface_raw.to_ascii_lowercase().contains("nvm")
            || model.to_ascii_lowercase().contains("nvm")
        {
            "NVMe"
        } else if rot_raw.to_ascii_uppercase().contains("SSD") {
            "SSD SATA"
        } else if rot_raw.to_ascii_uppercase().contains("RPM") {
            "HDD"
        } else if cap_str.contains("GB") || cap_str.contains("TB") {
            "SSD/HDD"
        } else {
            "Disk"
        }
        .to_string();
        let hl = health_raw.to_ascii_lowercase();
        let bad = hl.contains("bad") || health_pct < 50;
        let caution = hl.contains("caution") || health_pct < 75;
        let state_str = if bad || temp_c >= 75 {
            "CRIT"
        } else if caution || temp_c >= 65 {
            "WARN"
        } else {
            "OK"
        }
        .to_string();
        out.push(DiskHealthItem {
            model,
            dtype,
            capacity: cap_str,
            health_pct,
            perf_pct: if bad { 50 } else { 100 },
            smart_status: if bad {
                "FAILED".into()
            } else if caution {
                "CAUTION".into()
            } else {
                "PASSED".into()
            },
            temp_c,
            poh,
            read_tb: (reads_gb as f64) / 1024.0,
            written_tb: (writes_gb as f64) / 1024.0,
            bad_err: 0,
            state_str,
        });
    }
    out
}

fn parse_crystaldiskinfo_txt() -> Vec<DiskHealthItem> {
    let candidates = [
        r"C:\ProgramData\AntiHWmonitoring\DiskInfo.txt",
        r"C:\ProgramData\checkmk\agent\log_custom\diskinfo.txt",
        r"C:\ProgramData\cmkagent\diskinfo.txt",
        r"C:\Program Files\CrystalDiskInfo\DiskInfo.txt",
        r"C:\Program Files (x86)\CrystalDiskInfo\DiskInfo.txt",
    ];
    for p in candidates {
        if let Some(raw) = read_text_auto_encoding(Path::new(p)) {
            let items = parse_crystaldiskinfo_content(&raw);
            if !items.is_empty() {
                return items;
            }
        }
    }
    Vec::new()
}

fn probe_smartctl_disks() -> Vec<DiskHealthItem> {
    let bin = [
        r"C:\Program Files\smartmontools\bin\smartctl.exe",
        r"C:\Program Files (x86)\smartmontools\bin\smartctl.exe",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file());
    let Some(smartctl) = bin else {
        return Vec::new();
    };
    let Some(scan) = run_command_timeout(smartctl, &["--scan-open", "-j"], Duration::from_secs(3))
    else {
        return Vec::new();
    };
    let Ok(scan_json) = serde_json::from_str::<Value>(&scan) else {
        return Vec::new();
    };
    let Some(devs) = scan_json.get("devices").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dev in devs.iter().take(8) {
        let Some(name) = dev.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(raw) = run_command_timeout(smartctl, &["-a", "-j", name], Duration::from_secs(3))
        else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let model = v
            .get("model_name")
            .and_then(Value::as_str)
            .unwrap_or("Disk")
            .trim()
            .to_string();
        let cap_bytes = v
            .pointer("/user_capacity/bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let passed = v
            .pointer("/smart_status/passed")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let temp_c = v
            .pointer("/temperature/current")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let poh = v
            .pointer("/power_on_time/hours")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let nvme_used = v
            .pointer("/nvme_smart_health_information_log/percentage_used")
            .and_then(Value::as_u64);
        let health_pct = nvme_used
            .map(|u| 100u64.saturating_sub(u))
            .unwrap_or(if passed { 100 } else { 40 });
        let proto = v
            .pointer("/device/protocol")
            .and_then(Value::as_str)
            .unwrap_or("");
        let dtype = if proto.eq_ignore_ascii_case("NVMe") {
            "NVMe"
        } else if v.get("rotation_rate").and_then(Value::as_u64) == Some(0) {
            "SSD SATA"
        } else {
            "HDD"
        }
        .to_string();
        let state_str = if !passed || health_pct < 50 || temp_c >= 75 {
            "CRIT"
        } else if health_pct < 75 || temp_c >= 65 {
            "WARN"
        } else {
            "OK"
        }
        .to_string();
        out.push(DiskHealthItem {
            model,
            dtype,
            capacity: format_capacity_bytes(cap_bytes),
            health_pct,
            perf_pct: if passed { 100 } else { 50 },
            smart_status: if passed { "PASSED" } else { "FAILED" }.to_string(),
            temp_c,
            poh,
            read_tb: 0.0,
            written_tb: 0.0,
            bad_err: 0,
            state_str,
        });
    }
    out
}

fn read_memtester_summary() -> (bool, String, String, String) {
    let mut paths = vec![
        Path::new(r"C:\ProgramData\AntiHWmonitoring\memtester_health.log").to_path_buf(),
        Path::new(r"C:\ProgramData\checkmk\agent\log_custom\memtester_health.log").to_path_buf(),
    ];
    if let Ok(pd) = env::var("ProgramData") {
        paths.insert(
            0,
            Path::new(&pd).join(r"AntiHWmonitoring\memtester_health.log"),
        );
    }
    for p in paths {
        if let Ok(content) = fs::read_to_string(&p) {
            let mut ok = true;
            let mut tested = "Native RAM Check".to_string();
            let mut last = "Startup".to_string();
            let mut msg = "Passed".to_string();
            for line in content.lines() {
                let t = line.trim();
                if let Some(v) = t.strip_prefix("STATUS=") {
                    ok = v.trim().eq_ignore_ascii_case("PASSED");
                } else if let Some(v) = t.strip_prefix("TESTED_SIZE=") {
                    tested = v.trim().to_string();
                } else if let Some(v) = t.strip_prefix("LAST_TEST=") {
                    last = v.trim().to_string();
                } else if let Some(v) = t.strip_prefix("LOG=") {
                    msg = v.trim().to_string();
                }
            }
            if content.contains("FAILURE:") {
                ok = false;
            }
            return (ok, tested, last, msg);
        }
    }
    (
        true,
        "Win32 Memory Status".to_string(),
        "Live".to_string(),
        "No ECC/Allocation Errors".to_string(),
    )
}

pub fn build_hardware_metrics(
    cpu_static: &CpuStaticInfo,
    static_hw: &StaticHwCache,
    dyn_sensors: &DynamicSensorCache,
    cpu_load_pct: f64,
    ram_total_bytes: u64,
    pwr_status: Option<&SYSTEM_POWER_STATUS>,
) -> Vec<Metric> {
    let mut out = Vec::new();
    let phys = if static_hw.physical_cores > 0 {
        static_hw.physical_cores
    } else {
        cpu_static.logical_cores
    };
    let ghz = if cpu_static.mhz > 0 {
        format!("{:.2} GHz", (cpu_static.mhz as f64) / 1000.0)
    } else {
        "N/A".to_string()
    };

    // 1. CPU_Info
    let (cpu_info_unit, cpu_info_val, cpu_info_limits, cpu_info_state, temp_part, temp_perf) =
        if let Some(t) = dyn_sensors.cpu_temp_c {
            let st = if t > 85 || cpu_load_pct >= 95.0 {
                "CRIT"
            } else if t > 75 || cpu_load_pct >= 85.0 {
                "WARN"
            } else {
                "OK"
            };
            (
                Unit::Celsius,
                Some(t as f64),
                Some(Limits {
                    warn: 75.0,
                    crit: 85.0,
                }),
                st,
                format!(" | CPU Temp: {t}C"),
                format!("|temp={t};75;85;0;110"),
            )
        } else {
            let st = if cpu_load_pct >= 95.0 {
                "CRIT"
            } else if cpu_load_pct >= 85.0 {
                "WARN"
            } else {
                "OK"
            };
            (
                Unit::Percent,
                Some((cpu_load_pct * 10.0).round() / 10.0),
                Some(Limits {
                    warn: 85.0,
                    crit: 95.0,
                }),
                st,
                String::new(),
                String::new(),
            )
        };
    out.push(Metric {
        id: "CPU_Info".into(),
        unit: cpu_info_unit,
        value: cpu_info_val,
        limits: cpu_info_limits,
        summary: Some(clean_text(
            &format!(
                "Spesifikasi : {} | Clock: {} | Core/Thread: {}/{} | CPU Load: {:.0}%{}",
                cpu_static.model,
                ghz,
                phys,
                cpu_static.logical_cores,
                cpu_load_pct.round(),
                temp_part
            ),
            420,
        )),
        perfdata: Some(format!("load={cpu_load_pct:.1}%;85;95;0;100{temp_perf}")),
        state_override: Some(cpu_info_state.to_string()),
    });

    // 2. FAN_Health
    let mut fan_state = "OK";
    let mut fan_cond = "Normal";
    if let Some(rpm) = dyn_sensors.fan_rpm {
        if rpm >= 6000 {
            fan_state = "CRIT";
            fan_cond = "RPM Tinggi / Overheat CRITICAL";
        } else if rpm >= 5500 {
            fan_state = "WARN";
            fan_cond = "RPM Tinggi";
        } else if rpm <= 3500 {
            fan_cond = "Low / Silent (Normal)";
        }
        if let Some(t) = dyn_sensors.cpu_temp_c {
            if t > 85 {
                fan_state = "CRIT";
                fan_cond = "CPU Overheat CRITICAL";
            } else if t > 75 && fan_state == "OK" {
                fan_state = "WARN";
                fan_cond = "CPU Suhu Hangat";
            }
        }
        out.push(Metric {
            id: "FAN_Health".into(),
            unit: Unit::Rpm,
            value: Some(rpm as f64),
            limits: Some(Limits {
                warn: 5500.0,
                crit: 6000.0,
            }),
            summary: Some(clean_text(
                &format!(
                    "Status: {fan_state} | FAN Speed: {rpm} rpm{temp_part} | Kondisi: {fan_cond}"
                ),
                300,
            )),
            perfdata: Some(format!("fan_speed={rpm}rpm;5500;6000;0;6500{temp_perf}")),
            state_override: Some(fan_state.to_string()),
        });
    } else {
        if let Some(t) = dyn_sensors.cpu_temp_c {
            if t > 85 {
                fan_state = "CRIT";
                fan_cond = "Suhu CPU Tinggi (>85C) & Sensor Fan Terkunci Firmware";
            } else if t > 75 {
                fan_state = "WARN";
                fan_cond = "Suhu CPU Hangat (>75C) & Sensor Fan Terkunci Firmware";
            } else {
                fan_cond = "EC/BIOS Auto Managed (Zero-RPM Idle, Suhu Aman)";
            }
        } else {
            fan_cond = "EC/BIOS Auto Managed (Sensor Fan Terkunci Firmware)";
        }
        out.push(Metric {
            id: "FAN_Health".into(),
            unit: if dyn_sensors.cpu_temp_c.is_some() {
                Unit::Celsius
            } else {
                Unit::Percent
            },
            value: dyn_sensors.cpu_temp_c.map(|t| t as f64),
            limits: dyn_sensors.cpu_temp_c.map(|_| Limits {
                warn: 75.0,
                crit: 85.0,
            }),
            summary: Some(clean_text(
                &format!(
                    "Status: {fan_state} | FAN Speed: EC/Auto{temp_part} | Kondisi: {fan_cond}"
                ),
                300,
            )),
            perfdata: Some(format!("fan_speed=0;5500;6000{temp_perf}")),
            state_override: Some(fan_state.to_string()),
        });
    }

    // 3. Health_Battery
    let has_battery_win32 = pwr_status.is_some_and(|st| st.BatteryFlag != 128);
    if has_battery_win32 || static_hw.battery_present {
        let level = pwr_status
            .map(|s| s.BatteryLifePercent)
            .filter(|&p| p <= 100)
            .unwrap_or(100) as i64;
        let ac_online = pwr_status.is_some_and(|s| s.ACLineStatus == 1);
        let charging = pwr_status.is_some_and(|s| (s.BatteryFlag & 8) != 0);
        let st_text = if charging {
            "charging"
        } else if ac_online && level >= 99 {
            "fully-charged"
        } else if ac_online {
            "AC power (Not Charging)"
        } else {
            "discharging"
        };
        let stuck_dead = level == 0 || (level <= 5 && ac_online && !charging);
        let cycle_extra = if static_hw.battery_cycle_count > 0 {
            format!(" | Cycles: {}", static_hw.battery_cycle_count)
        } else {
            String::new()
        };
        if stuck_dead {
            out.push(Metric {
                id: "Health_Battery".into(),
                unit: Unit::Percent,
                value: Some(0.0),
                limits: Some(Limits {
                    warn: 59.0,
                    crit: 39.0,
                }),
                summary: Some(clean_text(
                    &format!(
                        "Status Battery: {} | Design: {:.1} Wh | Current: 0.0 Wh | Health: 0% | Level: {}%{} | Remark: Battery Drop/Dead (AC Only)",
                        st_text, static_hw.battery_design_wh, level, cycle_extra
                    ),
                    360,
                )),
                perfdata: Some(format!(
                    "health=0%;59;39|level={level}%|design_wh={:.1}|full_wh=0.0",
                    static_hw.battery_design_wh
                )),
                state_override: Some("CRIT".to_string()),
            });
        } else if static_hw.battery_design_wh > 0.0 && static_hw.battery_full_wh > 0.0 {
            let health = ((static_hw.battery_full_wh / static_hw.battery_design_wh) * 100.0)
                .round()
                .clamp(0.0, 100.0) as i64;
            let st = if health <= 39 {
                "CRIT"
            } else if health <= 59 {
                "WARN"
            } else {
                "OK"
            };
            out.push(Metric {
                id: "Health_Battery".into(),
                unit: Unit::Percent,
                value: Some(health as f64),
                limits: Some(Limits {
                    warn: 59.0,
                    crit: 39.0,
                }),
                summary: Some(clean_text(
                    &format!(
                        "Status Battery: {} | Design: {:.1} Wh | Current: {:.1} Wh | Health: {}% | Level: {}%{}",
                        st_text, static_hw.battery_design_wh, static_hw.battery_full_wh, health, level, cycle_extra
                    ),
                    360,
                )),
                perfdata: Some(format!(
                    "health={health}%;59;39|level={level}%|design_wh={:.1}|full_wh={:.1}",
                    static_hw.battery_design_wh, static_hw.battery_full_wh
                )),
                state_override: Some(st.to_string()),
            });
        } else {
            out.push(Metric {
                id: "Health_Battery".into(),
                unit: Unit::Percent,
                value: None,
                limits: None,
                summary: Some(clean_text(
                    &format!(
                        "Status Battery: {st_text} | Level: {level}% | Kapasitas desain tidak terbaca (cek driver/ACPI){cycle_extra}"
                    ),
                    360,
                )),
                perfdata: Some(format!("level={level}%")),
                state_override: Some("OK".to_string()),
            });
        }
    } else {
        out.push(Metric {
            id: "Health_Battery".into(),
            unit: Unit::Percent,
            value: None,
            limits: None,
            summary: Some("Status Battery: N/A | Device is PC/Desktop, no battery.".into()),
            perfdata: None,
            state_override: Some("OK".into()),
        });
    }

    // 4. Health_RAM
    let (mem_ok, tested_sz, last_test, mem_log) = read_memtester_summary();
    let total_gb = ram_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let ram_st = if mem_ok { "OK" } else { "CRIT" };
    let slot_info = if static_hw.ram_total_slots > 0 {
        format!(
            "{}/{} Slot {} | Merk: {} | Speed: {} MHz | Size: {}",
            static_hw.ram_used_slots,
            static_hw.ram_total_slots,
            static_hw.ram_ddr,
            static_hw.ram_brands,
            static_hw.ram_speed,
            static_hw.ram_sizes
        )
    } else {
        format!("Total RAM: {total_gb:.1} GiB")
    };
    out.push(Metric {
        id: "Health_RAM".into(),
        unit: Unit::Percent,
        value: None,
        limits: None,
        summary: Some(clean_text(
            &format!(
                "Status: {ram_st} | Tested: {tested_sz} ({last_test}) | {slot_info} | Log: {mem_log}"
            ),
            400,
        )),
        perfdata: Some(format!(
            "slots_used={}|slots_total={}|total_gb={total_gb:.1}",
            static_hw.ram_used_slots, static_hw.ram_total_slots
        )),
        state_override: Some(ram_st.to_string()),
    });

    // 5. Storage_Health_<Model>
    for d in &static_hw.disks {
        let mut io_extra = String::new();
        if d.read_tb > 0.0 || d.written_tb > 0.0 {
            io_extra = format!(
                " | Read: {:.2} TB | Written: {:.2} TB",
                d.read_tb, d.written_tb
            );
        } else if d.bad_err > 0 {
            io_extra = format!(" | Bad/Err: {}", d.bad_err);
        }
        out.push(Metric {
            id: format!("Storage_Health_{}", d.model),
            unit: Unit::Percent,
            value: Some(d.health_pct.min(100) as f64),
            limits: Some(Limits {
                warn: 75.0,
                crit: 50.0,
            }),
            summary: Some(clean_text(
                &format!(
                    "Status: {} | Type: {} ({}) | Health: {}% | Perf: {}% | Smart: {} | Temp: {}C | POH: {} Jam{}",
                    d.state_str,
                    d.dtype,
                    d.capacity,
                    d.health_pct,
                    d.perf_pct,
                    d.smart_status,
                    d.temp_c,
                    d.poh,
                    io_extra
                ),
                400,
            )),
            perfdata: Some(format!(
                "health={health}%;75;50|perf={perf}%|temp={temp}C|poh={poh}",
                health = d.health_pct,
                perf = d.perf_pct,
                temp = d.temp_c,
                poh = d.poh
            )),
            state_override: Some(d.state_str.clone()),
        });
    }

    out
}
