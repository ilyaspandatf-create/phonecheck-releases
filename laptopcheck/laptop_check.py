#!/usr/bin/env python3
"""
LaptopCheck — проверка ноутбука перед приёмом в залог.

Запускается НА САМОМ проверяемом ноутбуке (с флешки). Нужна только стандартная
библиотека Python (или собранный LaptopCheck.exe — см. BUILD_EXE_Windows.bat).
Windows: PowerShell / WMI / powercfg.  macOS: system_profiler / ioreg / profiles.
"""
import ctypes
import io
import json
import math
import os
import platform
import plistlib
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import wave
import xml.etree.ElementTree as ET
from array import array
from datetime import datetime, date
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

FROZEN = getattr(sys, "frozen", False)
APP_DIR = Path(sys.executable).parent if FROZEN else Path(__file__).resolve().parent
VERSION = "2026.12.15"
# Папка с обновлениями (version.json и laptop_check.py). Пусто — обновление выключено.
UPDATE_URL = "https://raw.githubusercontent.com/ilyaspandatf-create/phonecheck-releases/main/laptopcheck/"
# Открытый ключ владельца (тот же, что у PhoneCheck): им проверяется подпись обновления.
UPDATE_PUB = "788318f3b30c967ef5adf8b4593518ba9693730e7eb35c1ca577545719da28ee"
IS_WIN = platform.system() == "Windows"
IS_MAC = sys.platform == "darwin"
NO_WINDOW = 0x08000000 if IS_WIN else 0
LOW_PRIO = 0x00004000 if IS_WIN else 0   # BELOW_NORMAL_PRIORITY_CLASS

OK, WARN, BAD, INFO = "ok", "warn", "bad", "info"

G_LOCK = "Блокировки и владелец"
G_REPAIR = "Признаки ремонта и замен"
G_BATT = "Батарея"
G_DISK = "Диски"
G_SCREEN = "Экран"
G_STAB = "Ошибки и стабильность"
G_SPEC = "Характеристики"
GROUP_ORDER = (G_LOCK, G_REPAIR, G_BATT, G_DISK, G_SCREEN, G_STAB, G_SPEC)

# Коды производителей матриц из EDID
PANEL_MAKERS = {
    "AUO": "AU Optronics", "BOE": "BOE", "LGD": "LG Display", "LGP": "LG Philips", "SDC": "Samsung Display",
    "SEC": "Samsung", "CMN": "Innolux (Chimei)", "CMO": "Chimei", "INX": "Innolux", "IVO": "InfoVision",
    "SHP": "Sharp", "CSO": "CSOT", "NCP": "Nanjing CEC Panda", "TMX": "Tianma", "LEN": "Lenovo",
    "APP": "Apple", "BNQ": "BenQ", "HKC": "HKC", "STA": "Startek", "CPT": "Chunghwa",
}

BAD_SERIAL = re.compile(
    r"^(|to be filled.*|default string|system serial number|chassis serial number|base board serial number|"
    r"none|n/?a|not applicable|not specified|serial|oem|o\.e\.m\.|0+|1234567890?|123456789\w*|x+|\.+|-+)$", re.I)

SUSPECT_BATT_MAKER = re.compile(r"^(|oem|generic|unknown|noname|no name|china|default|battery|standard)$", re.I)

WATCH_SERVICES = re.compile(
    r"rpcnet|absolute|computrace|ctes|lojack|prey|intune|ccmexec|teamviewer|anydesk|rustdesk|kaseya|ninjarmm|"
    r"screenconnect|logmein|splashtop|atera|manageengine|datto|n-able|solarwinds|connectwise|radmin|ammyy|"
    r"hexnode|airwatch|workspace one|klnagent|kaspersky security center|meshagent|tacticalrmm", re.I)
ANTITHEFT = re.compile(r"rpcnet|absolute|computrace|ctes|lojack|prey", re.I)


# ============================================================== утилиты ===
def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
                           creationflags=NO_WINDOW)
        for enc in ("utf-8", "cp866", "cp1251"):
            try:
                return p.returncode, p.stdout.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except Exception as e:
        return -1, str(e)


def lst(x):
    if x is None:
        return []
    return [i for i in (x if isinstance(x, list) else [x]) if i not in ({}, None, "")]


def first(x):
    x = lst(x)
    return x[0] if x and isinstance(x[0], dict) else {}


def num(x, default=None):
    try:
        if x is None or x == "" or isinstance(x, bool):
            return default
        return float(str(x).replace(",", ".").strip().rstrip("%"))
    except ValueError:
        return default


def clean(s):
    return re.sub(r"\s+", " ", str(s or "")).strip()


def size_h(b):
    b = num(b, 0)
    if not b:
        return "?"
    gb = b / 1e9
    return f"{gb / 1000:.1f} ТБ" if gb >= 1000 else f"{gb:.0f} ГБ"


def gib(b):
    return f"{num(b, 0) / 2 ** 30:.0f} ГБ"


def year_of(s):
    m = re.search(r"\b(19[89]\d|20\d\d)\b", str(s or ""))
    return int(m.group()) if m else None


def is_admin():
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def relaunch_as_admin():
    """Windows: перезапуск с правами администратора (UAC)."""
    if FROZEN:
        exe, params = sys.executable, ""
    else:
        exe = sys.executable
        pyw = Path(exe).with_name("pythonw.exe")
        if Path(exe).name.lower() == "python.exe" and pyw.exists():
            exe = str(pyw)
        params = f'"{Path(__file__).resolve()}"'
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(APP_DIR), 1)
    return ret > 32


def disk_write_speed(mb=256):
    """Скорость записи на системный диск, МБ/с (с fsync — без кэша)."""
    tmp = Path(tempfile.gettempdir())
    try:
        if shutil.disk_usage(tmp).free < (mb + 1024) * 2 ** 20:
            return None
    except Exception:
        pass
    path = tmp / f"laptopcheck_{os.getpid()}.bin"
    chunk = os.urandom(8 << 20)
    try:
        t = time.perf_counter()
        with open(path, "wb", buffering=0) as f:
            for _ in range(mb // 8):
                f.write(chunk)
            os.fsync(f.fileno())
        return mb / (time.perf_counter() - t)
    except Exception:
        return None
    finally:
        try:
            path.unlink()
        except Exception:
            pass


# ============================================================== Windows ===
PS_HEAD = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = [ordered]@{}
function Add-R($name, [scriptblock]$block) {
  try { $r[$name] = & $block } catch { $r[$name + '_err'] = "$($_.Exception.Message)" }
}
function D($d) { if ($d) { try { ([datetime]$d).ToString('yyyy-MM-dd') } catch { "$d" } } else { '' } }
function Txt($a) { if ($a) { (-join ($a | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })).Trim() } else { '' } }
"""
PS_TAIL = "\n$r | ConvertTo-Json -Depth 5 -Compress\n"

# Запасной путь, если slc.dll не ответила: WMI-запрос лицензии очень медленный (~20 с)
PS_LIC = r"""Add-R 'lic' { @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" | Select-Object Name, LicenseStatus) }"""

PS_DISKS = r"""
$pd = @(Get-PhysicalDisk)
$intIdx = @($pd | Where-Object { "$($_.BusType)" -ne 'USB' -and "$($_.BusType)" -ne '7' } | ForEach-Object { "$($_.DeviceId)" })
"""
PS_SCRIPT = r"""

Add-R 'cs' { Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, SystemFamily, SystemSKUNumber, TotalPhysicalMemory, PartOfDomain, Domain, AdminPasswordStatus, PowerOnPasswordStatus, PCSystemType }
Add-R 'csp' { Get-CimInstance Win32_ComputerSystemProduct | Select-Object Vendor, Name, IdentifyingNumber, Version }
Add-R 'bios' { Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, SerialNumber, @{n='ReleaseDate';e={D $_.ReleaseDate}} }
Add-R 'board' { Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer, Product, SerialNumber }
Add-R 'encl' { Get-CimInstance Win32_SystemEnclosure | Select-Object ChassisTypes, SerialNumber }
Add-R 'cpu' { @(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed) }
Add-R 'ram' { @(Get-CimInstance Win32_PhysicalMemory | Select-Object Manufacturer, PartNumber, Capacity, Speed, ConfiguredClockSpeed, DeviceLocator, SMBIOSMemoryType) }
Add-R 'ramslots' { (Get-CimInstance Win32_PhysicalMemoryArray | Measure-Object MemoryDevices -Sum).Sum }
Add-R 'gpu' { @(Get-CimInstance Win32_VideoController | Select-Object Name, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate, ConfigManagerErrorCode) }
Add-R 'os' { Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, @{n='InstallDate';e={D $_.InstallDate}} }
Add-R 'pdisk' { @($pd | Select-Object @{n='Id';e={"$($_.DeviceId)"}}, FriendlyName, SerialNumber, @{n='Media';e={"$($_.MediaType)"}}, @{n='Bus';e={"$($_.BusType)"}}, Size, @{n='Health';e={"$($_.HealthStatus)"}}) }
Add-R 'rel' { @($pd | ForEach-Object { $d = $_; $c = $d | Get-StorageReliabilityCounter; if ($c) { [pscustomobject]@{ Id = "$($d.DeviceId)"; Wear = $c.Wear; Temp = $c.Temperature; TempMax = $c.TemperatureMax; Hours = $c.PowerOnHours; ReadUnc = $c.ReadErrorsUncorrected; WriteUnc = $c.WriteErrorsUncorrected; Starts = $c.StartStopCycleCount } } }) }
Add-R 'smartpred' { @(Get-CimInstance -Namespace root\wmi MSStorageDriver_FailurePredictStatus | Select-Object InstanceName, PredictFailure) }
Add-R 'smartdata' { @(Get-CimInstance -Namespace root\wmi MSStorageDriver_ATAPISmartData | Select-Object InstanceName, @{n='V';e={[int[]]$_.VendorSpecific}}) }
Add-R 'diskdrive' { @(Get-CimInstance Win32_DiskDrive | Select-Object Model, PNPDeviceID, Size, InterfaceType, Index) }
Add-R 'vol' { @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, Size, FreeSpace, FileSystem) }
Add-R 'mon' { @(Get-CimInstance -Namespace root\wmi WmiMonitorID | ForEach-Object { [pscustomobject]@{ Inst = $_.InstanceName; Man = (Txt $_.ManufacturerName); Code = (Txt $_.ProductCodeID); Name = (Txt $_.UserFriendlyName); Serial = (Txt $_.SerialNumberID); Year = $_.YearOfManufacture; Week = $_.WeekOfManufacture } }) }
Add-R 'monp' { @(Get-CimInstance -Namespace root\wmi WmiMonitorBasicDisplayParams | Select-Object @{n='Inst';e={$_.InstanceName}}, MaxHorizontalImageSize, MaxVerticalImageSize) }
Add-R 'monc' { @(Get-CimInstance -Namespace root\wmi WmiMonitorConnectionParams | Select-Object @{n='Inst';e={$_.InstanceName}}, @{n='Tech';e={[int64]$_.VideoOutputTechnology}}) }
Add-R 'bat' { @(Get-CimInstance Win32_Battery | Select-Object Name, EstimatedChargeRemaining, BatteryStatus) }
Add-R 'batw' { @(Get-CimInstance -Namespace root\wmi BatteryStaticData | Select-Object DesignedCapacity, ManufactureName, SerialNumber, DeviceName) }
Add-R 'batf' { @(Get-CimInstance -Namespace root\wmi BatteryFullChargedCapacity | Select-Object FullChargedCapacity) }
Add-R 'batc' { @(Get-CimInstance -Namespace root\wmi BatteryCycleCount | Select-Object CycleCount) }
Add-R 'bats' { @(Get-CimInstance -Namespace root\wmi BatteryStatus | Select-Object PowerOnline, Charging, Discharging) }
Add-R 'pnperr' { @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0 -and $_.ConfigManagerErrorCode -ne 45 } | Select-Object Name, PNPClass, ConfigManagerErrorCode) }
Add-R 'pnp' { @(Get-CimInstance Win32_PnPEntity | Where-Object { @('Camera','Image','Bluetooth','Biometric') -contains $_.PNPClass } | Select-Object Name, PNPClass, Status) }
Add-R 'net' { @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.PhysicalAdapter -and $_.PNPDeviceID -notmatch '^(ROOT|SWD|BTH)' } | Select-Object Name, PNPDeviceID) }
Add-R 'tpm' { Get-CimInstance -Namespace root\cimv2\security\microsofttpm Win32_Tpm | Select-Object IsEnabled_InitialValue, SpecVersion }
Add-R 'blshell' { $sh = New-Object -ComObject Shell.Application; @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [pscustomobject]@{ L = $_.DeviceID; P = "$($sh.NameSpace($_.DeviceID + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection'))" } }) }
Add-R 'sb' { "$(Confirm-SecureBootUEFI)" }
Add-R 'autopilot' { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot' | Select-Object CloudAssignedTenantDomain, CloudAssignedTenantId }
Add-R 'enroll' { @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' | ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.UPN -or $_.ProviderID } | Select-Object ProviderID, UPN, EnrollmentType) }
Add-R 'dsreg' { (& dsregcmd.exe /status) -join "`n" }
Add-R 'users' { @(Get-LocalUser | Select-Object Name, Enabled, @{n='Src';e={"$($_.PrincipalSource)"}}) }
Add-R 'svc' { @(Get-CimInstance Win32_Service | Select-Object Name, DisplayName, PathName, State, StartMode) }
Add-R 'events' {
  $since = (Get-Date).AddDays(-90)
  function E($h) { $h.Level = 1,2,3; try { @(Get-WinEvent -FilterHashtable $h -MaxEvents 999 -ErrorAction SilentlyContinue) } catch { @() } }
  function C($h) { @(E $h).Count }
  [pscustomobject]@{
    kp41 = (C @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41; StartTime=$since})
    bsod = (C @{LogName='System'; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; Id=1001; StartTime=$since})
    whea = (C @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$since})
    disk = @(E @{LogName='System'; ProviderName='disk'; Id=7,11,51,153; StartTime=$since} | Where-Object { $m = [regex]::Match("$($_.Properties[0].Value) $($_.Message)", 'Harddisk(\d+)'); -not $intIdx -or -not $m.Success -or $intIdx -contains $m.Groups[1].Value }).Count
    ntfs = (C @{LogName='System'; ProviderName='Ntfs'; Id=55,98; StartTime=$since}) + (C @{LogName='System'; ProviderName='Microsoft-Windows-Ntfs'; Id=55,98; StartTime=$since})
    oldest = (D ((Get-WinEvent -LogName System -MaxEvents 1 -Oldest).TimeCreated))
  }
}
Add-R 'thermal' { @(Get-CimInstance -Namespace root\wmi MSAcpi_ThermalZoneTemperature | ForEach-Object { [math]::Round($_.CurrentTemperature / 10 - 273.15, 1) }) }
"""


def ps_start(script, tag):
    """Запускает PowerShell-скрипт в фоне; результат — ps_collect()."""
    path = Path(tempfile.gettempdir()) / f"laptopcheck_{tag}_{os.getpid()}.ps1"
    path.write_text(PS_HEAD + script + PS_TAIL, encoding="utf-8-sig")
    p = subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                          "-File", str(path)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, creationflags=NO_WINDOW | LOW_PRIO)
    return p, path


def ps_parts():
    """Основной скрипт делится на 3 части, они выполняются параллельно (так в 2–3 раза быстрее)."""
    a, b, c = [], [], []
    cur = a
    for line in PS_SCRIPT.strip().splitlines():
        if line.startswith("Add-R 'pnperr'"):
            cur = b
        elif line.startswith("Add-R 'events'"):
            cur = c
        cur.append(line)
    nl = chr(10)
    return [PS_DISKS + nl.join(a), nl.join(b), PS_DISKS + nl.join(c)]


def win_activation():
    """Активация Windows через slc.dll — мгновенно (WMI SoftwareLicensingProduct отвечает ~20 с).
    True / False, None — не удалось определить."""
    try:
        import uuid
        guid = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID("55c92734-d682-4d71-983e-d6ec3f16059f").bytes_le)
        state = ctypes.c_uint(99)
        if ctypes.WinDLL("slwga").SLIsGenuineLocal(ctypes.byref(guid), ctypes.byref(state), None) != 0:
            return None
        return {0: True, 1: False, 2: False}.get(state.value)
    except Exception:
        return None


def bios_key():
    """Ключ Windows, вшитый в прошивку (ACPI-таблица MSDM). Возвращает последние 5 символов или ''."""
    try:
        f = ctypes.windll.kernel32.GetSystemFirmwareTable
        sig, tid = 0x41435049, int.from_bytes(b"MSDM", "little")
        n = f(sig, tid, None, 0)
        if n <= 56:
            return ""
        buf = ctypes.create_string_buffer(n)
        f(sig, tid, buf, n)
        key = buf.raw[56:85].decode("ascii", "ignore").strip("\x00 ")
        return key[-5:] if len(key) >= 25 else ""
    except Exception:
        return ""


def ps_collect(job, timeout=180):
    p, path = job
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out = b""
    finally:
        try:
            path.unlink()
        except Exception:
            pass
    out = out.decode("utf-8", "replace")
    i = out.find("{")
    try:
        return json.loads(out[i:]) if i >= 0 else {}
    except ValueError:
        return {}


def powercfg_batteries():
    """Батареи из powercfg /batteryreport (ёмкость, циклы, производитель)."""
    path = Path(tempfile.gettempdir()) / f"laptopcheck_batt_{os.getpid()}.xml"
    run(["powercfg", "/batteryreport", "/xml", "/output", str(path)], timeout=40)
    res = []
    try:
        root = ET.parse(path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1] == "Battery":
                res.append({c.tag.split("}")[-1]: (c.text or "").strip() for c in el})
    except Exception:
        pass
    finally:
        try:
            path.unlink()
        except Exception:
            pass
    return res


RAM_TYPES = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 29: "LPDDR3", 30: "LPDDR4", 34: "DDR5", 35: "LPDDR5"}
MEDIA = {"0": "", "3": "HDD", "4": "SSD", "5": "SCM", "Unspecified": ""}
BUS = {"7": "USB", "8": "RAID", "10": "SAS", "11": "SATA", "17": "NVMe", "RAID": "RAID/Intel RST"}
INTERNAL_TECH = {6, 11, 13, 2147483648, -2147483648}
LAPTOP_CHASSIS = {8, 9, 10, 14, 30, 31, 32}


def nvme_health(disk_no):
    """SMART/Health-журнал NVMe (лог 0x02) напрямую через драйвер Windows. Нужны права администратора."""
    if not IS_WIN:
        return None
    try:
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                        wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        h = k32.CreateFileW(f"\\\\.\\PhysicalDrive{int(disk_no)}", 0xC0000000, 3, None, 3, 0, None)
        if not h or h == wintypes.HANDLE(-1).value:
            return None
        try:
            # STORAGE_PROPERTY_QUERY(StorageDeviceProtocolSpecificProperty=50, PropertyStandardQuery=0)
            # + STORAGE_PROTOCOL_SPECIFIC_DATA(NVMe=3, LogPage=2, лог 0x02, смещение 40, длина 512)
            hdr = struct.pack("<II", 50, 0) + struct.pack("<10I", 3, 2, 2, 0, 40, 512, 0, 0, 0, 0)
            buf = ctypes.create_string_buffer(hdr + bytes(512), len(hdr) + 512)
            got = wintypes.DWORD()
            if not k32.DeviceIoControl(h, 0x2D1400, buf, len(buf), buf, len(buf), ctypes.byref(got), None):
                return None
        finally:
            k32.CloseHandle(h)
        raw = buf.raw
        off = struct.unpack_from("<I", raw, 8 + 16)[0]  # ProtocolDataOffset в ответе
        log = raw[8 + off: 8 + off + 512]
        if len(log) < 192:
            return None
        u128 = lambda o: int.from_bytes(log[o:o + 16], "little")
        kelvin = struct.unpack_from("<H", log, 1)[0]
        return {
            "crit": log[0], "temp": kelvin - 273 if kelvin else 0, "spare": log[3], "spare_thr": log[4],
            "used": log[5], "read_tb": u128(32) * 512000 / 1e12, "written_tb": u128(48) * 512000 / 1e12,
            "cycles": u128(112), "hours": u128(128), "unsafe": u128(144), "media_err": u128(160),
        }
    except Exception:
        return None


def parse_ata_smart(v):
    """Атрибуты SMART из MSStorageDriver_ATAPISmartData.VendorSpecific: {id: (value, raw)}."""
    attrs = {}
    if not v or len(v) < 362:
        return attrs
    for i in range(2, 362, 12):
        aid = v[i]
        if aid:
            raw = int.from_bytes(bytes(x & 0xFF for x in v[i + 5:i + 11]), "little")
            attrs[aid] = (v[i + 3], raw)
    return attrs


def check_windows(log):
    rows = []

    def add(g, s, k, v):
        rows.append((g, s, k, str(v)))

    admin = is_admin()
    log("Собираю сведения о системе…")
    activated = win_activation()
    jobs = [ps_start(part, f"main{i}") for i, part in enumerate(ps_parts())]
    if activated is None:   # запасной путь — медленный WMI
        jobs.append(ps_start(PS_LIC, "lic"))
    pb = {}
    bt = threading.Thread(target=lambda: pb.setdefault("v", powercfg_batteries()), daemon=True)
    bt.start()
    d = {}
    for j in jobs:
        d.update(ps_collect(j))
    if not d.get("cs") and not d.get("os"):
        add(G_SPEC, BAD, "Ошибка", "PowerShell не вернул данные — запустите проверку ещё раз.")
        return rows
    log("Читаю отчёт о батарее…")
    bt.join(60)
    pbats = pb.get("v", [])
    if activated is not None:
        d["lic"] = [{"LicenseStatus": 1 if activated else 0}]
    key5 = bios_key()
    if key5:
        d["oa3"] = f"есть (ключ производителя …{key5}) — Windows активируется сама после переустановки"

    cs, csp, bios, board, osd = (first(d.get(k)) for k in ("cs", "csp", "bios", "board", "os"))
    encl = first(d.get("encl"))
    chassis = {int(num(x)) for x in lst(encl.get("ChassisTypes")) if num(x) is not None}
    is_laptop = bool(chassis & LAPTOP_CHASSIS) or cs.get("PCSystemType") == 2

    # ---------------- характеристики ----------------
    maker = clean(cs.get("Manufacturer")) or clean(csp.get("Vendor"))
    model = clean(cs.get("Model"))
    ver = clean(csp.get("Version"))
    fam = clean(cs.get("SystemFamily"))
    if "lenovo" in maker.lower() and ver and ver.lower() not in ("none", "lenovo"):
        model = f"{ver} ({model})"
    elif fam and fam.lower() not in model.lower() and not BAD_SERIAL.match(fam):
        model = f"{model} · {fam}"
    add(G_SPEC, INFO, "Ноутбук", f"{maker} {model}".strip())
    serial = clean(bios.get("SerialNumber"))
    serial2 = clean(csp.get("IdentifyingNumber"))
    add(G_SPEC, INFO, "Серийный номер", serial or serial2 or "—")
    if chassis and not is_laptop:
        add(G_SPEC, WARN, "Тип корпуса", f"По данным BIOS это не ноутбук (код {sorted(chassis)})")

    for c in lst(d.get("cpu")):
        add(G_SPEC, INFO, "Процессор",
            f"{clean(c.get('Name'))} — {c.get('NumberOfCores')} ядер / {c.get('NumberOfLogicalProcessors')} потоков")

    mods = [m for m in lst(d.get("ram")) if isinstance(m, dict)]
    total = sum(num(m.get("Capacity"), 0) for m in mods) or num(cs.get("TotalPhysicalMemory"), 0)
    slots = int(num(d.get("ramslots"), 0) or 0)
    ram_line = gib(total)
    if mods:
        t = RAM_TYPES.get(int(num(mods[0].get("SMBIOSMemoryType"), 0) or 0), "")
        sp = mods[0].get("ConfiguredClockSpeed") or mods[0].get("Speed")
        ram_line += (f" {t}" if t else "") + (f" {sp} МГц" if sp else "")
        ram_line += f" · модулей {len(mods)}" + (f" из {slots} слотов" if slots >= len(mods) else "")
    add(G_SPEC, INFO, "Оперативная память", ram_line)
    for i, m in enumerate(mods):
        add(G_SPEC, INFO, f"   Модуль {i + 1}",
            f"{gib(m.get('Capacity'))} {clean(m.get('Manufacturer'))} {clean(m.get('PartNumber'))}".strip())
    kinds = {(clean(m.get("Manufacturer")).lower(), clean(m.get("PartNumber")).lower()) for m in mods}
    if len(mods) > 1 and len(kinds) > 1:
        add(G_REPAIR, INFO, "Оперативная память", "Модули разных производителей/моделей — память докупали или меняли")

    for g in lst(d.get("gpu")):
        name = clean(g.get("Name"))
        low = name.lower()
        if "basic display" in low or "базовый видеоадаптер" in low:
            add(G_STAB, WARN, "Видеокарта", f"{name} — не установлен драйвер видеокарты")
            continue
        if not name or "remote" in low or "virtual" in low or "parsec" in low:
            continue
        st = WARN if num(g.get("ConfigManagerErrorCode"), 0) else INFO
        add(G_SPEC, st, "Видеокарта", name + (" — ОШИБКА устройства" if st == WARN else ""))

    nets = [clean(n.get("Name")) for n in lst(d.get("net"))]
    wifi = [n for n in nets if re.search(r"wi-?fi|wireless|wlan|802\.11", n, re.I)]
    add(G_SPEC, INFO if wifi else WARN, "Wi-Fi", wifi[0] if wifi else "Адаптер Wi-Fi не найден")
    pnp = lst(d.get("pnp"))
    bts = [clean(p.get("Name")) for p in pnp if p.get("PNPClass") == "Bluetooth"]
    bt_main = [b for b in bts if re.search(r"adapter|radio|wireless bluetooth|intel|realtek|qualcomm|mediatek", b, re.I)]
    add(G_SPEC, INFO if bts else WARN, "Bluetooth", (bt_main or bts or ["не найден"])[0])
    cams = sorted({clean(p.get("Name")) for p in pnp if p.get("PNPClass") in ("Camera", "Image")})
    add(G_SPEC, INFO if cams else WARN, "Веб-камера", ", ".join(cams) if cams else "Не найдена (отключена или неисправна)")
    bio_dev = sorted({clean(p.get("Name")) for p in pnp if p.get("PNPClass") == "Biometric"})
    if bio_dev:
        add(G_SPEC, INFO, "Отпечаток / распознавание лица", ", ".join(bio_dev))

    add(G_SPEC, INFO, "Windows",
        f"{clean(osd.get('Caption'))} {clean(osd.get('OSArchitecture'))}, сборка {osd.get('BuildNumber', '')}")
    lic = lst(d.get("lic"))
    if lic:
        act = any(num(l.get("LicenseStatus")) == 1 for l in lic)
        add(G_SPEC, OK if act else WARN, "Активация Windows", "Активирована" if act else "НЕ активирована")
    oa3 = clean(d.get("oa3"))
    if oa3:
        add(G_SPEC, INFO, "Лицензия, вшитая в BIOS", oa3)
    inst = osd.get("InstallDate") or ""
    if inst:
        try:
            days = (date.today() - datetime.strptime(inst, "%Y-%m-%d").date()).days
            add(G_SPEC, INFO, "Windows установлена", inst)
            if days <= 30:
                add(G_REPAIR, INFO, "Переустановка Windows",
                    f"Windows установлена {days} дн. назад — ноутбук недавно сбрасывали")
        except ValueError:
            pass
    add(G_SPEC, INFO, "BIOS",
        f"{clean(bios.get('Manufacturer'))} {clean(bios.get('SMBIOSBIOSVersion'))} от {bios.get('ReleaseDate', '')}")
    add(G_SPEC, INFO, "Материнская плата", f"{clean(board.get('Manufacturer'))} {clean(board.get('Product'))}")
    bios_year = year_of(bios.get("ReleaseDate"))

    # ---------------- признаки ремонта: серийники ----------------
    if BAD_SERIAL.match(serial) and BAD_SERIAL.match(serial2):
        add(G_REPAIR, WARN, "Серийный номер в BIOS",
            f"Не прописан («{serial or 'пусто'}») — меняли материнскую плату или перепрошивали BIOS")
    elif (serial and serial2 and not BAD_SERIAL.match(serial) and not BAD_SERIAL.match(serial2)
          and serial.lower() != serial2.lower()
          and any(v in maker.lower() for v in ("lenovo", "dell", "hp", "hewlett"))):
        add(G_REPAIR, WARN, "Серийные номера",
            f"Не совпадают: BIOS «{serial}», система «{serial2}» — возможна замена платы")
    else:
        add(G_REPAIR, OK, "Серийный номер в BIOS", "Прописан")

    # ---------------- блокировки и владелец ----------------
    # Пустой ответ Windows — не «чисто»: если часть запросов не вернулась, строки ниже честно говорят
    # «не удалось проверить», а не «не найдено».
    locks_ok = bool(d.get("dsreg")) and bool(lst(d.get("svc")))
    ap = first(d.get("autopilot"))
    tenant = clean(ap.get("CloudAssignedTenantDomain")) or clean(ap.get("CloudAssignedTenantId"))
    if tenant:
        add(G_LOCK, BAD, "Windows Autopilot",
            f"Ноутбук зарегистрирован на организацию «{tenant}». После сброса Windows потребует "
            "корпоративный вход — это имущество компании!")
    elif locks_ok:
        add(G_LOCK, OK, "Windows Autopilot", "Не найден")
    else:
        add(G_LOCK, WARN, "Windows Autopilot", "Не удалось проверить: Windows не ответила на запрос. Запустите проверку ещё раз")

    mdm = [e for e in lst(d.get("enroll")) if clean(e.get("UPN"))]
    if mdm:
        add(G_LOCK, BAD, "Управление организацией (MDM)",
            "; ".join(f"{clean(e.get('ProviderID')) or 'MDM'}: {clean(e.get('UPN'))}" for e in mdm))
    elif locks_ok:
        add(G_LOCK, OK, "Управление организацией (MDM)", "Не обнаружено")
    else:
        add(G_LOCK, WARN, "Управление организацией (MDM)", "Не удалось проверить: Windows не ответила на запрос. Запустите проверку ещё раз")

    ds = d.get("dsreg") or ""

    def dsv(key):
        m = re.search(rf"^\s*{key}\s*:\s*(.+)$", ds, re.M)
        return m.group(1).strip() if m else ""

    if dsv("AzureAdJoined").upper() == "YES":
        add(G_LOCK, BAD, "Microsoft Entra ID (Azure AD)",
            f"Ноутбук присоединён к организации «{dsv('TenantName') or dsv('TenantId')}» — корпоративный")
    if dsv("DomainJoined").upper() == "YES" or cs.get("PartOfDomain") is True:
        add(G_LOCK, WARN, "Домен организации",
            f"Ноутбук в домене «{dsv('DomainName') or clean(cs.get('Domain'))}» — корпоративный")
    if dsv("WorkplaceJoined").upper() == "YES":
        add(G_LOCK, INFO, "Рабочая учётная запись", "В Windows добавлена рабочая/учебная учётка")

    ms = [u.get("Name") for u in lst(d.get("users")) if "microsoft" in str(u.get("Src", "")).lower()]
    if ms:
        add(G_LOCK, WARN, "Учётная запись Microsoft",
            f"Вход через учётку Microsoft ({', '.join(ms)}). Клиент должен удалить ноутбук на "
            "account.microsoft.com/devices — иначе «Поиск устройства» и удалённая блокировка.")
    elif lst(d.get("users")):
        add(G_LOCK, OK, "Учётная запись Microsoft", "Не используется (только локальные)")
    else:
        add(G_LOCK, WARN, "Учётная запись Microsoft",
            "Не удалось прочитать список учётных записей. Проверьте вручную: Параметры → Учётные записи → "
            "Ваши данные — не должно быть адреса почты Microsoft")

    def pw(v):
        v = num(v)
        return {0: (OK, "Нет"), 1: (WARN, "УСТАНОВЛЕН")}.get(v, (INFO, "BIOS не сообщает — проверьте вход в BIOS вручную"))

    s, t = pw(cs.get("AdminPasswordStatus"))
    add(G_LOCK, s, "Пароль BIOS (администратора)", t + (" — попросите клиента снять" if s == WARN else ""))
    s, t = pw(cs.get("PowerOnPasswordStatus"))
    if s != INFO:
        add(G_LOCK, s, "Пароль при включении", t)

    def svc_text(sv):
        return f"{sv.get('Name')} {sv.get('DisplayName')} {sv.get('PathName')}"

    svcs = [sv for sv in lst(d.get("svc")) if WATCH_SERVICES.search(svc_text(sv))]
    theft = [sv for sv in svcs if ANTITHEFT.search(svc_text(sv))]
    if theft:
        add(G_LOCK, BAD, "Защита от кражи (Absolute / Computrace / Prey)",
            ", ".join(sorted({clean(sv.get("DisplayName")) for sv in theft})) +
            " — ноутбук отслеживается и может быть заблокирован удалённо")
    elif lst(d.get("svc")):
        add(G_LOCK, OK, "Защита от кражи (Absolute / Computrace)", "Не активна")
    else:
        add(G_LOCK, WARN, "Защита от кражи (Absolute / Computrace)", "Не удалось проверить: Windows не ответила на запрос. Запустите проверку ещё раз")
    rmm = [sv for sv in svcs if sv not in theft]
    if rmm:
        add(G_LOCK, WARN, "Удалённый доступ / управление",
            ", ".join(sorted({clean(sv.get("DisplayName")) for sv in rmm})) + " — удалить перед приёмом")

    bl_names = {"1": "включён", "3": "шифруется", "5": "приостановлен", "6": "включён (заблокирован)", "8": "ожидает активации"}
    enc = [(b.get("L"), bl_names[str(b.get("P"))]) for b in lst(d.get("blshell")) if str(b.get("P")) in bl_names]
    if enc:
        add(G_LOCK, WARN, "Шифрование BitLocker",
            ", ".join(f"{l} {st}" for l, st in enc) +
            ". Нужен ключ восстановления (у клиента в account.microsoft.com) — без него при сбое данные недоступны")
    elif lst(d.get("blshell")):
        add(G_LOCK, OK, "Шифрование BitLocker", "Выключено")
    else:
        add(G_LOCK, WARN, "Шифрование BitLocker",
            "Не удалось проверить. Посмотрите вручную: Параметры → Конфиденциальность и защита → Шифрование устройства")
    if not admin:
        add(G_LOCK, INFO, "Права администратора",
            "Запущено без прав администратора — износ/SMART диска не проверены. Нажмите «Права администратора».")

    sb = str(d.get("sb") or "")
    if sb in ("True", "False"):
        add(G_SPEC, INFO, "Secure Boot", "включён" if sb == "True" else "выключен")
    tpm = first(d.get("tpm"))
    if tpm:
        add(G_SPEC, INFO, "TPM",
            f"{str(tpm.get('SpecVersion') or '').split(',')[0]} {'включён' if tpm.get('IsEnabled_InitialValue') else 'выключен'}")

    # ---------------- батарея ----------------
    log("Анализирую батарею…")
    bats = []
    for b in pbats:
        bats.append({
            "maker": clean(b.get("Manufacturer")), "serial": clean(b.get("SerialNumber")),
            "name": clean(b.get("Id")), "chem": clean(b.get("Chemistry")), "date": clean(b.get("ManufactureDate")),
            "design": num(b.get("DesignCapacity"), 0), "full": num(b.get("FullChargeCapacity"), 0),
            "cycles": num(b.get("CycleCount")),
        })
    if not bats:
        wst = lst(d.get("batw"))
        wfull = [num(b.get("FullChargedCapacity"), 0) for b in lst(d.get("batf"))]
        wcyc = [num(b.get("CycleCount")) for b in lst(d.get("batc"))]
        for i, st in enumerate(wst):
            bats.append({"maker": clean(st.get("ManufactureName")), "serial": clean(st.get("SerialNumber")),
                         "name": clean(st.get("DeviceName")), "chem": "", "date": "",
                         "design": num(st.get("DesignedCapacity"), 0),
                         "full": wfull[i] if i < len(wfull) else 0,
                         "cycles": wcyc[i] if i < len(wcyc) else None})
    winbat = lst(d.get("bat"))
    if not bats and not winbat:
        add(G_BATT, WARN if is_laptop else INFO, "Батарея", "Не обнаружена — снята, отключена или неисправна")
    for i, b in enumerate(bats):
        pre = f"АКБ {i + 1}: " if len(bats) > 1 else ""
        if b["design"] and b["full"]:
            h = b["full"] / b["design"] * 100
            st = OK if h >= 80 else WARN if h >= 40 else BAD
            add(G_BATT, st, pre + "Здоровье батареи",
                f"{min(h, 100):.0f}% (износ {max(0, 100 - h):.0f}%) — {b['full']:.0f} из {b['design']:.0f} мВт·ч")
        else:
            add(G_BATT, INFO, pre + "Здоровье батареи", "Батарея не сообщает ёмкость")
        if b["cycles"] is not None and b["cycles"] > 0:
            add(G_BATT, WARN if b["cycles"] > 800 else INFO, pre + "Циклы заряда", f"{b['cycles']:.0f}")
        info = " ".join(x for x in (b["maker"], b["name"], b["chem"]) if x)
        if info:
            add(G_BATT, INFO, pre + "Модель батареи", info)
        if b["serial"]:
            add(G_BATT, INFO, pre + "Серийный номер АКБ", b["serial"])
        if b["date"]:
            add(G_BATT, INFO, pre + "Дата выпуска АКБ", b["date"])
        if SUSPECT_BATT_MAKER.match(b["maker"]) or (b["serial"] and BAD_SERIAL.match(b["serial"])):
            add(G_REPAIR, WARN, pre + "Батарея", "Производитель/серийник не прописаны — вероятно, неоригинальная (менялась)")
        by = year_of(b["date"])
        if by and bios_year and by - bios_year >= 2:
            add(G_REPAIR, INFO, pre + "Батарея", f"Выпущена в {by}, а BIOS ноутбука — {bios_year}: батарею меняли")
    for b in winbat[:1]:
        charge = b.get("EstimatedChargeRemaining")
        st = first(d.get("bats"))
        online = st.get("PowerOnline") if st else num(b.get("BatteryStatus")) == 2
        state = "заряжается" if st.get("Charging") else ("от сети" if online else "от батареи")
        if charge is not None:
            add(G_BATT, INFO, "Текущий заряд", f"{charge}% · {state}")
        if not online:
            add(G_BATT, INFO, "Зарядка", "Подключите блок питания и проверьте, что пошла зарядка")

    # ---------------- диски ----------------
    log("Анализирую диски…")
    rel = {str(r.get("Id")): r for r in lst(d.get("rel"))}
    for pdk in lst(d.get("pdisk")):
        name = clean(pdk.get("FriendlyName"))
        media = MEDIA.get(str(pdk.get("Media")), str(pdk.get("Media") or ""))
        bus = BUS.get(str(pdk.get("Bus")), str(pdk.get("Bus") or ""))
        if bus == "USB":
            continue
        health = str(pdk.get("Health") or "")
        hs = {"Healthy": OK, "0": OK, "Warning": WARN, "1": WARN, "Unhealthy": BAD, "2": BAD}.get(health, INFO)
        ht = {OK: "исправен", WARN: "ПРЕДУПРЕЖДЕНИЕ", BAD: "НЕИСПРАВЕН"}.get(hs, health or "?")
        desc = f"{size_h(pdk.get('Size'))} {media} {bus}".strip()
        add(G_SPEC, INFO, "Диск", f"{name} — {desc}")
        add(G_DISK, hs, name, f"{desc} — состояние: {ht}")
        r = rel.get(str(pdk.get("Id")))
        nv = nvme_health(pdk.get("Id")) if admin and bus == "NVMe" else None
        if nv:
            used = nv["used"]
            st = BAD if used >= 90 else WARN if used >= 70 else OK
            add(G_DISK, st, "   Износ SSD", f"израсходовано {used}% ресурса (осталось ~{max(0, 100 - used)}%)")
            add(G_DISK, INFO, "   Наработка", f"{nv['hours']} ч (~{nv['hours'] / 24:.0f} суток работы)")
            add(G_DISK, INFO, "   Записано данных", f"{nv['written_tb']:.1f} ТБ, прочитано {nv['read_tb']:.1f} ТБ")
            add(G_DISK, INFO, "   Включений", f"{nv['cycles']}, из них аварийных выключений {nv['unsafe']}")
            if nv["temp"]:
                add(G_DISK, WARN if nv["temp"] >= 70 else INFO, "   Температура", f"{nv['temp']} °C")
            if nv["spare"] < nv["spare_thr"] or nv["spare"] < 50:
                add(G_DISK, BAD, "   Резерв ячеек", f"осталось {nv['spare']}% (порог {nv['spare_thr']}%) — SSD на исходе")
            if nv["media_err"]:
                add(G_DISK, BAD, "   Ошибки носителя", f"{nv['media_err']} — SSD повреждён, данные портятся")
            if nv["crit"]:
                add(G_DISK, BAD, "   Критическое предупреждение SMART",
                    f"код {nv['crit']:#x} — перегрев, износ или режим «только чтение»")
            else:
                add(G_DISK, OK, "   SMART", "Критических предупреждений нет")
        elif r:
            wear = num(r.get("Wear"))
            if wear is not None and (wear > 0 or media == "SSD" or bus == "NVMe"):
                st = BAD if wear >= 90 else WARN if wear >= 70 else OK
                add(G_DISK, st, "   Износ SSD", f"израсходовано {wear:.0f}% ресурса (осталось ~{100 - wear:.0f}%)")
            hrs = num(r.get("Hours"))
            if hrs:
                add(G_DISK, INFO, "   Наработка", f"{hrs:.0f} ч (~{hrs / 24:.0f} суток работы)")
            temp = num(r.get("Temp"))
            if temp:
                add(G_DISK, WARN if temp >= 65 else INFO, "   Температура", f"{temp:.0f} °C")
            unc = (num(r.get("ReadUnc"), 0) or 0) + (num(r.get("WriteUnc"), 0) or 0)
            if unc:
                add(G_DISK, BAD, "   Неисправимые ошибки", f"{unc:.0f} — диск сыпется")
        elif not admin:
            add(G_DISK, INFO, "   Износ и наработка", "Нужны права администратора")

    dd = lst(d.get("diskdrive"))
    for p in lst(d.get("smartpred")):
        if p.get("PredictFailure"):
            add(G_DISK, BAD, "SMART", f"Диск предсказывает скорый отказ ({p.get('InstanceName')})")
    for s in lst(d.get("smartdata")):
        attrs = parse_ata_smart(s.get("V"))
        inst = str(s.get("InstanceName", "")).upper().rsplit("_", 1)[0]
        label = next((clean(x.get("Model")) for x in dd if str(x.get("PNPDeviceID", "")).upper() == inst), "Диск")
        realloc = attrs.get(5, (0, 0))[1]
        pend = attrs.get(197, (0, 0))[1]
        unc = attrs.get(198, (0, 0))[1]
        if realloc or pend or unc:
            st = BAD if (pend or unc or realloc >= 50) else WARN
            add(G_DISK, st, f"   {label}: SMART",
                f"переназначено секторов {realloc}, нестабильных {pend}, нечитаемых {unc} — диск изнашивается")
        elif attrs:
            add(G_DISK, OK, f"   {label}: SMART", "Переназначенных и битых секторов нет")

    for v in lst(d.get("vol")):
        size, free = num(v.get("Size"), 0), num(v.get("FreeSpace"), 0)
        if size:
            add(G_DISK, WARN if free / size < 0.07 else INFO, f"Раздел {str(v.get('DeviceID', '')).rstrip(':')}",
                f"{gib(size)}, свободно {gib(free)} ({v.get('FileSystem', '')})")

    # ---------------- экран ----------------
    log("Анализирую экран…")
    conn = {str(m.get("Inst")): num(m.get("Tech")) for m in lst(d.get("monc"))}
    params = {str(m.get("Inst")): m for m in lst(d.get("monp"))}
    gpu = next((g for g in lst(d.get("gpu")) if g.get("CurrentHorizontalResolution")), {})
    mons = lst(d.get("mon"))
    if not mons:
        add(G_SCREEN, INFO, "Экран", "Сведения о матрице недоступны")
    for m in mons:
        inst = str(m.get("Inst"))
        internal = conn.get(inst) in INTERNAL_TECH
        code = clean(m.get("Man"))
        p = params.get(inst, {})
        hcm, vcm = num(p.get("MaxHorizontalImageSize"), 0), num(p.get("MaxVerticalImageSize"), 0)
        diag = f'{math.hypot(hcm, vcm) / 2.54:.1f}"' if hcm and vcm else ""
        title = "Встроенный экран" if internal else "Внешний монитор"
        desc = " ".join(x for x in (diag, PANEL_MAKERS.get(code, code), clean(m.get("Name")) or clean(m.get("Code"))) if x)
        add(G_SCREEN, INFO, title, desc or "—")
        if internal or len(mons) == 1:
            if gpu:
                add(G_SCREEN, INFO, "Разрешение (текущее)",
                    f"{gpu.get('CurrentHorizontalResolution')}×{gpu.get('CurrentVerticalResolution')}, "
                    f"{gpu.get('CurrentRefreshRate')} Гц")
            y = num(m.get("Year"))
            if y:
                wk = num(m.get("Week"), 255)
                add(G_SCREEN, INFO, "Матрица выпущена", f"{y:.0f}" + (f", неделя {wk:.0f}" if wk and wk < 54 else ""))
                if bios_year and y - bios_year >= 2:
                    add(G_REPAIR, WARN, "Экран",
                        f"Матрица выпущена в {y:.0f}, а BIOS ноутбука — {bios_year}: возможно, экран меняли")
            if not BAD_SERIAL.match(clean(m.get("Serial"))):
                add(G_SCREEN, INFO, "Серийный номер матрицы", clean(m.get("Serial")))
    add(G_SCREEN, INFO, "Проверка вручную", "Битые пиксели, полосы и засветы — тест на вкладке «Тесты и осмотр»")

    # ---------------- стабильность ----------------
    ev = first(d.get("events"))
    if ev:
        def evrow(key, title, warn_at, bad_at, hint):
            n = int(num(ev.get(key), 0) or 0)
            st = BAD if bad_at and n >= bad_at else WARN if n >= warn_at else OK
            add(G_STAB, st, title, f"{n} за 90 дней" + (f" — {hint}" if n >= warn_at else ""))

        evrow("kp41", "Внезапные выключения", 5, 0, "питание, батарея или перегрев")
        evrow("bsod", "Синие экраны (BSOD)", 1, 10, "сбои драйверов или железа")
        evrow("whea", "Аппаратные ошибки (WHEA)", 1, 20, "процессор, память или шина")
        evrow("disk", "Ошибки диска в журнале", 1, 10, "плохие сектора или контакт")
        evrow("ntfs", "Ошибки файловой системы", 1, 10, "повреждения на диске")
        old = ev.get("oldest") or ""
        if old:
            try:
                age = (date.today() - datetime.strptime(old, "%Y-%m-%d").date()).days
                add(G_STAB, INFO, "Журнал событий ведётся с", old + (" — журнал недавно очищали" if age < 7 else ""))
            except ValueError:
                pass
    errs = lst(d.get("pnperr"))
    if errs:
        def why(c):
            c = int(num(c, 0) or 0)
            return {22: "отключено", 28: "нет драйвера", 10: "не запускается", 43: "сбой устройства"}.get(c, f"код {c}")

        real = [e for e in errs if int(num(e.get("ConfigManagerErrorCode"), 0) or 0) != 22]
        add(G_STAB, WARN if real else INFO, "Устройства с ошибками",
            "; ".join(f"{clean(e.get('Name')) or e.get('PNPClass') or 'Неизвестное'} ({why(e.get('ConfigManagerErrorCode'))})"
                      for e in errs[:8]) + (f" и ещё {len(errs) - 8}" if len(errs) > 8 else ""))
    else:
        add(G_STAB, OK, "Устройства с ошибками", "Нет")
    temps = [num(t) for t in lst(d.get("thermal")) if num(t)]
    if temps:
        mx = max(temps)
        add(G_STAB, WARN if mx >= 85 else INFO, "Температура (датчик ACPI)", f"{mx:.0f} °C")
    return rows


# ================================================================ macOS ===
def sp_json(*types):
    code, out = run(["system_profiler", "-json", *types], timeout=120)
    try:
        return json.loads(out)
    except Exception:
        return {}


def check_mac(log):
    rows = []

    def add(g, s, k, v):
        rows.append((g, s, k, str(v)))

    log("Собираю сведения о Mac (до минуты)…")
    sp = sp_json("SPHardwareDataType", "SPPowerDataType", "SPDisplaysDataType", "SPNVMeDataType",
                 "SPSerialATADataType", "SPAirPortDataType", "SPCameraDataType", "SPSoftwareDataType")
    hw = first(sp.get("SPHardwareDataType"))
    add(G_SPEC, INFO, "Ноутбук", f"{clean(hw.get('machine_name'))} ({clean(hw.get('machine_model'))})")
    serial = clean(hw.get("serial_number"))
    add(G_SPEC, INFO, "Серийный номер", serial or "—")
    mnum = clean(hw.get("model_number"))
    if mnum:
        kind = {"M": "обычный (новый) Mac", "F": "ВОССТАНОВЛЕННЫЙ Apple (refurbished)",
                "Z": "собран под заказ (CTO)"}.get(mnum[:1], "")
        add(G_SPEC, WARN if mnum[:1] == "F" else INFO, "Номер модели", mnum + (f" — {kind}" if kind else ""))
    if BAD_SERIAL.match(serial):
        add(G_REPAIR, WARN, "Серийный номер", "Не прописан — меняли материнскую плату")
    cpu = clean(hw.get("chip_type")) or f"{clean(hw.get('cpu_type'))} {clean(hw.get('current_processor_speed'))}"
    add(G_SPEC, INFO, "Процессор", f"{cpu} ({clean(hw.get('number_processors'))})")
    add(G_SPEC, INFO, "Оперативная память", clean(hw.get("physical_memory")))
    add(G_SPEC, INFO, "macOS", clean(first(sp.get("SPSoftwareDataType")).get("os_version")))

    # ---------------- блокировки ----------------
    al = str(hw.get("activation_lock_status", ""))
    if "enabled" in al:
        add(G_LOCK, BAD, "Блокировка активации", "ВКЛЮЧЕНА — Mac привязан к Apple ID. Клиент должен выйти из Apple ID")
    elif "disabled" in al:
        add(G_LOCK, OK, "Блокировка активации", "Выключена")
    code, _ = run(["nvram", "fmm-mobileme-token-FMM"], timeout=10)
    if code == 0:
        add(G_LOCK, BAD, "Локатор (Найти Mac)", "ВКЛЮЧЁН — клиент должен выключить и выйти из Apple ID")
    elif code == -1:   # команда не выполнилась — это не «выключен»
        add(G_LOCK, WARN, "Локатор (Найти Mac)", "Не удалось проверить. Посмотрите: Системные настройки → "
                                                  "[имя вверху] → iCloud → «Найти Mac» должен быть выключен")
    else:
        add(G_LOCK, OK, "Локатор (Найти Mac)", "Выключен")
    code, out = run(["profiles", "status", "-type", "enrollment"], timeout=20)
    dep = re.search(r"Enrolled via DEP:\s*(\w+)", out)
    mdm = re.search(r"MDM enrollment:\s*(.+)", out)
    dep_yes = bool(dep and dep.group(1).lower() == "yes")
    mdm_yes = bool(mdm and not mdm.group(1).strip().lower().startswith("no"))
    if dep_yes:
        add(G_LOCK, BAD, "Apple Business Manager (DEP)",
            "Mac зарегистрирован на организацию — после сброса запросит корпоративное управление")
    if mdm_yes:
        add(G_LOCK, BAD, "MDM-профиль", f"Mac под управлением организации ({mdm.group(1).strip()})")
    if not dep_yes and not mdm_yes:
        add(G_LOCK, OK if (dep or mdm) else INFO, "MDM / DEP", "Не обнаружено" if (dep or mdm) else "Не удалось проверить")
    code, out = run(["fdesetup", "status"], timeout=10)
    if "FileVault is On" in out:
        add(G_LOCK, WARN, "FileVault", "Диск зашифрован — нужен пароль пользователя или ключ восстановления")
    elif "Off" in out:
        add(G_LOCK, OK, "FileVault", "Выключен")

    # ---------------- батарея ----------------
    log("Анализирую батарею…")
    pw = next((x for x in lst(sp.get("SPPowerDataType")) if "sppower_battery_health_info" in x), {})
    hi = pw.get("sppower_battery_health_info", {})
    mi = pw.get("sppower_battery_model_info", {})
    cond = str(hi.get("sppower_battery_health", ""))
    maxcap = num(hi.get("sppower_battery_health_maximum_capacity"))
    cycles = num(hi.get("sppower_battery_cycle_count"))
    ior = {}
    code, out = run(["ioreg", "-arc", "AppleSmartBattery"], timeout=15)
    try:
        arr = plistlib.loads(out.encode())
        ior = arr[0] if arr else {}
    except Exception:
        pass
    design = num(ior.get("DesignCapacity"), 0)
    raw = num(ior.get("AppleRawMaxCapacity"), 0) or num(ior.get("NominalChargeCapacity"), 0)
    if not raw and num(ior.get("MaxCapacity"), 0) > 100:
        raw = num(ior.get("MaxCapacity"), 0)
    h = raw / design * 100 if design and raw else maxcap
    if not pw and not ior:
        add(G_BATT, WARN, "Батарея", "Не обнаружена")
    if h:
        st = OK if h >= 80 else WARN if h >= 40 else BAD
        add(G_BATT, st, "Здоровье батареи", f"{min(h, 100):.0f}%" + (f" — {raw:.0f} из {design:.0f} мА·ч" if design and raw else ""))
    if cond:
        bad = any(w in cond.lower() for w in ("service", "replace", "poor", "check"))
        add(G_BATT, WARN if bad else OK, "Состояние по macOS",
            {"Good": "Норма", "Normal": "Норма"}.get(cond, cond + (" — требуется обслуживание" if bad else "")))
    cycles = cycles if cycles is not None else num(ior.get("CycleCount"))
    if cycles is not None:
        add(G_BATT, WARN if cycles > 1000 else INFO, "Циклы заряда", f"{cycles:.0f} (ресурс Apple — 1000)")
    temp = num(ior.get("Temperature"))
    if temp:
        add(G_BATT, INFO, "Температура АКБ", f"{temp / 100:.1f} °C")
    bser = clean(mi.get("sppower_battery_serial_number") or ior.get("Serial") or ior.get("BatterySerialNumber"))
    if bser:
        add(G_BATT, INFO, "Серийный номер АКБ", bser)
    bmaker = clean(mi.get("sppower_battery_manufacturer") or ior.get("Manufacturer"))
    if bmaker:
        add(G_BATT, INFO, "Производитель АКБ", bmaker)
    if pw and SUSPECT_BATT_MAKER.match(bmaker) and not bser:
        add(G_REPAIR, WARN, "Батарея", "Нет производителя и серийника — вероятно, неоригинальная")

    # ---------------- диски ----------------
    for key in ("SPNVMeDataType", "SPSerialATADataType"):
        for ctrl in lst(sp.get(key)):
            for dsk in lst(ctrl.get("_items")):
                smart = str(dsk.get("smart_status", ""))
                st = OK if smart.lower() == "verified" else BAD if "fail" in smart.lower() else INFO
                nm = clean(dsk.get("device_model") or dsk.get("_name"))
                size = clean(dsk.get("size"))
                add(G_SPEC, INFO, "Диск", f"{nm} {size}")
                add(G_DISK, st, nm, f"{size} — SMART: {'исправен' if st == OK else smart or 'нет данных'}")
    add(G_DISK, INFO, "Износ SSD", "macOS не показывает износ без программы smartmontools")

    # ---------------- экран ----------------
    for g in lst(sp.get("SPDisplaysDataType")):
        add(G_SPEC, INFO, "Видеокарта", f"{clean(g.get('sppci_model'))} {clean(g.get('spdisplays_vram'))}".strip())
        for disp in lst(g.get("spdisplays_ndrvs")):
            internal = ("internal" in str(disp.get("spdisplays_connection_type", ""))
                        or "built" in str(disp.get("spdisplays_display_type", "")).lower())
            res = disp.get("_spdisplays_pixels") or disp.get("_spdisplays_resolution") or ""
            add(G_SCREEN, INFO, "Встроенный экран" if internal else "Внешний монитор",
                f"{clean(disp.get('_name'))} {clean(res)}")
    add(G_SCREEN, INFO, "Проверка вручную",
        "Битые пиксели, засветы, «пятна» антибликового слоя — тест на вкладке «Тесты и осмотр»")

    wifi = lst(sp.get("SPAirPortDataType"))
    add(G_SPEC, INFO if wifi else WARN, "Wi-Fi", "есть" if wifi else "не найден")
    cam = lst(sp.get("SPCameraDataType"))
    add(G_SPEC, INFO if cam else WARN, "Камера", ", ".join(clean(c.get("_name")) for c in cam) or "не найдена")

    # ---------------- стабильность ----------------
    panics = 0
    cutoff = time.time() - 90 * 86400
    for folder in ("/Library/Logs/DiagnosticReports", str(Path.home() / "Library/Logs/DiagnosticReports")):
        try:
            for f in Path(folder).iterdir():
                if "panic" in f.name.lower() and f.stat().st_mtime > cutoff:
                    panics += 1
        except Exception:
            pass
    add(G_STAB, WARN if panics else OK, "Аварийные перезагрузки (kernel panic)",
        f"{panics} за 90 дней" + (" — возможна проблема с железом" if panics else ""))
    add(G_REPAIR, INFO, "История деталей",
        "Настройки → Основные → Об этом Mac → «История деталей и обслуживания» (Apple Silicon, macOS 14+)")
    return rows


# ================================================================ звук ===
def tone_wav(channel="both", f0=660, f1=None, secs=1.3, vol=0.45, rate=44100):
    n = int(rate * secs)
    buf = array("h")
    phase = 0.0
    for i in range(n):
        f = f0 if f1 is None else f0 + (f1 - f0) * i / n
        phase += 2 * math.pi * f / rate
        env = min(1.0, i / 1500, (n - i) / 1500)
        v = int(32767 * vol * env * math.sin(phase))
        buf.append(v if channel != "right" else 0)
        buf.append(v if channel != "left" else 0)
    bio = io.BytesIO()
    with wave.open(bio, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(buf.tobytes())
    return bio.getvalue()


def play_wav_bytes(data):
    if IS_WIN:
        import winsound
        winsound.PlaySound(data, winsound.SND_MEMORY)
    else:
        p = Path(tempfile.gettempdir()) / "laptopcheck_tone.wav"
        p.write_bytes(data)
        subprocess.run(["afplay", str(p)])


def record_mic_windows(secs=4):
    mci = ctypes.windll.winmm.mciSendStringW
    ret = ctypes.create_unicode_buffer(256)

    def c(cmd, must=True):
        e = mci(cmd, ret, 255, 0)
        if e and must:
            err = ctypes.create_unicode_buffer(256)
            ctypes.windll.winmm.mciGetErrorStringW(e, err, 255)
            raise RuntimeError(err.value or f"MCI ошибка {e}")

    path = os.path.join(tempfile.gettempdir(), "laptopcheck_mic.wav")
    c("close lcrec", must=False)
    c("open new type waveaudio alias lcrec")
    try:
        c("set lcrec time format ms bitspersample 16 channels 1 samplespersec 44100 bytespersec 88200 alignment 2",
          must=False)
        c("record lcrec")
        time.sleep(secs)
        c("stop lcrec")
        c(f'save lcrec "{path}"')
    finally:
        c("close lcrec", must=False)
    return path


def wav_peak(path):
    """Пиковый уровень записи 0..1 (первые 0.1 с пропускаем — щелчок)."""
    with wave.open(path, "rb") as w:
        sw, rate = w.getsampwidth(), w.getframerate()
        data = w.readframes(w.getnframes())
    skip = rate // 10
    if sw == 2:
        a = array("h")
        a.frombytes(data[: len(data) // 2 * 2])
        return max((abs(x) for x in a[skip:]), default=0) / 32768
    if sw == 1:
        return max((abs(b - 128) for b in data[skip:]), default=0) / 128
    return 0.0


# ================================================================ GUI ===
import tkinter.font as tkfont

T = {
    "bg": "#F4F6FB", "card": "#FFFFFF", "line": "#E5E8F0", "field": "#F5F7FB",
    "text": "#0F172A", "muted": "#64748B", "faint": "#94A3B8",
    "side": "#0B1220", "side_hover": "#141D30", "side_active": "#1A2440", "side_line": "#24304A",
    "side_text": "#E2E8F0", "side_muted": "#7C8BA5",
    "accent": "#4F46E5", "accent_dark": "#4338CA", "accent_light": "#818CF8",
    "accent_soft": "#EEF2FF", "accent_softer": "#E0E7FF",
    OK: "#16A34A", WARN: "#D97706", BAD: "#DC2626", INFO: "#64748B",
    OK + "_bg": "#ECFDF3", WARN + "_bg": "#FFF7E8", BAD + "_bg": "#FEF2F2", INFO + "_bg": "#F1F5F9",
    OK + "_tint": "#D1FADF", WARN + "_tint": "#FDEBC8", BAD + "_tint": "#FDD5D5", INFO + "_tint": "#E2E8F0",
    OK + "_line": "#9BE3B6", WARN + "_line": "#F7D39A", BAD + "_line": "#F8B4B4", INFO + "_line": "#E2E8F0",
}
FONT = "Segoe UI" if IS_WIN else ("Helvetica Neue" if IS_MAC else "DejaVu Sans")
FONT_H = FONT
MONO = "Consolas" if IS_WIN else ("Menlo" if IS_MAC else "DejaVu Sans Mono")
SCALE = 1.0
ICONS = {OK: "✔", WARN: "!", BAD: "✖", INFO: "•"}   # для текстового отчёта
GLYPH = {OK: "✓", WARN: "!", BAD: "✕", INFO: "i"}
SEVERITY = {BAD: 0, WARN: 1, OK: 2, INFO: 3}

PAGES = (("◉", "Автопроверка", "Блокировки, батарея, диски, признаки ремонта, ошибки и характеристики"),
         ("☰", "Тесты и осмотр", "Встроенные тесты и осмотр корпуса — отметьте каждый пункт"))

BEFORE = ("Подключите блок питания",
          "Попросите клиента войти в Windows / macOS",
          "Нажмите «Права администратора» — для износа SSD и SMART",
          "Нажмите «Проверить ноутбук» — 10–30 секунд")

# Разделы вкладки «Тесты и осмотр»: (название, сколько тестов подряд из MANUAL_TESTS)
MANUAL_GROUPS = (("Экран", 2), ("Клавиатура и тачпад", 3), ("Звук и камера", 3), ("Связь, порты, зарядка", 5),
                 ("Корпус и состояние", 4), ("Вход и пароли", 2))

# Тесты и осмотр: (название, что делать, встроенный тест или None)
MANUAL_TESTS = [
    ("Экран: битые пиксели, полосы, засветы",
     "Откроется полный экран разных цветов. Щелчок / пробел — следующий цвет, Esc — выход. "
     "Ищите точки, полосы, жёлтые пятна, засветы по краям на чёрном.", "screen"),
    ("Экран: царапины и следы клавиатуры",
     "Выключите экран и посмотрите под углом на свет: царапины, следы от клавиш на матрице, отходящая рамка.", None),
    ("Клавиатура", "Нажмите каждую клавишу — она загорится зелёным. F1–F12 могут требовать Fn.", "keyboard"),
    ("Подсветка клавиатуры", "Включите подсветку (обычно Fn + пробел или F-клавиша со значком). Если её нет — «Нет».", None),
    ("Тачпад и кнопки", "Рисуйте пальцем по всей площади, кликните левой и правой, прокрутите двумя пальцами.", "touchpad"),
    ("Динамики", "Звук в левом, правом и обоих. «Низкие» — проверка на хрип и дребезг.", "speakers"),
    ("Микрофон", "Запись 4 секунды — говорите. Программа покажет уровень и проиграет запись.", "mic"),
    ("Веб-камера", "Откроется приложение камеры: изображение чёткое, без полос, индикатор горит.", "camera"),
    ("Wi-Fi и Bluetooth", "Подключитесь к Wi-Fi филиала, откройте сайт. Найдите телефон по Bluetooth.", None),
    ("USB-порты", "Вставьте флешку или мышь по очереди в КАЖДЫЙ порт (USB-A и Type-C).", None),
    ("HDMI / вывод изображения", "Если есть кабель — подключите монитор, изображение должно появиться.", None),
    ("Разъём наушников", "Вставьте наушники — звук переключается, без треска при шевелении штекера.", None),
    ("Зарядка и блок питания",
     "Блок питания родной и подходит по мощности. После подключения появился значок зарядки, процент растёт.", None),
    ("Корпус и петли",
     "Трещины, сколы, вмятины. Крышка держит любой угол, петли не скрипят и не болтаются, нет щелей у петель.", None),
    ("Следы вскрытия",
     "Нижняя крышка: сорванные шлицы, разные или недостающие винты, следы клея, нарушенные наклейки/пломбы.", None),
    ("Следы залития",
     "Липкие или тугие клавиши, разводы под клавишами и на тачпаде, окислы (зелень) в портах.", None),
    ("Вентилятор и нагрев",
     "Под нагрузкой (видео на YouTube 5 минут) кулер не трещит и не гудит, дно не обжигает.", None),
    ("Отпечаток / Windows Hello / Touch ID", "Попробуйте добавить отпечаток или лицо в настройках входа.", None),
    ("Пароли сняты",
     "Клиент вышел из своей учётки (Microsoft / Apple ID), сообщил или снял пароль Windows и BIOS.", None),
]


def px(n):
    """Пиксели с учётом масштаба экрана (125%, 150% …)."""
    return int(round(n * SCALE)) if n > 0 else 0


def _setup_fonts(root):
    global FONT, FONT_H, MONO, SCALE
    fams = set(tkfont.families(root))

    def pick(*names):
        return next((n for n in names if n in fams), names[-1])
    FONT = pick("Segoe UI Variable Text", "Segoe UI", "Helvetica Neue", "Helvetica", FONT)
    FONT_H = pick("Segoe UI Variable Display", "Segoe UI Semibold", FONT)
    MONO = pick("Cascadia Mono", "Consolas", "Menlo", MONO)
    try:
        SCALE = max(1.0, root.winfo_fpixels("1i") / 96)
    except tk.TclError:
        SCALE = 1.0


def plural(n, one, few, many):
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


# ---------------------------------------- сглаженные скругления (без PIL) ---
_IMG = {}


def _rgb(c):
    c = c.lstrip("#")
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def _corners(r, fill, border, bg, bw):
    """Четыре картинки углов r×r со сглаживанием (4×4 выборки на пиксель)."""
    key = (r, fill, border, bg, bw)
    if key in _IMG:
        return _IMG[key]
    F, B, G = _rgb(fill), _rgb(border), _rgb(bg)
    n = 4
    grid = []
    for j in range(r):
        row = []
        for i in range(r):
            acc = [0, 0, 0]
            for a in range(n):
                for b in range(n):
                    dx, dy = r - (i + (a + .5) / n), r - (j + (b + .5) / n)
                    d = (dx * dx + dy * dy) ** .5
                    col = G if d > r else (B if d > r - bw else F)
                    acc[0] += col[0]
                    acc[1] += col[1]
                    acc[2] += col[2]
            row.append("#%02x%02x%02x" % tuple(round(v / (n * n)) for v in acc))
        grid.append(row)

    def mk(rows):
        img = tk.PhotoImage(width=r, height=r)
        img.put(" ".join("{" + " ".join(rw) + "}" for rw in rows))
        return img
    res = (mk(grid), mk([rw[::-1] for rw in grid]), mk(grid[::-1]), mk([rw[::-1] for rw in grid[::-1]]))
    _IMG[key] = res
    return res


def draw_round(cv, x, y, w, h, r, fill, border=None, bg=None, tag="shape"):
    """Скруглённый прямоугольник со сглаженными углами и рамкой в 1 px."""
    border = border or fill
    bg = bg or cv.cget("bg")
    x, y, w, h = int(x), int(y), int(w), int(h)
    r = int(max(1, min(r, w // 2, h // 2)))
    bw = px(1) if border != fill else 0
    tl, tr, bl, br = _corners(r, fill, border, bg, bw)
    kw = {"outline": "", "width": 0, "tags": tag}
    cv.create_rectangle(x + r, y, x + w - r, y + h, fill=fill, **kw)
    cv.create_rectangle(x, y + r, x + w, y + h - r, fill=fill, **kw)
    if bw:
        cv.create_rectangle(x + r, y, x + w - r, y + bw, fill=border, **kw)
        cv.create_rectangle(x + r, y + h - bw, x + w - r, y + h, fill=border, **kw)
        cv.create_rectangle(x, y + r, x + bw, y + h - r, fill=border, **kw)
        cv.create_rectangle(x + w - bw, y + r, x + w, y + h - r, fill=border, **kw)
    for img, ix, iy in ((tl, x, y), (tr, x + w - r, y), (bl, x, y + h - r), (br, x + w - r, y + h - r)):
        cv.create_image(ix, iy, image=img, anchor="nw", tags=tag)


def _canvas(master, w, h, bg=None):
    return tk.Canvas(master, width=w, height=h, bg=bg or master.cget("bg"), highlightthickness=0, bd=0)


_FONTS = {}


def text_w(font, text):
    """Ширина текста в пикселях; объекты шрифтов кэшируются (создавать их каждый раз медленно)."""
    f = _FONTS.get(font)
    if f is None:
        f = _FONTS[font] = tkfont.Font(font=font)
    return f.measure(text)


def shade(color, k=0.12):
    """Цвет темнее на долю k (для нажатого состояния)."""
    c = color.lstrip("#")
    r, g, b = (int(c[i:i + 2], 16) for i in (0, 2, 4))
    return "#%02X%02X%02X" % tuple(int(v * (1 - k)) for v in (r, g, b))


def inside(w, e):
    """Отпустили мышь над виджетом? (увёл мышь — нажатие отменено)."""
    return 0 <= e.x < w.winfo_width() and 0 <= e.y < w.winfo_height()


def round_img(w, h, r, fill, border=None, bg="#FFFFFF"):
    """Готовая картинка скруглённого прямоугольника со сглаженными углами (кэшируется).
    Картинка вместо фигур на Canvas — окно строится в разы быстрее."""
    w, h = int(w), int(h)
    key = ("rr", w, h, r, fill, border, bg)
    if key in _IMG:
        return _IMG[key]
    r = int(max(1, min(r, w // 2, h // 2)))
    F, G = _rgb(fill), _rgb(bg)
    B = _rgb(border) if border and border != fill else None
    bw = max(1, px(1)) if B else 0
    hx = "#%02x%02x%02x"
    cf, cb = hx % F, (hx % B if B else None)
    n = 4
    ckey = ("corner", r, fill, border, bg, bw)
    cached = ckey in _IMG   # углы одинаковые у всех кнопок одного вида — считаем один раз
    corner = _IMG.setdefault(ckey, {})
    for j in range(0 if cached else r):
        for i in range(r):
            acc = [0, 0, 0]
            for a in range(n):
                for c in range(n):
                    dx, dy = r - (i + (a + .5) / n), r - (j + (c + .5) / n)
                    d = (dx * dx + dy * dy) ** .5
                    col = G if d > r else (B if (B and d > r - bw) else F)
                    acc[0] += col[0]
                    acc[1] += col[1]
                    acc[2] += col[2]
            corner[(i, j)] = hx % tuple(round(v / (n * n)) for v in acc)
    # строки собираются из готовых кусков: углы — посчитанные пиксели, середина — повтор одного цвета
    midw = w - 2 * r
    body = " ".join([cf] * midw)
    edge = " ".join([cb] * midw) if B else body
    side_l = " ".join([cb] * bw + [cf] * (r - bw)) if B else " ".join([cf] * r)
    side_r = " ".join([cf] * (r - bw) + [cb] * bw) if B else " ".join([cf] * r)
    plain = "{" + " ".join(x for x in (side_l, body, side_r) if x) + "}"
    rows = []
    for y in range(h):
        jy = y if y < r else (h - 1 - y if y >= h - r else None)
        if jy is None:
            rows.append(plain)
            continue
        left = [corner[(i, jy)] for i in range(r)]
        mid = edge if (B and (y < bw or y >= h - bw)) else body
        rows.append("{" + " ".join(x for x in (" ".join(left), mid, " ".join(left[::-1])) if x) + "}")
    img = tk.PhotoImage(width=w, height=h)
    img.put(" ".join(rows))
    _IMG[key] = img
    return img


def img_label(master, img, text="", fg="#FFFFFF", font=None, **kw):
    """Label с картинкой-подложкой и текстом по центру."""
    return tk.Label(master, image=img, text=text, compound="center", fg=fg, bg=master.cget("bg"),
                    font=font or (FONT, 10, "bold"), bd=0, padx=0, pady=0, highlightthickness=0, **kw)


def disc(master, size, fill, text="", fg="#FFFFFF", font=None):
    """Круг с текстом/значком."""
    return img_label(master, disc_img(px(size), fill, master.cget("bg")), text, fg, font)


def disc_img(S, fill, bg):
    """Картинка круга S×S со сглаженным краем (кэшируется)."""
    return round_img(S, S, S // 2, fill, None, bg)


def badge(master, st, size=26):
    return disc(master, size, T[st + "_tint"], GLYPH[st], fg=T[st], font=(FONT, 10, "bold"))


def pill(master, text, fg, fill, border=None, font=None, h=24, padx=10):
    font = font or (FONT, 9, "bold")
    H = px(h)
    W = text_w(font, text) + 2 * px(padx)
    return img_label(master, round_img(W, H, H // 2, fill, border, master.cget("bg")), text, fg, font)


def laptop_icon(cv, cx, cy, size, col, bg):
    """Значок ноутбука: экран + основание."""
    w, h = px(size), px(size * 0.62)
    x0, y0 = cx - w / 2, cy - h / 2 - px(size * 0.08)
    draw_round(cv, x0, y0, w, h, px(4), bg, col, bg="" or cv.cget("bg"), tag="ic")
    draw_round(cv, x0 + 1, y0 + 1, w - 2, h - 2, px(3), bg, col, tag="ic")
    bw = w * 1.28
    cv.create_line(cx - bw / 2, y0 + h + px(3), cx + bw / 2, y0 + h + px(3), fill=col,
                   width=max(2, px(3)), capstyle="round")


TG_FILE = APP_DIR / "laptopcheck_telegram.json"


def tg_load():
    try:
        d = json.loads(TG_FILE.read_text(encoding="utf-8"))
        return d if d.get("token") and d.get("chat") else None
    except Exception:
        return None


def tg_save(cfg):
    TG_FILE.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")


def tg_send(token, chat, caption, fname, data):
    """Отправить отчёт файлом в чат. Возвращает текст ошибки или None."""
    import urllib.request
    import urllib.error
    import uuid
    b = uuid.uuid4().hex
    parts = []
    for k, v in (("chat_id", chat), ("caption", caption[:1000])):
        parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8"))
    parts.append(f'--{b}\r\nContent-Disposition: form-data; name="document"; filename="{fname}"\r\n'
                 f'Content-Type: text/plain; charset=utf-8\r\n\r\n'.encode("utf-8") + data + b"\r\n")
    body = b"".join(parts) + f"--{b}--\r\n".encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendDocument", data=body,
                                 headers={"Content-Type": f"multipart/form-data; boundary={b}"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            ans = json.loads(r.read().decode("utf-8", "replace"))
        return None if ans.get("ok") else ans.get("description", "неизвестная ошибка")
    except urllib.error.HTTPError as e:
        try:
            desc = json.loads(e.read().decode("utf-8", "replace")).get("description", "")
        except Exception:
            desc = ""
        hints = {401: "неверный токен бота", 400: "неверный ID чата или бот не добавлен в чат",
                 403: "бот удалён из чата или ему запрещено писать"}
        return f"{hints.get(e.code, f'ошибка {e.code}')} ({desc})" if desc else hints.get(e.code, f"ошибка {e.code}")
    except Exception as e:
        return f"нет связи с Telegram ({type(e).__name__}) — проверьте интернет"


# ------------------------------------------------------- режим 24/7 ---
# Компьютер работает без перерыва: не засыпает, не уходит в гибернацию, не реагирует на закрытую крышку.
# Меняется только текущая схема питания (powercfg, права администратора не нужны). Прежние значения
# сохраняются в %LOCALAPPDATA%\LaptopCheck\power_backup.json — кнопка «Вернуть как было» ставит их обратно.
# (ключ, подгруппа, параметр, название, значение в режиме 24/7, значение Windows по умолчанию от сети / от батареи)
POWER_ITEMS = (
    ("sleep", "SUB_SLEEP", "STANDBYIDLE", "Переход в сон", 0, (1800, 900)),
    ("hiber", "SUB_SLEEP", "HIBERNATEIDLE", "Гибернация", 0, (0, 0)),
    ("lid", "SUB_BUTTONS", "LIDACTION", "Закрытие крышки", 0, (1, 1)),
    ("disk", "SUB_DISK", "DISKIDLE", "Отключение диска", 0, (1200, 600)),
    ("usb", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226",
     "Отключение USB для экономии", 0, (1, 1)),
)
LID_NAMES = {0: "ничего не делать", 1: "сон", 2: "гибернация", 3: "выключение"}


def _power_file():
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "LaptopCheck" / "power_backup.json"


def power_read():
    """{ключ: (от сети, от батареи)}; параметра нет в схеме — ключа нет."""
    out = {}
    for key, sub, name, *_ in POWER_ITEMS:
        code, text = run(["powercfg", "/q", "SCHEME_CURRENT", sub, name], timeout=15)
        vals = re.findall(r"0x([0-9a-fA-F]{8})", text) if code == 0 else []
        if len(vals) >= 2:
            out[key] = (int(vals[-2], 16), int(vals[-1], 16))
    return out


def power_text(key, v):
    if key == "lid":
        return LID_NAMES.get(v, f"код {v}")
    if key == "usb":
        return "включено" if v else "выключено"
    if not v:
        return "никогда"
    return f"через {v // 60} мин" if v % 60 == 0 else f"через {v} с"


def power_status():
    """Строки для окна: [название, сейчас от сети / от батареи, всё ли как в режиме 24/7] и общий итог."""
    if not IS_WIN:
        return {"win": False, "rows": [], "on": False, "backup": False}
    cur = power_read()
    rows = []
    for key, _, _, title, target, _ in POWER_ITEMS:
        if key not in cur:
            continue
        ac, dc = cur[key]
        now = power_text(key, ac) if ac == dc else f"от сети — {power_text(key, ac)}, от батареи — {power_text(key, dc)}"
        rows.append([title, now, ac == target and dc == target])
    return {"win": True, "rows": rows, "on": bool(rows) and all(r[2] for r in rows),
            "backup": _power_file().is_file()}


def _power_set(values):
    """values: {ключ: (от сети, от батареи)}. Возвращает список ошибок."""
    errs = []
    for key, sub, name, title, *_ in POWER_ITEMS:
        if key not in values:
            continue
        ac, dc = values[key]
        for flag, v in (("/setacvalueindex", ac), ("/setdcvalueindex", dc)):
            code, text = run(["powercfg", flag, "SCHEME_CURRENT", sub, name, str(int(v))], timeout=15)
            if code != 0:
                errs.append(f"{title}: {text.strip()[:120] or code}")
    run(["powercfg", "/setactive", "SCHEME_CURRENT"], timeout=15)
    return errs


def power_apply():
    """Включить режим 24/7. Первый раз сохраняет прежние значения (повторное нажатие копию не затирает)."""
    if not IS_WIN:
        return ["Режим 24/7 настраивается только на Windows.", WARN]
    cur = power_read()
    if not cur:
        return ["Не удалось прочитать настройки питания (powercfg).", BAD]
    f = _power_file()
    if not f.is_file():
        try:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({k: list(v) for k, v in cur.items()}), encoding="utf-8")
        except OSError as e:
            return [f"Не удалось сохранить прежние настройки ({e}) — ничего не менял.", BAD]
    errs = _power_set({k: (t, t) for k, _, _, _, t, _ in POWER_ITEMS if k in cur})
    if errs:
        return ["Часть настроек не изменилась: " + "; ".join(errs), WARN]
    return ["Режим 24/7 включён: компьютер не засыпает и работает с закрытой крышкой.", OK]


def power_restore():
    """Вернуть значения, сохранённые перед включением; нет копии — стандартные значения Windows."""
    if not IS_WIN:
        return ["Режим 24/7 настраивается только на Windows.", WARN]
    f = _power_file()
    saved = None
    if f.is_file():
        try:
            saved = {k: tuple(int(x) for x in v) for k, v in json.loads(f.read_text(encoding="utf-8")).items()}
        except (OSError, ValueError, TypeError):
            saved = None
    values = saved or {k: d for k, *_, d in POWER_ITEMS}
    cur = power_read()
    errs = _power_set({k: v for k, v in values.items() if k in cur})
    if errs:
        return ["Часть настроек не вернулась: " + "; ".join(errs), WARN]
    try:
        f.unlink(missing_ok=True)
    except OSError:
        pass
    return ["Настройки питания возвращены как были." if saved else
            "Сохранённых настроек не было — поставлены стандартные значения Windows.", OK]


# --------------------------------------------------------- обновление ---
# exe — только оболочка (launcher.py): она запускает laptop_check.py, лежащий рядом с ней.
# Обновление заменяет этот файл; прежний остаётся как laptop_check_prev.py.
_EP = 2 ** 255 - 19
_EL = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * pow(121666, _EP - 2, _EP) % _EP
_EI = pow(2, (_EP - 1) // 4, _EP)


def _ed_x(y, sign):
    xx = (y * y - 1) * pow(_ED * y * y + 1, _EP - 2, _EP) % _EP
    x = pow(xx, (_EP + 3) // 8, _EP)
    if (x * x - xx) % _EP:
        x = x * _EI % _EP
    if (x * x - xx) % _EP or (x == 0 and sign):
        return None
    return _EP - x if (x & 1) != sign else x


def _ed_point(b):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _ed_x(y, sign) if y < _EP else None
    return None if x is None else (x, y, 1, x * y % _EP)


def _ed_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _EP
    b = (p[1] + p[0]) * (q[1] + q[0]) % _EP
    c = 2 * p[3] * q[3] * _ED % _EP
    d = 2 * p[2] * q[2] % _EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _EP, g * h % _EP, f * g % _EP, e * h % _EP


def _ed_mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _ed_add(q, p)
        p, s = _ed_add(p, p), s >> 1
    return q


def ed25519_verify(pub, sig, msg):
    """Проверка подписи Ed25519 (RFC 8032) без сторонних библиотек."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    a, r = _ed_point(pub), _ed_point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= _EL:
        return False
    by = 4 * pow(5, _EP - 2, _EP) % _EP
    base = (_ed_x(by, 0), by, 1, _ed_x(by, 0) * by % _EP)
    import hashlib
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _EL
    p, q = _ed_mul(s, base), _ed_add(r, _ed_mul(k, a))
    return (p[0] * q[2] - q[0] * p[2]) % _EP == 0 and (p[1] * q[2] - q[1] * p[2]) % _EP == 0


def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v)))


def _update_signed(info):
    try:
        import base64
        msg = f"laptopcheck|{info['version']}|{str(info['sha256']).lower()}".encode("utf-8")
        return ed25519_verify(bytes.fromhex(UPDATE_PUB), base64.b64decode(str(info.get("sig", ""))), msg)
    except Exception:
        return False


def check_update():
    """([сообщение, тон], инфо-или-None); инфо = (версия, sha256, что нового), если есть подписанная версия новее."""
    if not UPDATE_URL.startswith("https://"):
        return ["Проверка обновлений выключена.", INFO], None
    import urllib.request
    try:
        with urllib.request.urlopen(UPDATE_URL + "version.json", timeout=8) as r:
            info = json.loads(r.read().decode("utf-8"))
        newer = _ver(info["version"]) > _ver(VERSION)
    except Exception:
        return ["Не удалось связаться с сервером обновлений — проверьте интернет.", WARN], None
    if newer and not _update_signed(info):
        return ["На сервере есть версия новее, но её подпись неверна — не устанавливаю.", BAD], None
    if newer:
        return ([f"Есть новая версия {info['version']}.", WARN],
                (str(info["version"]), str(info["sha256"]).lower(), str(info.get("notes", ""))))
    return [f"У вас последняя версия {VERSION}.", OK], None


def code_file():
    """Файл программы, который заменяет обновление."""
    return APP_DIR / "laptop_check.py" if FROZEN else Path(__file__).resolve()


def install_update(sha):
    """Скачать новую laptop_check.py, проверить и поставить. Возвращает текст ошибки или ''."""
    import hashlib
    import urllib.request
    try:
        with urllib.request.urlopen(UPDATE_URL + "laptop_check.py", timeout=30) as r:
            data = r.read()
    except Exception as e:
        return f"Не удалось скачать обновление: {e}"
    if hashlib.sha256(data).hexdigest() != sha:
        return "Файл обновления повреждён при загрузке. Попробуйте ещё раз позже."
    try:
        compile(data.decode("utf-8"), "laptop_check.py", "exec")
    except Exception as e:
        return f"В файле обновления ошибка, оставлена текущая версия: {e}"
    me = code_file()
    tmp = me.with_name("laptop_check_new.tmp")
    try:
        tmp.write_bytes(data)
        # пробный запуск: новая версия должна открыть окно на этом ноутбуке, иначе остаётся текущая
        cmd = [sys.executable, "--run-file", str(tmp), "--selftest"] if FROZEN else [sys.executable, str(tmp), "--selftest"]
        try:
            code = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=120, creationflags=NO_WINDOW).returncode
        except (subprocess.TimeoutExpired, OSError):
            code = -1
        if code != 0:
            tmp.unlink(missing_ok=True)
            return "Новая версия не прошла пробный запуск на этом ноутбуке. Оставлена текущая версия."
        if me.exists():
            shutil.copyfile(me, me.with_name("laptop_check_prev.py"))
        os.replace(tmp, me)
    except OSError as e:
        tmp.unlink(missing_ok=True)
        return f"Не удалось записать обновление (флешка защищена от записи?): {e}"
    return ""


def restart_program():
    """Запустить программу заново (после обновления)."""
    cmd = [sys.executable] if FROZEN else [sys.executable, str(Path(__file__).resolve())]
    subprocess.Popen(cmd + [a for a in sys.argv[1:] if a in ("--tk",)], cwd=str(APP_DIR), close_fds=True)


def make_version(notes=""):
    """«laptop_check.py --make-version "что нового"» — пишет version.json рядом с файлом (нужен ключ владельца)."""
    import base64
    import hashlib
    me = Path(__file__).resolve()
    info = {"version": VERSION, "sha256": hashlib.sha256(me.read_bytes()).hexdigest(), "notes": notes}
    priv = me.parent.parent / "owner_tools" / "license_private.key"
    if not priv.exists():
        raise SystemExit("Нет owner_tools/license_private.key — подписать обновление нельзя.")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv.read_text(encoding="ascii").strip()))
    info["sig"] = base64.b64encode(key.sign(f"laptopcheck|{VERSION}|{info['sha256']}".encode("utf-8"))).decode("ascii")
    me.with_name("version.json").write_text(json.dumps(info, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return info


class App:
    def __init__(self, root):
        _setup_fonts(root)
        self.root = root
        root.title("LaptopCheck — проверка ноутбука")
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        W, H = min(px(1200), sw - px(40)), min(px(840), sh - px(90))
        root.geometry(f"{W}x{H}+{max(0, (sw - W) // 2)}+{max(0, (sh - H) // 2 - px(20))}")
        root.minsize(min(px(940), W), min(px(600), H))
        root.configure(bg=T["bg"])
        self.q = queue.Queue()
        self.report = []
        self.rows = []
        self.verdict_text = ""
        self.device_line = ""
        self.test_results = {}
        self.busy = False
        self.cur = 0
        self._setup_style()
        self._build_sidebar()

        main = tk.Frame(root, bg=T["bg"])
        main.pack(side="left", fill="both", expand=True)
        head = tk.Frame(main, bg=T["bg"])
        head.pack(fill="x", padx=px(36), pady=(px(26), px(14)))
        self.page_title = tk.Label(head, text="", fg=T["text"], bg=T["bg"], font=(FONT_H, 20, "bold"))
        self.page_title.pack(anchor="w")
        self.page_sub = tk.Label(head, text="", fg=T["muted"], bg=T["bg"], font=(FONT, 10))
        self.page_sub.pack(anchor="w", pady=(px(2), 0))

        self.pages = [Scroll(main) for _ in PAGES]
        self.auto, self.man = (p.inner for p in self.pages)
        self.manual = []
        self.result_labels = {}
        self._build_placeholder()
        # вкладка тестов строится только после того, как окно нарисовано — окно появляется сразу
        root.after_idle(lambda: root.after(60, self._build_manual))
        # колесо мыши работает над любой частью страницы (карточки, подписи, кнопки)
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            root.bind_all(seq, self._on_wheel)
        try:
            root.bind_all("<TouchpadScroll>", lambda e: self._on_wheel(e, touch=True))
        except tk.TclError:
            pass   # <TouchpadScroll> есть только в Tk 9
        for seq, how in (("<Prior>", ("page", -1)), ("<Next>", ("page", 1)), ("<Up>", ("px", -1)),
                         ("<Down>", ("px", 1)), ("<Home>", ("to", 0)), ("<End>", ("to", 1))):
            root.bind(seq, lambda e, h=how: self.pages[self.cur].key(*h))
        self.select_tab(0)
        root.after(100, self.poll)

    def _on_wheel(self, e, touch=False):
        try:
            if e.widget.winfo_toplevel() is not self.root:
                return   # окна тестов (тачпад) прокручиваются сами
        except Exception:
            return
        self.pages[self.cur].wheel(e, touch)

    # ---------- стиль и боковая панель ----------
    def _setup_style(self):
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.layout("Slim.Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {
            "sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        st.configure("Slim.Vertical.TScrollbar", troughcolor=T["bg"], background="#CBD5E1", bordercolor=T["bg"],
                     lightcolor="#CBD5E1", darkcolor="#CBD5E1", gripcount=0, width=px(9), arrowsize=px(9),
                     relief="flat")
        st.map("Slim.Vertical.TScrollbar", background=[("active", "#94A3B8")])
        # когда прокручивать нечего — ползунок цвета фона (ширина та же, содержимое не прыгает)
        st.layout("Hidden.Vertical.TScrollbar", st.layout("Slim.Vertical.TScrollbar"))
        st.configure("Hidden.Vertical.TScrollbar", troughcolor=T["bg"], background=T["bg"], bordercolor=T["bg"],
                     lightcolor=T["bg"], darkcolor=T["bg"], gripcount=0, width=px(9), arrowsize=px(9),
                     relief="flat")
        st.map("Hidden.Vertical.TScrollbar", background=[("active", T["bg"])])

    def _build_sidebar(self):
        W = px(268)
        inner = W - px(40)
        side = tk.Frame(self.root, bg=T["side"], width=W)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)

        top = tk.Frame(side, bg=T["side"])
        top.pack(fill="x", padx=px(20), pady=(px(26), 0))
        S = px(42)
        logo = _canvas(top, S, S)
        draw_round(logo, 0, 0, S, S, px(12), T["accent"])
        x0, y0, w, h = px(10), px(11), px(22), px(15)
        draw_round(logo, x0, y0, w, h, px(3), T["accent"], "#FFFFFF", tag="l1")
        logo.create_line(px(7), px(29), px(35), px(29), fill="#FFFFFF", width=max(2, px(2)), capstyle="round")
        logo.pack(side="left")
        tb = tk.Frame(top, bg=T["side"])
        tb.pack(side="left", padx=(px(12), 0))
        tk.Label(tb, text="LaptopCheck", fg="#FFFFFF", bg=T["side"], font=(FONT_H, 15, "bold")).pack(anchor="w")
        tk.Label(tb, text="проверка перед залогом", fg=T["side_muted"], bg=T["side"],
                 font=(FONT, 9)).pack(anchor="w")

        act = tk.Frame(side, bg=T["side"])
        act.pack(fill="x", padx=px(20), pady=(px(30), 0))
        self.btn = RoundButton(act, "▶   Проверить ноутбук", self.start, kind="primary", big=True, width=inner)
        self.btn.pack()
        two = tk.Frame(act, bg=T["side"])
        two.pack(fill="x", pady=(px(10), 0))
        half = (inner - px(8)) // 2
        RoundButton(two, "Сохранить", self.save, kind="side", width=half).pack(side="left")
        tgb = RoundButton(two, "В Telegram", self.send_telegram, kind="side", width=half)
        tgb.pack(side="right")
        tgb.bind("<Button-3>", lambda e: self.telegram_settings())   # правый щелчок — настройки
        if IS_WIN and not is_admin():
            RoundButton(act, "Права администратора", self.elevate, kind="side", width=inner).pack(pady=(px(10), 0))
        elif IS_WIN:
            tk.Label(act, text="✓ Запущено от администратора", fg="#6EE7A0", bg=T["side"],
                     font=(FONT, 9, "bold")).pack(anchor="w", pady=(px(12), 0))
        self.upd_box = tk.Frame(act, bg=T["side"])
        self.upd_box.pack(fill="x")
        self.upd_w = inner

        def bg_check():
            time.sleep(2)
            _, info = check_update()
            if info:
                self.q.put(("call", lambda: self._show_upd(info)))
        threading.Thread(target=bg_check, daemon=True).start()

        tk.Label(side, text="РАЗДЕЛЫ", fg=T["side_muted"], bg=T["side"], font=(FONT, 8, "bold")).pack(
            anchor="w", padx=px(26), pady=(px(28), px(8)))
        self.nav = []
        for i, (icon, name, _) in enumerate(PAGES):
            n = NavItem(side, icon, name, lambda k=i: self.select_tab(k), W - px(24))
            n.pack(padx=px(12), pady=px(2))
            self.nav.append(n)

        bottom = tk.Frame(side, bg=T["side"])
        bottom.pack(side="bottom", fill="x", padx=px(20), pady=(0, px(22)))
        RoundButton(bottom, "Сбросить ноутбук…", self.reset_device, kind="side", width=inner).pack(
            pady=(0, px(16)))
        st_row = tk.Frame(bottom, bg=T["side"])
        st_row.pack(fill="x")
        self.status_dot = _canvas(st_row, px(10), px(10))
        self.status_dot.pack(side="left", anchor="n", pady=(px(4), 0))
        self.status = tk.Label(st_row, text="Готов к проверке", fg=T["side_text"], bg=T["side"], font=(FONT, 9),
                               justify="left", anchor="w", wraplength=inner - px(20))
        self.status.pack(side="left", fill="x", padx=(px(8), 0))
        self.set_dot("#64748B")

    def _show_upd(self, info):
        self._clear(self.upd_box)
        RoundButton(self.upd_box, f"Обновить до {info[0]}", lambda: self._install_upd(info), kind="primary",
                    width=self.upd_w).pack(pady=(px(10), 0))

    def _install_upd(self, info):
        if self.busy:
            messagebox.showinfo("Обновление", "Дождитесь конца проверки.")
            return
        notes = f"\n\nЧто нового:\n{info[2]}" if info[2] else ""
        if not messagebox.askyesno("Обновление", f"Установить версию {info[0]}? Нужен интернет, займёт до минуты. "
                                                 f"Программа перезапустится.{notes}"):
            return
        self.status.configure(text=f"Устанавливаю версию {info[0]}…")
        self.root.update_idletasks()

        def job():
            err = install_update(info[1])

            def done():
                if err:
                    self.status.configure(text="Обновление не установлено")
                    messagebox.showwarning("Обновление", err)
                    return
                messagebox.showinfo("Обновление", f"Установлена версия {info[0]}. Программа перезапустится.")
                try:
                    restart_program()
                    self.root.destroy()
                except Exception as e:
                    messagebox.showwarning("Обновление", f"Не удалось перезапустить: {e}. Откройте программу снова.")
            self.q.put(("call", done))
        threading.Thread(target=job, daemon=True).start()

    def set_dot(self, color):
        c = self.status_dot
        c.delete("all")
        S = px(10)
        draw_round(c, 0, 0, S, S, S // 2, color)

    def select_tab(self, k):
        self.cur = k
        for i, (n, p) in enumerate(zip(self.nav, self.pages)):
            n.set_active(i == k)
            if i == k:
                p.pack(fill="both", expand=True, padx=(px(36), px(20)), pady=(0, px(20)))
            else:
                p.pack_forget()
        self.page_title.configure(text=PAGES[k][1])
        self.page_sub.configure(text=PAGES[k][2])

    def _clear(self, w):
        for c in w.winfo_children():
            c.destroy()

    def elevate(self):
        if relaunch_as_admin():
            self.root.destroy()
        else:
            messagebox.showinfo("Права администратора", "Запуск от администратора отменён.")

    # ---------- автопроверка ----------
    def _build_placeholder(self, title="Нажмите «Проверить ноутбук»", lines=None, mode="idle"):
        self._clear(self.auto)
        page = self.pages[0]
        page.top()
        c = Card(self.auto, padx=32, pady=32)
        c.pack(fill="x")
        bg = T["card"]
        S = px(76)
        cv = _canvas(c.body, S, S)
        cv.pack()
        draw_round(cv, 0, 0, S, S, S // 2, T["accent_soft"])
        if mode == "busy":
            m = px(18)
            arc = cv.create_arc(m, m, S - m, S - m, start=90, extent=110, style="arc",
                                outline=T["accent"], width=px(4))
            self.root.after(30, self._spin, cv, arc, 90)
        else:
            laptop_icon(cv, S / 2, S / 2, 30, T["accent"], T["accent_soft"])
        tk.Label(c.body, text=title, fg=T["text"], bg=bg, font=(FONT_H, 16, "bold")).pack(pady=(px(16), px(6)))
        for ln in lines or ["Запускайте на самом ноутбуке клиента."]:
            lb = tk.Label(c.body, text=ln, fg=T["muted"], bg=bg, font=(FONT, 10), justify="center")
            lb.pack()
            page.add(lb, px(140))
        if mode != "idle":
            page.refresh()
            return
        hc = Card(self.auto, padx=24, pady=20)
        hc.pack(fill="x", pady=(px(16), 0))
        tk.Label(hc.body, text="Перед проверкой", fg=T["text"], bg=bg, font=(FONT_H, 13, "bold")).pack(
            anchor="w", pady=(0, px(10)))
        for i, s in enumerate(BEFORE, 1):
            r = tk.Frame(hc.body, bg=bg)
            r.pack(fill="x", pady=px(4))
            disc(r, 24, T["accent_soft"], str(i), fg=T["accent_dark"], font=(FONT, 9, "bold")).pack(
                side="left", anchor="n")
            lb = tk.Label(r, text=s, fg=T["text"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
            lb.pack(side="left", fill="x", padx=(px(10), 0), pady=(px(1), 0))
            page.add(lb, px(110))
        page.refresh()

    def _spin(self, cv, arc, a):
        if not self.busy or not cv.winfo_exists():
            return
        cv.itemconfigure(arc, start=a)
        self.root.after(30, self._spin, cv, arc, (a - 10) % 360)

    def log(self, msg):
        self.q.put(("status", msg))

    def start(self):
        if self.busy:
            return
        self.busy = True
        self.btn.set_text("Проверяю…")
        self.btn.disable()
        self.set_dot("#F59E0B")
        self.nav[0].set_badge("")
        self._build_placeholder("Идёт проверка…", ["Обычно 10–30 секунд. Окно можно двигать, программа не зависла.",
                                                   "Пока идёт проверка — пройдите тесты во втором разделе."],
                                mode="busy")
        self.select_tab(0)
        threading.Thread(target=self.worker, daemon=True).start()

    def worker(self):
        rows = []
        try:
            if IS_WIN:
                rows = check_windows(self.log)
            elif IS_MAC:
                rows = check_mac(self.log)
            else:
                rows = [(G_SPEC, WARN, "Система", "Поддерживаются только Windows и macOS")]
            self.log("Тест скорости записи диска…")
            sp = disk_write_speed(64)
            if sp:
                st = BAD if sp < 15 else WARN if sp < 40 else OK
                rows.append((G_DISK, st, "Скорость записи (тест 64 МБ)",
                             f"{sp:.0f} МБ/с" + (" — очень медленно: диск изношен или старый HDD" if st != OK else "")))
        except Exception as e:
            rows = rows + [(G_SPEC, BAD, "Ошибка проверки", f"{type(e).__name__}: {e}")]
        finally:
            self.q.put(("done", rows))   # окно всегда получает ответ

    def poll(self):
        try:
            for _ in range(50):
                kind, data = self.q.get_nowait()
                if kind == "status":
                    self.status.configure(text=data)
                elif kind == "call":
                    try:
                        data()
                    except tk.TclError:
                        pass
                else:
                    self.show(data)
        except queue.Empty:
            pass
        self.root.after(80, self.poll)

    def show(self, rows):
        self.busy = False
        self.rows = rows
        self.btn.set_text("▶   Проверить ещё раз")
        self.btn.enable()
        self.status.configure(text=datetime.now().strftime("Проверено в %H:%M"))
        page = self.pages[0]
        hidden = page.build()
        self._clear(self.auto)
        page.top()

        n_bad = sum(1 for r in rows if r[1] == BAD)
        n_warn = sum(1 for r in rows if r[1] == WARN)
        n_ok = sum(1 for r in rows if r[1] == OK)
        dev = next((r[3] for r in rows if r[2] == "Ноутбук"), "")
        sn = next((r[3] for r in rows if r[2] == "Серийный номер"), "")
        self.device_line = f"{dev}  ·  S/N {sn}" if sn else dev
        if n_bad:
            kind, title, sub = BAD, "Есть блокировка или серьёзная проблема", "Не принимать без проверки старшим"
        elif n_warn:
            kind, title, sub = WARN, "Есть замечания", "Проверьте отмеченные пункты и учтите их в оценке"
        else:
            kind, title, sub = OK, "Серьёзных проблем не обнаружено", "Пройдите тесты и осмотр — второй раздел слева"
        self.verdict_text = title
        self.set_dot(T[kind])
        self.nav[0].set_badge(str(n_bad or n_warn) if (n_bad or n_warn) else "✓", tone=kind)

        bg = T[kind + "_bg"]
        vc = Card(self.auto, fill=bg, border=T[kind + "_line"], padx=26, pady=22)
        vc.pack(fill="x")
        top = tk.Frame(vc.body, bg=bg)
        top.pack(fill="x")
        disc(top, 54, T[kind], GLYPH[kind], font=(FONT, 20, "bold")).pack(side="left", anchor="n")
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left", fill="x", expand=True, padx=(px(16), 0))
        tk.Label(tb, text=title, fg=T[kind], bg=bg, font=(FONT_H, 17, "bold")).pack(anchor="w")
        tk.Label(tb, text=sub, fg=T["text"], bg=bg, font=(FONT, 10)).pack(anchor="w", pady=(px(2), 0))
        chips = tk.Frame(tb, bg=bg)
        chips.pack(anchor="w", pady=(px(12), 0))
        for cnt, k, lbl in ((n_bad, BAD, plural(n_bad, "проблема", "проблемы", "проблем")),
                            (n_warn, WARN, "внимание"), (n_ok, OK, "в норме")):
            pill(chips, f"{cnt}  {lbl}", T[k] if cnt else T["faint"], T["card"],
                 border=T[k + "_line"] if cnt else T["line"], font=(FONT, 10, "bold"),
                 h=30, padx=12).pack(side="left", padx=(0, px(8)))
        self.device_name, self.device_sn = dev, sn
        tk.Frame(vc.body, bg=T[kind + "_line"], height=max(1, px(1))).pack(fill="x", pady=(px(18), px(14)))
        if self.device_line:
            dl = tk.Label(vc.body, text=self.device_line, fg=T["text"], bg=bg, font=(FONT, 10, "bold"),
                          anchor="w", justify="left", cursor="hand2")
            dl.pack(fill="x")
            dl.bind("<Button-1>", lambda e: self.copy(self.device_line, "модель и S/N"))
            page.add(dl, px(120))
        cr = tk.Frame(vc.body, bg=bg)
        cr.pack(fill="x", pady=(px(10), 0))
        if dev:
            RoundButton(cr, "Копировать модель", lambda: self.copy(dev, "модель"), kind="ghost").pack(
                side="left", padx=(0, px(8)))
        if sn:
            RoundButton(cr, "Копировать S/N", lambda: self.copy(sn, "серийный номер"), kind="ghost").pack(
                side="left", padx=(0, px(8)))
        RoundButton(cr, "Копировать отчёт", lambda: self.copy(self.full_report(), "весь отчёт"),
                    kind="ghost").pack(side="left")
        tk.Label(vc.body, text="Щелчок по любому значению ниже — скопировать его", fg=T["muted"], bg=bg,
                 font=(FONT, 9)).pack(anchor="w", pady=(px(8), 0))

        self.report = []
        groups = {}
        for g, st, k, v in rows:
            groups.setdefault(g, []).append((st, k, v))
        todo = []
        for gname in GROUP_ORDER:
            items = groups.get(gname)
            if not items:
                continue
            self.report.append(f"=== {gname} ===")
            self.report += [f"[{ICONS[st]}] {k.strip()}: {v}" for st, k, v in items]
            self.report.append("")
            if gname != G_SPEC:
                items = sorted(items, key=lambda r: SEVERITY[r[0]])
            todo.append((gname, items))
        page.done(hidden)
        self._render_id = getattr(self, "_render_id", 0) + 1
        self.root.after(15, self._render_groups, todo, self._render_id)

    def _render_groups(self, todo, rid):
        """Карточки групп добавляются по одной — между ними окно успевает отвечать."""
        if rid != self._render_id or not todo or self.busy:
            return
        gname, items = todo.pop(0)
        self._group_card(gname, items)
        if todo:
            self.root.after(15, self._render_groups, todo, rid)

    def _group_card(self, gname, items):
        page = self.pages[0]
        c = Card(self.auto, padx=24, pady=10)
        c.pack(fill="x", pady=(px(16), 0))
        hd = tk.Frame(c.body, bg=T["card"])
        hd.pack(fill="x", pady=(px(8), px(10)))
        tk.Label(hd, text=gname, fg=T["text"], bg=T["card"], font=(FONT_H, 13, "bold")).pack(side="left")
        if gname != G_SPEC:
            gb = sum(r[0] == BAD for r in items)
            gw = sum(r[0] == WARN for r in items)
            if gb:
                p = pill(hd, f"{gb} {plural(gb, 'проблема', 'проблемы', 'проблем')}", T[BAD], T[BAD + "_bg"])
            elif gw:
                p = pill(hd, f"{gw} внимание", T[WARN], T[WARN + "_bg"])
            else:
                p = pill(hd, "всё в норме", T[OK], T[OK + "_bg"])
            p.pack(side="right")
        for st, k, val in items:
            tk.Frame(c.body, bg=T["line"], height=max(1, px(1))).pack(fill="x")
            rb = T[BAD + "_bg"] if st == BAD else T["card"]
            row = tk.Frame(c.body, bg=rb, padx=px(10), pady=px(9))
            row.pack(fill="x")
            row.columnconfigure(1, minsize=px(250))
            row.columnconfigure(2, weight=1)
            badge(row, st).grid(row=0, column=0, sticky="nw", padx=(0, px(12)))
            tk.Label(row, text=k.strip(), fg=T["muted"], bg=rb, font=(FONT, 10), anchor="w", justify="left",
                     wraplength=px(240)).grid(row=0, column=1, sticky="nw", pady=(px(3), 0))
            strong = st in (BAD, WARN)
            lv = tk.Label(row, text=val, fg=T[st] if strong else T["text"], bg=rb,
                          font=(FONT, 10, "bold" if strong else "normal"), anchor="w", justify="left",
                          cursor="hand2")
            lv.grid(row=0, column=2, sticky="nw", pady=(px(3), 0))
            lv.bind("<Button-1>", lambda e, v=val, n=k.strip(): self.copy(v, n))
            page.add(lv, px(400))

    # ---------- тесты и осмотр ----------
    def _build_manual(self):
        self.manual = []
        self.result_labels = {}
        self.act_index = {}
        actions = {"screen": ("Тест экрана", self.test_screen), "keyboard": ("Тест клавиатуры", self.test_keyboard),
                   "touchpad": ("Тест тачпада", self.test_touchpad), "speakers": ("Тест динамиков", self.test_speakers),
                   "mic": ("Тест микрофона", self.test_mic), "camera": ("Открыть камеру", self.test_camera)}
        prog = Card(self.man, padx=24, pady=18)
        prog.pack(fill="x", pady=(0, px(14)))
        top = tk.Frame(prog.body, bg=T["card"])
        top.pack(fill="x")
        self.manual_title = tk.Label(top, text="", fg=T["text"], bg=T["card"], font=(FONT_H, 13, "bold"))
        self.manual_title.pack(side="left")
        RoundButton(top, "Сбросить отметки", self.reset_manual, kind="ghost").pack(side="right")
        RoundButton(top, "К неотмеченному ↓", self.next_unmarked, kind="secondary").pack(side="right",
                                                                                        padx=(0, px(8)))
        self.manual_counts = {}
        for key, sym, col in (("na", "—", T["muted"]), ("bad", "✕", T[BAD]), ("ok", "✓", T[OK])):
            lb = tk.Label(top, text="", fg=col, bg=T["card"], font=(FONT, 10, "bold"))
            lb.pack(side="right", padx=(0, px(14)))
            self.manual_counts[key] = (lb, sym)
        self.progress = _canvas(prog.body, px(400), px(10))
        self.progress.pack(fill="x", pady=(px(14), 0))
        self.progress.bind("<Configure>", lambda e: self._draw_progress())
        self.bad_label = tk.Label(prog.body, text="", fg=T[BAD], bg=T["card"], font=(FONT, 10, "bold"),
                                  anchor="w", justify="left")
        self.pages[1].add(self.bad_label, px(120))
        self.group_starts, n = {}, 0
        for gname, cnt in MANUAL_GROUPS:
            self.group_starts[n] = gname
            n += cnt
        self.update_manual()
        self._manual_part(actions, 0)

    def _manual_part(self, actions, start):
        """Карточки тестов строятся по три за раз — окно не замирает."""
        page = self.pages[1]
        for i in range(start, min(start + 3, len(MANUAL_TESTS))):
            name, hint, act = MANUAL_TESTS[i]
            if i in self.group_starts:
                tk.Label(self.man, text=self.group_starts[i].upper(), fg=T["muted"], bg=T["bg"],
                         font=(FONT, 9, "bold")).pack(anchor="w", padx=px(4), pady=(px(10), px(8)))
            c = Card(self.man, padx=22, pady=16)
            c.pack(fill="x", pady=(0, px(10)))
            top = tk.Frame(c.body, bg=T["card"])
            top.pack(fill="x")
            disc(top, 30, T["accent_soft"], str(i + 1), fg=T["accent_dark"], font=(FONT, 10, "bold")).pack(
                side="left", anchor="n", pady=(px(5), 0))   # центр на одной линии с кнопками (40 px)
            var = tk.StringVar(value="")
            seg = Segmented(top, var, self.update_manual, card=c)
            seg.pack(side="right", anchor="n")
            nm = tk.Label(top, text=name, fg=T["text"], bg=T["card"], font=(FONT, 12, "bold"), anchor="w",
                          justify="left")
            nm.pack(side="left", fill="x", padx=(px(12), px(10)), pady=(px(9), 0))
            page.add(nm, px(420))
            h = tk.Label(c.body, text=hint, fg=T["muted"], bg=T["card"], font=(FONT, 10), justify="left", anchor="w")
            h.pack(fill="x", padx=(px(42), 0), pady=(px(6), 0))
            page.add(h, px(140))
            if act:
                lbl, fn = actions[act]
                ar = tk.Frame(c.body, bg=T["card"])
                ar.pack(fill="x", padx=(px(42), 0), pady=(px(10), 0))
                RoundButton(ar, "▶  " + lbl, fn, kind="secondary").pack(side="left")
                r = tk.Label(ar, text="", fg=T["accent"], bg=T["card"], font=(FONT, 10, "bold"), anchor="w",
                             justify="left")
                r.pack(side="left", fill="x", padx=(px(12), 0))
                page.add(r, px(400))
                self.result_labels[act] = r
            self.manual.append((name, var, seg))
            if act:
                self.act_index[act] = i
        self.update_manual()
        if start + 3 < len(MANUAL_TESTS):
            self.root.after(10, self._manual_part, actions, start + 3)
        else:
            self._notes_card()

    def _notes_card(self):
        """Свободные замечания осмотра (царапина на крышке, нет винта…) — попадают в отчёт."""
        c = Card(self.man, padx=22, pady=16)
        c.pack(fill="x", pady=(px(10), px(10)))
        tk.Label(c.body, text="Замечания при осмотре", fg=T["text"], bg=T["card"],
                 font=(FONT, 12, "bold")).pack(anchor="w")
        tk.Label(c.body, text="Например: царапина на крышке, нет одного винта, комплект без зарядки.",
                 fg=T["muted"], bg=T["card"], font=(FONT, 10)).pack(anchor="w", pady=(px(4), px(8)))
        self.notes = tk.Text(c.body, height=4, font=(FONT, 10), wrap="word", bd=0, relief="flat",
                             bg=T["field"], fg=T["text"], insertbackground=T["text"], padx=px(10), pady=px(8),
                             highlightthickness=max(1, px(1)), highlightbackground=T["line"],
                             highlightcolor=T["accent"])
        self.notes.pack(fill="x")

    def next_unmarked(self):
        """Прокрутить к первому тесту без отметки."""
        page = self.pages[1]
        for _, v, seg in self.manual:
            if not v.get() and seg.card:
                total = max(1, page.inner.winfo_height())
                y = seg.card.winfo_rooty() - page.inner.winfo_rooty() - px(40)
                page.canvas.yview_moveto(max(0.0, y / total))
                return
        self.status.configure(text="Все тесты отмечены")

    def _draw_progress(self):
        c = self.progress
        c.delete("all")
        w, h, n = c.winfo_width(), px(10), len(MANUAL_TESTS)
        if w < 20:
            return
        vals = [v.get() for _, v, _ in self.manual] + [""] * (n - len(self.manual))
        gap = px(4)
        seg = (w - gap * (n - 1)) / n
        colors = {"ok": T[OK], "bad": T[BAD], "na": "#CBD5E1", "": "#E8ECF4"}
        for i, v in enumerate(vals):
            x = round(i * (seg + gap))
            c.create_rectangle(x, 0, round(i * (seg + gap) + seg), h, fill=colors[v], outline="")

    def set_result(self, act, title, text, kind=INFO):
        self.test_results[title] = text
        lab = self.result_labels.get(act)
        if lab and lab.winfo_exists():
            lab.configure(text=text, fg=T[kind] if kind != INFO else T["accent"])
        i = getattr(self, "act_index", {}).get(act)
        if kind == OK and i is not None and i < len(self.manual):
            _, var, seg = self.manual[i]
            if not var.get():   # встроенный тест пройден — отмечаем «Работает», если ещё не отмечено
                var.set("ok")
                seg.refresh()
                self.update_manual()

    def update_manual(self):
        vals = [v.get() for _, v, _ in self.manual]
        done, total, bad = len(vals) - vals.count(""), len(MANUAL_TESTS), vals.count("bad")
        self.manual_title.configure(text=f"Пройдено {done} из {total}")
        for key, (lb, sym) in self.manual_counts.items():
            lb.configure(text=f"{sym} {vals.count(key)}")
        self._draw_progress()
        if hasattr(self, "bad_label"):
            bad_names = [n for n, v, _ in self.manual if v.get() == "bad"]
            if bad_names:
                self.bad_label.configure(text="Брак: " + ", ".join(bad_names))
                self.bad_label.pack(fill="x", pady=(px(12), 0))
            else:
                self.bad_label.pack_forget()
        self.nav[1].set_badge(f"{done}/{total}" if done else "", tone=BAD if bad else (OK if done == total else None))

    def reset_manual(self):
        for _, v, seg in self.manual:
            v.set("")
            seg.refresh()
        if getattr(self, "notes", None):
            self.notes.delete("1.0", "end")
        self.update_manual()

    def manual_report(self):
        names = {"ok": "✔ Работает", "bad": "✖ БРАК", "na": "— нет/не проверялось", "": "не отмечено"}
        lines = ["=== Тесты и осмотр ==="]
        lines += [f"{names[v.get()]:<22} {n}" for n, v, _ in self.manual]
        bad = [n for n, v, _ in self.manual if v.get() == "bad"]
        if bad:
            lines.append("НЕИСПРАВНО: " + ", ".join(bad))
        if self.test_results:
            lines += ["", "=== Результаты тестов ==="] + [f"{k}: {v}" for k, v in self.test_results.items()]
        notes = self.notes.get("1.0", "end").strip() if getattr(self, "notes", None) else ""
        if notes:
            lines += ["", "=== Замечания при осмотре ===", notes]
        return lines

    def _tool_window(self, title):
        w = tk.Toplevel(self.root)
        w.title(title)
        w.configure(bg=T["bg"], padx=px(22), pady=px(18))
        w.transient(self.root)
        return w

    # ----- тест экрана -----
    def test_screen(self):
        colors = [("#000000", "Чёрный — светлые точки и засветы по краям"), ("#FFFFFF", "Белый — тёмные точки, пятна, желтизна"),
                  ("#FF0000", "Красный"), ("#00FF00", "Зелёный"), ("#0000FF", "Синий"),
                  ("#808080", "Серый — полосы и неравномерность"),
                  ("grad", "Градиент — плавный, без ступенек и полос"), ("grid", "Сетка — ровные линии")]
        w = tk.Toplevel(self.root)
        w.configure(bg="black", cursor="none")
        w.attributes("-fullscreen", True)
        w.attributes("-topmost", True)
        cv = tk.Canvas(w, highlightthickness=0, bg="black")
        cv.pack(fill="both", expand=True)
        idx = [0]
        hide = [None]

        def draw():
            cv.delete("all")
            col, hint = colors[idx[0]]
            W, H = w.winfo_width(), w.winfo_height()
            if W < 50:
                W, H = w.winfo_screenwidth(), w.winfo_screenheight()
            cv.configure(bg="white" if col == "grid" else ("black" if col == "grad" else col))
            if col == "grad":
                for s in range(256):
                    c = f"#{s:02x}{s:02x}{s:02x}"
                    cv.create_rectangle(W * s / 256, 0, W * (s + 1) / 256 + 1, H, fill=c, outline=c)
            elif col == "grid":
                step = px(40)
                for x in range(0, W, step):
                    cv.create_line(x, 0, x, H, fill="black")
                for y in range(0, H, step):
                    cv.create_line(0, y, W, y, fill="black")
            cv.create_text(W // 2, H - px(30), tags="hint", fill="#888888", font=(FONT, 11),
                           text=f"{idx[0] + 1}/{len(colors)}  {hint}   ·   щелчок/пробел — дальше, ← назад, Esc — выход")
            if hide[0]:
                cv.after_cancel(hide[0])
            hide[0] = cv.after(3000, lambda: cv.delete("hint"))

        def nxt(e=None):
            idx[0] += 1
            if idx[0] >= len(colors):
                w.destroy()
                self.set_result("screen", "Тест экрана", "Пройден — отметьте результат справа")
                return
            draw()

        def prev(e=None):
            idx[0] = max(0, idx[0] - 1)
            draw()

        for seq in ("<Button-1>", "<space>", "<Right>", "<Return>"):
            w.bind(seq, nxt)
        w.bind("<Left>", prev)
        w.bind("<Escape>", lambda e: w.destroy())
        w.focus_force()
        w.after(200, draw)

    # ----- тест клавиатуры -----
    def test_keyboard(self):
        def K(label, width=1.0, syms=(), vk=()):
            s = {x.lower() for x in syms}
            if len(label) == 1:
                s.add(label.lower())
            return {"label": label, "w": width, "syms": s, "vk": set(vk), "lab": None, "hit": False}

        def letters(s):
            return [K(ch.upper(), 1, [ch], [ord(ch.upper())]) for ch in s]

        rows = [
            [K("Esc", 1, ["Escape"], [27])] + [K(f"F{i}", 1, [f"F{i}"], [111 + i]) for i in range(1, 13)] +
            [K("Del", 1.2, ["Delete"], [46])],
            [K("`", 1, ["grave", "quoteleft"], [192])] + [K(str(n), 1, [str(n)], [48 + n]) for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 0)] +
            [K("-", 1, ["minus"], [189]), K("=", 1, ["equal"], [187]), K("⌫ Back", 2, ["BackSpace"], [8])],
            [K("Tab", 1.5, ["Tab"], [9])] + letters("qwertyuiop") +
            [K("[", 1, ["bracketleft"], [219]), K("]", 1, ["bracketright"], [221]), K("\\", 1.5, ["backslash"], [220])],
            [K("Caps", 1.8, ["Caps_Lock"], [20])] + letters("asdfghjkl") +
            [K(";", 1, ["semicolon"], [186]), K("'", 1, ["apostrophe", "quoteright"], [222]), K("Enter", 2.2, ["Return"], [13])],
            [K("Shift", 2.3, ["Shift_L"])] + letters("zxcvbnm") +
            [K(",", 1, ["comma"], [188]), K(".", 1, ["period"], [190]), K("/", 1, ["slash"], [191]), K("Shift", 2.7, ["Shift_R"])],
            [K("Ctrl", 1.5, ["Control_L"]), K("Win/⌘", 1.3, ["Win_L", "Super_L", "Meta_L"]), K("Alt", 1.3, ["Alt_L", "Option_L"]),
             K("Пробел", 6, ["space"], [32]), K("Alt", 1.3, ["Alt_R", "Option_R"]), K("Ctrl", 1.3, ["Control_R"]),
             K("←", 1, ["Left"], [37]), K("↑", 1, ["Up"], [38]), K("↓", 1, ["Down"], [40]), K("→", 1, ["Right"], [39])],
        ]
        ru = dict(zip("йцукенгшщзхъфывапролджэячсмитьбюё", "qwertyuiop[]asdfghjkl;'zxcvbnm,.`"))
        sided = {"shift_l", "shift_r", "control_l", "control_r", "alt_l", "alt_r"}
        w = self._tool_window("Тест клавиатуры")
        info = tk.Label(w, text="Нажимайте все клавиши по очереди", bg=T["bg"], fg=T["text"], font=(FONT_H, 13, "bold"))
        info.pack(anchor="w", pady=(0, px(12)))
        unit = px(48)
        allkeys = []
        for r in rows:
            fr = tk.Frame(w, bg=T["bg"])
            fr.pack(anchor="w", pady=px(2))
            for k in r:
                box = tk.Frame(fr, width=int(unit * k["w"]), height=unit - px(6), bg=T["line"])
                box.pack_propagate(False)
                box.pack(side="left", padx=px(2))
                k["lab"] = tk.Label(box, text=k["label"], bg=T["card"], fg=T["text"], font=(FONT, 10, "bold"))
                k["lab"].pack(fill="both", expand=True, padx=max(1, px(1)), pady=max(1, px(1)))
                allkeys.append(k)
        last = tk.Label(w, text="", bg=T["bg"], fg=T["muted"], font=(MONO, 10))
        last.pack(anchor="w", pady=(px(10), 0))
        foot = tk.Frame(w, bg=T["bg"])
        foot.pack(fill="x", pady=(px(10), 0))

        def upd():
            n = sum(1 for k in allkeys if k["hit"])
            done = n == len(allkeys)
            info.configure(text=f"Нажато {n} из {len(allkeys)}" + ("  — все клавиши работают ✓" if done else ""),
                           fg=T[OK] if done else T["text"])
            self.set_result("keyboard", "Клавиатура", f"сработало {n} из {len(allkeys)} клавиш", OK if done else INFO)

        def on_key(e):
            ks = (e.keysym or "").lower()
            ch = ru.get((e.char or "").lower(), (e.char or "").lower())
            last.configure(text=f"последняя: {e.keysym}  (код {e.keycode})")
            for k in allkeys:
                if (ks in k["syms"] or (IS_WIN and ks not in sided and e.keycode in k["vk"])
                        or (len(ch) == 1 and ch.isprintable() and ch != " " and ch in k["syms"])):
                    if not k["hit"]:
                        k["hit"] = True
                        k["lab"].configure(bg=T[OK], fg="white")
                        upd()
                    break
            return "break"

        def reset():
            for k in allkeys:
                k["hit"] = False
                k["lab"].configure(bg=T["card"], fg=T["text"])
            upd()

        RoundButton(foot, "Сбросить", reset, kind="ghost").pack(side="left")
        RoundButton(foot, "Готово", w.destroy, kind="primary").pack(side="right")
        tk.Label(foot, text="Если не срабатывают F1–F12 — нажимайте вместе с Fn", bg=T["bg"], fg=T["muted"],
                 font=(FONT, 9)).pack(side="left", padx=px(12))
        w.bind("<KeyPress>", on_key)
        w.bind("<FocusIn>", lambda e: None)
        w.focus_force()

    # ----- тест тачпада -----
    def test_touchpad(self):
        w = self._tool_window("Тест тачпада")
        sw, sh = w.winfo_screenwidth(), w.winfo_screenheight()
        w.geometry(f"{min(px(860), sw - px(60))}x{min(px(620), sh - px(100))}")
        cnt = {"left": 0, "right": 0, "double": 0, "up": 0, "down": 0, "side": 0}
        info = tk.Label(w, bg=T["bg"], fg=T["text"], font=(FONT, 11, "bold"), justify="left", anchor="w")
        info.pack(fill="x")
        tip = tk.Label(w, text="Рисуйте пальцем по всей поверхности тачпада — линия не должна рваться и прыгать. "
                               "Кликните левой и правой кнопкой, прокрутите двумя пальцами.",
                       bg=T["bg"], fg=T["muted"], font=(FONT, 10), justify="left", anchor="w")
        tip.pack(fill="x", pady=(px(2), px(8)))
        tip.bind("<Configure>", lambda e: tip.configure(wraplength=max(px(200), e.width - px(4))))
        cv = tk.Canvas(w, bg="white", highlightthickness=1, highlightbackground=T["line"], cursor="crosshair")
        cv.pack(fill="both", expand=True)
        lastp = [None]

        def upd():
            info.configure(text=f"Левый клик: {cnt['left']}    Правый клик: {cnt['right']}    Двойной: {cnt['double']}    "
                                f"Прокрутка ↑ {cnt['up']}  ↓ {cnt['down']}  ↔ {cnt['side']}")
            good = cnt["left"] and cnt["right"] and (cnt["up"] or cnt["down"])
            self.set_result("touchpad", "Тачпад",
                            f"левый {cnt['left']}, правый {cnt['right']}, прокрутка {cnt['up'] + cnt['down']}",
                            OK if good else INFO)

        def press(e):
            cnt["left"] += 1
            lastp[0] = (e.x, e.y)
            r = px(4)
            cv.create_oval(e.x - r, e.y - r, e.x + r, e.y + r, fill=T["accent"], outline="")
            upd()

        def move(e):
            if lastp[0]:
                cv.create_line(*lastp[0], e.x, e.y, fill=T["accent"], width=px(3), capstyle="round")
            lastp[0] = (e.x, e.y)

        def right(e):
            cnt["right"] += 1
            r = px(6)
            cv.create_oval(e.x - r, e.y - r, e.x + r, e.y + r, fill=T[WARN], outline="")
            upd()

        def dbl(e):
            cnt["double"] += 1
            upd()

        def wheel(e, side=False):
            if side:
                cnt["side"] += 1
            elif getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0:
                cnt["up"] += 1
            else:
                cnt["down"] += 1
            upd()

        cv.bind("<Button-1>", press)
        cv.bind("<B1-Motion>", move)
        cv.bind("<ButtonRelease-1>", lambda e: lastp.__setitem__(0, None))
        cv.bind("<Double-Button-1>", dbl)
        cv.bind("<Button-3>", right)
        if IS_MAC:
            cv.bind("<Button-2>", right)
        cv.bind("<MouseWheel>", wheel)
        cv.bind("<Shift-MouseWheel>", lambda e: wheel(e, True))
        cv.bind("<Button-4>", wheel)
        cv.bind("<Button-5>", wheel)
        foot = tk.Frame(w, bg=T["bg"])
        foot.pack(fill="x", pady=(px(10), 0))
        RoundButton(foot, "Очистить", lambda: cv.delete("all"), kind="ghost").pack(side="left")
        RoundButton(foot, "Готово", w.destroy, kind="primary").pack(side="right")
        upd()
        w.focus_force()

    # ----- тест динамиков -----
    def test_speakers(self):
        w = self._tool_window("Тест динамиков")
        w.resizable(False, False)
        tk.Label(w, text="Поставьте громкость на 70–100%", bg=T["bg"], fg=T["text"],
                 font=(FONT_H, 13, "bold")).pack(anchor="w")
        tk.Label(w, text="Каждый звук должен идти из своего динамика, без хрипа, треска и дребезга корпуса.",
                 bg=T["bg"], fg=T["muted"], font=(FONT, 10)).pack(anchor="w", pady=(px(2), px(14)))
        st = tk.Label(w, text="", bg=T["bg"], fg=T["accent"], font=(FONT, 10, "bold"))
        played = []
        busy = [False]

        def play(kind, label):
            if busy[0]:
                return

            def job():
                try:
                    if kind == "bass":
                        data = tone_wav("both", 50, 400, secs=3.5, vol=0.75)
                    elif kind == "both":
                        data = tone_wav("both", 440, 1200, secs=1.8)
                    else:
                        data = tone_wav(kind, 660)
                    play_wav_bytes(data)
                    msg, col = f"Сыграно: {label}", T["accent"]
                except Exception as e:
                    msg, col = f"Ошибка звука: {e}", T[BAD]
                busy[0] = False
                self.q.put(("call", lambda: st.winfo_exists() and st.configure(text=msg, fg=col)))

            busy[0] = True
            if label not in played:
                played.append(label)
            self.set_result("speakers", "Динамики", "проиграно: " + ", ".join(played))
            st.configure(text=f"Играет: {label}…", fg=T["accent"])
            threading.Thread(target=job, daemon=True).start()

        row = tk.Frame(w, bg=T["bg"])
        row.pack(anchor="w")
        for kind, label in (("left", "◀ Левый"), ("right", "Правый ▶"), ("both", "Оба"), ("bass", "Низкие (хрип)")):
            RoundButton(row, label, lambda k=kind, l=label: play(k, l), kind="secondary").pack(side="left",
                                                                                              padx=(0, px(8)))
        st.pack(anchor="w", pady=(px(14), 0))
        RoundButton(w, "Готово", w.destroy, kind="primary").pack(anchor="e", pady=(px(14), 0))

    # ----- тест микрофона -----
    def test_mic(self):
        if not IS_WIN:
            messagebox.showinfo("Микрофон", "На Mac откройте «Диктофон», запишите голос и прослушайте.\n"
                                            "Или Системные настройки → Звук → Вход: полоска уровня должна двигаться.")
            return
        w = self._tool_window("Тест микрофона")
        w.resizable(False, False)
        MW, MH = px(460), px(14)
        tk.Label(w, text="Нажмите «Записать» и говорите 4 секунды", bg=T["bg"], fg=T["text"],
                 font=(FONT_H, 13, "bold")).pack(anchor="w")
        st = tk.Label(w, text="", bg=T["bg"], fg=T["muted"], font=(FONT, 10), wraplength=MW, justify="left")
        meter = _canvas(w, MW, MH)
        draw_round(meter, 0, 0, MW, MH, MH // 2, T["line"])
        busy = [False]

        def job():
            try:
                self.q.put(("call", lambda: st.configure(text="● Идёт запись… говорите", fg=T[BAD])))
                path = record_mic_windows(4)
                peak = wav_peak(path)

                def show():
                    if not meter.winfo_exists():
                        return
                    meter.delete("all")
                    draw_round(meter, 0, 0, MW, MH, MH // 2, T["line"])
                    kind = OK if peak > 0.08 else WARN if peak > 0.01 else BAD
                    fw = max(MH, int(MW * min(1.0, peak)))
                    draw_round(meter, 0, 0, fw, MH, MH // 2, T[kind], bg=T["line"], tag="lvl")
                    text = {OK: "Микрофон работает", WARN: "Очень тихо — микрофон слабый",
                            BAD: "Тишина — микрофон не работает или выключен"}[kind]
                    st.configure(text=f"{text} (пик {peak * 100:.0f}%). Воспроизвожу запись…", fg=T[kind])
                    self.set_result("mic", "Микрофон", f"{text}, пик {peak * 100:.0f}%", kind)

                self.q.put(("call", show))
                import winsound
                winsound.PlaySound(path, winsound.SND_FILENAME)
            except Exception as e:
                msg = f"Не удалось записать: {e}. Проверьте Параметры → Конфиденциальность → Микрофон."
                self.q.put(("call", lambda: st.winfo_exists() and st.configure(text=msg, fg=T[BAD])))
            finally:
                busy[0] = False

        def go():
            if not busy[0]:
                busy[0] = True
                threading.Thread(target=job, daemon=True).start()

        RoundButton(w, "●  Записать 4 сек", go, kind="secondary").pack(anchor="w", pady=(px(12), px(12)))
        meter.pack(anchor="w")
        st.pack(anchor="w", pady=(px(8), 0))
        RoundButton(w, "Готово", w.destroy, kind="primary").pack(anchor="e", pady=(px(14), 0))

    # ----- камера -----
    def test_camera(self):
        try:
            if IS_WIN:
                os.startfile("microsoft.windows.camera:")
            elif IS_MAC:
                subprocess.Popen(["open", "-a", "Photo Booth"])
            self.set_result("camera", "Камера", "приложение камеры открыто — отметьте результат")
        except Exception as e:
            messagebox.showwarning("Камера", f"Не удалось открыть камеру: {e}")

    # ---------- отчёт ----------
    def _has_data(self):
        notes = self.notes.get("1.0", "end").strip() if getattr(self, "notes", None) else ""
        if self.report or any(v.get() for _, v, _ in self.manual) or self.test_results or notes:
            return True
        messagebox.showinfo("Отчёт", "Сначала выполните проверку.")
        return False

    def full_report(self):
        head = [f"Проверка ноутбука — {datetime.now():%d.%m.%Y %H:%M}",
                f"Ноутбук: {self.device_line or '—'}",
                f"Итог автопроверки: {self.verdict_text or 'не выполнялась'}", ""]
        return "\n".join(head + self.report + self.manual_report())

    def copy(self, text, what):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.configure(text=f"Скопировано: {what}")

    def save(self):
        if not self._has_data():
            return
        name = f"noutbuk_{datetime.now():%Y-%m-%d_%H-%M}.txt"
        path = filedialog.asksaveasfilename(initialfile=name, defaultextension=".txt", filetypes=[("Текст", "*.txt")])
        if path:
            Path(path).write_text(self.full_report(), encoding="utf-8")
            self.status.configure(text="Отчёт сохранён")

    # ---------- Telegram ----------
    def send_telegram(self):
        if not self._has_data():
            return
        cfg = tg_load()
        if not cfg:
            self.telegram_settings(then_send=True)
            return
        text = self.full_report()
        bad = [n for n, v, _ in self.manual if v.get() == "bad"]
        caption = "\n".join(x for x in (
            f"Ноутбук: {self.device_line or '—'}",
            f"Итог: {self.verdict_text or 'автопроверка не выполнялась'}",
            ("Брак: " + ", ".join(bad)) if bad else "") if x)
        fname = f"noutbuk_{(getattr(self, 'device_sn', '') or 'bez_sn')}_{datetime.now():%Y-%m-%d_%H-%M}.txt"
        fname = re.sub(r"[^\w.-]", "_", fname)
        self.status.configure(text="Отправляю в Telegram…")

        def job():
            err = tg_send(cfg["token"], cfg["chat"], caption, fname, text.encode("utf-8"))

            def done():
                if err:
                    self.status.configure(text="Telegram: не отправлено")
                    if messagebox.askyesno("Telegram", f"Отчёт не отправлен:\n{err}\n\nОткрыть настройки Telegram?"):
                        self.telegram_settings(then_send=True)
                else:
                    self.status.configure(text=datetime.now().strftime("Отправлено в Telegram в %H:%M"))
            self.q.put(("call", done))
        threading.Thread(target=job, daemon=True).start()

    def telegram_settings(self, then_send=False):
        w = self._tool_window("Настройки Telegram")
        cfg = tg_load() or {}
        tk.Label(w, text="Отправка отчёта в Telegram", fg=T["text"], bg=T["bg"],
                 font=(FONT_H, 14, "bold")).pack(anchor="w")
        tk.Label(w, text="1. В Telegram откройте @BotFather → /newbot — он выдаст токен бота.\n"
                         "2. Добавьте бота в чат филиала и напишите в чате любое сообщение.\n"
                         "3. ID чата: откройте api.telegram.org/bot<ТОКЕН>/getUpdates и найдите \"chat\":{\"id\":…}\n"
                         "    (у групп ID начинается с минуса). Настройки сохраняются рядом с программой.",
                 fg=T["muted"], bg=T["bg"], font=(FONT, 10), justify="left").pack(anchor="w", pady=(px(6), px(12)))
        ents = {}
        for key, label, show in (("token", "Токен бота", "•"), ("chat", "ID чата", "")):
            tk.Label(w, text=label, fg=T["text"], bg=T["bg"], font=(FONT, 10, "bold")).pack(anchor="w")
            e = tk.Entry(w, font=(FONT, 11), width=52, show=show, bd=0, relief="flat", bg=T["card"], fg=T["text"],
                         insertbackground=T["text"], highlightthickness=max(1, px(1)),
                         highlightbackground=T["line"], highlightcolor=T["accent"])
            e.pack(fill="x", ipady=px(7), pady=(px(4), px(10)))
            e.insert(0, cfg.get(key, ""))
            ents[key] = e
        msg = tk.Label(w, text="", fg=T[BAD], bg=T["bg"], font=(FONT, 10, "bold"), justify="left")
        msg.pack(anchor="w")

        def ok():
            token, chat = ents["token"].get().strip(), ents["chat"].get().strip()
            if not re.fullmatch(r"\d+:[\w-]{20,}", token):
                msg.configure(text="Токен должен выглядеть так: 123456789:AAE…")
                return
            if not re.fullmatch(r"-?\d+|@\w{4,}", chat):
                msg.configure(text="ID чата — число (у групп с минусом) или @имя_канала")
                return
            try:
                tg_save({"token": token, "chat": chat})
            except OSError as e:
                msg.configure(text=f"Не удалось сохранить настройки: {e}")
                return
            w.destroy()
            if then_send:
                self.send_telegram()

        foot = tk.Frame(w, bg=T["bg"])
        foot.pack(fill="x", pady=(px(10), 0))
        RoundButton(foot, "Отмена", w.destroy, kind="ghost").pack(side="left")
        RoundButton(foot, "Сохранить и отправить" if then_send else "Сохранить", ok, kind="primary").pack(
            side="right")
        ents["token" if not cfg else "chat"].focus_set()

    # ---------- сброс ноутбука ----------
    def reset_device(self):
        what = "Вернуть компьютер в исходное состояние" if IS_WIN else "Стереть контент и настройки"
        if not messagebox.askyesno(
                "Сброс ноутбука",
                "Сброс сотрёт ВСЕ данные и программы на этом ноутбуке.\n\n"
                "Перед сбросом:\n"
                "• сохраните или отправьте отчёт — после сброса его не будет;\n"
                "• клиент вышел из учётной записи Microsoft / Apple ID и отключил «Поиск устройства» — "
                "иначе после сброса ноутбук потребует его пароль;\n"
                "• если диск зашифрован BitLocker — нужен ключ восстановления.\n\n"
                f"Открыть мастер «{what}»? Сам сброс начнётся только после подтверждения в мастере.",
                icon="warning", default="no"):
            return
        try:
            if IS_WIN:
                exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "systemreset.exe"
                try:
                    os.startfile(str(exe), arguments="-factoryreset")   # мастер сам спросит права и подтверждение
                except OSError:
                    os.startfile("ms-settings:recovery")
            elif IS_MAC:
                ea = "/System/Library/CoreServices/Erase Assistant.app"
                if Path(ea).exists():
                    subprocess.Popen(["open", ea])
                else:
                    messagebox.showinfo("Сброс ноутбука", "На этой версии macOS: перезагрузка с Cmd+R → "
                                                          "Дисковая утилита → стереть диск → переустановить macOS.")
                    return
            self.status.configure(text="Открыт мастер сброса")
        except Exception as e:
            messagebox.showwarning("Сброс ноутбука", f"Не удалось открыть мастер сброса: {e}\n\n"
                                                     "Откройте вручную: Параметры → Система → Восстановление.")


# ------------------------------------------------------ элементы дизайна ---
class Card(tk.Canvas):
    """Карточка со скруглёнными углами; содержимое кладётся в .body."""

    def __init__(self, master, fill=None, border=None, radius=14, padx=22, pady=18, width=None):
        self.fill = fill or T["card"]
        self.border = border or T["line"]
        self.base = master.cget("bg")
        self.r = px(radius)
        self.inset = max(1, int(self.r * 0.3) + 1)   # чтобы прямоугольное содержимое не залезало на углы
        self._size = None
        super().__init__(master, bg=self.base, highlightthickness=0, bd=0, height=px(20), width=width or px(200))
        self.frame = tk.Frame(self, bg=self.fill)
        self.body = tk.Frame(self.frame, bg=self.fill, padx=max(0, px(padx) - self.inset),
                             pady=max(0, px(pady) - self.inset))
        self.body.pack(fill="both", expand=True)
        self._win = self.create_window(self.inset, self.inset, window=self.frame, anchor="nw")
        self.bind("<Configure>", self._layout)
        self.frame.bind("<Configure>", self._layout)

    def _layout(self, e=None, force=False):
        w = self.winfo_width()
        if w < 10:
            return
        h = self.frame.winfo_reqheight() + 2 * self.inset
        if int(float(self.cget("height"))) != h:
            self.configure(height=h)
        if not force and self._size == (w, h):
            return   # ничего не изменилось — не перерисовываем
        self._size = (w, h)
        self.itemconfigure(self._win, width=w - 2 * self.inset)
        self.delete("shape")
        draw_round(self, 0, 0, w, h, self.r, self.fill, self.border, self.base)
        self.tag_lower("shape")

    def set_border(self, color):
        if color != self.border:
            self.border = color
            self._layout(force=True)


class RoundButton(tk.Label):
    """Кнопка: готовая картинка скруглённого прямоугольника + текст."""
    KINDS = {
        "primary": ("accent", "#FFFFFF", "accent_dark", None),
        "secondary": ("accent_soft", "accent_dark", "accent_softer", None),
        "ghost": ("card", "text", "field", "line"),
        "side": ("side_hover", "side_text", "side_active", "side_line"),
    }

    def __init__(self, master, text, command, kind="primary", big=False, width=None):
        self.c_bg, self.c_fg, self.c_hov, self.c_border = (T.get(x, x) if x else None for x in self.KINDS[kind])
        self.font = (FONT, 11 if big else 10, "bold")
        self.H = px(48 if big else 40)   # область нажатия не меньше 40 px
        self.W = width or text_w(self.font, text) + px(44 if big else 32)
        self.base = master.cget("bg")
        super().__init__(master, text=text, fg=self.c_fg, bg=self.base, font=self.font, compound="center",
                         bd=0, padx=0, pady=0, highlightthickness=0, cursor="hand2")
        self.cmd, self.on, self.hover, self.down = command, True, False, False
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<Button-1>", self._press)
        self.bind("<ButtonRelease-1>", self._release)
        self._draw()

    def _press(self, e):
        if self.on:
            self.down = True
            self._draw()

    def _release(self, e):
        was, self.down = self.down, False
        self._draw()
        if was and self.on and inside(self, e):
            self.cmd()   # срабатывает при отпускании над кнопкой

    def _set_hover(self, h):
        self.hover = h
        self._draw()

    def _draw(self):
        fill = self.c_hov if (self.hover or not self.on) else self.c_bg
        if self.down and self.hover:
            fill = shade(self.c_hov, 0.1)
        self.configure(image=round_img(self.W, self.H, px(10), fill, self.c_border, self.base))

    def set_text(self, t):
        self.configure(text=t)

    def disable(self):
        self.on = False
        self.configure(cursor="watch")
        self._draw()

    def enable(self):
        self.on = True
        self.configure(cursor="hand2")
        self._draw()


class NavItem(tk.Canvas):
    """Пункт меню в боковой панели."""

    def __init__(self, master, icon, text, command, width):
        self.W, self.H = width, px(44)
        super().__init__(master, width=self.W, height=self.H, bg=T["side"], highlightthickness=0, bd=0,
                         cursor="hand2")
        self.icon, self.text, self.cmd = icon, text, command
        self.active = self.hover = False
        self.badge, self.tone = "", None
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False))
        self.bind("<ButtonRelease-1>", lambda e: inside(self, e) and self.cmd())
        self._draw()

    def _set(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)
        self._draw()

    def set_active(self, a):
        self._set(active=a)

    def set_badge(self, text, tone=None):
        self._set(badge=text, tone=tone)

    def _draw(self):
        self.delete("all")
        W, H = self.W, self.H
        base = T["side"]
        if self.active:
            base = T["side_active"]
            draw_round(self, 0, 0, W, H, px(10), base, None, T["side"])
            draw_round(self, 0, px(12), px(4), H - 2 * px(12), px(2), T["accent_light"], None, base)
        elif self.hover:
            base = T["side_hover"]
            draw_round(self, 0, 0, W, H, px(10), base, None, T["side"])
        self.create_text(px(20), H / 2, text=self.icon, anchor="w", font=(FONT, 12),
                         fill=T["accent_light"] if self.active else T["side_muted"])
        self.create_text(px(48), H / 2, text=self.text, anchor="w",
                         font=(FONT, 10, "bold" if self.active else "normal"),
                         fill="#FFFFFF" if self.active else T["side_text"])
        if self.badge:
            f = (FONT, 8, "bold")
            bh = px(20)
            bw = max(bh, text_w(f, self.badge) + px(14))
            x, y = W - px(12) - bw, (H - bh) // 2
            draw_round(self, x, y, bw, bh, bh // 2, T[self.tone] if self.tone else T["side_line"], None, base)
            self.create_text(x + bw / 2, y + bh / 2, text=self.badge, fill="#FFFFFF", font=f)


class Segmented(tk.Frame):
    OPTS = (("ok", "✓ Работает", OK), ("bad", "✕ Брак", BAD), ("na", "— Нет", INFO))

    def __init__(self, master, var, on_change, card=None):
        super().__init__(master, bg=master.cget("bg"))
        self.var, self.on_change, self.card, self.hover, self.down = var, on_change, card, None, None
        self.btns = {}
        self.base = master.cget("bg")
        font = (FONT, 10, "bold")
        for val, lbl, kind in self.OPTS:
            w, h = text_w(font, lbl) + px(28), px(40)   # область нажатия не меньше 40 px
            b = tk.Label(self, text=lbl, compound="center", font=font, bg=self.base, bd=0, padx=0, pady=0,
                         highlightthickness=0, cursor="hand2")
            b.pack(side="left", padx=(0 if val == "ok" else px(6), 0))
            b.bind("<Button-1>", lambda e, v=val: self._press(v))
            b.bind("<ButtonRelease-1>", lambda e, v=val, b=b: self._release(v, b, e))
            b.bind("<Enter>", lambda e, v=val: self._hover(v))
            b.bind("<Leave>", lambda e: self._hover(None))
            self.btns[val] = (b, kind, w, h)
        self.refresh()

    def _hover(self, v):
        self.hover = v
        self.refresh()

    def _press(self, v):
        self.down = v
        self.refresh()

    def _release(self, v, b, e):
        self.down = None
        if inside(b, e):
            self.pick(v)
        else:
            self.refresh()

    def pick(self, v):
        self.var.set("" if self.var.get() == v else v)
        self.refresh()
        self.on_change()

    def refresh(self):
        cur = self.var.get()
        for val, (b, kind, w, h) in self.btns.items():
            if val == cur:
                fill, fg, line = T[kind], "#FFFFFF", T[kind]
            elif val == self.hover:
                fill, fg, line = T[kind + "_bg"], T[kind], T[kind + "_line"]
            else:
                fill, fg, line = T["card"], T["muted"], T["line"]
            if val == self.down and val == self.hover:
                fill = shade(fill, 0.08)
            b.configure(image=round_img(w, h, px(9), fill, line, self.base), fg=fg)
        if self.card:
            self.card.set_border({"ok": T[OK + "_line"], "bad": T[BAD + "_line"]}.get(cur, T["line"]))


class Scroll(tk.Frame):
    """Прокручиваемая страница; переносит длинный текст по ширине."""

    def __init__(self, master):
        super().__init__(master, bg=T["bg"])
        self.canvas = tk.Canvas(self, bg=T["bg"], highlightthickness=0, bd=0)
        sb = self.sb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview,
                                     style="Hidden.Vertical.TScrollbar")
        self._sb_style = "Hidden"
        self.inner = tk.Frame(self.canvas, bg=T["bg"])
        self.wrap = []   # (label, отступ в px[, делитель ширины])
        self.width = 0
        self._job = None
        self._pend, self._flush, self._region = 0.0, None, None
        self.canvas.configure(yscrollincrement=1)   # прокрутка в пикселях, а не по 10 % окна
        self.inner.bind("<Configure>", self._region_upd)
        self.win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.bind("<Configure>", self._resize)
        self.canvas.configure(yscrollcommand=self._sb_set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

    def _sb_set(self, lo, hi):
        self.sb.set(lo, hi)
        st = "Hidden" if float(lo) <= 0 and float(hi) >= 1 else "Slim"
        if st != self._sb_style:   # стиль меняем, только когда он правда другой
            self._sb_style = st
            self.sb.configure(style=st + ".Vertical.TScrollbar")

    def wheel(self, e, touch=False):
        """Колесо и тачпад: сдвиг в пикселях; поток событий копится и применяется раз в кадр."""
        if getattr(e, "num", 0) in (4, 5):
            dy = -1.0 if e.num == 4 else 1.0
        elif touch:
            d = int(e.delta)
            v = d & 0xFFFF
            v = v - 0x10000 if v & 0x8000 else v
            dy = -v / 40.0
        elif IS_MAC:
            dy = -e.delta / 3.0
        else:
            dy = -e.delta / 120.0   # щелчок колеса = 1, тачпад даёт доли
        self._pend += dy * px(70)
        if not self._flush:
            self._flush = self.after(12, self._apply)

    def _apply(self):
        self._flush = None
        n = int(self._pend)
        if not n:
            return
        self._pend -= n
        top, bottom = self.canvas.yview()
        if (n < 0 and top <= 0) or (n > 0 and bottom >= 1):
            self._pend = 0
            return
        self.canvas.yview_scroll(n, "units")

    def key(self, how, v):
        if how == "to":
            self.canvas.yview_moveto(v)
        elif how == "page":
            self.canvas.yview_scroll(v * max(1, self.canvas.winfo_height() - px(60)), "units")
        else:
            self._pend += v * px(60)
            if not self._flush:
                self._flush = self.after(12, self._apply)

    def _region_upd(self, e=None):
        bb = self.canvas.bbox("all")
        if bb != self._region:   # при прокрутке Configure тоже приходит — не перекладываем зря
            self._region = bb
            self.canvas.configure(scrollregion=bb)

    def top(self):
        self.canvas.yview_moveto(0)

    def _resize(self, e):
        if e.width == self.width:
            return
        self.width = e.width
        self.canvas.itemconfigure(self.win, width=e.width - px(14))
        # перенос строк пересчитываем один раз после того, как размер перестал меняться
        if self._job:
            self.after_cancel(self._job)
        self._job = self.after(150, self.refresh)

    def wl(self, off, div=1):
        return max(px(200), int((self.width or px(900)) / div) - off)

    def add(self, lab, off, div=1):
        """Регистрирует подпись для переноса и сразу задаёт ей ширину (без лишней перекладки)."""
        lab.configure(wraplength=self.wl(off, div))
        self.wrap.append((lab, off, div))
        return lab

    def build(self):
        """Скрыть страницу на время сборки — раскладка считается один раз, а не на каждую карточку."""
        info = self.pack_info() if self.winfo_ismapped() else None
        if info:
            self.pack_forget()
        return info

    def done(self, info):
        if info:
            self.pack(**{k: v for k, v in info.items() if k != "in"})
        self.refresh()

    def refresh(self):
        self._job = None
        w = self.width or px(900)
        self.wrap = [x for x in self.wrap if x[0].winfo_exists()]
        for item in self.wrap:
            lab, off = item[0], item[1]
            div = item[2] if len(item) > 2 else 1
            wl = max(px(200), int(w / div) - off)
            if int(str(lab.cget("wraplength")) or 0) != wl:
                lab.configure(wraplength=wl)



# >>> веб-окно: начало
WEB_HTML = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>LaptopCheck</title>
<style>
:root{
  --bg:#F5F6FA; --surface:#FFFFFF; --field:#F3F5F9; --line:#E4E7EE; --line-strong:#D5DAE4;
  --text:#0F172A; --muted:#5B6678; --side:#0B1120; --side-2:#131B2E; --side-3:#1B2540; --side-line:#222D47;
  --side-text:#E5EAF3; --side-muted:#8491AB;
  --accent:#4F46E5; --accent-hover:#4338CA; --accent-press:#3730A3; --accent-soft:#EEF0FF; --accent-ring:rgba(79,70,229,.35);
  --ok:#16A34A; --ok-text:#15803D; --ok-bg:#EDFBF2; --ok-line:#A7E3BD; --ok-tint:#D3F5DF;
  --warn:#D97706; --warn-text:#B45309; --warn-bg:#FFF8EA; --warn-line:#F5D49A; --warn-tint:#FCE9C4;
  --bad:#DC2626; --bad-text:#B91C1C; --bad-bg:#FEF3F3; --bad-line:#F5B5B5; --bad-tint:#FBD5D5;
  --info:#64748B; --info-text:#475569; --info-bg:#F1F4F8; --info-line:#DCE2EA; --info-tint:#E3E8EF;
  --r-sm:8px; --r:12px; --r-lg:16px; --t:140ms cubic-bezier(.2,.7,.3,1);
  --font:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
  --mono:"Cascadia Mono",Consolas,Menlo,monospace;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{font:14px/1.45 var(--font);color:var(--text);background:var(--bg);font-variant-numeric:tabular-nums;
  -webkit-font-smoothing:antialiased;user-select:none;cursor:default;overflow:hidden}
button{font:inherit;color:inherit;border:0;background:none;padding:0;cursor:pointer}
input{font:inherit;color:inherit}
.sel{user-select:text;cursor:text}
:focus{outline:none}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.side :focus-visible{outline-color:#A5B4FC}
.app{display:grid;grid-template-columns:264px 1fr;height:100%}

/* ---------- боковая панель ---------- */
.side{background:var(--side);color:var(--side-text);display:flex;flex-direction:column;padding:20px 16px 14px;min-height:0}
.brand{display:flex;align-items:center;gap:12px;padding:4px 6px 20px}
.brand-mark{width:40px;height:40px;border-radius:11px;background:linear-gradient(135deg,#635BFF,#4338CA);box-shadow:inset 0 0 0 1px rgba(255,255,255,.12);display:grid;place-items:center;flex:none}
.brand b{font-size:17px;font-weight:650;letter-spacing:-.01em;display:block;line-height:1.2}
.brand span{font-size:12px;color:var(--side-muted)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:40px;padding:0 16px;border-radius:10px;
  font-weight:600;white-space:nowrap;transition:background var(--t),border-color var(--t),color var(--t),transform var(--t),opacity var(--t)}
.btn:active{transform:scale(.985)}
.btn[disabled]{opacity:.55;pointer-events:none}
.btn-primary{background:var(--accent);color:#fff}
.btn-primary:hover{background:var(--accent-hover)}
.btn-primary:active{background:var(--accent-press)}
.btn-ghost{background:var(--surface);border:1px solid var(--line-strong);color:var(--text)}
.btn-ghost:hover{background:var(--field);border-color:#C3CAD8}
.btn-danger{background:var(--bad);color:#fff}
.btn-danger:hover{background:#B91C1C}
.btn-big{height:48px;font-size:15px;width:100%}
.btn-side{width:100%;background:var(--side-2);border:1px solid var(--side-line);color:var(--side-text);margin-top:8px}
.btn-side:hover{background:var(--side-3)}
.btn-side-danger{background:transparent;color:#FCA5A5;border-color:#3A2533}
.btn-side-danger:hover{background:#2A1620;color:#FECACA;border-color:#5B2A36}
.btn-side svg{flex:none}
.btn-side.need{border-color:#5B4A22;color:#FDE68A}
.btn-side.need:hover{background:#2A2414}
.side h6{margin:22px 8px 8px;font-size:11px;font-weight:600;letter-spacing:.08em;color:var(--side-muted);text-transform:uppercase}
.nav{display:flex;flex-direction:column;gap:2px}
.nav button{display:flex;align-items:center;gap:12px;height:40px;padding:0 10px;border-radius:9px;color:#B8C2D6;text-align:left;
  transition:background var(--t),color var(--t);position:relative}
.nav button:hover{background:var(--side-2);color:var(--side-text)}
.nav button.on{background:var(--side-3);color:#fff;font-weight:600}
.nav button.on::before{content:"";position:absolute;left:-16px;top:9px;bottom:9px;width:3px;border-radius:0 3px 3px 0;background:#818CF8}
.nav svg{width:18px;height:18px;flex:none;opacity:.85}
.nav .lbl{flex:1}
.badge{min-width:20px;height:20px;padding:0 6px;border-radius:10px;font-size:11px;font-weight:700;display:grid;place-items:center;color:#fff}
.badge.ok{background:var(--ok)} .badge.warn{background:var(--warn)} .badge.bad{background:var(--bad)} .badge.info{background:var(--info)}
.side-fill{flex:1;min-height:8px}
.keys{border:1px solid var(--side-line);border-radius:12px;padding:12px 14px;font-size:12px;color:var(--side-muted);display:grid;
  grid-template-columns:auto 1fr;gap:6px 12px;align-items:center}
.keys kbd{font:600 11px var(--font);color:var(--side-text);background:var(--side-3);border-radius:5px;padding:2px 7px;text-align:center}
@media (max-height:760px){.keys{display:none}}
.foot{display:flex;align-items:center;gap:8px;padding:12px 6px 0;font-size:12.5px;color:var(--side-text)}
.foot .ver{margin-left:auto;color:var(--side-muted);font:500 11.5px var(--font);background:none;border:0;padding:4px 2px;cursor:pointer;white-space:nowrap}
.foot .ver:hover{color:var(--side-text);text-decoration:underline}
.btn-upd{width:100%;margin-bottom:8px}
.foot .st{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dot{width:9px;height:9px;border-radius:50%;background:var(--info);flex:none;transition:background var(--t)}
.dot.ok{background:#22C55E} .dot.warn{background:#F59E0B} .dot.bad{background:#EF4444}
.dot.run{background:#F59E0B;animation:pulse 1s ease-in-out infinite}
@keyframes pulse{50%{opacity:.35}}
#upd{margin-bottom:10px}

/* ---------- основная часть ---------- */
.main{display:flex;flex-direction:column;min-width:0;min-height:0}
.head{padding:28px 40px 16px}
.head h1{text-wrap:balance;margin:0;font-size:24px;font-weight:650;letter-spacing:-.02em;line-height:1.2}
.head p{margin:4px 0 0;color:var(--muted)}
.page{flex:1;min-height:0;overflow-y:auto;padding:4px 40px 32px;display:none;scrollbar-gutter:stable}
.page.on{display:block;animation:fade 140ms ease-out}
@keyframes fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
.page::-webkit-scrollbar{width:12px}
.page::-webkit-scrollbar-thumb,.tbl-wrap::-webkit-scrollbar-thumb{background:#CBD2DE;border-radius:8px;border:3px solid var(--bg)}
.page::-webkit-scrollbar-thumb:hover{background:#AEB7C7}
.col{max-width:1040px;display:flex;flex-direction:column;gap:16px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-lg);padding:22px 24px;
  box-shadow:0 1px 2px rgba(15,23,42,.04),0 2px 8px -4px rgba(15,23,42,.06)}
.card.ok{background:var(--ok-bg);border-color:var(--ok-line)} .card.warn{background:var(--warn-bg);border-color:var(--warn-line)}
.card.bad{background:var(--bad-bg);border-color:var(--bad-line)} .card.accent{background:var(--accent-soft);border-color:#DADDFB}
.hero{display:flex;gap:16px;align-items:flex-start}
.ico{width:52px;height:52px;border-radius:50%;display:grid;place-items:center;flex:none;background:var(--accent-soft);color:var(--accent);
  font-size:22px;font-weight:700}
.ico.ok{background:var(--ok);color:#fff} .ico.warn{background:var(--warn);color:#fff} .ico.bad{background:var(--bad);color:#fff}
.hero h2{margin:2px 0 0;font-size:19px;font-weight:650;letter-spacing:-.015em;line-height:1.25}
.hero p{margin:3px 0 0;color:var(--muted);text-wrap:pretty}
.card.ok h2{color:var(--ok-text)} .card.warn h2{color:var(--warn-text)} .card.bad h2{color:var(--bad-text)}
.card.ok .hero p,.card.warn .hero p,.card.bad .hero p{color:var(--text)}
h3{margin:0;font-size:15px;font-weight:650;letter-spacing:-.01em}
.cap{font-size:11px;font-weight:600;letter-spacing:.08em;color:var(--muted);text-transform:uppercase;margin:20px 0 8px}
.tiles{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;gap:8px}
.tile{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:11px 12px;min-width:0}
.tile small{display:block;color:var(--muted);font-size:12px}
.tile b{display:block;font-weight:600;overflow-wrap:anywhere}
.tile .mk{margin-bottom:8px}
.tile.ok{border-color:var(--ok-line)} .tile.warn{border-color:var(--warn-line)} .tile.bad{border-color:var(--bad-line)}
.tile.warn b{color:var(--warn-text)} .tile.bad b{color:var(--bad-text)} .tile.unk b{color:var(--info-text)}
.mk{width:24px;height:24px;border-radius:50%;display:grid;place-items:center;font-size:12px;font-weight:700;flex:none}
.mk.ok{background:var(--ok-tint);color:var(--ok-text)} .mk.warn{background:var(--warn-tint);color:var(--warn-text)}
.mk.bad{background:var(--bad-tint);color:var(--bad-text)} .mk.info,.mk.unk{background:var(--info-tint);color:var(--info-text)}
.mk.num{background:var(--accent-soft);color:var(--accent-hover)}
.card.warn .mk.num{background:#fff;color:var(--warn-text)}
.hr{height:1px;background:var(--line);margin:18px 0 14px}
.card.ok .hr{background:var(--ok-line)} .card.warn .hr{background:var(--warn-line)} .card.bad .hr{background:var(--bad-line)}
.bar{display:flex;align-items:center;gap:10px}
.grow{flex:1;min-width:0}

.note{color:var(--muted)} .note.ok{color:var(--ok-text);font-weight:600} .note.warn{color:var(--warn-text);font-weight:600}
.note.bad{color:var(--bad-text);font-weight:600}
.steps{display:flex;flex-direction:column;gap:9px;margin:0;padding:0;list-style:none}
.steps li{display:flex;gap:10px;align-items:flex-start}
.steps li span:last-child{padding-top:2px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.chip{height:28px;padding:0 12px;border-radius:14px;display:inline-flex;align-items:center;font-size:13px;font-weight:600;
  background:var(--surface);border:1px solid var(--line)}
.chip.ok{color:var(--ok-text);border-color:var(--ok-line)} .chip.warn{color:var(--warn-text);border-color:var(--warn-line)}
.chip.bad{color:var(--bad-text);border-color:var(--bad-line)} .chip.info{color:var(--info-text);border-color:var(--info-line)}
.pill{height:24px;padding:0 10px;border-radius:12px;display:inline-flex;align-items:center;font-size:12px;font-weight:600}
.pill.ok{background:var(--ok-bg);color:var(--ok-text)} .pill.warn{background:var(--warn-bg);color:var(--warn-text)}
.pill.bad{background:var(--bad-bg);color:var(--bad-text)} .pill.info{background:var(--info-bg);color:var(--info-text)}
.pill.dev{background:var(--accent-soft);color:var(--accent-hover)}
.grp{padding:16px 24px 6px}
.grp-h{display:flex;align-items:center;gap:10px;padding-bottom:10px}
.row{display:grid;grid-template-columns:24px 250px 1fr;gap:12px;padding:10px 10px;margin:0 -10px;border-top:1px solid var(--line);align-items:start;border-radius:0}
.row.bad{background:var(--bad-bg)}
.row:not(.bad):hover{background:#F8F9FC}
.card.ok .row:hover,.card.warn .row:hover{background:rgba(255,255,255,.5)}
.row .k{color:var(--muted);padding-top:2px}
.row .v{padding-top:2px;overflow-wrap:anywhere}
.row .v.warn{color:var(--warn-text);font-weight:600} .row .v.bad{color:var(--bad-text);font-weight:600}
.row .v small{display:block;color:var(--muted);font-weight:400;font-size:13.5px;margin-top:2px}
.spin{width:26px;height:26px;border-radius:50%;border:3px solid #D9DCFA;border-top-color:var(--accent);animation:rot .8s linear infinite}
@keyframes rot{to{transform:rotate(360deg)}}
.stepchip{display:inline-block;background:var(--accent-soft);color:var(--accent-hover);font-weight:600;padding:5px 12px;border-radius:8px}
.sk{border-radius:8px;background:linear-gradient(90deg,#ECEFF4 25%,#F6F7FA 45%,#ECEFF4 65%);background-size:300% 100%;animation:sh 1.4s linear infinite}
@keyframes sh{from{background-position:100% 0}to{background-position:-50% 0}}

/* ---------- ручные тесты ---------- */
.prog{height:8px;border-radius:4px;background:var(--field);overflow:hidden;margin-top:14px}
.prog i{display:block;height:100%;width:0;background:var(--accent);border-radius:4px;transition:width 180ms ease-out,background var(--t)}
.big{font-size:26px;font-weight:650;letter-spacing:-.02em;line-height:1}
.trow{display:grid;grid-template-columns:24px 1fr auto;gap:12px;align-items:center;padding:12px 10px;margin:0 -10px;border-top:1px solid var(--line);
  transition:background var(--t)}
.trow.bad{background:var(--bad-bg)}
.trow b{font-weight:600;display:block}
.trow small{color:var(--muted);font-size:13px;display:block;margin-top:1px}
.seg{display:inline-flex;background:var(--field);border:1px solid var(--line);border-radius:10px;padding:3px;gap:2px}
.seg button{height:32px;min-width:84px;padding:0 12px;border-radius:7px;font-weight:600;font-size:13px;color:var(--muted);
  transition:background var(--t),color var(--t)}
.seg button:hover{background:#E8EBF2;color:var(--text)}
.seg button.on.ok{background:var(--ok);color:#fff} .seg button.on.bad{background:var(--bad);color:#fff} .seg button.on.na{background:var(--info);color:#fff}
.mk.todo{border:1.5px dashed #C3CAD8;background:none}

/* ---------- поля, таблица ---------- */
.field{display:block}
.field span{display:block;font-size:12.5px;font-weight:600;color:var(--muted);margin-bottom:6px}
.inp{width:100%;height:44px;border-radius:10px;border:1px solid var(--line-strong);background:var(--surface);padding:0 14px;
  transition:border-color var(--t),box-shadow var(--t);user-select:text;cursor:text}
.inp:hover{border-color:#B9C1D0}
.inp:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-ring);outline:none}
.inp.mono{font-family:var(--mono);font-size:15px;letter-spacing:.02em}
.inp.ok{border-color:var(--ok)} .inp.bad{border-color:var(--bad)}
.hint{min-height:20px;font-size:12.5px;margin-top:5px;color:var(--muted)}
.hint.ok{color:var(--ok-text)} .hint.bad{color:var(--bad-text)}
.tbl-wrap{border:1px solid var(--line);border-radius:10px;overflow:auto;max-height:calc(100vh - 372px);min-height:150px;margin-top:14px}
table{border-collapse:collapse;width:100%}
th{position:sticky;top:0;background:var(--field);text-align:left;font-size:12px;font-weight:600;color:var(--muted);padding:9px 14px;
  border-bottom:1px solid var(--line);z-index:1}
td{padding:9px 14px;border-bottom:1px solid var(--line);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:320px}
tr:last-child td{border-bottom:0}
tbody tr{transition:background 80ms}
tbody tr:hover{background:var(--field)}
tbody tr.on{background:var(--accent-soft)}
td.ok{color:var(--ok-text)} td.warn{color:var(--warn-text)} td.bad{color:var(--bad-text);font-weight:600}
.empty{padding:44px 20px;text-align:center;color:var(--muted)}
.empty b{display:block;color:var(--text);font-size:15px;margin-bottom:4px}

/* ---------- окно подтверждения и подсказка ---------- */
.veil{position:fixed;inset:0;background:rgba(11,17,32,.45);display:grid;place-items:center;z-index:20;animation:fade 120ms ease-out}
.dlg{background:var(--surface);border-radius:var(--r-lg);padding:24px;width:460px;max-width:calc(100vw - 48px);box-shadow:0 24px 60px rgba(11,17,32,.28)}
.dlg h3{font-size:17px;margin-bottom:8px}
.dlg p{margin:0 0 20px;color:var(--muted);white-space:pre-line}
.dlg .bar{justify-content:flex-end}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:var(--side);color:#fff;padding:11px 18px;border-radius:10px;
  font-weight:600;z-index:30;animation:fade 140ms ease-out;box-shadow:0 10px 30px rgba(11,17,32,.3);max-width:70vw}
.toast.warn{background:var(--warn-text)} .toast.bad{background:var(--bad-text)} .toast.ok{background:var(--ok-text)}
@media (prefers-reduced-motion:reduce){*{animation-duration:1ms!important;transition-duration:1ms!important}}
.row .v.copy{cursor:pointer;border-radius:6px;transition:background var(--t)}
.row .v.copy:hover{background:var(--field);box-shadow:0 0 0 4px var(--field)}
.row .v.copy:focus-visible{outline-offset:3px}
.trow{align-items:start}
.trow .seg{margin-top:1px}
.tact{display:flex;align-items:center;gap:12px;margin-top:10px;flex-wrap:wrap}
.tact .res{font-weight:600;color:var(--accent-hover)} .tact .res.ok{color:var(--ok-text)} .tact .res.warn{color:var(--warn-text)} .tact .res.bad{color:var(--bad-text)}
.btn-sm{height:34px;padding:0 12px;font-size:13px}
textarea.inp{height:auto;min-height:96px;padding:10px 14px;resize:vertical;line-height:1.45;font:inherit}
.adm{font-size:12.5px;font-weight:600;color:#6EE7A0;padding:12px 6px 0}
.side-row{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.tool{background:var(--surface);border-radius:var(--r-lg);padding:24px;box-shadow:0 24px 60px rgba(11,17,32,.28);max-width:calc(100vw - 48px);max-height:calc(100vh - 48px);overflow:auto}
.tool h3{font-size:17px;margin-bottom:4px}
.kb{display:flex;flex-direction:column;gap:5px;margin:16px 0 12px}
.kb div{display:flex;gap:5px}
.kb span{height:42px;border:1px solid var(--line-strong);border-radius:7px;display:grid;place-items:center;font-size:12.5px;font-weight:600;background:var(--surface);
  transition:background 80ms,color 80ms,border-color 80ms}
.kb span.hit{background:var(--ok);border-color:var(--ok);color:#fff}
.pad{display:block;width:min(820px,calc(100vw - 100px));height:min(440px,calc(100vh - 300px));border:1px solid var(--line-strong);border-radius:10px;background:#fff;cursor:crosshair;margin:12px 0;touch-action:none}
.meter{height:14px;border-radius:7px;background:var(--field);overflow:hidden;margin:14px 0 8px;width:460px;max-width:100%}
.meter i{display:block;height:100%;width:0;border-radius:7px;transition:width 300ms ease-out}
#scr{position:fixed;inset:0;z-index:50;cursor:none;display:flex;align-items:flex-end;justify-content:center}
#scr div{color:#888;font-size:15px;padding:0 0 28px;transition:opacity 300ms;text-shadow:0 0 2px rgba(0,0,0,.4)}
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand">
      <div class="brand-mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4.5" y="5" width="15" height="10.5" rx="1.8"/><path d="M2.5 19h19"/></svg></div>
      <div><b>LaptopCheck</b><span>проверка перед залогом</span></div>
    </div>
    <button class="btn btn-primary btn-big" id="go"><svg width="12" height="12" viewBox="0 0 12 12" fill="#fff"><path d="M2.5 1.2v9.6L10.5 6z"/></svg><span>Проверить ноутбук</span></button>
    <div class="side-row"><button class="btn btn-side" id="save">Сохранить</button><button class="btn btn-side" id="tg" title="Правый щелчок — настройки Telegram">В Telegram</button></div>
    <div id="adm"></div>
    <h6>Разделы</h6>
    <nav class="nav" id="nav"></nav>
    <div class="side-fill"></div>
    <div id="upd"></div>
    <button class="btn btn-side btn-side-danger" id="reset" style="margin-bottom:12px"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/></svg><span>Сбросить ноутбук…</span></button>
    <div class="keys"><kbd>F5</kbd><span>проверить ноутбук</span><kbd>Ctrl + S</kbd><span>сохранить отчёт</span><kbd>Ctrl + 1–3</kbd><span>разделы</span></div>
    <div class="foot"><i class="dot" id="dot"></i><span class="st" id="status">Готов к проверке</span><button class="ver" id="ver" title="Проверить обновление"></button></div>
  </aside>
  <main class="main">
    <header class="head"><h1 id="title"></h1><p id="sub"></p></header>
    <section class="page" id="p0"><div class="col" id="auto"></div></section>
    <section class="page" id="p1"><div class="col" id="manual"></div></section>
    <section class="page" id="p2"><div class="col" id="power"></div></section>
  </main>
</div>
<script>
"use strict";
/* Все данные о ноутбуке попадают на страницу только как текст (textContent) — разметка из них не собирается. */
const $ = id => document.getElementById(id);
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (props) for (const k in props) {
    const v = props[k];
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "text") e.textContent = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(3)) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}

const GLYPH = {ok: "✓", warn: "!", bad: "✕", info: "i"};
const ICONS = ['<circle cx="12" cy="12" r="8.5"/><path d="M8.3 12.2l2.6 2.6 4.8-5.4"/>', '<path d="M4 6.5h16M4 12h16M4 17.5h16"/>', '<path d="M12 3.5v8"/><path d="M6.6 6.8a7.5 7.5 0 1 0 10.8 0"/>'];
let api, D, booted = false, S = null, cur = 0, vrev = -1, marks = [], results = {}, ntimer = 0, busyTimer = 0, modal = false;

/* ---------- мелочи ---------- */
function toast(msg, tone) {
  if (!msg) return;
  document.querySelectorAll(".toast").forEach(t => t.remove());
  const t = h("div", {class: "toast " + (tone || ""), role: "status", text: msg});
  document.body.append(t);
  setTimeout(() => t.remove(), 3600);
}
function dialog(title, text, okLabel, danger, cancelLabel) {
  return new Promise(res => {
    const prev = document.activeElement;
    const done = v => { veil.remove(); document.removeEventListener("keydown", key, true); if (prev) prev.focus(); res(v); };
    const no = cancelLabel === null ? null : h("button", {class: "btn btn-ghost", onclick: () => done(false)}, cancelLabel || "Нет");
    const yes = h("button", {class: "btn " + (danger ? "btn-danger" : "btn-primary"), onclick: () => done(true)}, okLabel || "Да");
    const veil = h("div", {class: "veil", onmousedown: e => { if (e.target === veil && no) done(false); }},
      h("div", {class: "dlg", role: "dialog", "aria-modal": "true"}, h("h3", {text: title}), h("p", {text}), h("div", {class: "bar"}, no, yes)));
    const key = e => {
      if (e.key === "Escape") { e.preventDefault(); done(false); }
      else if (e.key === "Tab") { e.preventDefault(); (document.activeElement === yes && no ? no : yes).focus(); }
      e.stopPropagation();
    };
    document.addEventListener("keydown", key, true);
    document.body.append(veil);
    (no || yes).focus();   // по умолчанию — «Нет»
  });
}
const mk = (tone, glyph) => h("span", {class: "mk " + tone, text: glyph == null ? GLYPH[tone] : glyph});
const note = (text, tone) => h("div", {class: "note grow " + (tone || ""), text: text || ""});


/* ---------- разделы ---------- */
function selectTab(k) {
  cur = k;
  document.querySelectorAll(".page").forEach((p, i) => p.classList.toggle("on", i === k));
  document.querySelectorAll("#nav button").forEach((b, i) => { b.classList.toggle("on", i === k); b.setAttribute("aria-current", i === k ? "page" : "false"); });
  $("title").textContent = D.pages[k][0];
  $("sub").textContent = D.pages[k][1];
  if (k === 2) loadPower();
}
function buildNav() {
  $("nav").replaceChildren(...D.pages.map((p, i) => {
    const b = h("button", {onclick: () => selectTab(i)}, h("span", {class: "lbl", text: p[0]}), h("span", {id: "b" + i}));
    b.insertAdjacentHTML("afterbegin", '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + ICONS[i] + "</svg>");
    return b;
  }));
}
function setBadge(i, b) {
  const el = $("b" + i);
  el.className = b && b[0] ? "badge " + (b[1] || "info") : "";
  el.textContent = b && b[0] ? b[0] : "";
}
/* ---------- режим 24/7 ---------- */
let powerBusy = false;
async function loadPower() { renderPower(await api.power_get()); }
async function setPower(on) {
  if (powerBusy) return;
  if (on && !await dialog("Включить режим 24/7?",
      "Компьютер перестанет засыпать и уходить в гибернацию, а при закрытой крышке продолжит работать. Экран по-прежнему гаснет по своему таймеру. Вернуть можно кнопкой «Вернуть как было».",
      "Включить", false, "Отмена")) return;
  powerBusy = true;
  renderPower(null);
  try { const [m, t, st] = await api.power_set(on); toast(m, t); renderPower(st); }
  finally { powerBusy = false; }
}
function powerSvg() {
  const s = h("span");
  s.innerHTML = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.5v8"/><path d="M6.6 6.8a7.5 7.5 0 1 0 10.8 0"/></svg>';
  return s.firstChild;
}
function renderPower(st) {
  const box = $("power");
  if (!st) { box.replaceChildren(h("div", {class: "card"}, h("div", {class: "hero"}, h("div", {class: "spin"}), h("div", null, h("h2", {text: "Меняю настройки питания…"}))))); return; }
  if (!st.win) { box.replaceChildren(h("div", {class: "card"}, h("div", {class: "hero"}, h("div", {class: "ico"}, powerSvg()),
    h("div", null, h("h2", {text: "Только для Windows"}), h("p", {text: "На Mac режим 24/7 эта программа не настраивает."}))))); return; }
  box.replaceChildren(h("div", {class: "card" + (st.on ? " ok" : "")},
    h("div", {class: "hero"}, h("div", {class: "ico" + (st.on ? " ok" : "")}, powerSvg()),
      h("div", null, h("h2", {text: st.on ? "Режим 24/7 включён" : "Режим 24/7 выключен"}),
        h("p", {text: st.on ? "Компьютер не засыпает и работает с закрытой крышкой."
                            : "Компьютер может уснуть сам или при закрытии крышки."}))),
    h("div", {class: "cap", text: "Сейчас на этом компьютере"}),
    st.rows.length ? st.rows.map(r => h("div", {class: "row"}, mk(r[2] ? "ok" : "warn"), h("div", {class: "k", text: r[0]}),
      h("div", {class: "v" + (r[2] ? "" : " warn"), text: r[1]})))
      : note("Не удалось прочитать настройки питания.", "warn"),
    h("div", {class: "hr"}),
    h("div", {class: "bar"},
      note("Меняется только схема питания Windows, права администратора не нужны. Перезагрузки и обновления Windows этот режим не отключает."),
      st.on || st.backup ? h("button", {class: "btn btn-ghost", onclick: () => setPower(false)}, "Вернуть как было") : null,
      st.on ? null : h("button", {class: "btn btn-primary", onclick: () => setPower(true)}, "Включить режим 24/7"))));
}

async function copy(text, what) { const [m, t] = await api.copy(text, what); toast(m, t); }

/* ---------- автопроверка ---------- */
async function start() { if (S && S.busy) return; selectTab(0); await api.start(); pull(); }
function lapSvg() {
  const s = h("span");
  s.innerHTML = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4.5" y="5" width="15" height="10.5" rx="1.8"/><path d="M2.5 19h19"/></svg>';
  return s.firstChild;
}
function viewIdle() {
  return [h("div", {class: "card"},
    h("div", {class: "hero"}, h("div", {class: "ico"}, lapSvg()),
      h("div", null, h("h2", {text: "Нажмите «Проверить ноутбук»"}), h("p", {text: "Запускайте программу на самом ноутбуке клиента."}))),
    h("div", {class: "cap", text: "Перед проверкой"}),
    h("ol", {class: "steps"}, D.before.map((s, i) => h("li", null, mk("num", i + 1), h("span", {text: s})))),
    h("div", {class: "hr"}),
    h("div", {class: "bar"}, note("Проверка занимает 10–30 секунд. Пока она идёт, можно проходить тесты во втором разделе."),
      h("button", {class: "btn btn-primary", onclick: start}, "Проверить ноутбук")))];
}
function viewBusy() {
  const sk = (w, hgt) => h("div", {class: "sk", style: `width:${w};height:${hgt}px`});
  return [h("div", {class: "card"},
    h("div", {class: "hero"}, h("div", {class: "ico"}, h("div", {class: "spin"})),
      h("div", null, h("h2", {text: "Идёт проверка…"}), h("p", {text: "Обычно 10–30 секунд. Пока идёт проверка — пройдите тесты во втором разделе."}),
        h("div", {class: "bar", style: "margin-top:12px"}, h("span", {class: "stepchip", id: "step", text: S.status}),
          h("span", {class: "note", id: "clock", text: "0 с"}))))),
    h("div", {class: "card", "aria-hidden": "true"}, sk("38%", 18), h("div", {style: "height:16px"}),
      [0, 1, 2, 3, 4].map(() => h("div", {style: "display:grid;grid-template-columns:24px 220px 1fr;gap:12px;padding:10px 0"},
        sk("24px", 24), sk("80%", 16), sk("60%", 16))))];
}
function tickClock() {
  const c = $("clock");
  if (c && S && S.view.kind === "busy") c.textContent = Math.max(0, Math.round(Date.now() / 1000 - S.view.t0)) + " с";
}
function viewResult(v) {
  const out = [h("div", {class: "card " + v.tone},
    h("div", {class: "hero"}, h("div", {class: "ico " + v.tone, text: GLYPH[v.tone]}),
      h("div", null, h("h2", {text: v.title}), h("p", {text: v.sub}),
        h("div", {class: "chips"}, v.chips.map(c => h("span", {class: "chip " + c[1], text: c[0] + "  " + c[2]}))))),
    h("div", {class: "hr"}),
    v.line ? h("b", {class: "sel", style: "display:block;margin-bottom:12px", text: v.line}) : null,
    h("div", {class: "bar", style: "flex-wrap:wrap"},
      v.dev ? h("button", {class: "btn btn-ghost btn-sm", onclick: () => copy(v.dev, "модель")}, "Копировать модель") : null,
      v.sn ? h("button", {class: "btn btn-ghost btn-sm", onclick: () => copy(v.sn, "серийный номер")}, "Копировать S/N") : null,
      h("button", {class: "btn btn-ghost btn-sm", onclick: async () => { const [m, t] = await api.copy_report(); toast(m, t); }}, "Копировать отчёт"),
      note("Щелчок по любому значению ниже — скопировать его.")))];
  for (const g of v.groups) out.push(h("div", {class: "card grp"},
    h("div", {class: "grp-h"}, h("h3", {text: g.name}), h("span", {class: "grow"}), g.pill ? h("span", {class: "pill " + g.pill[1], text: g.pill[0]}) : null),
    g.rows.map(([st, k, val]) => h("div", {class: "row" + (st === "bad" ? " bad" : "")}, mk(st), h("div", {class: "k", text: k}),
      h("div", {class: "v copy " + (st === "bad" || st === "warn" ? st : ""), title: "Щелчок или Enter — скопировать", tabindex: "0", role: "button",
        "aria-label": k + ": " + val + ". Скопировать", text: val, onclick: () => copy(val, k),
        onkeydown: e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); copy(val, k); } }})))));
  return out;
}
function renderAuto() {
  const v = S.view, page = $("p0");
  const kids = v.kind === "busy" ? viewBusy() : v.kind === "result" ? viewResult(v) : viewIdle();
  $("auto").replaceChildren(...kids.flat());
  page.scrollTop = 0;
  clearInterval(busyTimer);
  if (v.kind === "busy") { tickClock(); busyTimer = setInterval(tickClock, 500); }
}

/* ---------- тесты и осмотр ---------- */
const TESTS = {screen: ["Тест экрана", testScreen], keyboard: ["Тест клавиатуры", testKeyboard], touchpad: ["Тест тачпада", testTouchpad],
  speakers: ["Тест динамиков", testSpeakers], mic: ["Тест микрофона", testMic], camera: ["Открыть камеру", testCamera]};
function sendManual() { api.manual(marks, $("notes") ? $("notes").value : ""); }
function setMark(i, val) { marks[i] = val; paintManual(); sendManual(); }
function setResult(act, title, text, tone) {
  results[act] = [text, tone || ""];
  const r = $("r_" + act);
  if (r) { r.textContent = text; r.className = "res " + (tone || ""); }
  api.test_result(title, text);
  const i = D.tests.findIndex(t => t[2] === act);
  if (tone === "ok" && i >= 0 && !marks[i]) setMark(i, "ok");   // тест пройден — «Работает», если отметки ещё нет; брак сам не ставится
}
function buildManual() {
  marks = D.tests.map(() => "");
  const head = h("div", {class: "card"},
    h("div", {class: "bar"}, h("div", {class: "grow"}, h("div", {class: "big", id: "mcount"}), h("div", {class: "note", id: "mtext", style: "margin-top:6px"})),
      h("button", {class: "btn btn-ghost", onclick: nextTodo}, "К неотмеченному"),
      h("button", {class: "btn btn-ghost", onclick: async () => {
        if ((marks.some(m => m) || $("notes").value) && await dialog("Сбросить отметки", "Все отметки и замечания будут сняты.", "Сбросить")) {
          marks = marks.map(() => ""); $("notes").value = ""; paintManual(); sendManual();
        }
      }}, "Сбросить отметки")),
    h("div", {class: "prog"}, h("i", {id: "mbar"})));
  const cards = [];
  let n = 0;
  for (const [name, cnt] of D.groups) {
    const rows = [];
    for (let j = 0; j < cnt && n < D.tests.length; j++, n++) {
      const i = n, [title, how, act] = D.tests[i];
      const seg = h("div", {class: "seg", role: "radiogroup", "aria-label": title},
        [["ok", "Работает"], ["bad", "Брак"], ["na", "Нет"]].map(([val, lbl]) => h("button", {class: val, role: "radio", "data-v": val,
          onclick: () => setMark(i, marks[i] === val ? "" : val),
          onkeydown: e => {
            if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
            const b = e.key === "ArrowRight" ? e.target.nextElementSibling : e.target.previousElementSibling;
            if (b) { b.focus(); b.click(); }
          }}, lbl)));
      rows.push(h("div", {class: "trow", id: "t" + i}, h("span", {class: "mk todo", id: "tm" + i}),
        h("div", null, h("b", {text: title}), h("small", {text: how}),
          act ? h("div", {class: "tact"}, h("button", {class: "btn btn-ghost btn-sm", onclick: TESTS[act][1]}, "▶  " + TESTS[act][0]), h("span", {class: "res", id: "r_" + act})) : null), seg));
    }
    cards.push(h("div", {class: "card grp"}, h("div", {class: "grp-h"}, h("h3", {text: name}), h("span", {class: "grow"}), h("span", {class: "pill info", id: "g" + cards.length})), rows));
  }
  const notes = h("div", {class: "card"}, h("h3", {text: "Замечания при осмотре"}),
    h("p", {class: "note", style: "margin:6px 0 12px", text: "Например: царапина на крышке, нет одного винта, комплект без зарядки. Попадут в отчёт."}),
    h("textarea", {class: "inp", id: "notes", spellcheck: "false", oninput: () => { clearTimeout(ntimer); ntimer = setTimeout(sendManual, 300); }}));
  $("manual").replaceChildren(head, ...cards, notes);
  paintManual();
}
function paintManual() {
  let done = 0;
  const bad = [];
  marks.forEach((m, i) => {
    if (m) done++;
    if (m === "bad") bad.push(D.tests[i][0]);
    const row = $("t" + i), dot = $("tm" + i);
    row.classList.toggle("bad", m === "bad");
    dot.className = "mk " + (m === "ok" ? "ok" : m === "bad" ? "bad" : m === "na" ? "info" : "todo");
    dot.textContent = m === "ok" ? "✓" : m === "bad" ? "✕" : m === "na" ? "—" : "";
    row.querySelectorAll(".seg button").forEach(b => { const on = b.dataset.v === m; b.classList.toggle("on", on); b.setAttribute("aria-checked", on); b.tabIndex = on || (!m && b.dataset.v === "ok") ? 0 : -1; });
  });
  $("mcount").textContent = "Пройдено " + done + " из " + marks.length;
  $("mtext").textContent = bad.length ? "Брак: " + bad.join(", ") : done === marks.length ? "Все пункты отмечены. Сохраните отчёт — Ctrl+S." : "Отметьте каждый пункт. Встроенный тест, пройденный без ошибок, сам ставит «Работает».";
  $("mtext").className = "note" + (bad.length ? " bad" : done === marks.length ? " ok" : "");
  $("mbar").style.width = (100 * done / marks.length) + "%";
  $("mbar").style.background = bad.length ? "var(--bad)" : done === marks.length ? "var(--ok)" : "var(--accent)";
  document.querySelectorAll("#manual .card.grp").forEach((c, gi) => {
    const rows = [...c.querySelectorAll(".trow")].map(r => marks[+r.id.slice(1)]);
    const p = $("g" + gi), b = rows.filter(m => m === "bad").length, d = rows.filter(m => m).length;
    p.className = "pill " + (b ? "bad" : d === rows.length ? "ok" : "info");
    p.textContent = b ? "брак: " + b : d + " из " + rows.length;
  });
  setBadge(1, done ? [done + "/" + marks.length, bad.length ? "bad" : done === marks.length ? "ok" : "info"] : null);
}
function nextTodo() {
  const i = marks.findIndex(m => !m);
  if (i < 0) return toast("Все тесты отмечены.", "ok");
  const row = $("t" + i);
  row.scrollIntoView({block: "center", behavior: "smooth"});
  row.querySelector(".seg button").focus({preventScroll: true});
}

/* ---------- окна встроенных тестов ---------- */
function tool(title, sub, body, onKey, onClose) {
  modal = true;
  const prev = document.activeElement;
  const close = () => { modal = false; veil.remove(); document.removeEventListener("keydown", key, true); document.removeEventListener("keyup", key, true); if (onClose) onClose(); if (prev) prev.focus(); };
  const key = e => { if (onKey) onKey(e, close); else if (e.type === "keydown" && e.key === "Escape") close(); if (onKey) { e.preventDefault(); } e.stopPropagation(); };
  const foot = h("div", {class: "bar", style: "margin-top:16px"});
  const veil = h("div", {class: "veil"}, h("div", {class: "tool", role: "dialog", "aria-modal": "true"},
    h("h3", {text: title}), sub ? h("p", {class: "note", style: "margin:0", text: sub}) : null, body, foot));
  document.addEventListener("keydown", key, true);
  document.addEventListener("keyup", key, true);
  document.body.append(veil);
  const done = h("button", {class: "btn btn-primary", onclick: close}, "Готово");
  foot.append(h("span", {class: "grow"}), done);
  if (!onKey) done.focus();
  return {foot, close, done};
}
async function testScreen() {
  const steps = [["#000", "Чёрный — светлые точки и засветы по краям"], ["#fff", "Белый — тёмные точки, пятна, желтизна"], ["#f00", "Красный"],
    ["#0f0", "Зелёный"], ["#00f", "Синий"], ["#808080", "Серый — полосы и неравномерность"],
    ["linear-gradient(90deg,#000,#fff)", "Градиент — плавный, без ступенек и полос"],
    ["repeating-linear-gradient(0deg,#000 0 1px,transparent 1px 40px),repeating-linear-gradient(90deg,#000 0 1px,#fff 1px 40px)", "Сетка — ровные линии"]];
  let i = 0, hideT = 0;
  modal = true;
  await api.fullscreen(true);
  const hint = h("div"), box = h("div", {id: "scr"}, hint);
  const draw = () => {
    box.style.background = steps[i][0];
    hint.textContent = `${i + 1}/${steps.length}  ${steps[i][1]}   ·   щелчок / пробел — дальше, ← назад, Esc — выход`;
    hint.style.opacity = 1;
    clearTimeout(hideT); hideT = setTimeout(() => { hint.style.opacity = 0; }, 3000);
  };
  const end = finished => {
    document.removeEventListener("keydown", key, true); clearTimeout(hideT); box.remove(); modal = false; api.fullscreen(false);
    if (finished) setResult("screen", "Тест экрана", "Пройден — отметьте результат справа");
  };
  const next = () => { if (++i >= steps.length) end(true); else draw(); };
  const key = e => {
    e.preventDefault(); e.stopPropagation();
    if (e.key === "Escape") end(false);
    else if (e.key === "ArrowLeft") { i = Math.max(0, i - 1); draw(); }
    else if (e.key === " " || e.key === "ArrowRight" || e.key === "Enter") next();
  };
  box.onclick = next;
  document.addEventListener("keydown", key, true);
  document.body.append(box);
  draw();
}
function testKeyboard() {
  const L = s => [...s].map(c => ["Key" + c, c]);
  const rows = [
    [["Escape", "Esc"], ...Array.from({length: 12}, (_, k) => ["F" + (k + 1), "F" + (k + 1)]), ["Delete", "Del", 1.2]],
    [["Backquote", "`"], ...[1, 2, 3, 4, 5, 6, 7, 8, 9, 0].map(d => ["Digit" + d, d]), ["Minus", "-"], ["Equal", "="], ["Backspace", "⌫ Back", 2]],
    [["Tab", "Tab", 1.5], ...L("QWERTYUIOP"), ["BracketLeft", "["], ["BracketRight", "]"], ["Backslash", "\\", 1.5]],
    [["CapsLock", "Caps", 1.8], ...L("ASDFGHJKL"), ["Semicolon", ";"], ["Quote", "'"], ["Enter", "Enter", 2.2]],
    [["ShiftLeft", "Shift", 2.3], ...L("ZXCVBNM"), ["Comma", ","], ["Period", "."], ["Slash", "/"], ["ShiftRight", "Shift", 2.7]],
    [["ControlLeft", "Ctrl", 1.5], ["MetaLeft", "Win", 1.3], ["AltLeft", "Alt", 1.3], ["Space", "Пробел", 6], ["AltRight", "Alt", 1.3], ["ControlRight", "Ctrl", 1.3],
      ["ArrowLeft", "←"], ["ArrowUp", "↑"], ["ArrowDown", "↓"], ["ArrowRight", "→"]]];
  const keys = {}, U = 46;
  const kb = h("div", {class: "kb"}, rows.map(r => h("div", null, r.map(([code, lbl, w]) => (keys[code] = h("span", {style: `width:${Math.round(U * (w || 1) + 5 * ((w || 1) - 1))}px`, text: lbl}))))));
  const total = Object.keys(keys).length, info = h("b", {style: "display:block;margin-top:14px", text: "Нажимайте все клавиши по очереди"}),
    last = h("div", {class: "note", style: "font-family:var(--mono);font-size:13px;min-height:20px"});
  const upd = () => {
    const n = kb.querySelectorAll(".hit").length, all = n === total;
    info.textContent = `Нажато ${n} из ${total}` + (all ? "  — все клавиши работают ✓" : "");
    info.style.color = all ? "var(--ok-text)" : "";
    setResult("keyboard", "Клавиатура", `сработало ${n} из ${total} клавиш`, all ? "ok" : "");
  };
  const t = tool("Тест клавиатуры", "Каждая нажатая клавиша загорается зелёным. Закрыть окно — кнопкой «Готово» мышью.", [info, kb, last], e => {
    if (e.type !== "keydown") return;
    last.textContent = `последняя: ${e.code || e.key}`;
    const k = keys[e.code];
    if (k && !k.classList.contains("hit")) { k.classList.add("hit"); upd(); }
  });
  t.foot.prepend(h("button", {class: "btn btn-ghost", onclick: () => { kb.querySelectorAll(".hit").forEach(k => k.classList.remove("hit")); upd(); }}, "Сбросить"),
    h("span", {class: "note", text: "Если не срабатывают F1–F12 — нажимайте вместе с Fn"}));
}
function testTouchpad() {
  const c = {left: 0, right: 0, double: 0, up: 0, down: 0, side: 0};
  const info = h("b", {style: "display:block;margin-top:14px;white-space:pre-wrap"}), cv = h("canvas", {class: "pad"});
  let ctx = null, lastp = null;
  const upd = () => {
    info.textContent = `Левый клик: ${c.left}    Правый клик: ${c.right}    Двойной: ${c.double}    Прокрутка ↑ ${c.up}  ↓ ${c.down}  ↔ ${c.side}`;
    setResult("touchpad", "Тачпад", `левый ${c.left}, правый ${c.right}, прокрутка ${c.up + c.down}`, c.left && c.right && (c.up || c.down) ? "ok" : "");
  };
  const pos = e => { const r = cv.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  const dotAt = (p, r, col) => { ctx.fillStyle = col; ctx.beginPath(); ctx.arc(p[0], p[1], r, 0, 7); ctx.fill(); };
  const t = tool("Тест тачпада", "Рисуйте пальцем по всей поверхности тачпада — линия не должна рваться и прыгать. Кликните левой и правой кнопкой, прокрутите двумя пальцами.", [info, cv]);
  const dpr = window.devicePixelRatio || 1, r0 = cv.getBoundingClientRect();
  cv.width = Math.round(r0.width * dpr); cv.height = Math.round(r0.height * dpr);
  ctx = cv.getContext("2d"); ctx.scale(dpr, dpr); ctx.lineCap = "round"; ctx.lineWidth = 3; ctx.strokeStyle = "#4F46E5";
  cv.onpointerdown = e => { if (e.button !== 0) return; cv.setPointerCapture(e.pointerId); c.left++; lastp = pos(e); dotAt(lastp, 4, "#4F46E5"); upd(); };
  cv.onpointermove = e => { if (!lastp) return; const p = pos(e); ctx.beginPath(); ctx.moveTo(lastp[0], lastp[1]); ctx.lineTo(p[0], p[1]); ctx.stroke(); lastp = p; };
  cv.onpointerup = cv.onpointercancel = () => { lastp = null; };
  cv.ondblclick = () => { c.double++; upd(); };
  cv.oncontextmenu = e => { e.preventDefault(); c.right++; dotAt(pos(e), 6, "#D97706"); upd(); };
  cv.addEventListener("wheel", e => { e.preventDefault(); if (e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) c.side++; else if (e.deltaY < 0) c.up++; else c.down++; upd(); }, {passive: false});
  t.foot.prepend(h("button", {class: "btn btn-ghost", onclick: () => ctx.clearRect(0, 0, cv.width, cv.height)}, "Очистить"));
  upd();
}
function testSpeakers() {
  const st = h("div", {class: "note", style: "min-height:20px;margin-top:14px;font-weight:600"}), played = [];
  let busy = false;
  const btns = [["left", "◀ Левый"], ["right", "Правый ▶"], ["both", "Оба"], ["bass", "Низкие (хрип)"]].map(([kind, lbl]) =>
    h("button", {class: "btn btn-ghost", onclick: async () => {
      if (busy) return;
      busy = true;
      if (!played.includes(lbl)) played.push(lbl);
      setResult("speakers", "Динамики", "проиграно: " + played.join(", "));
      st.className = "note"; st.textContent = `Играет: ${lbl}…`;
      const err = await api.play(kind);
      busy = false;
      st.textContent = err ? "Ошибка звука: " + err : "Сыграно: " + lbl; st.className = "note " + (err ? "bad" : "");
    }}, lbl));
  tool("Поставьте громкость на 70–100 %", "Каждый звук должен идти из своего динамика, без хрипа, треска и дребезга корпуса.",
    [h("div", {class: "bar", style: "margin-top:16px;flex-wrap:wrap"}, btns), st]);
}
function testMic() {
  const st = h("div", {class: "note", style: "min-height:40px;max-width:460px"}), bar = h("i"), meter = h("div", {class: "meter"}, bar);
  let busy = false;
  const rec = h("button", {class: "btn btn-ghost", style: "margin-top:16px", onclick: async () => {
    if (busy) return;
    busy = true; rec.disabled = true;
    st.className = "note bad"; st.textContent = "● Идёт запись… говорите";
    const r = await api.mic();
    if (r.err) { st.textContent = `Не удалось записать: ${r.err}. Проверьте Параметры → Конфиденциальность → Микрофон.`; }
    else {
      bar.style.width = Math.max(3, Math.min(100, r.peak)) + "%"; bar.style.background = `var(--${r.kind})`;
      st.className = "note " + r.kind; st.textContent = `${r.text} (пик ${r.peak}%). Воспроизвожу запись…`;
      setResult("mic", "Микрофон", `${r.text}, пик ${r.peak}%`, r.kind);
      await api.mic_play();
      st.textContent = `${r.text} (пик ${r.peak}%).`;
    }
    busy = false; rec.disabled = false;
  }}, "●  Записать 4 сек");
  tool("Нажмите «Записать» и говорите 4 секунды", "Программа покажет уровень сигнала и проиграет запись.", [rec, meter, st]);
}
async function testCamera() {
  const err = await api.camera();
  if (err) dialog("Камера", "Не удалось открыть камеру: " + err, "Понятно", false, null);
  else setResult("camera", "Камера", "приложение камеры открыто — отметьте результат");
}

/* ---------- отчёт, Telegram, сброс ---------- */
async function save() { const [m, t] = await api.save(); toast(m, t); }
async function tgSend() {
  toast("Отправляю в Telegram…");
  const [m, t] = await api.tg_send();
  if (t === "need") return tgSettings(true);
  if (t === "bad" && m.startsWith("Отчёт не отправлен")) { if (await dialog("Telegram", m + "\n\nОткрыть настройки Telegram?", "Открыть настройки")) tgSettings(true); return; }
  toast(m, t);
}
async function tgSettings(thenSend) {
  const cfg = await api.tg_get();
  const tok = h("input", {class: "inp mono", type: "password", value: cfg.token || "", spellcheck: "false", placeholder: "123456789:AAE…"}),
    chat = h("input", {class: "inp mono", value: cfg.chat || "", spellcheck: "false", placeholder: "-1001234567890"}),
    msg = h("div", {class: "note bad", style: "min-height:20px;margin-top:10px"});
  const body = h("div", {style: "width:520px;max-width:100%"},
    h("ol", {class: "steps", style: "margin:14px 0 18px"}, ["В Telegram откройте @BotFather → /newbot — он выдаст токен бота.", "Добавьте бота в чат филиала и напишите в чате любое сообщение.",
      "ID чата: откройте api.telegram.org/bot<ТОКЕН>/getUpdates и найдите \"chat\":{\"id\":…} (у групп ID начинается с минуса)."].map((s, i) => h("li", null, mk("num", i + 1), h("span", {text: s})))),
    h("label", {class: "field"}, h("span", {text: "Токен бота"}), tok), h("div", {style: "height:12px"}),
    h("label", {class: "field"}, h("span", {text: "ID чата"}), chat), msg);
  const t = tool("Отправка отчёта в Telegram", "Настройки сохраняются рядом с программой.", body);
  t.done.textContent = thenSend ? "Сохранить и отправить" : "Сохранить";
  t.done.onclick = async () => {
    const err = await api.tg_save(tok.value, chat.value);
    if (err) { msg.textContent = err; return; }
    t.close();
    if (thenSend) tgSend(); else toast("Настройки Telegram сохранены.", "ok");
  };
  t.foot.prepend(h("button", {class: "btn btn-ghost", onclick: t.close}, "Отмена"));
  (cfg.token ? chat : tok).focus();
}
async function resetDevice() {
  const what = D.win ? "Вернуть компьютер в исходное состояние" : "Стереть контент и настройки";
  if (!await dialog("Сброс ноутбука", "Сброс сотрёт ВСЕ данные и программы на этом ноутбуке.\n\nПеред сбросом:\n• сохраните или отправьте отчёт — после сброса его не будет;\n" +
    "• клиент вышел из учётной записи Microsoft / Apple ID и отключил «Поиск устройства» — иначе после сброса ноутбук потребует его пароль;\n" +
    "• если диск зашифрован BitLocker — нужен ключ восстановления.\n\nОткрыть мастер «" + what + "»? Сам сброс начнётся только после подтверждения в мастере.", "Да, открыть мастер", true)) return;
  const [m, t] = await api.reset_device();
  if (t === "ok") toast(m, t); else dialog("Сброс ноутбука", m, "Понятно", false, null);
}

/* ---------- обновление ---------- */
let updShown = null;
function renderUpd() {
  const key = S.upd ? S.upd[0] : null;
  if (key === updShown) return;
  updShown = key;
  $("upd").replaceChildren(S.upd ? h("button", {class: "btn btn-primary btn-upd", onclick: installUpd}, "Обновить до " + S.upd[0]) : "");
}
async function checkUpd() {
  toast("Проверяю обновление…");
  const [m, t] = await api.update_check();
  await pull();
  toast(m, t);
}
async function installUpd() {
  if (!S.upd) return;
  const notes = S.upd[1] ? "\n\nЧто нового:\n" + S.upd[1] : "";
  if (!await dialog("Обновление", "Установить версию " + S.upd[0] + "? Нужен интернет, займёт до минуты. Программа перезапустится." + notes, "Обновить")) return;
  toast("Скачиваю и проверяю обновление…");
  const [m, t] = await api.update_install();
  if (t !== "ok") return dialog("Обновление", m, "Понятно", false, null);
  await dialog("Обновление", m, "Перезапустить", false, null);
  const err = await api.restart();
  if (err) dialog("Обновление", err, "Понятно", false, null);
}

/* ---------- общее состояние ---------- */
function render() {
  renderUpd();
  $("status").textContent = S.status; $("status").title = S.status;
  $("dot").className = "dot " + S.dot;
  const go = $("go");
  go.disabled = S.busy; go.lastElementChild.textContent = S.busy ? "Проверяю…" : S.view.kind === "result" ? "Проверить ещё раз" : "Проверить ноутбук";
  setBadge(0, S.badge);
  if (S.vrev !== vrev) { vrev = S.vrev; renderAuto(); }
  else if (S.view.kind === "busy" && $("step")) $("step").textContent = S.status;
}
async function pull() { try { const s = await api.poll(S ? S.rev : -1); if (s) { S = s; render(); } } catch (e) {} }
async function loop() { await pull(); setTimeout(loop, S && S.busy ? 150 : 400); }
document.addEventListener("keydown", e => {
  if (modal) return;
  const k = e.key.toLowerCase();
  if (e.key === "F5" || (e.ctrlKey && k === "r")) { e.preventDefault(); if (e.key === "F5") start(); }
  else if (e.ctrlKey && (k === "s" || k === "ы")) { e.preventDefault(); save(); }
  else if (e.ctrlKey && (e.key === "1" || e.key === "2" || e.key === "3")) { e.preventDefault(); selectTab(+e.key - 1); }
  else if (e.ctrlKey && (k === "p" || k === "f" || k === "g" || k === "u")) e.preventDefault();
});
document.addEventListener("contextmenu", e => { if (!e.target.closest("input,textarea,.sel")) e.preventDefault(); });
function shieldBtn() {
  const b = h("button", {class: "btn btn-side need", title: "Нужны для износа SSD и SMART",
    onclick: async () => { if (!await api.elevate()) toast("Запуск от администратора отменён.", "warn"); }}, h("span", {text: "Права администратора"}));
  b.insertAdjacentHTML("afterbegin", '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z"/></svg>');
  return b;
}
async function boot() {
  if (booted) return;
  booted = true;
  api = window.pywebview.api;
  D = await api.init();
  S = D.state;
  $("go").onclick = start; $("save").onclick = save; $("reset").onclick = resetDevice;
  $("ver").textContent = "v" + D.version; $("ver").onclick = checkUpd;
  $("tg").onclick = tgSend; $("tg").oncontextmenu = e => { e.preventDefault(); tgSettings(false); };
  if (D.win) $("adm").replaceChildren(D.admin ? h("div", {class: "adm", text: "✓ Запущено от администратора"})
    : shieldBtn());
  buildNav(); buildManual();
  render(); selectTab(0); loop();
}
if (window.pywebview && window.pywebview.api && window.pywebview.api.init) boot();
window.addEventListener("pywebviewready", boot);
</script>
</body>
</html>
"""


def web_available():
    """Новое окно — страница в pywebview (WebView2). Нет чего-то из этого — остаётся окно tkinter."""
    if not IS_WIN:
        return False   # на Mac веб-окно не проверялось
    try:
        import importlib.util
        if not (importlib.util.find_spec("webview") and importlib.util.find_spec("clr")):
            return False
        import winreg
        key = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        for root, path in ((winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\" + key),
                           (winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + key),
                           (winreg.HKEY_CURRENT_USER, "SOFTWARE\\" + key)):
            try:
                with winreg.OpenKey(root, path) as k:
                    if winreg.QueryValueEx(k, "pv")[0] not in ("", "0.0.0.0"):
                        return True
            except OSError:
                pass
    except Exception:
        pass
    return False


def clip_set(text):
    """Текст в буфер обмена без tkinter."""
    if not IS_WIN:
        subprocess.run("pbcopy", input=text.encode("utf-8"), timeout=10, check=True)
        return
    from ctypes import wintypes
    u, k = ctypes.windll.user32, ctypes.windll.kernel32
    k.GlobalAlloc.restype = wintypes.HGLOBAL
    k.GlobalAlloc.argtypes = (wintypes.UINT, ctypes.c_size_t)
    k.GlobalLock.restype = ctypes.c_void_p
    k.GlobalLock.argtypes = (wintypes.HGLOBAL,)
    k.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
    k.GlobalFree.argtypes = (wintypes.HGLOBAL,)
    u.SetClipboardData.restype = wintypes.HANDLE
    u.SetClipboardData.argtypes = (wintypes.UINT, wintypes.HANDLE)
    u.OpenClipboard.argtypes = (wintypes.HWND,)
    data = text.encode("utf-16-le") + b"\0\0"
    for _ in range(20):   # буфер на миг бывает занят другой программой
        if u.OpenClipboard(None):
            break
        time.sleep(0.05)
    else:
        raise OSError("буфер обмена занят")
    try:
        u.EmptyClipboard()
        hmem = k.GlobalAlloc(0x0002, len(data))   # GMEM_MOVEABLE
        if not hmem:
            raise OSError("нет памяти")
        ptr = k.GlobalLock(hmem)
        ctypes.memmove(ptr, data, len(data))
        k.GlobalUnlock(hmem)
        if not u.SetClipboardData(13, hmem):   # CF_UNICODETEXT; после успеха память принадлежит системе
            k.GlobalFree(hmem)
            raise OSError("буфер обмена не принял текст")
    finally:
        u.CloseClipboard()


class WebApp:
    """Логика веб-окна. Страница опрашивает poll(); всё, что начинается не с «_», доступно странице."""

    def __init__(self):
        self._lock = threading.Lock()
        self._rev = 0
        self._vrev = 0
        self._ready = False
        self._window = None
        self._busy = False
        self._status = "Готов к проверке"
        self._dot = "info"
        self._badge = None
        self._view = {"kind": "idle"}
        self._report = []
        self._verdict = ""
        self._line = ""
        self._sn = ""
        self._marks = [""] * len(MANUAL_TESTS)
        self._notes = ""
        self._results = {}
        self._mic_path = ""
        self._full = False
        self._upd = None   # (версия, sha256, что нового), если найдено обновление

    # ---------- состояние ----------
    def _set(self, view=None, **kw):
        with self._lock:
            for k, v in kw.items():
                setattr(self, "_" + k, v)
            if view is not None:
                self._view = view
                self._vrev += 1
            self._rev += 1

    def _state(self):
        with self._lock:
            return {"rev": self._rev, "vrev": self._vrev, "busy": self._busy, "status": self._status,
                    "dot": self._dot, "badge": self._badge, "view": self._view,
                    "upd": [self._upd[0], self._upd[2]] if self._upd else None}

    def init(self):
        if not self._ready:
            self._ready = True
            threading.Thread(target=self._auto_update_check, daemon=True).start()
        pages = [[p[1], p[2]] for p in PAGES] + [["Режим 24/7", "Чтобы компьютер работал без перерыва: без сна и с закрытой крышкой"]]
        return {"pages": pages, "before": BEFORE, "tests": MANUAL_TESTS,
                "groups": MANUAL_GROUPS, "win": IS_WIN, "admin": is_admin(), "version": VERSION,
                "state": self._state()}

    # ---------- обновление ----------
    def _auto_update_check(self):
        time.sleep(2)   # сначала окно, потом сеть
        _, info = check_update()
        if info:
            self._set(upd=info)

    def update_check(self):
        msg, info = check_update()
        if info:
            self._set(upd=info)
        return msg

    def update_install(self):
        if not self._upd:
            return ["Обновление не найдено.", WARN]
        if self._busy:
            return ["Дождитесь конца проверки.", WARN]
        self._set(status=f"Устанавливаю версию {self._upd[0]}…")
        err = install_update(self._upd[1])
        if err:
            self._set(status="Обновление не установлено")
            return [err, BAD]
        self._set(status=f"Установлена версия {self._upd[0]}")
        return [f"Установлена версия {self._upd[0]}. Программа перезапустится.", OK]

    def restart(self):
        try:
            restart_program()
        except Exception as e:
            return f"Не удалось перезапустить: {e}. Закройте окно и откройте программу снова."
        threading.Timer(0.3, self._window.destroy).start()
        return ""

    def poll(self, rev):
        return None if rev == self._rev else self._state()

    # ---------- автопроверка ----------
    def start(self):
        with self._lock:
            if self._busy:
                return False
            self._busy = True
        self._set(view={"kind": "busy", "t0": time.time()}, status="Собираю данные…", dot="run", badge=None)
        threading.Thread(target=self._worker, daemon=True).start()
        return True

    def _worker(self):
        rows = []
        log = lambda msg: self._set(status=str(msg))
        try:
            if IS_WIN:
                rows = check_windows(log)
            elif IS_MAC:
                rows = check_mac(log)
            else:
                rows = [(G_SPEC, WARN, "Система", "Поддерживаются только Windows и macOS")]
            log("Тест скорости записи диска…")
            sp = disk_write_speed(64)
            if sp:
                st = BAD if sp < 15 else WARN if sp < 40 else OK
                rows.append((G_DISK, st, "Скорость записи (тест 64 МБ)",
                             f"{sp:.0f} МБ/с" + (" — очень медленно: диск изношен или старый HDD" if st != OK else "")))
        except Exception as e:
            rows = rows + [(G_SPEC, BAD, "Ошибка проверки", f"{type(e).__name__}: {e}")]
        finally:
            try:
                self._show(rows)   # окно всегда получает ответ
            except Exception as e:
                self._set(view={"kind": "idle"}, busy=False, dot="bad", status=f"Ошибка показа: {type(e).__name__}")

    def _show(self, rows):
        n_bad = sum(1 for r in rows if r[1] == BAD)
        n_warn = sum(1 for r in rows if r[1] == WARN)
        n_ok = sum(1 for r in rows if r[1] == OK)
        dev = next((r[3] for r in rows if r[2] == "Ноутбук"), "")
        sn = next((r[3] for r in rows if r[2] == "Серийный номер"), "")
        line = f"{dev}  ·  S/N {sn}" if sn else dev
        if n_bad:
            kind, title, sub = BAD, "Есть блокировка или серьёзная проблема", "Не принимать без проверки старшим"
        elif n_warn:
            kind, title, sub = WARN, "Есть замечания", "Проверьте отмеченные пункты и учтите их в оценке"
        else:
            kind, title, sub = OK, "Серьёзных проблем не обнаружено", "Пройдите тесты и осмотр — второй раздел слева"
        report, groups, by = [], [], {}
        for g, st, k, v in rows:
            by.setdefault(g, []).append((st, str(k).strip(), str(v)))
        for gname in GROUP_ORDER:
            items = by.get(gname)
            if not items:
                continue
            report.append(f"=== {gname} ===")
            report += [f"[{ICONS[st]}] {k}: {v}" for st, k, v in items]
            report.append("")
            pill = None
            if gname != G_SPEC:
                items = sorted(items, key=lambda r: SEVERITY[r[0]])
                gb = sum(r[0] == BAD for r in items)
                gw = sum(r[0] == WARN for r in items)
                pill = ([f"{gb} {plural(gb, 'проблема', 'проблемы', 'проблем')}", BAD] if gb
                        else [f"{gw} внимание", WARN] if gw else ["всё в норме", OK])
            groups.append({"name": gname, "pill": pill, "rows": [list(r) for r in items]})
        chips = [[n, k if n else INFO, lbl] for n, k, lbl in (
            (n_bad, BAD, plural(n_bad, "проблема", "проблемы", "проблем")), (n_warn, WARN, "внимание"), (n_ok, OK, "в норме"))]
        self._report, self._verdict, self._line, self._sn = report, title, line, sn
        self._set(view={"kind": "result", "tone": kind, "title": title, "sub": sub, "chips": chips, "dev": dev, "sn": sn,
                        "line": line, "groups": groups},
                  busy=False, dot=kind, status=datetime.now().strftime("Проверено в %H:%M"),
                  badge=[str(n_bad or n_warn), kind] if (n_bad or n_warn) else ["✓", OK])

    # ---------- тесты и осмотр ----------
    def manual(self, marks, notes):
        if isinstance(marks, list) and len(marks) == len(MANUAL_TESTS):
            self._marks = [m if m in ("ok", "bad", "na") else "" for m in marks]
        self._notes = str(notes or "")[:5000]
        return True

    def test_result(self, title, text):
        self._results[str(title)[:60]] = str(text)[:300]
        return True

    def fullscreen(self, on):
        if bool(on) != self._full:
            self._full = bool(on)
            try:
                self._window.toggle_fullscreen()
            except Exception:
                pass
        return True

    def play(self, kind):
        """Звук в динамике; возвращает текст ошибки или пустую строку."""
        try:
            if kind == "bass":
                data = tone_wav("both", 50, 400, secs=3.5, vol=0.75)
            elif kind == "both":
                data = tone_wav("both", 440, 1200, secs=1.8)
            else:
                data = tone_wav("left" if kind == "left" else "right", 660)
            play_wav_bytes(data)
            return ""
        except Exception as e:
            return str(e) or type(e).__name__

    def mic(self):
        try:
            self._mic_path = record_mic_windows(4)
            peak = wav_peak(self._mic_path)
        except Exception as e:
            return {"err": str(e) or type(e).__name__}
        kind = OK if peak > 0.08 else WARN if peak > 0.01 else BAD
        text = {OK: "Микрофон работает", WARN: "Очень тихо — микрофон слабый",
                BAD: "Тишина — микрофон не работает или выключен"}[kind]
        return {"kind": kind, "text": text, "peak": round(peak * 100)}

    def mic_play(self):
        try:
            import winsound
            winsound.PlaySound(self._mic_path, winsound.SND_FILENAME)
        except Exception:
            pass
        return True

    def camera(self):
        try:
            if IS_WIN:
                os.startfile("microsoft.windows.camera:")
            elif IS_MAC:
                subprocess.Popen(["open", "-a", "Photo Booth"])
            return ""
        except Exception as e:
            return str(e) or type(e).__name__

    # ---------- отчёт ----------
    def _manual_report(self):
        names = {"ok": "✔ Работает", "bad": "✖ БРАК", "na": "— нет/не проверялось", "": "не отмечено"}
        lines = ["=== Тесты и осмотр ==="]
        lines += [f"{names[m]:<22} {t[0]}" for t, m in zip(MANUAL_TESTS, self._marks)]
        bad = self._bad()
        if bad:
            lines.append("НЕИСПРАВНО: " + ", ".join(bad))
        if self._results:
            lines += ["", "=== Результаты тестов ==="] + [f"{k}: {v}" for k, v in self._results.items()]
        if self._notes.strip():
            lines += ["", "=== Замечания при осмотре ===", self._notes.strip()]
        return lines

    def _bad(self):
        return [t[0] for t, m in zip(MANUAL_TESTS, self._marks) if m == "bad"]

    def _full_report(self):
        head = [f"Проверка ноутбука — {datetime.now():%d.%m.%Y %H:%M}", f"Ноутбук: {self._line or '—'}",
                f"Итог автопроверки: {self._verdict or 'не выполнялась'}", ""]
        return "\n".join(head + self._report + self._manual_report())

    def _has_data(self):
        return bool(self._report or any(self._marks) or self._results or self._notes.strip())

    def copy(self, text, what):
        try:
            try:
                clip_set(str(text))
            except OSError:   # запасной путь: clip.exe понимает UTF-16 с меткой порядка байтов
                subprocess.run("clip", input=str(text).encode("utf-16"), timeout=10, creationflags=NO_WINDOW, check=True)
            return [f"Скопировано: {what}", OK]
        except Exception:
            return ["Не удалось скопировать.", WARN]

    def copy_report(self):
        return self.copy(self._full_report(), "весь отчёт")

    def save(self):
        if not self._has_data():
            return ["Сначала выполните проверку.", WARN]
        import webview
        name = f"noutbuk_{datetime.now():%Y-%m-%d_%H-%M}.txt"
        try:
            mode = getattr(getattr(webview, "FileDialog", None), "SAVE", None) or webview.SAVE_DIALOG
            res = self._window.create_file_dialog(mode, save_filename=name, file_types=("Текст (*.txt)",))
            if isinstance(res, (list, tuple)):
                res = res[0] if res else ""
            if not res:
                return ["", ""]
            Path(str(res)).write_text(self._full_report(), encoding="utf-8")
        except Exception as e:
            return [f"Не удалось сохранить отчёт: {e}", BAD]
        self._set(status="Отчёт сохранён")
        return ["Отчёт сохранён.", OK]

    # ---------- Telegram ----------
    def tg_get(self):
        return tg_load() or {}

    def tg_save(self, token, chat):
        """Возвращает текст ошибки или пустую строку."""
        token, chat = str(token).strip(), str(chat).strip()
        if not re.fullmatch(r"\d+:[\w-]{20,}", token):
            return "Токен должен выглядеть так: 123456789:AAE…"
        if not re.fullmatch(r"-?\d+|@\w{4,}", chat):
            return "ID чата — число (у групп с минусом) или @имя_канала"
        try:
            tg_save({"token": token, "chat": chat})
        except OSError as e:
            return f"Не удалось сохранить настройки: {e}"
        return ""

    def tg_send(self):
        if not self._has_data():
            return ["Сначала выполните проверку.", WARN]
        cfg = tg_load()
        if not cfg:
            return ["", "need"]
        bad = self._bad()
        caption = "\n".join(x for x in (f"Ноутбук: {self._line or '—'}",
                                        f"Итог: {self._verdict or 'автопроверка не выполнялась'}",
                                        ("Брак: " + ", ".join(bad)) if bad else "") if x)
        fname = re.sub(r"[^\w.-]", "_", f"noutbuk_{self._sn or 'bez_sn'}_{datetime.now():%Y-%m-%d_%H-%M}.txt")
        self._set(status="Отправляю в Telegram…")
        err = tg_send(cfg["token"], cfg["chat"], caption, fname, self._full_report().encode("utf-8"))
        if err:
            self._set(status="Telegram: не отправлено")
            return [f"Отчёт не отправлен:\n{err}", BAD]
        self._set(status=datetime.now().strftime("Отправлено в Telegram в %H:%M"))
        return ["Отчёт отправлен в Telegram.", OK]

    # ---------- режим 24/7 ----------
    def power_get(self):
        return power_status()

    def power_set(self, on):
        msg, tone = power_apply() if on else power_restore()
        return [msg, tone, power_status()]

    # ---------- права и сброс ----------
    def elevate(self):
        if not relaunch_as_admin():
            return False
        threading.Timer(0.3, self._window.destroy).start()
        return True

    def reset_device(self):
        """Только открывает штатный мастер сброса — сама программа ничего не стирает."""
        try:
            if IS_WIN:
                exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "systemreset.exe"
                try:
                    os.startfile(str(exe), arguments="-factoryreset")   # мастер сам спросит права и подтверждение
                except OSError:
                    os.startfile("ms-settings:recovery")
            elif IS_MAC:
                ea = "/System/Library/CoreServices/Erase Assistant.app"
                if not Path(ea).exists():
                    return ["На этой версии macOS: перезагрузка с Cmd+R → Дисковая утилита → стереть диск → "
                            "переустановить macOS.", WARN]
                subprocess.Popen(["open", ea])
            self._set(status="Открыт мастер сброса")
            return ["Открыт мастер сброса.", OK]
        except Exception as e:
            return [f"Не удалось открыть мастер сброса: {e}\n\nОткройте вручную: Параметры → Система → Восстановление.", BAD]


def run_web(selftest=False):
    """Открыть веб-окно и ждать, пока его закроют. False — страница не загрузилась за 25 с (открываем окно tkinter).
    selftest — проверка сборки: окно закрывается само, как только страница ответила."""
    import webview
    api = WebApp()
    api._window = webview.create_window("LaptopCheck — проверка ноутбука", html=WEB_HTML, js_api=api,
                                        width=1200, height=840, min_size=(980, 640), background_color="#F5F6FA")
    flag = {"closed": False, "late": False}
    api._window.events.closed += lambda: flag.update(closed=True)

    def watchdog():
        for _ in range(250):
            if flag["closed"] or (api._ready and not selftest):
                return
            if api._ready:
                break
            time.sleep(0.1)
        flag["late"] = not api._ready
        try:
            api._window.destroy()
        except Exception:
            pass
    webview.start(watchdog)   # временный профиль браузера: на ноутбуке клиента после программы ничего не остаётся
    return not flag["late"]


# <<< веб-окно: конец


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--dump":
        # отладка: результаты автопроверки в консоль или в файл (--dump отчёт.txt)
        res = check_windows(lambda m: None) if IS_WIN else check_mac(lambda m: None)
        text = chr(10).join(f"[{g}] [{s}] {k}: {v}" for g, s, k, v in res)
        if len(sys.argv) > 2:
            Path(sys.argv[2]).write_text(text, encoding="utf-8")
        elif sys.stdout:
            print(text)
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--make-version":   # только на компьютере владельца
        print(json.dumps(make_version(sys.argv[2] if len(sys.argv) > 2 else ""), ensure_ascii=False, indent=1))
        sys.exit(0)
    if "--selftest" in sys.argv:   # проверка сборки: веб-окно открылось и страница ответила (код 0)
        if web_available():
            os._exit(0 if run_web(selftest=True) else 3)
        try:   # без WebView2 — проверяем запасное окно: собирается и закрывается
            _r = tk.Tk()
            _r.withdraw()
            App(_r)
            _r.update()
            _r.destroy()
            os._exit(0)
        except Exception:
            os._exit(3)
    # Новое окно — страница в pywebview. «--tk», нет pywebview или WebView2 — прежнее окно tkinter.
    if "--tk" not in sys.argv and web_available():
        try:
            if run_web():
                os._exit(0)   # окно закрыто; фоновые потоки (звук, PowerShell) не должны держать процесс
        except Exception:
            pass
    if IS_WIN:
        try:  # чёткий текст на экранах 125–150 %
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
    root = tk.Tk()
    App(root)
    root.mainloop()
