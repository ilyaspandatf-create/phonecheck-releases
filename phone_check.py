#!/usr/bin/env python3
"""
PhoneCheck — проверка телефона на MDM / корпоративную блокировку.
iPhone: по кабелю через pymobiledevice3 (нужно «Доверять этому компьютеру»).
Android/Samsung: через ADB (нужна включённая «Отладка по USB»).
Работает на Windows и macOS.
"""
import asyncio
import base64
import csv
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from datetime import date, datetime
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_DIR = Path(__file__).resolve().parent
TOOLS_DIR = APP_DIR / "platform-tools"
IS_WIN = platform.system() == "Windows"

# Известные приложения MDM / блокировки рассрочки / корпоративного управления
KNOWN_MDM_PACKAGES = {
    "com.google.android.apps.devicelock": "Google Device Lock Controller (блокировка за рассрочку)",
    "com.payjoy.access": "PayJoy (блокировка за кредит)",
    "com.samsung.android.kgclient": "Samsung Knox Guard (блокировка за рассрочку)",
    "com.google.android.apps.work.clouddpc": "Android Device Policy (корпоративный MDM Google)",
    "com.airwatch.androidagent": "VMware/Omnissa Workspace ONE (MDM)",
    "com.microsoft.windowsintune.companyportal": "Microsoft Intune (MDM)",
    "com.mobileiron": "MobileIron/Ivanti (MDM)",
    "com.mobileiron.anyware.android": "Ivanti (MDM)",
    "com.manageengine.mdm.android": "ManageEngine MDM",
    "com.sophos.mobilecontrol.client.android": "Sophos Mobile (MDM)",
    "com.kaspersky.kes": "Kaspersky Endpoint Security (MDM)",
    "com.hexnode.mdm.agent": "Hexnode MDM",
    "com.scalefusion.mdm": "Scalefusion MDM",
    "com.promobitech.mobilock.pro": "Scalefusion/MobiLock (MDM)",
    "net.soti.mobicontrol.androidwork": "SOTI MobiControl (MDM)",
    "com.samsung.android.knox.kpu": "Samsung Knox Manage",
    "com.trustonic.telecoms.standard.dpc": "Trustonic (блокировка за рассрочку)",
    "com.nuovopay.device": "Nuovo Pay (блокировка за кредит)",
}

OK, WARN, BAD, INFO = "ok", "warn", "bad", "info"


# ---------------------------------------------------------------- iPhone ---
# Ограничения по времени: iPhone может «замолчать» (заблокирован экран, плохой кабель) —
# тогда шаг пропускается, а не вешает всю проверку.
IPHONE_STEP_TIMEOUT = 25
IPHONE_TOTAL_TIMEOUT = 180
ANDROID_TOTAL_TIMEOUT = 240
LOG_FILE = Path(__file__).resolve().with_name("phonecheck_log.txt")
VERSION = "2026.12.14"
# Папка с обновлениями в интернете (в ней version.json и phone_check.py). Пусто — обновление выключено.
UPDATE_URL = "https://raw.githubusercontent.com/ilyaspandatf-create/phonecheck-releases/main/"


# --------------------------------------------------------- обновление ---
def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v)))


def check_update():
    """Есть ли новая версия: (версия, sha256, что нового) или None. Нет интернета — молча None."""
    if not UPDATE_URL.startswith("https://"):
        return None
    try:
        with urllib.request.urlopen(UPDATE_URL + "version.json", timeout=8) as r:
            info = json.loads(r.read().decode("utf-8"))
        if _ver(info["version"]) > _ver(VERSION) and _update_signed(info):
            return str(info["version"]), str(info["sha256"]).lower(), str(info.get("notes", ""))
    except Exception:
        pass
    return None


def _update_signed(info):
    """Обновление подписано ключом владельца (тем же, что лицензии): чужой файл программа не примет,
    даже если кто-то получит доступ к странице обновлений."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        msg = f"{info['version']}|{str(info['sha256']).lower()}".encode("utf-8")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(LICENSE_PUB)).verify(
            base64.b64decode(str(info.get("sig", ""))), msg)
        return True
    except Exception:
        return False


def install_update(sha):
    """Скачать новую phone_check.py, проверить и поставить вместо текущей. Возвращает текст ошибки или ''.
    Прежняя версия остаётся рядом как phone_check_prev.py."""
    try:
        with urllib.request.urlopen(UPDATE_URL + "phone_check.py", timeout=30) as r:
            data = r.read()
    except Exception as e:
        return f"Не удалось скачать обновление: {e}"
    if hashlib.sha256(data).hexdigest() != sha:
        return "Файл обновления повреждён при загрузке. Попробуйте ещё раз позже."
    try:
        compile(data.decode("utf-8"), "phone_check.py", "exec")
    except Exception as e:
        return f"В файле обновления ошибка, оставлена текущая версия: {e}"
    me = Path(__file__).resolve()
    tmp = me.with_name("phone_check_new.tmp")
    try:
        tmp.write_bytes(data)
        # пробный запуск новой версии: если она не открывает окно на этом компьютере — остаётся текущая
        kw = {"creationflags": 0x08000000} if IS_WIN else {}
        try:
            code = subprocess.run([sys.executable, str(tmp), "--selftest"], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, **kw).returncode
        except (subprocess.TimeoutExpired, OSError):
            code = -1
        if code != 0:
            tmp.unlink(missing_ok=True)
            return "Новая версия не прошла пробный запуск на этом компьютере. Оставлена текущая версия."
        shutil.copyfile(me, me.with_name("phone_check_prev.py"))
        os.replace(tmp, me)
    except OSError as e:
        return f"Не удалось записать обновление: {e}"
    return ""


def make_version(notes=""):
    """«phone_check.py --make-version "что нового"» — пишет version.json для выкладки обновления."""
    me = Path(__file__).resolve()
    info = {"version": VERSION, "sha256": hashlib.sha256(me.read_bytes()).hexdigest(), "notes": notes}
    priv = me.parent / "owner_tools" / "license_private.key"   # есть только на компьютере владельца
    if priv.exists():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv.read_text(encoding="ascii").strip()))
        info["sig"] = base64.b64encode(key.sign(f"{VERSION}|{info['sha256']}".encode("utf-8"))).decode("ascii")
    else:
        print("ВНИМАНИЕ: нет owner_tools/license_private.key — обновление не подписано, программы его не примут.")
    me.with_name("version.json").write_text(json.dumps(info, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return info


# ----------------------------------------------------------- лицензия ---
# Ключ выпускает владелец программы (owner_tools/license_tool.py). Здесь только открытая часть:
# ею можно проверить ключ, но нельзя выпустить новый. Проверка идёт без интернета.
TRIAL_DAYS = 14
LICENSE_PUB = "788318f3b30c967ef5adf8b4593518ba9693730e7eb35c1ca577545719da28ee"
LICENSE_FILE = APP_DIR / "license.key"
LICENSE_MARK = "Введите лицензионный ключ"
SELLER = ""   # контакты продавца (телефон, WhatsApp) — строка на экране «Лицензия»; пусто — не показывается
_MACHINE = []


def _state_file():
    """Где хранится дата первого запуска (пробный период) — в профиле пользователя, не рядом с программой."""
    if IS_WIN and os.environ.get("APPDATA"):
        d = Path(os.environ["APPDATA"]) / "PhoneCheck"
    elif sys.platform == "darwin":
        d = Path.home() / "Library" / "Application Support" / "PhoneCheck"
    else:
        d = Path.home() / ".phonecheck"
    return d / "state.json"


def machine_code():
    """Код этого компьютера вида XXXXX-XXXXX: к нему привязывается лицензионный ключ."""
    if _MACHINE:
        return _MACHINE[0]
    raw = ""
    try:
        if IS_WIN:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                raw = str(winreg.QueryValueEx(k, "MachineGuid")[0])
        elif sys.platform == "darwin":
            out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True, text=True,
                                 timeout=10, stdin=subprocess.DEVNULL).stdout
            m = re.search(r'"IOPlatformUUID" = "([^"]+)"', out)
            raw = m.group(1) if m else ""
    except Exception:
        raw = ""
    if not raw:
        import uuid
        raw = f"{uuid.getnode():x}"
    h = hashlib.sha256(("phonecheck:" + raw).encode("utf-8")).hexdigest().upper()
    _MACHINE.append(h[:5] + "-" + h[5:10])
    return _MACHINE[0]


def parse_license(text):
    """Разобрать ключ и проверить подпись: ({"name", "until", "pcs"}, "") или (None, причина)."""
    text = re.sub(r"\s+", "", text or "")
    if not text.startswith("PC1-") or text.count(".") != 1:
        return None, "Это не ключ PhoneCheck: он начинается с «PC1-»."
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:
        return None, "Не удалось проверить ключ: не установлен компонент cryptography."
    try:
        body, sig = (base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)) for p in text[4:].split("."))
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(LICENSE_PUB)).verify(sig, body)
        name, until, pcs = body.decode("utf-8").split("|")
        if until:
            date.fromisoformat(until)
    except Exception:
        return None, "Ключ неверный или скопирован не полностью."
    return {"name": name, "until": until, "pcs": pcs}, ""


def license_problem(lic, today):
    """Почему подписанный ключ не подходит: текст или ''."""
    if lic["pcs"] != "*" and machine_code() not in lic["pcs"].split(","):
        return f"Ключ выдан для другого компьютера. Код этого компьютера — {machine_code()}."
    if lic["until"] and date.fromisoformat(lic["until"]) < today:
        return f"Срок лицензии истёк {date.fromisoformat(lic['until']):%d.%m.%Y}."
    return ""


def license_state(today=None):
    """Можно ли проверять телефоны: {"ok", "kind" (license / trial), "title", "text", "days", "name", "until"}.
    Без ключа программа работает TRIAL_DAYS дней с первого запуска."""
    today = real = today or date.today()   # срок ключа — по настоящей дате, пробный период — с защитой от перевода часов
    sf = _state_file()
    try:
        st = json.loads(sf.read_text(encoding="utf-8"))
        st = st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        st = {}
    first, last = str(st.get("first", "")), str(st.get("last", ""))
    try:
        if date.fromisoformat(last) > today:   # часы перевели назад — считаем от последнего запуска
            today = date.fromisoformat(last)
    except ValueError:
        pass
    try:
        if date.fromisoformat(first) > today:
            first = ""
    except ValueError:
        first = ""
    new = {"first": first or today.isoformat(), "last": today.isoformat()}
    if new != st:
        try:
            sf.parent.mkdir(parents=True, exist_ok=True)
            sf.write_text(json.dumps(new), encoding="utf-8")
        except OSError:
            pass
    start = date.fromisoformat(new["first"])
    left = max(0, TRIAL_DAYS - (today - start).days)
    trial_until = date.fromordinal(start.toordinal() + TRIAL_DAYS - 1)
    why = ""
    try:
        key = LICENSE_FILE.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        key = ""
    if key:
        lic, why = parse_license(key)
        if lic:
            why = license_problem(lic, real)
            if not why:
                until = date.fromisoformat(lic["until"]) if lic["until"] else None
                days = (until - real).days if until else None
                text = (f"Действует до {until:%d.%m.%Y}." if until else "Бессрочная лицензия.")
                if days is not None and days <= 30:
                    text += f" Осталось {days} {plural(days, 'день', 'дня', 'дней')} — продлите ключ у продавца."
                return {"ok": True, "kind": "license", "title": "Лицензия активна", "text": text, "days": days,
                        "name": lic["name"], "until": f"{until:%d.%m.%Y}" if until else "бессрочно"}
    code = machine_code()
    if left:
        return {"ok": True, "kind": "trial", "days": left, "name": "", "until": f"{trial_until:%d.%m.%Y}",
                "title": f"Пробный период: {left} {plural(left, 'день', 'дня', 'дней')}",
                "text": (why + " " if why else "") + "Программа работает полностью. Чтобы она работала и дальше, "
                        f"получите ключ у продавца: сообщите ему код этого компьютера — {code}."}
    return {"ok": False, "kind": "trial", "days": 0, "name": "", "until": f"{trial_until:%d.%m.%Y}",
            "title": "Срок лицензии истёк" if "истёк" in why else "Пробный период закончился",
            "text": f"{LICENSE_MARK} в разделе «Лицензия». " + (why + " " if why else "") +
                    f"Ключ выдаёт продавец программы: сообщите ему код этого компьютера — {code}. "
                    "Ручные тесты, проверка IMEI в РФС и журнал работают без ключа."}


def save_license(text):
    """Проверить ключ и сохранить рядом с программой. Возвращает текст ошибки или ''."""
    lic, why = parse_license(text)
    why = why or license_problem(lic, date.today())
    if why:
        return why
    try:
        LICENSE_FILE.write_text(re.sub(r"\s+", "", text) + "\n", encoding="utf-8")
    except OSError as e:
        return f"Ключ верный, но не удалось его сохранить: {e}"
    return ""


# ------------------------------------------------------------- журнал ---
# Каждая проверка пишется строкой в phonecheck_journal.jsonl, полный отчёт — в папку reports.
JOURNAL_FILE = APP_DIR / "phonecheck_journal.jsonl"
REPORTS_DIR = APP_DIR / "reports"


def journal_load():
    rows = []
    try:
        with open(JOURNAL_FILE, encoding="utf-8") as f:
            for ln in f:
                try:
                    e = json.loads(ln)
                except ValueError:
                    continue   # оборванная строка (выключили компьютер) — пропускаем, остальное читаем
                if isinstance(e, dict):
                    e["imei"] = [str(x) for x in e["imei"]] if isinstance(e.get("imei"), list) else []
                    rows.append(e)
    except (OSError, UnicodeError):
        pass
    return rows


def journal_add(entry):
    try:
        with open(JOURNAL_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return True
    except OSError:
        return False


def journal_save(rows):
    """Переписать журнал целиком (через временный файл — при сбое прежний остаётся цел)."""
    try:
        tmp = JOURNAL_FILE.with_name(JOURNAL_FILE.name + ".tmp")
        tmp.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in rows), encoding="utf-8")
        os.replace(tmp, JOURNAL_FILE)
        return True
    except OSError:
        return False


def journal_seen(rows, imeis, serial):
    """Прежние проверки этого же телефона (по IMEI или серийному номеру)."""
    ids = {x for x in imeis if x}
    return [e for e in rows if ids & set(e["imei"]) or (serial and e.get("serial") == serial)]


def _csv_cell(v):
    """Текст для ячейки таблицы. Название модели приходит с телефона, поэтому значение, которое Excel
    принял бы за формулу (= + - @), получает апостроф в начале."""
    s = "" if v is None else str(v)
    if re.fullmatch(r"\d{14,17}", s):
        return f'="{s}"'   # IMEI: иначе Excel покажет 3,5E+14
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def journal_csv(path, rows):
    """Выгрузка журнала для Excel (разделитель «;», кодировка с меткой — кириллица читается сразу)."""
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Дата", "Тип", "Устройство", "Система", "IMEI 1", "IMEI 2", "Серийный номер", "Итог",
                    "Проблем", "Замечаний", "Проверить вручную", "Брак по ручным тестам", "Файл отчёта"])
        for e in rows:
            im = e["imei"] + ["", ""]
            w.writerow([_csv_cell(x) for x in (
                str(e.get("t", "")).replace("T", " "), e.get("type", ""), e.get("dev", ""), e.get("os", ""),
                im[0], im[1], e.get("serial", ""), e.get("verdict", ""), e.get("bad", ""), e.get("warn", ""),
                e.get("unk", ""), ", ".join(map(str, e.get("manual_bad") or [])), e.get("report", ""))])


UNK = "Не удалось узнать. Чтобы проверить точно: "


def unk(label, how, st=None):
    """Строка «не удалось узнать» — статус показывается всегда, с подсказкой, как проверить точно."""
    return (st or WARN, label, UNK + how)


async def _t(aw, sec=None):
    return await asyncio.wait_for(aw, sec or IPHONE_STEP_TIMEOUT)


async def _check_iphone_async(log=print):
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.usbmux import list_devices
    from pymobiledevice3.services.mobile_config import MobileConfigService

    devices = await list_devices()
    if not devices:
        return None

    rows = []
    log("iPhone найден. Если на нём появилось «Доверять этому компьютеру?» — нажмите «Доверять»…")
    lockdown = await create_using_usbmux(pair_timeout=60)
    log("Читаю данные iPhone…")
    try:
        v = await _t(lockdown.get_value())
        rows.append((INFO, "Устройство", f"{v.get('DeviceName', '')} ({v.get('ProductType', '')})"))
        rows.append((INFO, "iOS", str(v.get("ProductVersion", ""))))
        rows.append((INFO, "Серийный номер", str(v.get("SerialNumber", ""))))
        imei = v.get("InternationalMobileEquipmentIdentity")
        if imei:
            rows.append((INFO, "IMEI", str(imei)))
        else:
            rows.append(unk("IMEI", "наберите на телефоне *#06# и впишите IMEI в разделе «IMEI в РФС»", INFO))
        imei2 = v.get("InternationalMobileEquipmentIdentity2")
        if imei2:
            rows.append((INFO, "IMEI 2", str(imei2)))

        act = v.get("ActivationState", "")
        if act:
            rows.append((OK if act == "Activated" else WARN, "Активация",
                         "Активирован" if act == "Activated" else f"{act} (не активирован)"))
        else:
            rows.append(unk("Активация", "если телефон открывает рабочий стол, а не экран «Привет» или "
                                         "«Блокировка активации» — он активирован"))

        # Локатор / iCloud (на новых iOS может быть недоступно)
        try:
            fmip = await _t(lockdown.get_value(domain="com.apple.fmip", key="IsAssociated"))
        except Exception:
            fmip = None
        if fmip is None:
            rows.append(unk("Локатор (Find My)", "Настройки → [имя вверху] → Локатор → «Найти iPhone» должен быть "
                                                 "выключен. Если вверху Настроек есть имя — владелец должен выйти "
                                                 "из iCloud"))
        else:
            rows.append((WARN if fmip else OK, "Локатор (Find My)",
                         "ВКЛЮЧЁН — привязан iCloud" if fmip else "Выключен"))

        rows.extend(await iphone_hardware(lockdown, v))

        cfg_service = MobileConfigService(lockdown=lockdown)
        # DEP / супервизия
        cloud_ok = True
        try:
            cloud = await _t(cfg_service.get_cloud_configuration()) or {}
        except Exception:
            cloud, cloud_ok = {}, False
        if cloud_ok and not cloud and act != "Activated":
            cloud_ok = False   # до активации телефон ещё не получил настройки DEP — «не найден» было бы ложным
        supervised = bool(cloud.get("IsSupervised"))
        org = cloud.get("OrganizationName") or cloud.get("OrganizationDepartment")
        cfg_url = cloud.get("ConfigurationURL") or cloud.get("CloudConfigurationUIComplete")
        is_dep = bool(org) or bool(cloud.get("ConfigurationURL")) or bool(cloud.get("IsMDMUnremovable"))
        mdm_how = ("Настройки → Основные → VPN и управление устройством: профилей быть не должно. Вверху Настроек "
                   "не должно быть надписи «Этот iPhone контролируется и управляется…»")
        if not cloud_ok:
            rows.append(unk("Супервизия", mdm_how))
            rows.append(unk("DEP (удалённое управление)", "по кабелю не прочиталось. Точно покажет только сброс: "
                            "после «Стереть контент и настройки» при настройке не должно появиться окно "
                            "«Удалённое управление». Без сброса — " + mdm_how))
        else:
            rows.append((BAD if supervised else OK, "Супервизия",
                         "ДА — устройство под управлением организации" if supervised else "Нет"))
        if not cloud_ok:
            pass
        elif is_dep:
            text = "ДА — привязан к Apple Business Manager"
            if org:
                text += f" (организация: {org})"
            rows.append((BAD, "DEP (удалённое управление)", text))
        else:
            rows.append((OK, "DEP (удалённое управление)", "Не найден на устройстве"))
        if cloud.get("IsMDMUnremovable"):
            rows.append((BAD, "MDM неудаляемый", "ДА — профиль нельзя удалить"))

        # Установленные профили
        prof_ok = True
        try:
            plist = await _t(cfg_service.get_profile_list())
            meta = plist.get("ProfileMetadata", {}) or {}
        except Exception:
            meta, prof_ok = {}, False
        if not prof_ok:
            rows.append(unk("Профили конфигурации", "Настройки → Основные → VPN и управление устройством — "
                                                    "список должен быть пуст"))
        elif meta:
            for ident, m in meta.items():
                name = m.get("PayloadDisplayName") or ident
                orgn = m.get("PayloadOrganization")
                looks_mdm = "mdm" in (ident + name).lower() or m.get("IsMDMProfile")
                desc = name + (f" — {orgn}" if orgn else "")
                rows.append((BAD if looks_mdm else WARN, "Профиль MDM" if looks_mdm else "Профиль", desc))
        else:
            rows.append((OK, "Профили конфигурации", "Не установлены"))
    finally:
        try:
            await _t(lockdown.close(), 5)
        except Exception:
            pass
    return rows


# ------------------------------------------- активация iPhone после сброса ---
async def _activate_iphone_async(log):
    import types
    try:
        import typer  # noqa: F401
    except ImportError:   # библиотеке он нужен только для ввода Apple ID в консоли — мы этого не делаем
        sys.modules["typer"] = types.ModuleType("typer")
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.usbmux import list_devices
    from pymobiledevice3.services.mobile_activation import MobileActivationService
    from pymobiledevice3.exceptions import MobileActivationException

    if not await list_devices():
        return WARN, "iPhone не найден — проверьте кабель и повторите."
    lockdown = await create_using_usbmux(pair_timeout=60)
    try:
        svc = MobileActivationService(lockdown)
        if await _t(svc.state()) != "Unactivated":
            return OK, "iPhone уже активирован."
        log("Связываюсь с сервером активации Apple…")
        try:
            # skip_apple_id_query: если Apple просит логин владельца — это блокировка активации, не обходим
            await asyncio.wait_for(svc.activate(skip_apple_id_query=True), 150)
        except MobileActivationException as e:
            if "iCloud locked" in str(e):
                return BAD, ("БЛОКИРОВКА АКТИВАЦИИ: iPhone привязан к чужому Apple ID (iCloud). "
                             "Без логина и пароля владельца им пользоваться нельзя. Не принимать.")
            return WARN, f"Apple не активировал iPhone: {e}"
        except AssertionError:
            return WARN, ("Сервер Apple ответил неожиданно — iPhone не активирован. Повторите позже "
                          "или активируйте по Wi‑Fi на самом телефоне.")
        state = await _t(svc.state())
        if state == "Unactivated":
            return WARN, "Apple принял запрос, но iPhone остался неактивированным. Повторите."
        return OK, "iPhone активирован: блокировки активации (чужого iCloud) нет."
    finally:
        try:
            await _t(lockdown.close(), 5)
        except Exception:
            pass


def activate_iphone(log=print):
    """Активация iPhone с экрана «Привет» по кабелю через сервер Apple (как iTunes): интернет — с компьютера.
    Блокировку активации НЕ обходит: если телефон привязан к чужому Apple ID, вернёт BAD. → (статус, текст)."""
    err = ensure_module("pymobiledevice3", "pymobiledevice3", log)
    if err:
        return WARN, "Активация недоступна: " + err
    try:
        return run_limited(lambda: asyncio.run(_activate_iphone_async(log)), 200)
    except TimeoutError:
        return WARN, "Сервер Apple или iPhone не ответили за 3 минуты. Проверьте интернет и кабель, повторите."
    except Exception as e:
        name = e.__class__.__name__
        if "Connection" in name or "Timeout" in name or "SSL" in name or "URLError" in name:
            return WARN, "Нет связи с сервером Apple — проверьте интернет на компьютере и повторите."
        return WARN, f"Активация не выполнена — {name}: {e}"


# ------------------------------------------------ служба Apple (Windows) ---
APPLE_MARK = "Служба Apple не найдена"
APPLE_MSI = APP_DIR / "offline" / "AppleMobileDeviceSupport64.msi"
APPLE_STORE = "ms-windows-store://pdp/?productid=9NP83LWLPZ9K"   # приложение «Apple Devices»


def _ps_admin(script, env, timeout):
    """PowerShell-команда с правами администратора (Windows покажет запрос). → код выхода, -1 = отказ."""
    cmd = ("try { " + script + " } catch { exit -1 }")
    pr = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
                        env={**os.environ, **env}, creationflags=0x08000000)
    return pr.returncode


def _signed_by(path, who):
    """У файла действующая подпись издателя who («Apple Inc.», «Samsung Electronics»). Проверяется перед
    каждым запуском установщика с правами администратора: файл на флешке могли подменить."""
    try:
        sig = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "$s = Get-AuthenticodeSignature -LiteralPath $env:PC_F; "
             "$s.Status.ToString() + '|' + $s.SignerCertificate.Subject"], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, errors="replace", timeout=120, creationflags=0x08000000,
            env={**os.environ, "PC_F": str(path)}).stdout.strip()
    except Exception:
        return False
    return sig.startswith("Valid|") and bool(re.search(r'[|,]\s*(?:CN|O)="?' + re.escape(who), sig))


def install_apple_service(log=print):
    """Ставит драйвер iPhone «Apple Mobile Device Support» из папки offline (официальный файл Apple).
    Нет файла — открывает «Apple Devices» в Microsoft Store. → (статус, текст)."""
    if not IS_WIN:
        return WARN, "Нужно только на Windows."
    try:
        q = subprocess.run(["sc", "query", "Apple Mobile Device Service"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, errors="replace", timeout=15, creationflags=0x08000000)
        if q.returncode == 0 and "RUNNING" not in q.stdout:   # служба есть, но остановлена
            log("Запускаю службу Apple…")
            _ps_admin("Start-Process sc.exe -ArgumentList 'start \"Apple Mobile Device Service\"' "
                      "-Verb RunAs -Wait -WindowStyle Hidden", {}, 120)
            time.sleep(3)
            q = subprocess.run(["sc", "query", "Apple Mobile Device Service"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, errors="replace", timeout=15, creationflags=0x08000000)
            if "RUNNING" in q.stdout:
                return OK, "Служба Apple запущена."
            return WARN, ("Служба Apple не запустилась: на запрос Windows нужно ответить «Да». Нажмите кнопку ещё "
                          "раз или перезагрузите компьютер.")
        if not APPLE_MSI.exists():
            # файла с флешки нет — ставим тот же драйвер из каталога Windows (winget), нужен интернет
            if shutil.which("winget"):
                log("Скачиваю службу Apple — ответьте «Да» на запрос Windows…")
                w = subprocess.run(["winget", "install", "--id", "Apple.AppleMobileDeviceSupport", "--exact",
                                    "--source", "winget", "--silent", "--accept-source-agreements",
                                    "--accept-package-agreements", "--disable-interactivity"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=600, creationflags=0x08000000)
                if w.returncode == 0:
                    time.sleep(4)
                    return OK, "Служба Apple установлена."
            os.startfile(APPLE_STORE)
            return WARN, ("Открыт Microsoft Store: нажмите «Получить» у приложения «Apple Devices», дождитесь "
                          "установки, откройте его один раз и нажмите «Проверить ещё раз».")
        if not _signed_by(APPLE_MSI, "Apple Inc."):
            return WARN, ("Файл offline\\AppleMobileDeviceSupport64.msi не прошёл проверку подписи Apple — он "
                          "повреждён или подменён. Удалите его и нажмите кнопку ещё раз.")
        log("Устанавливаю службу Apple — ответьте «Да» на запрос Windows…")
        code = _ps_admin("$p = Start-Process msiexec.exe -ArgumentList ('/i \"' + $env:PC_MSI + '\" /passive "
                         "/norestart') -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                         {"PC_MSI": str(APPLE_MSI)}, 600)
        if code in (0, 3010):
            time.sleep(4)   # служба стартует не мгновенно
            return OK, "Служба Apple установлена."
        if code in (-1, 1602, 4294967295):
            return WARN, "Установка отменена: на запрос Windows нужно ответить «Да». Нажмите кнопку ещё раз."
        return WARN, (f"Служба Apple не установилась (код {code}). Запустите файл "
                      "offline\\AppleMobileDeviceSupport64.msi вручную или поставьте «Apple Devices» "
                      "из Microsoft Store.")
    except subprocess.TimeoutExpired:
        return WARN, "Установка не завершилась за 10 минут. Проверьте, не осталось ли открытым окно установщика."
    except Exception as e:
        return WARN, f"Не удалось установить службу Apple — {e.__class__.__name__}: {e}"


# ------------------------------------------------ драйвер Samsung (Windows) ---
SAMSUNG_MARK = "нет драйвера Samsung"
SAMSUNG_EXE = APP_DIR / "offline" / "samsung-usb-driver.exe"
SAMSUNG_URL = "https://developer.samsung.com/SDP/file/a2fcaf64-7aa3-49f7-b06f-9e646590d528"   # v1.9.5.0
USB_VID = ""   # код производителя телефона, который нашёл usb_android_name()


def samsung_driver_ok():
    """Стоит ли полный драйвер Samsung (с ADB): True / False, None — узнать не удалось."""
    try:
        out = subprocess.run(["pnputil", "/enum-drivers"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                             errors="replace", timeout=30, creationflags=0x08000000).stdout
    except Exception:
        return None
    return ("ssudadb" in out.lower()) if out and "inf" in out.lower() else None


def install_samsung_driver(log=print):
    """Ставит «Samsung USB Driver for Mobile Phones» из папки offline (нет файла — скачивает с сайта Samsung
    и сверяет подпись). → (статус, текст)."""
    if not IS_WIN:
        return WARN, "Нужно только на Windows."
    hand = "Установите вручную: developer.samsung.com/android-usb-driver"
    try:
        exe = SAMSUNG_EXE
        if not exe.exists():
            log("Скачиваю драйвер Samsung…")
            exe.parent.mkdir(exist_ok=True)
            part = exe.with_name("samsung-usb-driver.part.exe")
            req = urllib.request.Request(SAMSUNG_URL, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=120) as r:
                part.write_bytes(r.read())
            if not _signed_by(part, "Samsung Electronics"):
                part.unlink(missing_ok=True)
                return WARN, "Скачанный файл не прошёл проверку подписи Samsung. " + hand
            os.replace(part, exe)
        elif not _signed_by(exe, "Samsung Electronics"):
            return WARN, ("Файл offline\\samsung-usb-driver.exe не прошёл проверку подписи Samsung — он повреждён "
                          "или подменён. Удалите его и нажмите кнопку ещё раз: программа скачает драйвер заново.")
        log("Устанавливаю драйвер Samsung — ответьте «Да» на запрос Windows…")
        code = _ps_admin("$p = Start-Process $env:PC_F -ArgumentList '/S' -Verb RunAs -Wait -PassThru; "
                         "exit $p.ExitCode", {"PC_F": str(exe)}, 600)
        if code in (-1, 4294967295):
            return WARN, "Установка отменена: на запрос Windows нужно ответить «Да». Нажмите кнопку ещё раз."
        time.sleep(3)
        ok = samsung_driver_ok()
        if ok is False:   # тихая установка не сработала — открываем обычный установщик
            log("Открываю установщик Samsung — нажимайте «Далее» до конца…")
            _ps_admin("Start-Process $env:PC_F -Verb RunAs -Wait", {"PC_F": str(exe)}, 900)
            time.sleep(3)
            ok = samsung_driver_ok()
        if ok:
            return OK, "Драйвер Samsung установлен — переподключите кабель телефона."
        if ok is None:
            return WARN, ("Не удалось узнать, установился ли драйвер Samsung. Переподключите кабель телефона и "
                          "нажмите «Проверить ещё раз».")
        return WARN, "Драйвер Samsung не установился. Запустите файл offline\\samsung-usb-driver.exe вручную."
    except subprocess.TimeoutExpired:
        return WARN, "Установка не завершилась вовремя. Проверьте, не осталось ли открытым окно установщика."
    except Exception as e:
        return WARN, f"Не удалось установить драйвер Samsung ({e.__class__.__name__}: {e}). " + hand


# ------------------------------------------------ полный сброс телефона ---
async def _erase_iphone_async(log):
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.usbmux import list_devices
    from pymobiledevice3.services.mobile_config import MobileConfigService

    if not await list_devices():
        return WARN, "iPhone не найден — проверьте кабель и повторите."
    lockdown = await create_using_usbmux(pair_timeout=60)
    try:
        try:
            fmip = await _t(lockdown.get_value(domain="com.apple.fmip", key="IsAssociated"))
        except Exception:
            fmip = None
        if fmip is None:   # состояние Локатора неизвестно — стирать нельзя: может остаться блокировка активации
            return WARN, ("Сброс отменён: не удалось узнать, выключен ли Локатор. Проверьте на iPhone: Настройки → "
                          "[имя вверху] → Локатор → «Найти iPhone» должен быть выключен. Затем сбросьте на самом "
                          "телефоне: Настройки → Основные → Перенос или сброс iPhone → Стереть контент и настройки.")
        if fmip:   # после сброса останется блокировка активации — стирать нельзя
            return BAD, ("Сброс отменён: на iPhone включён Локатор (привязан iCloud). Сначала владелец должен "
                         "выйти из iCloud: Настройки → [имя вверху] → Выйти. Иначе после сброса телефон "
                         "останется заблокированным.")
        log("Отправляю iPhone команду сброса…")
        await _t(MobileConfigService(lockdown=lockdown).erase_device(False, False), 60)
        return OK, ("Команда сброса отправлена: iPhone перезагрузится и сотрёт все данные, 5–15 минут. "
                    "Не отключайте кабель. Когда появится экран «Привет» — нажмите «Проверить телефон».")
    finally:
        try:
            await _t(lockdown.close(), 5)
        except Exception:
            pass


def erase_iphone(log=print):
    """Полный сброс iPhone по кабелю («Стереть контент и настройки»). Не стирает, если включён Локатор:
    блокировка активации после сброса останется. → (статус, текст)."""
    err = ensure_module("pymobiledevice3", "pymobiledevice3", log)
    if err:
        return WARN, "Сброс недоступен: " + err
    try:
        return run_limited(lambda: asyncio.run(_erase_iphone_async(log)), 120)
    except TimeoutError:
        return WARN, "iPhone не ответил. Разблокируйте его, нажмите «Доверять» и повторите."
    except Exception as e:
        return WARN, (f"iPhone не принял команду сброса ({e.__class__.__name__}: {e}). Сбросьте на телефоне: "
                      "Настройки → Основные → Перенос или сброс iPhone → Стереть контент и настройки.")


def reset_android(adb, log=print):
    """Android по кабелю молча не стирается — открываем на телефоне экран сброса, подтверждает человек.
    Если остался аккаунт Google — не открываем: после сброса будет блокировка FRP. → (статус, текст)."""
    how = "Настройки → Общие настройки → Сброс → Сброс данных"
    try:
        if not [l for l in adb_run(adb, "devices").splitlines()[1:] if l.strip().endswith("device")]:
            return WARN, "Android не найден — проверьте кабель и «Отладку по USB». Или сбросьте на телефоне: " + how + "."
        acc = adb_run(adb, "shell", "dumpsys account")
        if re.search(r"type=com\.google\}", acc):
            return BAD, ("Сброс отменён: на телефоне остался аккаунт Google. Сначала удалите аккаунты (Настройки → "
                         "Учётные записи и архивация → Управление учётными записями), иначе после сброса "
                         "телефон запросит прежний аккаунт (FRP).")
        log("Открываю на телефоне экран сброса…")
        out = adb_run(adb, "shell", "am start -a com.android.settings.action.FACTORY_RESET")
        if "Error" in out or "unable to resolve" in out.lower() or "Starting" not in out:
            adb_run(adb, "shell", "am start -a android.settings.SETTINGS")
            return WARN, "На телефоне открыты Настройки. Дальше вручную: " + how + " → Сбросить."
        tail = "" if "Account" in acc else " Аккаунты прочитать не удалось — убедитесь, что Google-аккаунт удалён."
        return OK, "На телефоне открыт экран сброса: нажмите «Сбросить» и введите код-пароль телефона." + tail
    except Exception as e:
        return WARN, f"Не удалось открыть сброс ({e.__class__.__name__}). Сбросьте на телефоне: {how}."


# Минимальный набор для проверки iPhone (без тяжёлых компонентов вроде pylzss)
PMD3_PIN = "pymobiledevice3==11.36.0"
PMD3_DEPS = ["bytestruct", "cryptography", "packaging", "typing_extensions", "ifaddr",
             "psutil", "pygments", "questionary", "requests", "tqdm"] + (["pywin32"] if IS_WIN else [])


def ensure_module(module, package, log=print):
    """Ставит недостающий модуль в тот Python, которым запущена программа."""
    import importlib
    try:
        importlib.import_module(module)
        return ""
    except ImportError:
        pass
    log(f"Устанавливаю {package} (1–3 минуты, нужен интернет)…")
    kw = {"creationflags": 0x08000000} if IS_WIN else {}

    def pip(*args):
        cmd = [sys.executable, "-m", "pip", "install", *args]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
        if r.returncode != 0 and "externally-managed" in (r.stderr or ""):
            r = subprocess.run(cmd + ["--break-system-packages"], capture_output=True, text=True,
                               encoding="utf-8", errors="replace", **kw)
        if r.returncode != 0 and "No module named pip" in (r.stderr or ""):
            subprocess.run([sys.executable, "-m", "ensurepip", "--upgrade"], capture_output=True, **kw)
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
        return r

    if package == "pymobiledevice3":
        r = pip(*PMD3_DEPS)
        if r.returncode == 0:
            r = pip("--no-deps", PMD3_PIN)
    else:
        r = pip("--upgrade", package)
    importlib.invalidate_caches()
    try:
        importlib.import_module(module)
        log(f"{package} установлен.")
        return ""
    except ImportError:
        tail = "\n".join(((r.stderr or "") + (r.stdout or "")).strip().splitlines()[-6:])
        return (f"Не удалось установить {package}.\nPython: {sys.executable} ({platform.python_version()})"
                f"\n{tail}")


def check_iphone(log=print):
    # Сбой проверки — это не блокировка: такие строки идут как NOTE (если iPhone не найден)
    # или как предупреждение, но никогда не как «проблема».
    err = ensure_module("pymobiledevice3", "pymobiledevice3", log)
    if err:
        return [(INFO, "NOTE", "Проверка iPhone недоступна: " + err)]
    try:
        return asyncio.run(asyncio.wait_for(_check_iphone_async(log), IPHONE_TOTAL_TIMEOUT))
    except TimeoutError:
        return [(WARN, "iPhone: ошибка", "iPhone слишком долго не отвечает. Разблокируйте экран, "
                                         "переподключите кабель и повторите проверку.")]
    except Exception as e:
        msg = str(e) or e.__class__.__name__
        hint = ""
        name = e.__class__.__name__
        if "ConnectionTerminated" in name or "Terminated" in name:
            return [(WARN, "iPhone: ошибка", "Связь с iPhone прервалась — проверьте кабель, не отключайте телефон и повторите.")]
        if "Pairing" in name or "pair" in msg.lower() or "NotPaired" in name or "UserDenied" in name:
            hint = " → Разблокируйте iPhone и нажмите «Доверять», затем повторите."
        elif "PasswordRequired" in name or "passcode" in msg.lower():
            hint = " → Разблокируйте iPhone (введите код) и повторите."
        elif "usbmux" in msg.lower() or "Usbmux" in name or name == "ConnectionFailedError":
            note = (APPLE_MARK + ". Нажмите «Установить службу Apple» — программа поставит её сама. "
                    "Windows спросит разрешение — ответьте «Да»." if IS_WIN else "Служба usbmuxd недоступна.")
            return [(INFO, "NOTE", note)]
        return [(WARN, "iPhone: ошибка", f"Проверка не завершена — {name}: {msg}{hint}")]


# --------------------------------------------------------------- Android ---
def find_adb():
    exe = "adb.exe" if IS_WIN else "adb"
    local = TOOLS_DIR / exe
    if local.exists():
        return str(local)
    return shutil.which("adb")


def download_adb(log):
    sysname = {"Windows": "windows", "Darwin": "darwin"}.get(platform.system(), "linux")
    url = f"https://dl.google.com/android/repository/platform-tools-latest-{sysname}.zip"
    log(f"Скачиваю ADB от Google: {url}")
    zpath = APP_DIR / "platform-tools.zip"
    with urllib.request.urlopen(url, timeout=60) as resp, open(zpath, "wb") as f:
        shutil.copyfileobj(resp, f)
    with zipfile.ZipFile(zpath) as z:
        z.extractall(APP_DIR)
    zpath.unlink(missing_ok=True)
    adb = TOOLS_DIR / ("adb.exe" if IS_WIN else "adb")
    if not IS_WIN:
        os.chmod(adb, 0o755)
    log("ADB установлен.")
    return str(adb)


def adb_run(adb, *args, timeout=20):
    kw = {}
    if IS_WIN:
        kw["creationflags"] = 0x08000000  # без чёрного окна
    # stdin=DEVNULL: программа запущена через pythonw без консоли, и «adb shell» мог вечно ждать ввод.
    # subprocess.run на Windows после таймаута ждёт вывод ещё раз без ограничения — поэтому Popen.
    pr = subprocess.Popen([adb, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", **kw)
    try:
        out, _ = pr.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        pr.kill()
        try:
            pr.communicate(timeout=3)
        except Exception:
            pass
        raise
    return (out or "").strip()


def run_limited(fn, seconds):
    """Выполняет fn в отдельном потоке; если не уложилась — TimeoutError (поток бросаем)."""
    res = {}

    def run():
        try:
            res["v"] = fn()
        except BaseException as e:
            res["e"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(seconds)
    if th.is_alive():
        raise TimeoutError
    if "e" in res:
        raise res["e"]
    return res.get("v")


# USB-идентификаторы производителей Android (Samsung, Google, Xiaomi, Motorola, Huawei, OnePlus, HTC, LG,
# Sony, vivo, OPPO/realme, ZTE, Lenovo, Tecno/Infinix/itel, Honor, Nothing)
ANDROID_VIDS = ("04E8", "18D1", "2717", "22B8", "12D1", "2A70", "0BB4", "1004", "0FCE", "2D95", "22D9",
                "19D2", "17EF", "2207", "339B", "2B0E")


def usb_android_name():
    """Имя Android-телефона, который Windows видит по USB (даже без отладки). '' — не видно / не Windows."""
    if not IS_WIN:
        return ""
    ps = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-PnpDevice -PresentOnly -Class WPD,USB -ErrorAction SilentlyContinue | "
          "ForEach-Object { $_.InstanceId + '|' + $_.FriendlyName }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=15, stdin=subprocess.DEVNULL,
                             creationflags=0x08000000).stdout
    except Exception:
        return ""
    global USB_VID
    best = USB_VID = ""
    for line in out.splitlines():
        iid, _, name = line.partition("|")
        vid = re.search(r"VID_([0-9A-F]{4})", iid.upper())
        if (vid and vid.group(1) in ANDROID_VIDS) or "ANDROID" in iid.upper():
            USB_VID = vid.group(1) if vid else USB_VID
            # имя модели (WPD: «Galaxy S26 Ultra») лучше, чем «SAMSUNG Mobile USB Composite Device»
            if not best or "USB" in best.upper():
                best = name.strip()
    return best


def check_android(adb, log=print):
    out = adb_run(adb, "devices")
    lines = [l for l in out.splitlines()[1:] if len(l.split()) >= 2 and not l.startswith("*")]
    if not lines:
        # ADB телефона не видит. Если Windows видит Android по кабелю — значит, выключена отладка по USB
        name = usb_android_name()
        # Samsung без полного драйвера на компьютере не виден по ADB даже с включённой отладкой
        if name and USB_VID == "04E8" and samsung_driver_ok() is False:
            return [(INFO, "NOTE", f"Подключён {name}, но на компьютере {SAMSUNG_MARK}. Нажмите «Установить "
                                   "драйвер Samsung» — программа поставит его сама. Windows спросит разрешение — "
                                   "ответьте «Да». После установки переподключите кабель телефона. На телефоне "
                                   "должна быть включена «Отладка по USB» (Настройки → Параметры разработчика).")]
        if name:
            return [(INFO, "NOTE", f"Подключён {name}, но «Отладка по USB» выключена. На телефоне: Настройки → "
                                   "Сведения о телефоне → Сведения о ПО → 7 раз нажмите «Номер сборки», затем "
                                   "Настройки → Параметры разработчика → включите «Отладка по USB». "
                                   "Samsung: если включён «Автоблокировщик» (Настройки → Безопасность и "
                                   "конфиденциальность), выключите его — он запрещает команды по USB. "
                                   "Если отладка включена, а телефон всё равно не виден — на компьютере нет "
                                   "полного драйвера Samsung: установите «Samsung USB Driver for Mobile Phones» "
                                   "с developer.samsung.com/android-usb-driver и переподключите кабель. "
                                   "Если «Отладка по USB» не включается (серая или сразу выключается) — её "
                                   "запретил администратор: телефон может быть корпоративным или в рассрочке "
                                   "(Knox Guard, MDM). Не принимайте без ручной проверки: Настройки → "
                                   "Безопасность → Другие параметры безопасности → Администраторы устройства.")]
        return None
    ready = [l for l in lines if l.split()[1] == "device"]   # из нескольких берём тот, что готов к проверке
    serial, state = (ready or lines)[0].split()[:2]
    if state == "unauthorized":
        return [(INFO, "NOTE", "На телефоне появилось окно «Разрешить отладку?» — нажмите «Разрешить» и повторите.")]
    if state != "device":
        return [(INFO, "NOTE", f"Телефон в состоянии «{state}» — переподключите кабель и повторите.")]

    log("Android найден, читаю данные…")
    slow = []

    def sh(cmd, timeout=30):
        try:
            return adb_run(adb, "-s", serial, "shell", cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            slow.append(cmd.split("|")[0].split("2>")[0].strip())
            return ""
    # все свойства одним запросом вместо десятков отдельных
    props = dict(re.findall(r"^\[([^\]]+)\]:\s*\[(.*)\]\s*$", sh("getprop"), re.M))
    prop = lambda p: props[p] if p in props else sh(f"getprop {p}", timeout=8)
    rows = []
    if len(lines) > 1:
        rows.append((WARN, "Подключено несколько Android",
                     f"Проверен только {serial}. Оставьте один телефон и повторите."))
    rows.append((INFO, "Устройство", f"{prop('ro.product.manufacturer')} {prop('ro.product.model')}"))
    rows.append((INFO, "Android", prop("ro.build.version.release")))
    maker = (prop("ro.product.manufacturer") + prop("ro.product.brand")).lower().strip()
    # производитель не прочитался — проверяем как Samsung: строки Knox покажут «не удалось узнать», а не «не Samsung»
    is_samsung = "samsung" in maker or not maker
    sn = prop("ro.serialno") or prop("ro.boot.serialno")
    if sn:
        rows.append((INFO, "Серийный номер", sn))
    else:
        rows.append(unk("Серийный номер", "Настройки → Сведения о телефоне → Серийный номер", INFO))
    csc = prop("ro.csc.sales_code")
    if csc:
        rows.append((INFO, "Регион (CSC)", csc))
    elif is_samsung:
        rows.append(unk("Регион (CSC)", "Настройки → Сведения о телефоне → Сведения о ПО → "
                                        "«Версия ПО поставщика услуг» (три буквы, например SKZ)", INFO))

    # Knox Guard
    kg = prop("knox.kg.state")
    if kg:
        k = kg.lower()
        if k == "locked":
            rows.append((BAD, "Knox Guard (KG)", f"{kg} — ТЕЛЕФОН ЗАБЛОКИРОВАН ЗА РАССРОЧКУ/КРЕДИТ"))
        elif k == "active":
            rows.append((BAD, "Knox Guard (KG)", f"{kg} — телефон зарегистрирован продавцом в Knox Guard "
                                                 "(рассрочка/кредит): его могут заблокировать удалённо"))
        elif k == "checking":
            # обычное состояние розничного телефона, который ещё не сверился с сервером Samsung
            rows.append((INFO, "Knox Guard (KG)", f"{kg} — проверка не завершена (так бывает и у обычных "
                                                  "телефонов). Блокировки сейчас нет"))
        else:
            rows.append((OK, "Knox Guard (KG)", kg))
    elif is_samsung:
        rows.append(unk("Knox Guard (KG)", "выключите телефон, зажмите обе кнопки громкости и подключите кабель "
                                           "к компьютеру — на синем экране строка «KG STATE» (Completed = чисто, "
                                           "Active / Locked = рассрочка). Выйти: громкость вниз + питание 7 секунд"))
    else:
        rows.append((INFO, "Knox Guard (KG)", "Не применяется — это не Samsung"))

    # Владелец устройства / профиль работы / администраторы
    log("Android: администраторы и MDM…")
    dp = sh("dumpsys device_policy")
    dp_ok = bool(dp.strip()) and not re.search(r"permission denial|can't find service", dp[:400], re.I)
    owner = re.search(r"Device Owner:.{0,300}?admin=ComponentInfo\{([\w.]+)/", dp, re.S)
    if not dp_ok:
        rows.append(unk("Device Owner (MDM)", "Настройки → Безопасность → Другие настройки безопасности → Администраторы устройства. Там должно быть только "
                                              "«Найти устройство»; на экране блокировки не должно быть надписи "
                                              "«Устройством управляет организация»"))
    elif owner:
        rows.append((BAD, "Device Owner (MDM)", f"ДА — {owner.group(1)}"))
    else:
        rows.append((OK, "Device Owner (MDM)", "Нет"))
    po = set(re.findall(r"Profile Owner.{0,300}?admin=ComponentInfo\{([\w.]+)/", dp, re.S))
    for p in sorted(po):
        if p == "com.samsung.knox.securefolder":   # обычная функция Samsung, не управление со стороны
            rows.append((INFO, "Секретная папка Samsung", "Включена владельцем (это не блокировка)"))
        else:
            rows.append((WARN, "Рабочий профиль", p))
    admins = set(re.findall(r"admin=ComponentInfo\{([\w.]+)/", dp))
    admins |= set(re.findall(r"^\s+([\w.]+)/[\w.$]+:\s*$", dp, re.M))
    # kgclient — системная служба Samsung, числится администратором и на обычных телефонах:
    # рассрочку показывает только knox.kg.state (строка выше)
    admins.discard("com.samsung.android.kgclient")
    admins.discard("com.samsung.knox.securefolder")
    for a in sorted(admins):
        label = KNOWN_MDM_PACKAGES.get(a)
        rows.append((BAD if label else WARN, "Администратор устройства", f"{a}" + (f" — {label}" if label else "")))
    if not dp_ok:
        rows.append(unk("Администраторы устройства", "Настройки → Безопасность → Другие настройки безопасности → Администраторы устройства"))
    elif not admins and not owner:
        rows.append((OK, "Администраторы устройства", "Нет активных"))

    # Установленные известные MDM/блокировщики.
    # -u показывает и скрытые / «удалённые для пользователя» приложения.
    pkgs_visible = set(re.findall(r"package:([\w.]+)", sh("pm list packages")))
    pkgs = set(re.findall(r"package:([\w.]+)", sh("pm list packages -u"))) | pkgs_visible
    pkgs_disabled = set(re.findall(r"package:([\w.]+)", sh("pm list packages -d")))
    # kgclient стоит на всех Samsung — его состояние уже проверено через knox.kg.state
    found = [p for p in KNOWN_MDM_PACKAGES
             if p in pkgs and p not in admins and p != "com.samsung.android.kgclient"]
    for p in found:
        hidden = " (СКРЫТО от пользователя)" if p not in pkgs_visible else ""
        rows.append((BAD, "Приложение управления", f"{p} — {KNOWN_MDM_PACKAGES[p]}{hidden}"))
    if not pkgs:
        rows.append(unk("Известные MDM-приложения", "Настройки → Приложения → значок фильтра → «Показать "
                                                    "системные приложения» — ищите PayJoy, Device Lock, приложения "
                                                    "банка, магазина или компании"))
    elif not found:
        rows.append((OK, "Известные MDM-приложения", "Не найдены"))

    # Рассрочка / лизинг / ограничения — по реальным признакам, а не по названию приложения
    sdk_s = prop("ro.build.version.sdk")
    sdk = int(sdk_s) if sdk_s.isdigit() else 0
    log("Android: рассрочка и ограничения…")
    n_slow = len(slow)
    lend = android_lending(sh, sdk, pkgs, pkgs_visible, pkgs_disabled)
    if len(slow) > n_slow:   # телефон не ответил на часть проверок — «чисто» утверждать нельзя
        lend = [(WARN, k, v + " Часть проверок пропущена: телефон не ответил вовремя.") if k ==
                "Рассрочка / лизинг / блокировка" and st == OK else (st, k, v) for st, k, v in lend]
    rows.extend(lend)

    # Google-аккаунты (FRP после сброса)
    acc = sh("dumpsys account")
    google = len(set(re.findall(r"Account \{name=([^,]+), type=com\.google\}", acc)))
    acc_ok = "Account" in acc or "Accounts:" in acc
    acc_how = "Настройки → Учётные записи и архивация → Управление учётными записями"
    if google:
        rows.append((WARN, "Google-аккаунт (FRP)",
                     f"Привязано: {google}. Перед сбросом владелец должен удалить аккаунт, иначе FRP-блокировка."))
    elif acc_ok:
        rows.append((OK, "Google-аккаунт (FRP)", "Не привязан"))
    else:
        rows.append(unk("Google-аккаунт (FRP)", acc_how + " — аккаунтов Google быть не должно"))
    sam = re.search(r"type=com\.osp\.app\.signin", acc)
    if sam:
        rows.append((WARN, "Samsung-аккаунт", "Привязан — попросите владельца выйти (Reactivation Lock)."))
    elif is_samsung and acc_ok:
        rows.append((OK, "Samsung-аккаунт", "Не привязан"))
    elif is_samsung:
        rows.append(unk("Samsung-аккаунт", "Настройки → самая верхняя строка: если там имя и почта — аккаунт "
                                           "привязан, владелец должен выйти"))
    log("Android: батарея и детали…")
    try:
        rows.extend(android_hardware(adb, serial, sh, prop))
    except Exception as e:
        rows.append((WARN, "Железо", f"Не удалось прочитать: {str(e) or 'телефон не ответил вовремя'}"))
    imeis = android_imeis(adb, serial)
    if imeis:
        rows.append((INFO, "IMEI", imeis[0]))
        if len(imeis) > 1:
            rows.append((INFO, "IMEI 2", imeis[1]))
    else:
        rows.append((INFO, "IMEI", "Телефон не отдал IMEI — наберите *#06# и впишите внизу"))
    if slow:
        rows.append((WARN, "Телефон отвечал медленно", "Пропущено: " + ", ".join(dict.fromkeys(slow))
                     + ". Если важно — переподключите кабель и повторите."))
    return rows


# Системный сервис рассрочки Android 14+ (Device Lock). Само приложение-контроллер
# предустановлено почти на всех телефонах, поэтому смотрим на следы реальной блокировки.
LENDING_ROLE = "android.app.role.FINANCED_DEVICE_KIOSK"
DLC_PACKAGES = ("com.google.android.devicelockcontroller", "com.android.devicelockcontroller")
# Ограничения, которые ставят блокировщики рассрочки / лизинга / корпоративные MDM
RESTRICTION_NAMES = {
    "no_safe_boot": "запрет безопасного режима",
    "no_factory_reset": "запрет сброса настроек",
    "no_debugging_features": "запрет отладки",
    "no_install_unknown_sources": "запрет установки APK",
    "no_install_unknown_sources_globally": "запрет установки APK",
    "no_install_apps": "запрет установки приложений",
    "no_uninstall_apps": "запрет удаления приложений",
    "no_outgoing_calls": "запрет исходящих звонков",
    "no_sms": "запрет SMS",
    "no_add_user": "запрет новых пользователей",
    "no_remove_user": "запрет удаления пользователей",
    "no_modify_accounts": "запрет изменения аккаунтов",
    "no_config_date_time": "запрет смены даты",
    "no_usb_file_transfer": "запрет передачи файлов по USB",
    "no_config_credentials": "запрет изменения учётных данных",
    "no_control_apps": "запрет управления приложениями",
}
# Самые характерные для блокировщиков — считаем блокировкой
RESTRICTIONS_BAD = {"no_safe_boot", "no_factory_reset"}

_PKG_RE = r"[a-zA-Z]\w*(?:\.\w+)+"


def _role_holders(sh, sdk):
    """Владельцы роли «киоск рассрочки». None — если проверить не удалось."""
    if sdk and sdk < 34:
        return set()  # роли нет до Android 14
    out = sh(f"cmd role get-role-holders {LENDING_ROLE} 2>&1")
    if out is not None and not re.search(r"exception|error|unknown|usage|not found|denied", out, re.I):
        return set(re.findall(_PKG_RE, out))
    dump = sh("dumpsys role 2>&1")
    if "FINANCED_DEVICE_KIOSK" in dump:
        holders = set()
        for m in re.finditer(r"FINANCED_DEVICE_KIOSK.{0,300}?holders?\W*([^\n]*)", dump, re.S):
            holders |= set(re.findall(_PKG_RE, m.group(1)))
        return holders
    return None if not dump.strip() or re.search(r"denied|can't find", dump, re.I) else set()


def android_lending(sh, sdk, pkgs, pkgs_visible, pkgs_disabled):
    """Рассрочка / лизинг / кредитная блокировка — всегда выводит итоговую строку."""
    rows, bad, warn, unknown = [], [], [], []

    # 1. Приложение кредитора назначено на роль «киоск рассрочки» (даже если скрыто)
    holders = _role_holders(sh, sdk)
    if holders is None:
        unknown.append("роль кредитора")
    for h in sorted(holders or ()):
        label = KNOWN_MDM_PACKAGES.get(h, "приложение кредитора")
        hidden = " (СКРЫТО)" if h not in pkgs_visible else ""
        rows.append((BAD, "Приложение кредитора (Device Lock)", f"{h} — {label}{hidden}"))
        bad.append("назначено приложение кредитора")

    # 2. Служба Device Lock держит приложение кредитора / контроллер на связи
    svc = sh("dumpsys activity services 2>/dev/null | grep -i 'devicelock.action.KEEPALIVE'")
    kept = set(re.findall(r"cmp=(" + _PKG_RE + r")/", svc))
    for p in sorted(kept):
        if p in DLC_PACKAGES:
            rows.append((WARN, "Служба Device Lock", f"Активна ({p}) — телефон может быть в рассрочке"))
            warn.append("служба Device Lock активна")
        else:
            rows.append((BAD, "Служба Device Lock", f"Держит приложение {p} — признак рассрочки/лизинга"))
            bad.append("служба Device Lock")
    if "KEEPALIVE" in svc.upper() and not kept:
        rows.append((WARN, "Служба Device Lock", "Активна — телефон может быть в рассрочке"))
        warn.append("служба Device Lock активна")

    # 3. Телефон закреплён в режиме киоска (экран блокировки кредитора)
    lt = sh("dumpsys activity activities 2>/dev/null | grep -i mLockTaskModeState")
    m = re.search(r"mLockTaskModeState\s*=\s*(\w+)", lt)
    if m and m.group(1).upper() == "LOCKED":
        rows.append((BAD, "Режим киоска", "ВКЛЮЧЁН — телефон заблокирован приложением (кредитор / MDM)"))
        bad.append("режим киоска")
    elif m and m.group(1).upper() == "PINNED":
        rows.append((WARN, "Закрепление экрана", "Закреплено приложение — снимите закрепление и повторите"))

    # 4. Ограничения, наложенные администратором (лизинг, рассрочка, MDM)
    ud = sh("dumpsys user")
    # Только блок пользователя 0: до следующей строки того же или меньшего отступа.
    # Иначе в него попадал список «Guest restrictions» (ограничения ГОСТЕВОГО режима: no_sms,
    # no_outgoing_calls…) — он есть на любом телефоне и не означает блокировку.
    u0 = re.search(r"^( *)UserInfo\{0:.*\n(?:\1 +\S.*\n?|\s*\n)*", ud, re.M)
    if u0:
        found = sorted(set(re.findall(r"\b(no_[a-z_]+|disallow_[a-z_]+)\b", u0.group(0))))
        for r in found:
            st = BAD if r in RESTRICTIONS_BAD else WARN
            rows.append((st, "Ограничение системы", f"{r} — {RESTRICTION_NAMES.get(r, 'ограничение администратора')}"))
            (bad if st == BAD else warn).append(r)
    else:   # блок владельца не нашёлся (пустой ответ или другой формат) — ограничения не проверены
        unknown.append("ограничения")

    # 5. Состояние предустановленного контроллера Device Lock (для справки)
    for p in DLC_PACKAGES:
        if p in pkgs:
            state = "отключён (рассрочки нет или она закрыта)" if p in pkgs_disabled else "есть в системе (стоит на всех Android 14+)"
            rows.append((INFO, "Контроллер Device Lock", state))
            break

    # Итог — всегда
    if bad:
        rows.insert(0, (BAD, "Рассрочка / лизинг / блокировка",
                        "ОБНАРУЖЕНО: " + ", ".join(dict.fromkeys(bad))))
    elif warn:
        rows.insert(0, (WARN, "Рассрочка / лизинг / блокировка",
                        "Есть признаки ограничений: " + ", ".join(dict.fromkeys(warn))))
    elif unknown:
        rows.insert(0, (WARN, "Рассрочка / лизинг / блокировка",
                        "Не удалось проверить: " + ", ".join(unknown) + ". Проверьте вручную."))
    else:
        rows.insert(0, (OK, "Рассрочка / лизинг / блокировка",
                        "Не обнаружено (роль кредитора, служба Device Lock, режим киоска, ограничения)"))
    return rows




# ------------------------------------------------ железо: батарея, ремонт ---
MODEL_PREFIX = {
    "M": (OK, "Новый, розничная продажа"),
    "F": (WARN, "ВОССТАНОВЛЕННЫЙ (refurbished) — продан Apple/оператором как восстановленный"),
    "N": (WARN, "ЗАМЕНА по гарантии — выдан Apple вместо сломанного"),
    "P": (INFO, "Персонализированный (гравировка)"),
    "3": (WARN, "Демо / выставочный образец"),
}


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


async def iphone_hardware(lockdown, v):
    rows = []
    # Модель: M/F/N/P
    model = str(v.get("ModelNumber", ""))
    region = str(v.get("RegionInfo", ""))
    if model:
        st, txt = MODEL_PREFIX.get(model[:1], (INFO, "Неизвестный тип"))
        rows.append((st, "Тип устройства", f"{model}{region} — {txt}"))
    else:
        rows.append(unk("Тип устройства", "Настройки → Основные → Об этом устройстве → «Номер модели». Первая буква: "
                                          "M — новый, F — восстановленный, N — замена по гарантии, P — с гравировкой"))

    # Память
    try:
        du = await _t(lockdown.get_value(domain="com.apple.disk_usage"))
        total = _num(du.get("TotalDiskCapacity"))
        free = _num(du.get("AmountDataAvailable"))
        if total:
            gb = total / 1e9
            nominal = min([16, 32, 64, 128, 256, 512, 1024, 2048], key=lambda x: abs(x - gb))
            txt = f"{nominal} ГБ"
            if free is not None:
                txt += f" (свободно {free / 1e9:.0f} ГБ)"
            rows.append((INFO, "Память", txt))
    except Exception:
        total = None
    if not total:
        rows.append(unk("Память", "Настройки → Основные → Хранилище iPhone", INFO))

    # Батарея
    try:
        from pymobiledevice3.services.diagnostics import DiagnosticsService
        bat = await _t(DiagnosticsService(lockdown=lockdown).get_battery()) or {}
    except Exception as e:
        bat = {}
    ibat_how = "Настройки → Аккумулятор → Состояние аккумулятора → «Максимальная ёмкость»"
    if not bat:
        rows.append(unk("Здоровье АКБ", ibat_how + ". Ниже 80% — нужна замена"))
        rows.append(unk("Циклы зарядки", "Настройки → Аккумулятор → Состояние аккумулятора → «Количество циклов» "
                                         "(показывается на iPhone 15 и новее)", INFO))
        rows.append(unk("Зарядка по кабелю", "подключите зарядку и посмотрите, появился ли значок молнии"))
    if bat:
        bd = bat.get("BatteryData") or {}
        design = _num(bat.get("DesignCapacity") or bd.get("DesignCapacity"))
        nominal = _num(bat.get("NominalChargeCapacity") or bd.get("NominalChargeCapacity"))
        raw_max = _num(bat.get("AppleRawMaxCapacity") or bd.get("MaximumFCC"))
        pct = _num(bd.get("MaximumCapacityPercent"))
        if pct is None and design:
            cap = nominal or raw_max
            pct = round(cap / design * 100) if cap else None
        cycles = _num(bat.get("CycleCount") or bd.get("CycleCount"))
        if pct is not None:
            st = OK if pct >= 85 else (WARN if pct >= 80 else BAD)
            note = "" if pct >= 85 else (" — скоро замена" if pct >= 80 else " — НУЖНА ЗАМЕНА АКБ")
            rows.append((st, "Здоровье АКБ", f"{pct:.0f}%{note}"))
        else:
            rows.append(unk("Здоровье АКБ", ibat_how + ". Ниже 80% — нужна замена"))
        if design:
            cur = nominal or raw_max
            rows.append((INFO, "Ёмкость АКБ", f"{cur:.0f} из {design:.0f} мА·ч (заводская)" if cur else f"{design:.0f} мА·ч"))
        if cycles is not None:
            st = OK if cycles < 500 else (WARN if cycles < 1000 else BAD)
            rows.append((st, "Циклы зарядки", f"{cycles:.0f}"))
        else:
            rows.append(unk("Циклы зарядки", "Настройки → Аккумулятор → Состояние аккумулятора → «Количество "
                                             "циклов» (показывается на iPhone 15 и новее)", INFO))
        temp = _num(bat.get("Temperature"))
        if temp:
            rows.append((INFO, "Температура АКБ", f"{temp / 100:.1f} °C"))
        serial = bat.get("Serial") or bd.get("Serial")
        if serial:
            rows.append((INFO, "Серийный № АКБ", str(serial)))
        elif design:
            rows.append((WARN, "Серийный № АКБ", "Не читается — возможна неоригинальная батарея"))
        # Признак замены батареи: почти нет циклов, 100% здоровья, но телефон не новый
        if cycles is not None and pct is not None and cycles < 30 and pct >= 99 and model[:1] == "M":
            rows.append((WARN, "Признак замены АКБ",
                         "Мало циклов и 100% — если телефону больше полугода, батарею меняли. Проверьте «Историю деталей»."))
        chg = bat.get("ExternalConnected")
        if chg is not None:
            rows.append((OK if chg else INFO, "Зарядка по кабелю",
                         "Идёт (разъём работает)" if chg else "Не определяется — проверьте разъём/кабель"))
        else:
            rows.append(unk("Зарядка по кабелю", "подключите зарядку и посмотрите, появился ли значок молнии"))
    try:
        rows.extend(await iphone_repairs(lockdown, bat))
    except Exception as e:
        rows.append((INFO, "Ремонт / замена деталей", f"Не удалось проверить ({e}). Смотрите "
                                                      "Настройки → Основные → Об этом устройстве"))
    return rows


def android_hardware(adb, serial, sh, prop):
    rows = []
    # Батарея
    db = sh("dumpsys battery")
    def g(key):
        m = re.search(rf"^\s*{key}\s*[:=]\s*(-?\d+)", db, re.M | re.I)
        return int(m.group(1)) if m else None
    level, temp, volt, health = g("level"), g("temperature"), g("voltage"), g("health")
    if level is not None:
        rows.append((INFO, "Заряд", f"{level}%"))
    else:
        rows.append(unk("Заряд", "посмотрите процент в строке состояния телефона", INFO))
    hmap = {2: (OK, "Хорошее"), 3: (BAD, "Перегрев"), 4: (BAD, "Неисправна"), 5: (BAD, "Перенапряжение"),
            6: (WARN, "Ошибка"), 7: (WARN, "Холодная")}
    bat_how = ("Samsung: приложение Samsung Members → Поддержка → Диагностика телефона → Состояние батареи. "
               "Другие: Настройки → Батарея → Состояние батареи")
    if health in hmap:
        rows.append((hmap[health][0], "Состояние АКБ (система)", hmap[health][1]))
    else:
        rows.append(unk("Состояние АКБ (система)", bat_how))
    def first(*keys):
        for k in keys:
            val = g(k)
            if val is not None:
                return val
        return None

    asoc = first("mSavedBatteryAsoc", "battery_asoc", "mBatteryAsoc")
    if asoc is not None and not 0 < asoc <= 100:
        asoc = None
    if asoc is not None:
        st = OK if asoc >= 85 else (WARN if asoc >= 80 else BAD)
        rows.append((st, "Здоровье АКБ", f"{asoc}%"))
    cycles = first("Cycle count", "cycle_count")
    if cycles is None:
        usage = g("mSavedBatteryUsage")
        if usage is not None:
            cycles = usage // 100  # Samsung хранит циклы ×100 (1500 = 15 циклов)
    if cycles is None:
        for f in ("/sys/class/power_supply/battery/cycle_count", "/sys/class/power_supply/battery/battery_cycle"):
            out = sh(f"cat {f} 2>/dev/null")
            if out.strip().isdigit():
                cycles = int(out.strip())
                break
    if cycles is not None:
        st = OK if cycles < 500 else (WARN if cycles < 1000 else BAD)
        rows.append((st, "Циклы зарядки", str(cycles)))
    else:
        rows.append(unk("Циклы зарядки", "телефон не отдаёт число циклов по кабелю. Samsung (One UI 6.1+): "
                                         "Настройки → Обслуживание устройства → Батарея → Сведения о батарее → "
                                         "«Количество циклов»", INFO))
    if asoc is None:
        rows.append(unk("Здоровье АКБ", bat_how))
    if temp:
        rows.append((INFO, "Температура АКБ", f"{temp / 10:.1f} °C"))
    else:
        rows.append(unk("Температура АКБ", "телефон не отдал — на приём не влияет, если корпус не горячий", INFO))
    if volt:
        rows.append((INFO, "Напряжение АКБ", f"{volt / 1000:.2f} В" if volt > 100 else f"{volt} В"))
    else:
        rows.append(unk("Напряжение АКБ", "телефон не отдал — на приём не влияет", INFO))
    usb = re.search(r"(USB|AC) powered:\s*true", db)
    wireless = re.search(r"Wireless powered:\s*true", db)
    if usb:
        rows.append((OK, "Зарядка по кабелю", "Идёт (разъём работает)"))
    elif wireless:
        rows.append((INFO, "Зарядка по кабелю", "Сейчас идёт беспроводная зарядка — разъём проверьте вручную"))
    elif db.strip():
        rows.append((WARN, "Зарядка по кабелю", "Не идёт — проверьте разъём"))
    else:
        rows.append(unk("Зарядка по кабелю", "подключите зарядку и посмотрите, появился ли значок молнии"))

    # Вмешательство в систему (root / разблокировка / Knox)
    vb = prop("ro.boot.verifiedbootstate")
    if vb:
        rows.append((OK if vb == "green" else BAD, "Загрузчик",
                     "Заблокирован (заводской)" if vb == "green" else f"{vb} — РАЗБЛОКИРОВАН / прошивался"))
    dl_how = ("выключите телефон, зажмите обе кнопки громкости и подключите кабель к компьютеру — на синем экране "
              "смотрите строки «OEM LOCK» и «WARRANTY VOID». Выйти: громкость вниз + питание 7 секунд")
    if not vb:
        rows.append(unk("Загрузчик", dl_how + ". Должно быть OEM LOCK: ON"))
    maker = (prop("ro.product.manufacturer") + prop("ro.product.brand")).lower().strip()
    # производитель не прочитался — проверяем как Samsung: строки Knox покажут «не удалось узнать», а не «не Samsung»
    is_samsung = "samsung" in maker or not maker
    wb = prop("ro.boot.warranty_bit")
    if not wb and is_samsung:
        rows.append(unk("Knox Warranty", dl_how + ". Должно быть WARRANTY VOID: 0x0"))
    elif not wb:
        rows.append((INFO, "Knox Warranty", "Не применяется — это не Samsung"))
    if wb:
        rows.append((OK if wb in ("0", "0x0") else BAD, "Knox Warranty",
                     "0x0 — не вскрывался программно" if wb in ("0", "0x0") else f"{wb} — СРАБОТАЛ (прошивка/root)"))
    # метка в конце отличает «su не найден» от «телефон не ответил» (пустой ответ — это не «Нет»)
    su = sh("which su 2>/dev/null; ls /system/xbin/su /sbin/su /su/bin/su 2>/dev/null; echo ROOTCHK")
    if "ROOTCHK" not in su:
        rows.append(unk("Root-права", "поищите на телефоне приложения Magisk, SuperSU, KernelSU — их быть не должно"))
    else:
        found = su.replace("ROOTCHK", "").strip()
        rows.append((BAD if found else OK, "Root-права", "ЕСТЬ" if found else "Нет"))

    # Память и экран
    df = sh("df -h /data 2>/dev/null | tail -1")
    parts = df.split()
    if len(parts) >= 4:
        rows.append((INFO, "Память", f"{parts[1]} (свободно {parts[3]})"))
    else:
        rows.append(unk("Память", "Настройки → Обслуживание устройства → Память (или Настройки → Хранилище)", INFO))
    size = re.search(r"Physical size:\s*(\S+)", sh("wm size"))
    if size:
        rows.append((INFO, "Разрешение экрана", size.group(1)))
    else:
        rows.append(unk("Разрешение экрана", "Настройки → Дисплей → Разрешение экрана", INFO))
    rows.extend(android_repairs(sh, prop, db))
    return rows


# ------------------------------------------- ремонт и замена деталей ---
# iPhone: «История деталей» по кабелю не отдаётся, поэтому смотрим то, что доступно:
# проверку подлинности экрана (сертификат дисплея + флаг auth-passed в IORegistry),
# серийники деталей через MobileGestalt (работает только до iOS 17.3), признак сервисной детали.
IPHONE_PARTS = (
    ("Экран", ("PanelSerialNumber", "RawPanelSerialNumber", "ScreenSerialNumber"), True),
    ("Батарея", ("BatterySerialNumber",), True),
    ("Основная камера", ("RearFacingCameraModuleSerialNumber",), False),
    ("Широкоугольная камера", ("RearFacingSuperWideCameraModuleSerialNumber",), False),
    ("Телефото-камера", ("RearFacingTelephotoCameraModuleSerialNumber",), False),
    ("Фронтальная камера", ("FrontFacingCameraModuleSerialNumber",), False),
    ("Face ID", ("FrontFacingIRCameraModuleSerialNumber", "FrontFacingIRStructuredLightProjectorModuleSerialNumber"), False),
    ("Touch ID", ("MesaSerialNumber",), False),
)


def _truthy(v):
    if isinstance(v, (bytes, bytearray)):
        return any(v)
    if isinstance(v, str):
        return v.strip().lower() not in ("", "0", "false", "no")
    return bool(v)


def _find_keys(obj, keys, found=None, depth=0):
    """Ищет ключи в любом месте вложенного ответа IORegistry."""
    found = {} if found is None else found
    if depth > 40:
        return found
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys and k not in found:
                found[k] = v
            _find_keys(v, keys, found, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _find_keys(v, keys, found, depth + 1)
    return found


async def iphone_repairs(lockdown, bat):
    from pymobiledevice3.services.diagnostics import DiagnosticsService
    diag = DiagnosticsService(lockdown=lockdown)
    rows, suspicious, checked = [], [], []

    # 1. Подлинность экрана — тот же механизм, что показывает «Неизвестная деталь»
    screen_auth = None
    try:
        tree = await _t(diag.ioregistry(plane="IODeviceTree")) or {}
        hit = _find_keys(tree, {"auth-passed"})
        if "auth-passed" in hit:
            screen_auth = _truthy(hit["auth-passed"])
    except Exception:
        pass
    if screen_auth is True:
        rows.append((OK, "Экран (проверка Apple)", "Оригинальный — прошёл проверку подлинности"))
        checked.append("экран")
    elif screen_auth is False:
        rows.append((WARN, "Экран (проверка Apple)",
                     "НЕ ПРОШЁЛ проверку подлинности — экран менялся / неоригинальный"))
        suspicious.append("экран")

    # 2. Серийные номера деталей (iOS до 17.3)
    gestalt = None
    try:
        keys = [k for _, ks, _ in IPHONE_PARTS for k in ks] + ["IsServicePart", "mix-n-match-prevention-status"]
        gestalt = await _t(diag.mobilegestalt(keys=keys))
    except Exception:
        gestalt = None   # iOS 17.4+ — Apple закрыла эти данные
    if gestalt:
        missing = []
        for part, ks, must in IPHONE_PARTS:
            sn = next((str(gestalt[k]).strip() for k in ks if gestalt.get(k) not in (None, "", b"")), "")
            if sn:
                checked.append(part.lower())
            elif must:
                missing.append(part)
        if missing:
            rows.append((WARN, "Серийники деталей",
                         "Не читаются: " + ", ".join(missing) + " — признак замены на неоригинал"))
            suspicious += [m.lower() for m in missing]
        if _truthy(gestalt.get("IsServicePart")):
            rows.append((WARN, "Сервисная деталь", "Телефон сообщает о детали, установленной в ремонте"))
            suspicious.append("сервисная деталь")

    # 3. Батарея: серийник в данных АКБ
    bd = (bat or {}).get("BatteryData") or {}
    if bat and not ((bat or {}).get("Serial") or bd.get("Serial")):
        suspicious.append("батарея")
    elif bat:
        checked.append("батарея")

    # Итог — всегда
    if suspicious:
        rows.insert(0, (WARN, "Ремонт / замена деталей",
                        "ЕСТЬ ПРИЗНАКИ: " + ", ".join(dict.fromkeys(suspicious))
                        + ". Сверьте: Настройки → Основные → Об этом устройстве"))
    elif checked:
        rows.insert(0, (OK, "Ремонт / замена деталей",
                        "Признаков не найдено (проверено: " + ", ".join(dict.fromkeys(checked)) + "). "
                        "Полная история — Настройки → Основные → Об этом устройстве"))
    else:
        rows.insert(0, (INFO, "Ремонт / замена деталей",
                        "Эта iOS не отдаёт данные о деталях по кабелю. Откройте на телефоне: "
                        "Настройки → Основные → Об этом устройстве → «История деталей и обслуживания»"))
    return rows


def _parse_date(text):
    """'2023.01.10', '20230110', '2023, 1, 10' → date или None."""
    from datetime import date
    m = re.search(r"(20\d\d)\D{0,3}(\d{1,2})\D{0,3}(\d{1,2})", text or "")
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def android_repairs(sh, prop, db):
    """Samsung/Android: косвенные признаки замены экрана и батареи по датам."""
    rows, suspicious, checked = [], [], []
    made = _parse_date(prop("ril.rfcal_date"))          # дата заводской калибровки телефона (Samsung)
    if made:
        rows.append((INFO, "Телефон произведён", made.strftime("%d.%m.%Y")))

    # Экран: дата производства панели
    panel_raw = ""
    for f in ("/sys/class/lcd/panel/manufacture_date", "/sys/class/lcd/panel/manufacture_code"):
        panel_raw = sh(f"cat {f} 2>/dev/null")
        if _parse_date(panel_raw):
            break
    panel = _parse_date(panel_raw)
    if panel:
        checked.append("экран")
        if made and (panel - made).days > 60:
            rows.append((WARN, "Экран", f"Произведён {panel:%d.%m.%Y} — позже телефона на "
                                        f"{(panel - made).days} дн. Вероятно, экран меняли"))
            suspicious.append("экран")
        else:
            rows.append((OK, "Экран", f"Дата панели {panel:%d.%m.%Y} — совпадает с телефоном"
                         if made else f"Дата панели {panel:%d.%m.%Y}"))

    # Батарея: дата первого включения (Samsung) и «слишком новая» батарея у старого телефона
    m = re.search(r"FirstUseDate\s*[:=]\s*\[?(\d{8})", db)
    first = _parse_date(m.group(1)) if m else None
    if first:
        checked.append("батарея")
        if made and (first - made).days > 365:
            rows.append((WARN, "Батарея (первое включение)",
                         f"{first:%d.%m.%Y} — на {(first - made).days // 30} мес. позже телефона. Возможно, меняли"))
            suspicious.append("батарея")
        else:
            rows.append((INFO, "Батарея (первое включение)", f"{first:%d.%m.%Y}"))
    asoc = re.search(r"mSavedBatteryAsoc\s*[:=]\s*(\d+)", db)
    if made and asoc and int(asoc.group(1)) >= 98 and (datetime.now().date() - made).days > 730:
        rows.append((WARN, "Батарея как новая", f"Здоровье {asoc.group(1)}% у телефона старше 2 лет — "
                                                "вероятно, батарею меняли"))
        suspicious.append("батарея")

    if suspicious:
        rows.insert(0, (WARN, "Ремонт / замена деталей", "ЕСТЬ ПРИЗНАКИ: " + ", ".join(dict.fromkeys(suspicious))))
    elif checked:
        rows.insert(0, (OK, "Ремонт / замена деталей",
                        "Признаков не найдено (проверено: " + ", ".join(dict.fromkeys(checked)) + ")"))
    else:
        rows.insert(0, (INFO, "Ремонт / замена деталей",
                        "Телефон не отдаёт данные о деталях. Проверьте корпус, винты, следы клея; "
                        "Samsung — тест-меню *#0*#"))
    return rows


# ------------------------------------------------- imei.rfs.gov.kz (РФС) ---
RFS_URL = "https://imei.rfs.gov.kz/"

# JS: ждёт поле ввода IMEI, подставляет номер и ставит курсор на капчу.
# Капчу (reCAPTCHA) сотрудник отмечает сам.
RFS_FILL_JS = r"""
(function(imei){
  if (window.__pcFill) return; window.__pcFill = true;
  var userTyped = false;
  document.addEventListener('keydown', function(e){ if (e.isTrusted) userTyped = true; }, true);
  function find(){
    var c = document.querySelectorAll('input[placeholder*="IMEI" i], input[name*="imei" i], input[id*="imei" i]');
    for (var i=0;i<c.length;i++) if (c[i].offsetParent !== null) return c[i];
    var all = document.querySelectorAll('input[type=text], input[type=tel], input[type=number], input:not([type])');
    for (var j=0;j<all.length;j++) if (all[j].offsetParent !== null) return all[j];
    return null;
  }
  function typeIn(el){
    el.focus();
    try { el.select(); } catch(e) {}
    var ok = false;
    try { ok = document.execCommand('insertText', false, imei); } catch(e) {}
    if (!ok || el.value.replace(/\D/g,'') !== imei) {
      var d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      d.set.call(el, imei);
      el.dispatchEvent(new InputEvent('input', {bubbles:true, data: imei, inputType:'insertText'}));
      el.dispatchEvent(new Event('change', {bubbles:true}));
    }
  }
  var banner = document.createElement('div');
  banner.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;background:#1a73e8;color:#fff;font:15px sans-serif;padding:10px;text-align:center';
  banner.textContent = 'Подставляю IMEI ' + imei + '…';
  (document.body || document.documentElement).appendChild(banner);
  var n = 0;
  var t = setInterval(function(){
    n++;
    if (userTyped || n > 60) { clearInterval(t); return; }   // ~30 секунд, пока сайт «успокоится»
    var el = find();
    if (!el) return;
    if (el.value.replace(/\D/g,'') !== imei) typeIn(el);
    if (el.value.replace(/\D/g,'') === imei)
      banner.textContent = 'IMEI ' + imei + ' вписан. Нажмите «Проверить» (Тексеру). Если появится «Я не робот» — отметьте.';
    else
      banner.textContent = 'Не получилось вписать IMEI автоматически — нажмите в поле и Ctrl+V (номер скопирован).';
  }, 500);
  try { navigator.clipboard.writeText(imei); } catch(e) {}
})(%s);
"""


def luhn_ok(imei):
    if not re.fullmatch(r"\d{15}", imei or ""):
        return False
    total = 0
    for i, ch in enumerate(imei[:14]):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            d = d - 9 if d > 9 else d
        total += d
    return (10 - total % 10) % 10 == int(imei[14])


def run_rfs_windows(imeis):
    """Отдельный процесс: окна сайта РФС, по одному на каждый IMEI."""
    import json
    import webview  # pywebview
    wins = []
    for n, imei in enumerate(imeis):
        w = webview.create_window(f"РФС — проверка IMEI {n + 1}: {imei}", RFS_URL,
                                  width=900, height=760, x=40 + n * 60, y=40 + n * 40)
        js = RFS_FILL_JS % json.dumps(imei)
        w.events.loaded += (lambda win=w, code=js: win.evaluate_js(code))
        wins.append(w)
    webview.start()


def open_rfs(imeis):
    imeis = [i for i in imeis if i]
    if not imeis:
        return "Введите хотя бы один IMEI."
    bad = [i for i in imeis if not luhn_ok(i)]
    if bad:
        return "Неверный IMEI (должно быть 15 цифр): " + ", ".join(bad)
    if ensure_module("webview", "pywebview"):
        import webbrowser
        webbrowser.open(RFS_URL)
        return "Модуль pywebview не установлен — сайт открыт в браузере, вставьте IMEI вручную."
    kw = {"creationflags": 0x08000000} if IS_WIN else {}
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--rfs", *imeis], **kw)
    return ""


def android_imeis(adb, serial):
    """Пытается прочитать IMEI на Android. На новых версиях Android может не отдать."""
    found = []
    cmds = ["service call iphonesubinfo 1 s16 com.android.shell",
            "service call iphonesubinfo 4 i32 1 s16 com.android.shell",
            "service call iphonesubinfo 3 i32 1 s16 com.android.shell"]
    for c in cmds:
        try:
            out = adb_run(adb, "-s", serial, "shell", c, timeout=8)
        except Exception:
            continue
        digits = "".join(re.findall(r"'([^']*)'", out)).replace(".", "")
        digits = re.sub(r"\D", "", digits)
        m = re.search(r"\d{15}", digits)
        if m and luhn_ok(m.group()) and m.group() not in found:
            found.append(m.group())
    return found


# -------------------------------------------------------------------- GUI ---
import tkinter.font as tkfont

# Палитра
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
    # тёмные оттенки для ТЕКСТА статуса (контраст ≥ 4,5:1 на белом и на своём светлом фоне);
    # яркие OK/WARN/BAD остаются для кружков, значков и рамок
    OK + "_text": "#15803D", WARN + "_text": "#B45309", BAD + "_text": "#B91C1C", INFO + "_text": "#475569",
    OK + "_line": "#9BE3B6", WARN + "_line": "#F7D39A", BAD + "_line": "#F8B4B4", INFO + "_line": "#E2E8F0",
}
FONT = "Segoe UI" if IS_WIN else ("Helvetica Neue" if sys.platform == "darwin" else "DejaVu Sans")
FONT_H = FONT
MONO = "Consolas" if IS_WIN else ("Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono")
SCALE = 1.0
ICONS = {OK: "✔", WARN: "!", BAD: "✖", INFO: "•"}   # для текстового отчёта
GLYPH = {OK: "✓", WARN: "!", BAD: "✕", INFO: "i"}
SEVERITY = {BAD: 0, WARN: 1, OK: 2, INFO: 3}
# Плитки «главное» в карточке итога: (название, слова в названии строки)
TILES = (
    ("Рассрочка", ("knox guard", "рассрочка", "кредитор", "device lock", "киоск", "ограничение системы")),
    ("Управление", ("device owner", "администратор", "mdm", "профил", "супервизия", "dep ", "приложение управления")),
    ("Аккаунты", ("аккаунт", "локатор", "активация")),
    ("Батарея", ("здоровье акб", "состояние акб", "циклы", "признак замены")),
    ("Система", ("загрузчик", "knox warranty", "root")),
)

PAGES = (("◉", "Автопроверка", "Блокировки, MDM, рассрочка, батарея и данные устройства"),
         ("☰", "Ручные тесты", "Отметьте каждый пункт после проверки руками"),
         ("#", "IMEI в базе РФС", "imei.rfs.gov.kz — регистрация телефона в Казахстане"),
         ("≡", "Журнал", "Все проверенные телефоны: поиск по IMEI, модели и серийному номеру"),
         ("i", "Лицензия", "Версия программы, ключ и код этого компьютера"))

HOWTO = (
    ("iPhone", ["Подключите кабелем и разблокируйте экран",
                "Нажмите «Доверять этому компьютеру» и введите код-пароль",
                "Нажмите «Проверить телефон» слева"],
     "Если на компьютере нет службы Apple, программа предложит установить её сама." if IS_WIN else ""),
    ("Android / Samsung", ["Настройки → О телефоне → 7 раз нажмите «Номер сборки»",
                           "Параметры разработчика → включите «Отладка по USB»",
                           "Подключите кабель и нажмите «Разрешить» на телефоне"],
     "Samsung не виден при включённой отладке — установите на компьютер «Samsung USB Driver "
     "for Mobile Phones»." if IS_WIN else ""),
)

# Пустой экран: что проверит программа (те же пять тем, что плитки итога)
CHECKS = (("Рассрочка", "Knox Guard, Device Lock, кредит"),
          ("Управление", "MDM, DEP, профили"),
          ("Аккаунты", "Google, Samsung, Локатор"),
          ("Батарея", "здоровье, циклы, зарядка"),
          ("Система", "загрузчик, root, ремонт"))

RFS_STEPS = ("Нажмите «Открыть сайт РФС» — на каждый IMEI откроется своё окно.",
             "Номер впишется сам. Если появится «Я не робот» — отметьте галочку.",
             "Нажмите «Тексеру / Проверить» и посмотрите статус регистрации.")

# Ручные тесты: (название, что делать)
MANUAL_TESTS = [
    ("Face ID / Touch ID / отпечаток",
     "iPhone: Настройки → Face ID и код-пароль → «Альтернативный внешний вид» — должно начать сканировать. "
     "«Face ID недоступен» = поломка/ремонт. Android: добавить отпечаток в настройках."),
    ("True Tone (родной экран)",
     "iPhone: Пункт управления → удерживать яркость. Нет кнопки True Tone (на iPhone 8+) = экран меняли."),
    ("Экран: пиксели и полосы",
     "Откройте белую, чёрную и цветную картинку на весь экран: нет точек, полос, жёлтых пятен, засветов. "
     "Samsung: наберите *#0*# — встроенные тесты экрана, тача, динамиков и датчиков."),
    ("Тач по всему экрану",
     "Зажмите иконку и проведите по всем углам и краям — иконка не должна «отпускаться»."),
    ("Нижний динамик",
     "Включите музыку/видео на полную громкость: без хрипа и треска."),
    ("Разговорный динамик",
     "Позвоните (например 6006/611) и послушайте у уха."),
    ("Микрофоны",
     "Запишите видео на основную и на фронтальную камеру, прослушайте звук. Запишите голос в диктофон."),
    ("Камеры и вспышка",
     "Проверьте все объективы (0.5×, 1×, 3×), фронталку, автофокус вблизи, фонарик. Нет пятен и дрожания."),
    ("Кнопки",
     "Громкость +/–, питание, бесшумный режим / Action. Чёткий щелчок, без залипания."),
    ("Вибрация", "Переключите бесшумный режим или позвоните на телефон."),
    ("Датчик приближения", "Во время звонка закройте верх экрана рукой — экран должен погаснуть."),
    ("Связь: SIM, звонок, интернет", "Вставьте SIM, позвоните, проверьте мобильный интернет."),
    ("Wi-Fi и Bluetooth", "Подключитесь к Wi-Fi, включите Bluetooth и найдите устройства."),
    ("Беспроводная зарядка", "Если поддерживается — положите на беспроводную зарядку."),
    ("Корпус и следы влаги",
     "Сколы, вмятины, люфт стекла, следы вскрытия. Индикатор влаги в лотке SIM (красный = была вода)."),
]

# Группы ручных тестов: (название, сколько тестов подряд из MANUAL_TESTS)
MANUAL_GROUPS = (("Экран и биометрия", 4), ("Звук", 3), ("Камеры, кнопки, датчики", 4),
                 ("Связь и зарядка", 3), ("Корпус", 1))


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
_FONTS = {}


def _measure(spec, text):
    """Ширина текста в px. Замер в Tk медленный (~5–10 мс), поэтому кэшируем."""
    key = (spec, text)
    if key not in _FONTS:
        f = _FONTS.get(spec) or _FONTS.setdefault(spec, tkfont.Font(font=spec))
        _FONTS[key] = f.measure(text)
    return _FONTS[key]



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


def draw_round(cv, x, y, w, h, r, fill, border=None, bg=None, tag="shape", bw=None):
    """Скруглённый прямоугольник со сглаженными углами и рамкой (по умолчанию 1 px)."""
    border = border or fill
    bg = bg or cv.cget("bg")
    x, y, w, h = int(x), int(y), int(w), int(h)
    r = int(max(1, min(r, w // 2, h // 2)))
    bw = (bw or px(1)) if border != fill else 0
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


def disc(master, size, fill, text="", fg="#FFFFFF", font=None):
    """Круг с текстом/значком."""
    S = px(size)
    c = _canvas(master, S, S)
    draw_round(c, 0, 0, S, S, S // 2, fill)
    if text:
        c.create_text(S / 2, S / 2, text=text, fill=fg, font=font or (FONT, 10, "bold"))
    return c


def badge(master, st, size=26):
    return disc(master, size, T[st + "_tint"], GLYPH[st], fg=T[st], font=(FONT, 10, "bold"))


def pill(master, text, fg, fill, border=None, font=None, h=24, padx=10):
    font = font or (FONT, 9, "bold")
    H = px(h)
    W = _measure(font, text) + 2 * px(padx)
    c = _canvas(master, W, H)
    draw_round(c, 0, 0, W, H, H // 2, fill, border)
    c.create_text(W / 2, H / 2, text=text, fill=fg, font=font)
    return c


def tile(master, col, top, bottom, line=None, gap=8):
    """Плитка в ряду: две подписи в рамке. Возвращает (рамка, верхняя подпись, нижняя подпись)."""
    master.columnconfigure(col, weight=1, uniform="tile")
    t = tk.Frame(master, bg=T["card"], highlightthickness=max(1, px(1)), highlightbackground=line or T["line"],
                 padx=px(12), pady=px(10))
    t.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else px(gap), 0))
    a = tk.Label(t, text=top, fg=T["muted"], bg=T["card"], font=(FONT, 9), anchor="w", justify="left")
    a.pack(anchor="w")
    b = tk.Label(t, text=bottom, fg=T["text"], bg=T["card"], font=(FONT, 10, "bold"), anchor="w", justify="left")
    b.pack(anchor="w", pady=(px(2), 0))
    return t, a, b


class App:
    def __init__(self, root):
        _setup_fonts(root)
        self.root = root
        root.title("PhoneCheck — проверка телефона")
        root.geometry(f"{px(1180)}x{px(820)}")
        root.minsize(px(980), px(700))
        root.configure(bg=T["bg"])
        self.q = queue.Queue()
        self.report = []
        self.verdict_text = ""
        self.busy = False
        self.cur = 0
        self.imei1, self.imei2 = tk.StringVar(), tk.StringVar()
        self._setup_style()
        self._build_sidebar()

        main = tk.Frame(root, bg=T["bg"])
        main.pack(side="left", fill="both", expand=True)
        head = tk.Frame(main, bg=T["bg"])
        head.pack(fill="x", padx=px(36), pady=(px(28), px(16)))
        self.page_title = tk.Label(head, text="", fg=T["text"], bg=T["bg"], font=(FONT_H, 20, "bold"))
        self.page_title.pack(anchor="w")
        self.page_sub = tk.Label(head, text="", fg=T["muted"], bg=T["bg"], font=(FONT, 10))
        self.page_sub.pack(anchor="w", pady=(px(2), 0))

        self.pages = [Scroll(main) for _ in PAGES]
        self.auto, self.man, self.rfs_box, self.jour_box, self.lic_box = (p.inner for p in self.pages)
        self.manual, self._built = [], False
        self.entry = None            # строка журнала текущей проверки
        self.lic = license_state()
        self._lic_badge()
        self._build_placeholder()
        # у таблицы журнала своя прокрутка — страницу под ней не двигаем
        root.bind_all("<MouseWheel>", lambda e: None if isinstance(e.widget, ttk.Treeview)
                      else self.pages[self.cur].wheel(e))
        # Клавиатура: F5 — проверить, Ctrl+S — сохранить отчёт, Ctrl+1/2/3 — разделы
        root.bind("<F5>", lambda e: self.start())
        root.bind("<Control-s>", lambda e: self.save())
        root.bind("<Control-S>", lambda e: self.save())
        for i in range(len(PAGES)):
            root.bind(f"<Control-Key-{i + 1}>", lambda e, k=i: self.select_tab(k))
        # новая версия ищется в фоне; нет интернета — программа просто работает дальше
        threading.Thread(target=lambda: self.q.put(("update", check_update())), daemon=True).start()
        self.select_tab(0)
        root.after(100, self.poll)
        # Окно показывается сразу; остальные разделы достраиваются, когда оно уже на экране
        root.after(400, self._build_rest)
        # Библиотека для iPhone грузится заранее — первая проверка начнётся быстрее
        threading.Thread(target=self._preload, daemon=True).start()

    def _build_rest(self):
        if not self._built:
            self._built = True
            self._build_manual()
            self._build_rfs()
            self._build_journal()
            self._build_license()

    @staticmethod
    def _preload():
        try:
            import pymobiledevice3.lockdown  # noqa: F401
            import pymobiledevice3.services.mobile_config  # noqa: F401
            import pymobiledevice3.services.diagnostics  # noqa: F401
        except Exception:
            pass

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
                     lightcolor="#CBD5E1", darkcolor="#CBD5E1", gripcount=0, width=px(8), arrowsize=px(8),
                     relief="flat")
        st.map("Slim.Vertical.TScrollbar", background=[("active", "#94A3B8")])
        # та же раскладка, что у Slim, но ползунок цвета фона — полоса «исчезает» без сдвига содержимого
        st.layout("Hidden.Vertical.TScrollbar", st.layout("Slim.Vertical.TScrollbar"))
        st.configure("Hidden.Vertical.TScrollbar", troughcolor=T["bg"], background=T["bg"], bordercolor=T["bg"],
                     lightcolor=T["bg"], darkcolor=T["bg"], gripcount=0, width=px(8), arrowsize=px(8),
                     relief="flat")
        st.map("Hidden.Vertical.TScrollbar", background=[("active", T["bg"])])
        st.configure("Journal.Treeview", background=T["card"], fieldbackground=T["card"], foreground=T["text"],
                     rowheight=px(30), font=(FONT, 10), borderwidth=0, relief="flat")
        st.configure("Journal.Treeview.Heading", background=T["field"], foreground=T["muted"],
                     font=(FONT, 9, "bold"), relief="flat", borderwidth=0, padding=(px(8), px(7)))
        st.map("Journal.Treeview", background=[("selected", T["accent_softer"])],
               foreground=[("selected", T["text"])])
        st.map("Journal.Treeview.Heading", background=[("active", T["field"])])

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
        draw_round(logo, px(14), px(8), px(14), px(26), px(4), T["accent"], "#FFFFFF", tag="phone")
        logo.create_line(px(18), px(29), px(24), px(29), fill="#FFFFFF", width=max(1, px(2)), capstyle="round")
        logo.pack(side="left")
        tb = tk.Frame(top, bg=T["side"])
        tb.pack(side="left", padx=(px(12), 0))
        tk.Label(tb, text="PhoneCheck", fg="#FFFFFF", bg=T["side"], font=(FONT_H, 15, "bold")).pack(anchor="w")
        tk.Label(tb, text="проверка перед залогом", fg=T["side_muted"], bg=T["side"],
                 font=(FONT, 9)).pack(anchor="w")

        act = tk.Frame(side, bg=T["side"])
        act.pack(fill="x", padx=px(20), pady=(px(30), 0))
        self.btn = RoundButton(act, "▶   Проверить телефон", self.start, kind="primary", big=True, width=inner)
        self.btn.pack()
        RoundButton(act, "Сохранить отчёт", self.save, kind="side", width=inner).pack(pady=(px(10), 0))

        tk.Label(side, text="РАЗДЕЛЫ", fg=T["side_muted"], bg=T["side"], font=(FONT, 8, "bold")).pack(
            anchor="w", padx=px(26), pady=(px(30), px(8)))
        self.nav = []
        for i, (icon, name, _) in enumerate(PAGES):
            n = NavItem(side, icon, name, lambda k=i: self.select_tab(k), W - px(24))
            n.pack(padx=px(12), pady=px(2))
            self.nav.append(n)

        bottom = tk.Frame(side, bg=T["side"])
        bottom.pack(side="bottom", fill="x", padx=px(20), pady=(0, px(22)))
        self.upd_box = tk.Frame(bottom, bg=T["side"])   # сюда встаёт кнопка «Обновить», когда вышла новая версия
        self.upd_box.pack(fill="x")
        self.upd_info = self.upd_btn = None
        help_ = Card(bottom, fill=T["side_hover"], border=T["side_line"], radius=12, padx=16, pady=14)
        help_.pack(fill="x")
        tk.Label(help_.body, text="Быстрые клавиши", fg=T["side_text"], bg=T["side_hover"],
                 font=(FONT, 9, "bold")).pack(anchor="w", pady=(0, px(8)))
        for key, txt in (("F5", "проверить телефон"), ("Ctrl + S", "сохранить отчёт"), ("Ctrl + 1…5", "разделы")):
            r = tk.Frame(help_.body, bg=T["side_hover"])
            r.pack(fill="x", pady=px(2))
            tk.Label(r, text=key, fg="#FFFFFF", bg=T["side_line"], font=(FONT, 8, "bold"), width=10,
                     pady=px(2)).pack(side="left")
            tk.Label(r, text=txt, fg=T["side_muted"], bg=T["side_hover"], font=(FONT, 9), anchor="w").pack(
                side="left", padx=(px(10), 0))
        st_row = tk.Frame(bottom, bg=T["side"])
        st_row.pack(fill="x", pady=(px(14), 0))
        self.status_dot = _canvas(st_row, px(10), px(10))
        self.status_dot.pack(side="left")
        self.status = tk.Label(st_row, text="Готов к проверке", fg=T["side_text"], bg=T["side"], font=(FONT, 9))
        self.status.pack(side="left", padx=(px(8), 0))
        tk.Label(st_row, text="v" + VERSION, fg=T["side_muted"], bg=T["side"], font=(FONT, 8)).pack(side="right")
        self.set_dot("#64748B")

    # ---------- обновление программы ----------
    def _offer_update(self, info):
        if not info or self.upd_btn:
            return
        self.upd_info = info
        self.upd_btn = RoundButton(self.upd_box, f"Обновить до {info[0]}", self._do_update, kind="primary",
                                   width=px(268) - px(40))
        self.upd_btn.pack(pady=(0, px(10)))

    def _do_update(self):
        if self.busy:
            return
        self.upd_btn.set_text("Скачиваю обновление…")
        self.upd_btn.disable()
        sha = self.upd_info[1]
        threading.Thread(target=lambda: self.q.put(("updated", install_update(sha))), daemon=True).start()

    def _update_done(self, err):
        if err:
            self.upd_btn.set_text(f"Обновить до {self.upd_info[0]}")
            self.upd_btn.enable()
            messagebox.showerror("Обновление", err)
            return
        messagebox.showinfo("Обновление", f"Установлена версия {self.upd_info[0]}. Программа перезапустится."
                            + (f"\n\nЧто нового: {self.upd_info[2]}" if self.upd_info[2] else ""))
        kw = {"creationflags": 0x08000000} if IS_WIN else {}
        subprocess.Popen([sys.executable, str(Path(__file__).resolve())], **kw)
        self.root.destroy()

    # ---------- служба Apple ----------
    def start_apple(self, fn=install_apple_service):
        if self.busy:
            return
        self.busy = True
        self.btn.disable()
        self.apple_btn.disable()
        self.apple_note.configure(text="Устанавливаю… Ответьте «Да» на запрос Windows.")
        self.set_dot("#F59E0B")
        threading.Thread(target=lambda: self.q.put(("apple", fn(self.log))), daemon=True).start()

    def _apple_done(self, res):
        st, text = res
        self.busy = False
        self.btn.enable()
        self.trace(f"Установка компонента: {text}")
        if st == OK:
            self.status.configure(text=text)
            self.start()
            return
        self.set_dot(T[st])
        if self.apple_note is not None and self.apple_note.winfo_exists():
            self.apple_note.configure(text=text)
            self.apple_btn.enable()
            self.pages[0].refresh()

    # ---------- активация iPhone после сброса ----------
    def _activation_card(self):
        page = self.pages[0]
        bg = T["accent_soft"]
        c = Card(self.auto, fill=bg, border=T["accent_softer"], padx=26, pady=20)
        c.pack(fill="x", pady=(px(16), 0))
        self.act_card = c
        tk.Label(c.body, text="iPhone не активирован (экран «Привет»)", fg=T["text"], bg=bg,
                 font=(FONT_H, 13, "bold")).pack(anchor="w")
        lb = tk.Label(c.body, text="Программа может активировать его по кабелю через сервер Apple — так же, как iTunes. "
                      "Интернет берётся с компьютера, Wi‑Fi на телефоне не нужен. Если телефон привязан к чужому "
                      "Apple ID, Apple откажет, и программа покажет блокировку активации.",
                      fg=T["text"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        lb.pack(fill="x", pady=(px(4), px(14)))
        page.wrap.append((lb, px(90)))
        act = tk.Frame(c.body, bg=bg)
        act.pack(fill="x")
        self.act_btn = RoundButton(act, "Активировать iPhone", self.start_activation, kind="primary")
        self.act_btn.pack(side="left")
        self.act_note = tk.Label(act, text="", fg=T["muted"], bg=bg, font=(FONT, 10, "bold"), justify="left",
                                 anchor="w")
        self.act_note.pack(side="left", padx=(px(14), 0))
        page.wrap.append((self.act_note, px(330)))

    def start_activation(self):
        if self.busy:
            return
        self.busy = True
        self.btn.disable()
        self.act_btn.disable()
        self.act_note.configure(text="Связываюсь с Apple, до 1–2 минут…", fg=T["muted"])
        self.set_dot("#F59E0B")
        threading.Thread(target=lambda: self.q.put(("act", activate_iphone(self.log))), daemon=True).start()

    def _activation_done(self, res):
        st, text = res
        self.busy = False
        self.btn.enable()
        self.trace(f"Активация iPhone: {text}")
        if st == OK:   # активирован — проверяем заново: теперь видны DEP и профили
            self.status.configure(text="iPhone активирован")
            self.start()
            return
        self.report.append(f"[{ICONS[st]}] Активация iPhone: {text}")
        self.set_dot(T[st])
        if st == BAD:
            self.verdict_text = "Блокировка активации (iCloud)"
            self.nav[0].set_badge("!", tone=BAD)
        if self.act_note.winfo_exists():
            self.act_note.configure(text=text, fg=T[st + "_text"])
            self.act_card.set_border(T[st + "_line"])
            self.act_btn.enable()
            self.pages[0].refresh()

    def set_dot(self, color):
        c = self.status_dot
        c.delete("all")
        S = px(10)
        draw_round(c, 0, 0, S, S, S // 2, color)

    def select_tab(self, k):
        if k:
            self._build_rest()
        self.cur = k
        for i, (n, p) in enumerate(zip(self.nav, self.pages)):
            n.set_active(i == k)
            if i == k:
                p.pack(fill="both", expand=True, padx=(px(36), px(20)), pady=(0, px(24)))
            else:
                p.pack_forget()
        self.page_title.configure(text=PAGES[k][1] if k != 2 else "Проверка IMEI в базе РФС")
        self.page_sub.configure(text=PAGES[k][2])

    def _clear(self, w):
        for c in w.winfo_children():
            c.destroy()

    # ---------- автопроверка ----------
    def _build_placeholder(self, title="Подключите телефон кабелем", lines=None, icon="phone", mode="idle", tone=None):
        """Экран без результата: ожидание, загрузка или причина, почему проверка не прошла.
        Устроен как карточка итога: значок слева, заголовок, пояснение, ниже — шаги и кнопка."""
        self._clear(self.auto)
        page = self.pages[0]
        page.top()
        bg = T[tone + "_bg"] if tone else T["card"]
        line = T[tone + "_line"] if tone else T["line"]
        c = Card(self.auto, fill=bg, border=line, padx=26, pady=22)
        c.pack(fill="x")
        top = tk.Frame(c.body, bg=bg)
        top.pack(fill="x")
        S = px(54)
        cv = _canvas(top, S, S)
        cv.pack(side="left", anchor="n")
        draw_round(cv, 0, 0, S, S, S // 2, T[tone] if tone else T["accent_soft"])
        if mode == "busy":
            m = px(14)
            arc = cv.create_arc(m, m, S - m, S - m, start=90, extent=110, style="arc",
                                outline=T["accent"], width=px(4))
            self.root.after(30, self._spin, cv, arc, 90)
        elif tone or icon != "phone":
            cv.create_text(S / 2, S / 2, text="!" if icon == "phone" else icon,
                           fill="#FFFFFF" if tone else T["accent"], font=(FONT, 20, "bold"))
        else:
            pw, ph = px(18), px(30)
            x0, y0 = (S - pw) // 2, (S - ph) // 2
            draw_round(cv, x0, y0, pw, ph, px(5), T["accent_soft"], T["accent"], bg=T["accent_soft"],
                       tag="ph", bw=max(2, px(2)))
            cv.create_line(S / 2 - px(3), y0 + ph - px(6), S / 2 + px(3), y0 + ph - px(6), fill=T["accent"],
                           width=max(2, px(2)), capstyle="round")

        # Длинное объяснение делим на предложения: первое — под заголовком, остальные — шагами
        parts = []
        for ln in lines or ["Подойдёт iPhone или Android. Нажмите «Проверить телефон», когда кабель подключён."]:
            parts += re.split(r"(?<=[.!?])\s+(?=[А-ЯЁA-Z«])", ln) if tone else [ln]
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left", fill="x", expand=True, padx=(px(16), 0))
        tk.Label(tb, text=title, fg=T[tone + "_text"] if tone else T["text"], bg=bg,
                 font=(FONT_H, 17, "bold"), anchor="w", justify="left").pack(anchor="w")
        lb = tk.Label(tb, text=parts[0], fg=T["text"] if tone else T["muted"], bg=bg, font=(FONT, 10),
                      justify="left", anchor="w")
        lb.pack(anchor="w", pady=(px(2), 0))
        page.wrap.append((lb, px(140)))
        if mode == "busy":
            # что делает программа прямо сейчас + сколько идёт — видно, что она не зависла
            now = tk.Frame(tb, bg=bg)
            now.pack(anchor="w", pady=(px(12), 0))
            self.busy_step = tk.Label(now, text="Ищу телефон…", fg=T["accent_dark"], bg=T["accent_soft"],
                                      font=(FONT, 10, "bold"), padx=px(12), pady=px(5))
            self.busy_step.pack(side="left")
            self.busy_time = tk.Label(now, text="0 с", fg=T["muted"], bg=bg, font=(FONT, 10))
            self.busy_time.pack(side="left", padx=(px(12), 0))
            self.busy_t0 = time.time()
            self.root.after(1000, self._tick)
            page.refresh()
            return

        if not tone:
            tk.Label(c.body, text="ЧТО ПРОВЕРИТ ПРОГРАММА", fg=T["muted"], bg=bg, font=(FONT, 8, "bold")).pack(
                anchor="w", pady=(px(20), px(8)))
            tf = tk.Frame(c.body, bg=bg)
            tf.pack(fill="x")
            for i, (name, what) in enumerate(CHECKS):
                _, a, b = tile(tf, i, name, what)
                a.configure(fg=T["text"], font=(FONT, 10, "bold"))
                b.configure(fg=T["muted"], font=(FONT, 9))
                page.wrap.append((b, px(52), 5))
        elif len(parts) > 1:
            tk.Frame(c.body, bg=line, height=max(1, px(1))).pack(fill="x", pady=(px(18), px(10)))
            for i, txt in enumerate(parts[1:], 1):
                r = tk.Frame(c.body, bg=bg)
                r.pack(fill="x", pady=px(5))
                disc(r, 24, T["card"], str(i), fg=T[tone + "_text"], font=(FONT, 9, "bold")).pack(
                    side="left", anchor="n")
                lb = tk.Label(r, text=txt, fg=T["text"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
                lb.pack(side="left", fill="x", padx=(px(10), 0))
                page.wrap.append((lb, px(140)))

        tk.Frame(c.body, bg=line, height=max(1, px(1))).pack(fill="x", pady=(px(18), px(14)))
        act = tk.Frame(c.body, bg=bg)
        act.pack(fill="x")
        txt = " ".join(lines or ()) if IS_WIN else ""
        fix = (("Установить службу Apple", install_apple_service) if APPLE_MARK in txt else
               ("Установить драйвер Samsung", install_samsung_driver) if SAMSUNG_MARK in txt else None)
        apple = bool(fix)   # недостающий компонент программа ставит сама
        need_key = LICENSE_MARK in " ".join(lines or ())
        RoundButton(act, "Проверить ещё раз" if tone else "▶   Проверить телефон", self.start,
                    kind="ghost" if apple or need_key else "primary").pack(side="right")
        if need_key:
            RoundButton(act, "Ввести ключ  →", lambda: self.select_tab(4), kind="primary").pack(
                side="right", padx=(0, px(10)))
        if apple:   # службу Apple программа ставит сама
            self.apple_btn = RoundButton(act, fix[0], lambda: self.start_apple(fix[1]), kind="primary")
            self.apple_btn.pack(side="right", padx=(0, px(10)))
        lb = tk.Label(act, text="Ключ вводится один раз на этом компьютере." if need_key else
                      "Займёт 1–2 минуты, потом проверка начнётся сама." if apple else
                      "Исправьте и повторите проверку — кнопка справа или F5." if tone else
                      "Проверка занимает 5–20 секунд. Экран телефона должен быть разблокирован.",
                      fg=T["text"] if tone else T["muted"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        lb.pack(side="left")
        self.apple_note = lb if apple else None
        page.wrap.append((lb, px(520 if apple else 290)))
        if mode != "idle" or len(parts) > 1:   # шаги уже есть в карточке — общая памятка не нужна
            page.refresh()
            return

        row = tk.Frame(self.auto, bg=T["bg"])
        row.pack(fill="x", pady=(px(16), 0))
        row.columnconfigure((0, 1), weight=1, uniform="howto")
        bg = T["card"]
        for col, (name, steps, note) in enumerate(HOWTO):
            hc = Card(row, padx=24, pady=20, stretch=True)   # обе карточки — одной высоты
            hc.grid(row=0, column=col, sticky="nsew", padx=(0, px(8)) if col == 0 else (px(8), 0))
            tk.Label(hc.body, text=name, fg=T["text"], bg=bg, font=(FONT_H, 13, "bold")).pack(anchor="w",
                                                                                           pady=(0, px(10)))
            for i, st in enumerate(steps, 1):
                r = tk.Frame(hc.body, bg=bg)
                r.pack(fill="x", pady=px(4))
                disc(r, 24, T["accent_soft"], str(i), fg=T["accent_dark"], font=(FONT, 9, "bold")).pack(
                    side="left", anchor="n")
                lb = tk.Label(r, text=st, fg=T["text"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
                lb.pack(side="left", fill="x", padx=(px(10), 0))
                page.wrap.append((lb, px(150), 2))
            if note:
                lb = tk.Label(hc.body, text=note, fg=T["muted"], bg=bg, font=(FONT, 9), justify="left", anchor="w")
                lb.pack(fill="x", pady=(px(8), 0))
                page.wrap.append((lb, px(120), 2))
        page.refresh()

    def _tick(self):
        lb = getattr(self, "busy_time", None)
        if not self.busy or not lb or not lb.winfo_exists():
            return
        lb.configure(text=f"{int(time.time() - self.busy_t0)} с")
        self.root.after(1000, self._tick)

    def _spin(self, cv, arc, a):
        if not self.busy or not cv.winfo_exists():
            return
        cv.itemconfigure(arc, start=a)
        self.root.after(30, self._spin, cv, arc, (a - 10) % 360)

    def log(self, msg):
        self.trace(msg)
        self.q.put(("status", msg))

    def trace(self, msg):
        """Журнал шагов проверки: phonecheck_log.txt рядом с программой (видно, где «зависло»)."""
        try:
            first = not getattr(self, "_t0", None)
            if first or msg == "Ищу iPhone…":
                self._t0 = time.time()
            mode = "w" if msg == "Ищу iPhone…" else "a"
            with open(LOG_FILE, mode, encoding="utf-8") as f:
                f.write(f"{time.strftime('%H:%M:%S')} +{time.time() - self._t0:5.1f}s  {msg}\n")
        except Exception:
            pass

    def start(self):
        if self.busy:
            return
        self.lic = license_state()
        self._lic_badge()
        if not self.lic["ok"]:   # пробный период или срок ключа закончился
            self._build_placeholder(self.lic["title"], [self.lic["text"]], icon="!", tone=WARN)
            self.set_dot(T[WARN])
            self.select_tab(0)
            return
        self.busy = True
        self.btn.set_text("Проверяю…")
        self.btn.disable()
        self.report = []
        self.entry = None
        self.verdict_text = ""
        self.set_dot("#F59E0B")
        self._build_placeholder("Идёт проверка…", ["Не отключайте телефон. Обычно 5–20 секунд."], mode="busy")
        self.select_tab(0)
        threading.Thread(target=self.worker, daemon=True).start()

    def worker(self):
        results, notes = [], []
        try:
            self.log("Ищу iPhone…")
            try:
                ios = run_limited(lambda: check_iphone(self.log), IPHONE_TOTAL_TIMEOUT + 30)
            except TimeoutError:
                ios = [(WARN, "iPhone: ошибка", "iPhone не ответил за 3 минуты. Разблокируйте экран, "
                                                 "переподключите кабель и повторите проверку.")]
            except Exception as e:
                ios = [(INFO, "NOTE", f"Проверка iPhone не удалась: {e}")]
            if ios and ios[0][1] == "NOTE":
                notes.append((WARN, "iPhone", ios[0][2]))
            elif ios:
                results.append(("iPhone", ios))
            self.log("Ищу Android…")
            try:
                adb = find_adb() or download_adb(self.log)
                and_rows = run_limited(lambda: check_android(adb, self.log), ANDROID_TOTAL_TIMEOUT)
                if and_rows and and_rows[0][1] == "NOTE":   # телефон есть, но проверить нельзя
                    notes.append((WARN, "Android", and_rows[0][2]))
                elif and_rows:
                    results.append(("Android", and_rows))
            except (subprocess.TimeoutExpired, TimeoutError):
                notes.append((WARN, "Android", "Телефон долго не отвечает — переподключите кабель и повторите."))
            except Exception as e:
                notes.append((WARN, "Android", f"Не удалось запустить ADB: {e}"))
        except Exception as e:
            notes.append((WARN, "Проверка", f"Ошибка: {e}"))
        finally:
            # окно всегда получает ответ, кнопка не «зависает» в «Проверяю…»
            self.trace(f"Готово: найдено {len(results)}, замечаний {len(notes)}")
            self.q.put(("done", (results, notes)))

    def poll(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "status":
                    self.status.configure(text=data)
                    step = getattr(self, "busy_step", None)
                    if self.busy and step and step.winfo_exists():
                        step.configure(text=data)
                elif kind == "rfs":
                    self.show_rfs(data)
                elif kind == "update":
                    self._offer_update(data)
                elif kind == "updated":
                    self._update_done(data)
                elif kind == "act":
                    self._activation_done(data)
                elif kind == "reset":
                    self._reset_done(data)
                elif kind == "apple":
                    self._apple_done(data)
                else:
                    self.show(data)
        except queue.Empty:
            pass
        except Exception as e:   # ошибка в обработчике не должна останавливать очередь — иначе окно «зависнет»
            self.trace(f"Ошибка окна: {e.__class__.__name__}: {e}")
            if self.busy:
                self.busy = False
                self.btn.set_text("▶   Проверить телефон")
                self.btn.enable()
        try:
            self.root.after(100, self.poll)
        except tk.TclError:
            pass   # окно уже закрыто

    @staticmethod
    def _group(key):
        k = key.lower()
        if any(w in k for w in ("ремонт", "экран", "детал", "произвед", "первое включение", "как новая"))                 and "разрешение" not in k:
            return "Ремонт и детали"
        if any(w in k for w in ("акб", "цикл", "заряд")):
            return "Батарея и зарядка"
        if any(w in k for w in ("устройство", "ios", "android", "серийный", "imei", "тип устройства", "память",
                                "разрешение", "регион")) and "администратор" not in k:
            return "Устройство"
        return "Блокировки, MDM и вмешательство"

    def show(self, data):
        results, notes = data
        self.busy = False
        self.btn.set_text("▶   Проверить телефон")
        self.btn.enable()
        self.status.configure(text=datetime.now().strftime("Проверено в %H:%M"))
        if not results:
            ask = [n for n in notes if re.search(r"Разрешить|Доверять|Разблокируйте", n[2])]
            dbg = [n for n in notes if "Отладка по USB» выключена" in n[2]]
            if any(SAMSUNG_MARK in n[2] for n in notes):   # нет драйвера на компьютере
                title, icon = "Установите драйвер Samsung", "!"
                lines = [v for _, _, v in notes if SAMSUNG_MARK in v]
            elif dbg:    # Windows видит телефон, а отладка выключена
                title, icon = "Включите «Отладку по USB» на телефоне", "!"
                lines = [v for _, _, v in dbg]
            elif ask:    # телефон найден, но ждёт действия на экране
                title, icon = "Подтвердите доступ на телефоне", "!"
                lines = [v for _, _, v in ask]
            elif notes:  # проверка не смогла запуститься
                title, icon = "Не удалось проверить телефон", "!"
                lines = [f"{k}: {v}" for _, k, v in notes]
            else:
                title, icon = "Телефон не найден", "✕"
                lines = ["Проверьте кабель, разблокируйте экран и подтвердите доступ на телефоне."]
            self._build_placeholder(title, lines, icon=icon, tone=WARN)
            self.verdict_text = title
            self.set_dot(T[WARN])
            self.nav[0].set_badge("")
            return

        all_rows = [r for _, rows in results for r in rows]
        found = [v for _, k, v in all_rows if k in ("IMEI", "IMEI 2") and re.fullmatch(r"\d{15}", v)]
        self.imei1.set(found[0] if found else "")
        self.imei2.set(found[1] if len(found) > 1 else "")

        n_bad = sum(1 for r in all_rows if r[0] == BAD)
        n_unk = sum(1 for r in all_rows if r[0] == WARN and r[2].startswith(UNK))   # не узнали — проверить руками
        n_warn = sum(1 for r in all_rows if r[0] == WARN) - n_unk
        n_ok = sum(1 for r in all_rows if r[0] == OK)
        self._clear(self.auto)
        page = self.pages[0]
        page.top()

        # ---- итог ----
        if n_bad:
            kind, title, sub = BAD, "Есть блокировка или серьёзная проблема", "Не принимать без проверки старшим"
        elif n_warn:
            kind, title, sub = WARN, "Есть замечания", "Проверьте отмеченные пункты вручную"
        elif n_unk:
            kind, title, sub = WARN, "Проверка неполная", "Часть данных телефон не отдал — проверьте пункты со знаком «?»"
        else:
            kind, title, sub = OK, "Блокировок не обнаружено", "Пройдите ручные тесты — второй раздел слева"
        self.verdict_text = title
        self.set_dot(T[kind])
        n_flag = n_bad or n_warn or n_unk
        self.nav[0].set_badge(str(n_flag) if n_flag else "✓", tone=kind)
        bg = T[kind + "_bg"]
        vc = Card(self.auto, fill=bg, border=T[kind + "_line"], padx=26, pady=22)
        vc.pack(fill="x")
        top = tk.Frame(vc.body, bg=bg)
        top.pack(fill="x")
        disc(top, 54, T[kind], GLYPH[kind], font=(FONT, 20, "bold")).pack(side="left")
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left", padx=(px(16), 0))
        tk.Label(tb, text=title, fg=T[kind + "_text"], bg=bg, font=(FONT_H, 17, "bold")).pack(anchor="w")
        tk.Label(tb, text=sub, fg=T["text"], bg=bg, font=(FONT, 10)).pack(anchor="w", pady=(px(2), 0))
        chips = tk.Frame(tb, bg=bg)
        chips.pack(anchor="w", pady=(px(12), 0))
        for cnt, k, lbl in ((n_bad, BAD, plural(n_bad, "проблема", "проблемы", "проблем")),
                            (n_warn, WARN, "внимание"), (n_unk, INFO, "проверить вручную"),
                            (n_ok, OK, "в норме")):
            if not cnt:   # «0 проблем» в красной рамке — лишний шум
                continue
            pill(chips, f"{cnt}  {lbl}", T[k + "_text"], T["card"], border=T[k + "_line"], font=(FONT, 10, "bold"),
                 h=30, padx=12).pack(side="left", padx=(0, px(8)))

        # ---- главное: пять плиток с ответом на основные вопросы ----
        tiles = []
        for name, words in TILES:
            hit = [r for r in all_rows if any(w in (r[1].lower() + " ") for w in words)]
            if not hit:
                continue
            if any(r[0] == BAD for r in hit):
                tiles.append((name, BAD, "✕", "Проблема"))
            elif any(r[0] == WARN and not r[2].startswith(UNK) for r in hit):
                tiles.append((name, WARN, "!", "Внимание"))
            elif any(r[0] == WARN for r in hit):
                tiles.append((name, INFO, "?", "Нет данных"))
            else:
                tiles.append((name, OK, "✓", "В норме"))
        if tiles:
            tf = tk.Frame(vc.body, bg=bg)
            tf.pack(fill="x", pady=(px(18), 0))
            for i, (name, st, glyph, word) in enumerate(tiles):
                tf.columnconfigure(i, weight=1, uniform="tile")
                t = tk.Frame(tf, bg=T["card"], highlightthickness=max(1, px(1)),
                             highlightbackground=T[st + "_line"], padx=px(12), pady=px(10))
                t.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else px(8), 0))
                disc(t, 24, T[st + "_tint"], glyph, fg=T[st + "_text"], font=(FONT, 10, "bold")).pack(anchor="w")
                tk.Label(t, text=name, fg=T["muted"], bg=T["card"], font=(FONT, 9)).pack(anchor="w", pady=(px(8), 0))
                tk.Label(t, text=word, fg=T[st + "_text"] if st != OK else T["text"], bg=T["card"],
                         font=(FONT, 10, "bold")).pack(anchor="w")

        dev = next((val for _, k, val in all_rows if k == "Устройство"), "")
        osv = next((f"{k} {val}" for _, k, val in all_rows if k in ("iOS", "Android")), "")
        info = " · ".join(x for x in (dev, osv, f"IMEI {found[0]}" if found else "") if x)
        tk.Frame(vc.body, bg=T[kind + "_line"], height=max(1, px(1))).pack(fill="x", pady=(px(18), px(14)))
        row = tk.Frame(vc.body, bg=bg)
        row.pack(fill="x")
        tk.Label(row, text=info or "Данные устройства — ниже", fg=T["text"], bg=bg,
                 font=(FONT, 10, "bold")).pack(side="left")
        if found:
            RoundButton(row, "Проверить IMEI в РФС  →", lambda: self.select_tab(2), kind="ghost").pack(side="right")

        # iPhone после сброса: предложить активацию — она же покажет блокировку активации
        if any(k == "Активация" and st == WARN and not v.startswith(UNK) for st, k, v in all_rows):
            self._activation_card()

        # ---- группы ----
        for dev_name, rows in results:
            self.report.append(f"=== {dev_name} ===")
            groups = {}
            for r in rows:
                groups.setdefault(self._group(r[1]), []).append(r)
                self.report.append(f"[{ICONS[r[0]]}] {r[1]}: {r[2]}")
            for gname in ("Блокировки, MDM и вмешательство", "Ремонт и детали", "Батарея и зарядка", "Устройство"):
                items = groups.get(gname)
                if not items:
                    continue
                if gname != "Устройство":
                    items = sorted(items, key=lambda r: SEVERITY[r[0]])
                self._group_card(gname, dev_name, items)

        self._reset_card([d for d, _ in results])
        seen = self._journal_record(results, all_rows, found, dev, osv, kind, title, (n_bad, n_warn, n_unk))
        if seen:
            notes = list(notes) + [(INFO, "Журнал", seen)]

        if notes:
            nc = Card(self.auto, padx=24, pady=16)
            nc.pack(fill="x", pady=(px(16), 0))
            tk.Label(nc.body, text="Примечания", fg=T["text"], bg=T["card"], font=(FONT_H, 12, "bold")).pack(
                anchor="w", pady=(0, px(6)))
            for _, k, val in notes:
                lb = tk.Label(nc.body, text=f"{k}: {val}", fg=T["muted"], bg=T["card"], font=(FONT, 10),
                              justify="left", anchor="w")
                lb.pack(fill="x", pady=px(2))
                page.wrap.append((lb, px(120)))
        page.refresh()

    def _group_card(self, gname, dev_name, items):
        page = self.pages[0]
        c = Card(self.auto, padx=24, pady=10)
        c.pack(fill="x", pady=(px(16), 0))
        hd = tk.Frame(c.body, bg=T["card"])
        hd.pack(fill="x", pady=(px(8), px(10)))
        tk.Label(hd, text=gname, fg=T["text"], bg=T["card"], font=(FONT_H, 13, "bold")).pack(side="left")
        pill(hd, dev_name, T["accent_dark"], T["accent_soft"]).pack(side="left", padx=(px(10), 0))
        if gname != "Устройство":
            gb = sum(r[0] == BAD for r in items)
            gu = sum(r[0] == WARN and r[2].startswith(UNK) for r in items)
            gw = sum(r[0] == WARN for r in items) - gu
            if gb:
                p = pill(hd, f"{gb} {plural(gb, 'проблема', 'проблемы', 'проблем')}", T[BAD + "_text"], T[BAD + "_bg"])
            elif gw:
                p = pill(hd, f"{gw} внимание", T[WARN + "_text"], T[WARN + "_bg"])
            elif gu:
                p = pill(hd, f"{gu} проверить вручную", T[INFO + "_text"], T[INFO + "_bg"])
            else:
                p = pill(hd, "всё в норме", T[OK + "_text"], T[OK + "_bg"])
            p.pack(side="right")
        for st, k, val in items:
            tk.Frame(c.body, bg=T["line"], height=max(1, px(1))).pack(fill="x")
            rb = T[BAD + "_bg"] if st == BAD else T["card"]
            row = tk.Frame(c.body, bg=rb, padx=px(10), pady=px(10))
            row.pack(fill="x")
            row.columnconfigure(1, minsize=px(250))
            row.columnconfigure(2, weight=1)
            is_unk = val.startswith(UNK)
            if is_unk:   # не узнали: знак вопроса и отдельная строка «Как проверить»
                disc(row, 26, T[st + "_tint"], "?", fg=T[st + "_text"], font=(FONT, 10, "bold")).grid(
                    row=0, column=0, sticky="nw", padx=(0, px(12)))
            else:
                badge(row, st).grid(row=0, column=0, sticky="nw", padx=(0, px(12)))
            tk.Label(row, text=k, fg=T["muted"], bg=rb, font=(FONT, 10), anchor="w", justify="left",
                     wraplength=px(240)).grid(row=0, column=1, sticky="nw", pady=(px(3), 0))
            strong = st in (BAD, WARN)
            if is_unk:
                cell = tk.Frame(row, bg=rb)
                cell.grid(row=0, column=2, sticky="nw", pady=(px(3), 0))
                tk.Label(cell, text="Не удалось узнать", fg=T[st + "_text"], bg=rb,
                         font=(FONT, 10, "bold"), anchor="w").pack(anchor="w")
                lv = tk.Label(cell, text="Как проверить: " + val[len(UNK):], fg=T["muted"], bg=rb,
                              font=(FONT, 10), anchor="w", justify="left")
                lv.pack(anchor="w", pady=(px(2), 0))
            else:
                lv = tk.Label(row, text=val, fg=T[st + "_text"] if strong else T["text"], bg=rb,
                              font=(FONT, 10, "bold" if strong else "normal"), anchor="w", justify="left")
                lv.grid(row=0, column=2, sticky="nw", pady=(px(3), 0))
            page.wrap.append((lv, px(400)))

    # ---------- полный сброс ----------
    def _reset_card(self, devs):
        page = self.pages[0]
        bg = T["card"]
        c = Card(self.auto, padx=26, pady=20)
        c.pack(fill="x", pady=(px(16), 0))
        self.reset_card = c
        tk.Label(c.body, text="Полный сброс телефона", fg=T["text"], bg=bg, font=(FONT_H, 13, "bold")).pack(anchor="w")
        lb = tk.Label(c.body, text="Стирает с телефона все данные и настройки — вернуть их нельзя. Делайте только "
                      "после того, как владелец вышел из iCloud / удалил аккаунт Google: блокировку аккаунта "
                      "сброс не снимает. iPhone стирается по кабелю; на Android программа открывает экран сброса, "
                      "подтвердить нужно на самом телефоне.",
                      fg=T["muted"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        lb.pack(fill="x", pady=(px(4), px(14)))
        page.wrap.append((lb, px(90)))
        act = tk.Frame(c.body, bg=bg)
        act.pack(fill="x")
        self.reset_btns = []
        for d in devs:
            b = RoundButton(act, "Сбросить iPhone" if d == "iPhone" else "Открыть сброс на Android",
                            lambda d=d: self.start_reset(d), kind="ghost")
            b.pack(side="left", padx=(0, px(10)))
            self.reset_btns.append(b)
        self.reset_note = tk.Label(c.body, text="", fg=T["muted"], bg=bg, font=(FONT, 10, "bold"), justify="left",
                                   anchor="w")
        self.reset_note.pack(fill="x", pady=(px(10), 0))
        page.wrap.append((self.reset_note, px(90)))

    def start_reset(self, dev):
        if self.busy:
            return
        if dev == "iPhone":
            q = ("Стереть с iPhone ВСЕ данные и настройки?\n\nВернуть их будет нельзя. Телефон перезагрузится "
                 "и откроется на экране «Привет».")
        else:
            q = ("Открыть на телефоне экран полного сброса?\n\nСброс стирает все данные, вернуть их будет нельзя. "
                 "Подтвердить нужно будет на самом телефоне.")
        if not messagebox.askyesno("Полный сброс", q, icon="warning", default="no"):
            return
        self.busy = True
        self.btn.disable()
        for b in self.reset_btns:
            b.disable()
        self.reset_note.configure(text="Выполняю…", fg=T["muted"])
        self.set_dot("#F59E0B")

        def run():
            try:
                res = erase_iphone(self.log) if dev == "iPhone" else reset_android(
                    find_adb() or download_adb(self.log), self.log)
            except Exception as e:
                res = (WARN, f"Сброс не выполнен: {e}")
            self.q.put(("reset", (dev,) + tuple(res)))
        threading.Thread(target=run, daemon=True).start()

    def _reset_done(self, res):
        dev, st, text = res
        self.busy = False
        self.btn.enable()
        self.trace(f"Сброс {dev}: {text}")
        self.report.append(f"[{ICONS[st]}] Полный сброс {dev}: {text}")
        self.set_dot(T[st])
        if self.reset_note.winfo_exists():
            self.reset_note.configure(text=text, fg=T[st + "_text"])
            self.reset_card.set_border(T[st + "_line"])
            for b in self.reset_btns:
                b.enable()
            self.pages[0].refresh()

    # ---------- ручные тесты ----------
    def _build_manual(self):
        self.manual, self.manual_rows, self.manual_groups = [], [], []
        page = self.pages[1]
        bg = T["card"]
        prog = Card(self.man, padx=26, pady=22)
        prog.pack(fill="x")
        self.manual_card = prog
        top = tk.Frame(prog.body, bg=bg)
        top.pack(fill="x")
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left")
        self.manual_title = tk.Label(tb, text="", fg=T["text"], bg=bg, font=(FONT_H, 17, "bold"))
        self.manual_title.pack(anchor="w")
        self.manual_sub = tk.Label(tb, text="", fg=T["muted"], bg=bg, font=(FONT, 10))
        self.manual_sub.pack(anchor="w", pady=(px(2), 0))
        RoundButton(top, "Сбросить отметки", self.reset_manual, kind="ghost").pack(side="right")
        self.progress = _canvas(prog.body, px(400), px(10))
        self.progress.pack(fill="x", pady=(px(16), 0))
        self.progress.bind("<Configure>", lambda e: self._draw_progress())
        tf = tk.Frame(prog.body, bg=bg)
        tf.pack(fill="x", pady=(px(16), 0))
        self.manual_counts = {}
        for i, (key, name, st) in enumerate((("ok", "Работает", OK), ("bad", "Брак", BAD),
                                             ("na", "Не проверялось", INFO), ("", "Осталось", None))):
            t, _, num = tile(tf, i, name, "0")
            num.configure(font=(FONT_H, 15, "bold"))
            self.manual_counts[key] = (t, num, st)

        # Тесты собраны в группы — одна карточка на группу, строки как на экране результата
        i = 0
        groups = list(MANUAL_GROUPS)
        rest = len(MANUAL_TESTS) - sum(n for _, n in groups)
        if rest > 0:   # тест добавили, а в группу не записали — он не должен пропасть
            groups.append(("Прочее", rest))
        for gname, cnt in groups:
            c = Card(self.man, padx=24, pady=10)
            c.pack(fill="x", pady=(px(16), 0))
            hd = tk.Frame(c.body, bg=bg)
            hd.pack(fill="x", pady=(px(8), px(10)))
            tk.Label(hd, text=gname, fg=T["text"], bg=bg, font=(FONT_H, 13, "bold")).pack(side="left")
            gl = tk.Label(hd, text="", fg=T["muted"], bg=bg, font=(FONT, 9, "bold"))
            gl.pack(side="right")
            self.manual_groups.append((gl, i, i + cnt))
            for name, hint in MANUAL_TESTS[i:i + cnt]:
                tk.Frame(c.body, bg=T["line"], height=max(1, px(1))).pack(fill="x")
                row = tk.Frame(c.body, bg=bg, padx=px(10), pady=px(12))
                row.pack(fill="x")
                row.columnconfigure(1, weight=1)
                d = _canvas(row, px(28), px(28))
                d.grid(row=0, column=0, sticky="nw", padx=(0, px(12)), pady=(px(6), 0))
                nm = tk.Label(row, text=name, fg=T["text"], bg=bg, font=(FONT, 11, "bold"), anchor="w")
                nm.grid(row=0, column=1, sticky="w")
                var = tk.StringVar(value="")
                seg = Segmented(row, var, self.update_manual)
                seg.grid(row=0, column=2, sticky="e")
                h = tk.Label(row, text=hint, fg=T["muted"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
                h.grid(row=1, column=1, columnspan=2, sticky="w", pady=(px(4), 0))
                page.wrap.append((h, px(150)))
                self.manual.append((name, var, seg))
                self.manual_rows.append([None, row, d, nm, h])   # [нарисованная отметка, виджеты строки]
                i += 1

        end = tk.Frame(self.man, bg=T["bg"])
        end.pack(fill="x", pady=(px(16), px(4)))
        RoundButton(end, "Сохранить отчёт", self.save, kind="primary").pack(side="right")
        tk.Label(end, text="Закончили проверку — сохраните отчёт.", fg=T["muted"], bg=T["bg"],
                 font=(FONT, 10)).pack(side="left")
        self.update_manual()

    def _draw_progress(self):
        c = self.progress
        c.delete("all")
        w, h, n = c.winfo_width(), px(10), len(self.manual)
        if w < 20 or not n:
            return
        gap = px(4)
        seg = (w - gap * (n - 1)) / n
        colors = {"ok": T[OK], "bad": T[BAD], "na": "#CBD5E1", "": "#E8ECF4"}
        for i, (_, v, _) in enumerate(self.manual):
            x = round(i * (seg + gap))
            draw_round(c, x, 0, round(i * (seg + gap) + seg) - x, h, px(4), colors[v.get()], tag="p")

    def _mark(self, i, v):
        """Перерисовать строку теста под отметку: кружок слева и фон (брак — розовый, как в результате)."""
        rec = self.manual_rows[i]
        rec[0] = v
        _, row, d, nm, h = rec
        seg = self.manual[i][2]
        rb = T[BAD + "_bg"] if v == "bad" else T["card"]
        if row.cget("bg") != rb:
            for w in (row, d, nm, h, seg, seg.c):
                w.configure(bg=rb)
            seg.refresh()
        st = {"ok": OK, "bad": BAD, "na": INFO}.get(v)
        S = px(28)
        d.delete("all")
        draw_round(d, 0, 0, S, S, S // 2, T[st + "_tint"] if st else T["accent_soft"])
        d.create_text(S / 2, S / 2, text={"ok": "✓", "bad": "✕", "na": "—"}.get(v, str(i + 1)),
                      fill=T[st + "_text"] if st else T["accent_dark"], font=(FONT, 10, "bold"))

    def update_manual(self):
        vals = [v.get() for _, v, _ in self.manual]
        done, total, bad = len(vals) - vals.count(""), len(vals), vals.count("bad")
        self.manual_title.configure(text=f"Пройдено {done} из {total}")
        if bad:
            sub, fg, line = "Найден брак — строки отмечены красным", T[BAD + "_text"], T[BAD + "_line"]
        elif done == total:
            sub, fg, line = "Все тесты пройдены, брака нет", T[OK + "_text"], T[OK + "_line"]
        else:
            sub, fg, line = "Отметки попадут в отчёт вместе с автопроверкой", T["muted"], T["line"]
        self.manual_sub.configure(text=sub, fg=fg)
        self.manual_card.set_border(line)
        for key, (t, num, st) in self.manual_counts.items():
            n = vals.count(key)
            num.configure(text=str(n), fg=T[st + "_text"] if n and st else (T["text"] if n else T["muted"]))
            t.configure(highlightbackground=T[st + "_line"] if n and st else T["line"])
        for gl, a, b in self.manual_groups:
            part = vals[a:b]
            gb, gd = part.count("bad"), len(part) - part.count("")
            if gb:
                gl.configure(text=f"брак: {gb}", fg=T[BAD + "_text"])
            elif gd == len(part):
                gl.configure(text="готово", fg=T[OK + "_text"])
            else:
                gl.configure(text=f"{gd} из {len(part)}", fg=T["muted"])
        for i, v in enumerate(vals):
            if self.manual_rows[i][0] != v:
                self._mark(i, v)
        self._draw_progress()
        self.nav[1].set_badge(f"{done}/{total}" if done else "", tone=BAD if bad else (OK if done == total else None))

    def reset_manual(self):
        for _, v, seg in self.manual:
            v.set("")
            seg.refresh()
        self.update_manual()

    def manual_report(self):
        names = {"ok": "✔ Работает", "bad": "✖ БРАК", "na": "— нет/не проверялось", "": "не отмечено"}
        lines = ["", "=== Ручные тесты ==="]
        lines += [f"{names[v.get()]:<22} {n}" for n, v, _ in self.manual]
        bad = [n for n, v, _ in self.manual if v.get() == "bad"]
        if bad:
            lines.append("НЕИСПРАВНО: " + ", ".join(bad))
        return lines

    # ---------- РФС ----------
    def _build_rfs(self):
        page = self.pages[2]
        bg = T["card"]
        c = Card(self.rfs_box, padx=26, pady=22)
        c.pack(fill="x")
        top = tk.Frame(c.body, bg=bg)
        top.pack(fill="x")
        disc(top, 54, T["accent_soft"], "#", fg=T["accent"], font=(FONT, 20, "bold")).pack(side="left", anchor="n")
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left", fill="x", expand=True, padx=(px(16), 0))
        tk.Label(tb, text="Номера IMEI", fg=T["text"], bg=bg, font=(FONT_H, 17, "bold")).pack(anchor="w")
        hint = tk.Label(tb, text="Подставляются сами после проверки телефона. Можно вписать вручную — "
                                 "номер покажет набор *#06#.", fg=T["muted"], bg=bg, font=(FONT, 10),
                        justify="left", anchor="w")
        hint.pack(anchor="w", pady=(px(2), 0))
        page.wrap.append((hint, px(170)))
        fields = tk.Frame(c.body, bg=bg)
        fields.pack(fill="x", pady=(px(20), 0))
        fields.columnconfigure((0, 1), weight=1, uniform="imei")
        for col, (lbl, var) in enumerate((("IMEI 1", self.imei1), ("IMEI 2", self.imei2))):
            f = tk.Frame(fields, bg=bg)
            f.grid(row=0, column=col, padx=(0, px(8)) if col == 0 else (px(8), 0), sticky="new")
            tk.Label(f, text=lbl, fg=T["muted"], bg=bg, font=(FONT, 9, "bold")).pack(anchor="w", pady=(0, px(6)))
            box = Card(f, fill=T["field"], border=T["line"], radius=10, padx=14, pady=11)
            box.pack(fill="x")
            e = tk.Entry(box.body, textvariable=var, font=(MONO, 14), relief="flat", bd=0, bg=T["field"],
                         fg=T["text"], insertbackground=T["accent"], highlightthickness=0)
            e.pack(fill="x")
            note = tk.Label(f, text="", fg=T["muted"], bg=bg, font=(FONT, 9))
            note.pack(anchor="w", pady=(px(6), 0))
            state = {"focus": False}

            # рамка поля: синяя — когда в нём курсор, иначе зелёная / красная по проверке номера
            def upd(*a, v=var, n=note, bx=box, st=state):
                tone = self._imei_hint(v, n)
                bx.set_border(T["accent"] if st["focus"] else (T[tone] if tone else T["line"]))

            def focus(on, st=state, upd=upd):
                st["focus"] = on
                upd()
            e.bind("<FocusIn>", lambda ev, fn=focus: fn(True))
            e.bind("<FocusOut>", lambda ev, fn=focus: fn(False))
            var.trace_add("write", upd)
        tk.Frame(c.body, bg=T["line"], height=max(1, px(1))).pack(fill="x", pady=(px(18), px(14)))
        act = tk.Frame(c.body, bg=bg)
        act.pack(fill="x")
        RoundButton(act, "Открыть сайт РФС  →", self.check_rfs, kind="primary").pack(side="right")
        self.rfs_note = tk.Label(act, text="На каждый номер откроется своё окно сайта.", fg=T["muted"], bg=bg,
                                 font=(FONT, 10), justify="left", anchor="w")
        self.rfs_note.pack(side="left")
        page.wrap.append((self.rfs_note, px(330)))

        s = Card(self.rfs_box, padx=26, pady=20)
        s.pack(fill="x", pady=(px(16), 0))
        tk.Label(s.body, text="Как проверить", fg=T["text"], bg=bg, font=(FONT_H, 13, "bold")).pack(
            anchor="w", pady=(0, px(12)))
        tf = tk.Frame(s.body, bg=bg)
        tf.pack(fill="x")
        for i, txt in enumerate(RFS_STEPS):
            _, a, b = tile(tf, i, f"Шаг {i + 1}", txt)
            a.configure(fg=T["accent_dark"], font=(FONT, 9, "bold"))
            b.configure(font=(FONT, 10))
            page.wrap.append((b, px(62), 3))
        warn = tk.Frame(s.body, bg=T[INFO + "_bg"], padx=px(12), pady=px(10))
        warn.pack(fill="x", pady=(px(14), 0))
        disc(warn, 22, T[INFO + "_tint"], "i", fg=T[INFO + "_text"], font=(FONT, 9, "bold")).pack(side="left")
        tk.Label(warn, text="Капчу «Я не робот» отмечает сотрудник — программа её не обходит.",
                 fg=T[INFO + "_text"], bg=T[INFO + "_bg"], font=(FONT, 10)).pack(side="left", padx=(px(10), 0))

    def _imei_hint(self, var, lab):
        """Подпись под полем IMEI; возвращает OK / BAD для рамки поля или None."""
        d = re.sub(r"\D", "", var.get())
        if not d:
            lab.configure(text="", fg=T["muted"])
        elif len(d) != 15:
            lab.configure(text=f"{len(d)} из 15 цифр", fg=T["muted"])
        elif luhn_ok(d):
            lab.configure(text="✓ Номер корректный", fg=T[OK + "_text"])
            return OK
        else:
            lab.configure(text="✕ Ошибка в номере (контрольная цифра)", fg=T[BAD + "_text"])
            return BAD
        return None

    def check_rfs(self):
        imeis = [re.sub(r"\D", "", v.get()) for v in (self.imei1, self.imei2)]
        self.rfs_note.configure(text="Открываю сайт РФС…", fg=T["muted"])

        def run():  # установка pywebview может занять минуты — не морозим окно
            try:
                err = open_rfs(imeis)
            except Exception as e:
                err = f"Не удалось открыть сайт РФС: {e}"
            self.q.put(("rfs", err))
        threading.Thread(target=run, daemon=True).start()

    def show_rfs(self, err):
        self.rfs_note.configure(text=err or "Окна сайта РФС открыты. Отметьте «Я не робот» и нажмите «Проверить».",
                                fg=T[BAD + "_text"] if err else T[OK + "_text"])

    # ---------- журнал проверок ----------
    @staticmethod
    def _report_file(e):
        """Файл отчёта из строки журнала — только внутри папки reports (журнал могли поправить руками)."""
        rel = str(e.get("report") or "")
        return APP_DIR / rel if re.fullmatch(r"reports/[\w-]+/[\w-]+\.txt", rel) else None

    def _report_lines(self):
        head = [f"Проверка телефона — {datetime.now():%d.%m.%Y %H:%M}",
                f"Итог автопроверки: {self.verdict_text or 'не выполнялась'}",
                f"IMEI: {self.imei1.get()} {self.imei2.get()}".strip(), ""]
        return head + self.report + self.manual_report()

    def _write_report(self):
        """Копия отчёта в папке reports — её открывает журнал."""
        f = self._report_file(self.entry) if self.entry else None
        if not f:
            return
        try:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("\n".join(self._report_lines()), encoding="utf-8")
        except OSError as e:
            self.trace(f"Отчёт в папку reports не записан: {e}")

    def _journal_record(self, results, all_rows, imeis, dev, osv, kind, verdict, counts):
        """Записать проверку в журнал и отчёт в папку reports. Возвращает заметку, если телефон уже проверяли."""
        now = datetime.now()
        serial = next((v for _, k, v in all_rows if k == "Серийный номер" and not v.startswith(UNK)), "")
        rows = journal_load()
        prev = journal_seen(rows, imeis, serial)
        ident = re.sub(r"[^\w-]", "", imeis[0] if imeis else serial)[:24] or "bez-nomera"
        entry = {"t": now.isoformat(timespec="seconds"), "type": " + ".join(d for d, _ in results),
                 "dev": dev.strip(), "os": osv, "imei": list(imeis), "serial": serial, "verdict": verdict,
                 "kind": kind, "bad": counts[0], "warn": counts[1], "unk": counts[2], "manual_bad": [],
                 "report": f"reports/{now:%Y-%m}/{now:%Y-%m-%d_%H-%M-%S}_{ident}.txt"}
        again = False
        if prev and prev[-1] is rows[-1]:
            try:
                again = (now - datetime.fromisoformat(str(rows[-1].get("t")))).total_seconds() < 900
            except ValueError:
                pass
        if again:   # тот же телефон проверили повторно подряд — обновляем строку, а не добавляем новую
            if self._report_file(rows[-1]):
                entry["report"] = rows[-1]["report"]
            rows[-1] = entry
            journal_save(rows)
            prev = prev[:-1]
        else:
            journal_add(entry)
        self.entry = entry
        self._write_report()
        self._journal_fill()
        if not prev:
            return ""
        try:
            when = f"{datetime.fromisoformat(str(prev[-1].get('t'))):%d.%m.%Y в %H:%M}"
        except ValueError:
            when = "раньше"
        n = len(prev)
        return (f"этот телефон уже проверяли {n} {plural(n, 'раз', 'раза', 'раз')}, последний — {when}, "
                f"итог «{prev[-1].get('verdict', '')}». Все проверки — в разделе «Журнал».")

    def _build_journal(self):
        page = self.pages[3]
        bg = T["card"]
        c = Card(self.jour_box, padx=26, pady=22)
        c.pack(fill="x")
        top = tk.Frame(c.body, bg=bg)
        top.pack(fill="x")
        disc(top, 54, T["accent_soft"], "≡", fg=T["accent"], font=(FONT, 20, "bold")).pack(side="left", anchor="n")
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left", fill="x", expand=True, padx=(px(16), 0))
        tk.Label(tb, text="Журнал проверок", fg=T["text"], bg=bg, font=(FONT_H, 17, "bold")).pack(anchor="w")
        self.jour_sub = tk.Label(tb, text="", fg=T["muted"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        self.jour_sub.pack(anchor="w", pady=(px(2), 0))
        page.wrap.append((self.jour_sub, px(170)))

        tk.Label(c.body, text="ПОИСК: IMEI, МОДЕЛЬ, СЕРИЙНЫЙ НОМЕР ИЛИ ДАТА", fg=T["muted"], bg=bg,
                 font=(FONT, 8, "bold")).pack(anchor="w", pady=(px(18), px(6)))
        sf = tk.Frame(c.body, bg=bg)
        sf.pack(fill="x")
        RoundButton(sf, "Выгрузить в Excel", self.journal_export, kind="ghost").pack(side="right", padx=(px(10), 0))
        RoundButton(sf, "Открыть отчёт", self.journal_open, kind="secondary").pack(side="right", padx=(px(10), 0))
        box = Card(sf, fill=T["field"], border=T["line"], radius=10, padx=14, pady=9)
        box.pack(side="left", fill="x", expand=True)
        self.jour_q = tk.StringVar()
        ent = tk.Entry(box.body, textvariable=self.jour_q, font=(FONT, 11), relief="flat", bd=0, bg=T["field"],
                       fg=T["text"], insertbackground=T["accent"], highlightthickness=0)
        ent.pack(fill="x")
        ent.bind("<FocusIn>", lambda e: box.set_border(T["accent"]))
        ent.bind("<FocusOut>", lambda e: box.set_border(T["line"]))
        self.jour_q.trace_add("write", lambda *a: self._journal_fill())

        tf = tk.Frame(c.body, bg=T["line"], padx=max(1, px(1)), pady=max(1, px(1)))
        tf.pack(fill="x", pady=(px(14), 0))
        cols = (("t", "Дата", 138, False), ("dev", "Устройство", 230, True), ("imei", "IMEI", 150, False),
                ("verdict", "Итог", 250, True))
        tv = ttk.Treeview(tf, columns=[k for k, *_ in cols], show="headings", height=13, style="Journal.Treeview",
                          selectmode="browse")
        for k, name, w, stretch in cols:
            tv.heading(k, text=name, anchor="w")
            tv.column(k, width=px(w), minwidth=px(90), anchor="w", stretch=stretch)
        for st in (OK, WARN, BAD):
            tv.tag_configure(st, foreground=T[st + "_text"])
        sb = ttk.Scrollbar(tf, orient="vertical", command=tv.yview, style="Slim.Vertical.TScrollbar")
        tv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tv.pack(side="left", fill="both", expand=True)
        tv.bind("<Double-1>", lambda e: self.journal_open())
        tv.bind("<Return>", lambda e: self.journal_open())
        self.jour_tv, self.jour_rows, self.jour_shown = tv, {}, []
        self.jour_note = tk.Label(c.body, text="Двойной щелчок по строке открывает полный отчёт этой проверки.",
                                  fg=T["muted"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        self.jour_note.pack(fill="x", pady=(px(12), 0))
        page.wrap.append((self.jour_note, px(120)))
        self._journal_fill()

    def _journal_fill(self):
        tv = getattr(self, "jour_tv", None)
        if tv is None:
            return
        rows = journal_load()
        q = self.jour_q.get().strip().lower()
        tv.delete(*tv.get_children())
        self.jour_rows, self.jour_shown = {}, []
        for e in reversed(rows):
            t = str(e.get("t", ""))
            try:
                t = f"{datetime.fromisoformat(t):%d.%m.%Y %H:%M}"
            except ValueError:
                pass
            hay = " ".join([t, str(e.get("dev", "")), str(e.get("serial", "")), str(e.get("verdict", "")),
                            str(e.get("type", ""))] + e["imei"]).lower()
            if q and q not in hay:
                continue
            self.jour_shown.append(e)
            if len(self.jour_shown) > 500:   # в окне — последние 500, в выгрузке — все найденные
                continue
            kind = e.get("kind")
            iid = tv.insert("", "end", values=(t, str(e.get("dev", "")) or str(e.get("type", "")),
                                               " / ".join(e["imei"]) or str(e.get("serial", "")) or "—",
                                               str(e.get("verdict", ""))),
                            tags=(kind,) if kind in (OK, WARN, BAD) else ())
            self.jour_rows[iid] = e
        n = len(self.jour_shown)
        if not rows:
            txt = "Пока пусто. Каждая проверка телефона записывается сюда сама — сохранять ничего не нужно."
        elif q:
            txt = f"Найдено: {n} из {len(rows)}." + ("" if n else " Проверьте номер — можно ввести часть IMEI.")
        else:
            txt = (f"Всего проверок: {len(rows)}." + (" Показаны последние 500 — для остальных пользуйтесь поиском."
                                                      if n > 500 else ""))
        self.jour_sub.configure(text=txt)

    def journal_open(self):
        sel = self.jour_tv.selection()
        e = self.jour_rows.get(sel[0]) if sel else None
        if not e:
            self.jour_note.configure(text="Сначала выберите строку в таблице.", fg=T[WARN + "_text"])
            return
        f = self._report_file(e)
        if not f or not f.exists():
            self.jour_note.configure(text="Файл отчёта этой проверки не найден — его удалили или перенесли "
                                          "программу без папки reports.", fg=T[WARN + "_text"])
            return
        try:
            if IS_WIN:
                os.startfile(str(f))
            else:
                subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(f)])
            self.jour_note.configure(text=f"Открыт отчёт: {f.name}", fg=T["muted"])
        except OSError as err:
            self.jour_note.configure(text=f"Не удалось открыть отчёт: {err}", fg=T[BAD + "_text"])

    def journal_export(self):
        if not self.jour_shown:
            self.jour_note.configure(text="Выгружать нечего: в таблице нет строк.", fg=T[WARN + "_text"])
            return
        path = filedialog.asksaveasfilename(initialfile=f"zhurnal_{datetime.now():%Y-%m-%d}.csv",
                                            defaultextension=".csv", filetypes=[("Таблица Excel (CSV)", "*.csv")])
        if not path:
            return
        try:
            journal_csv(path, self.jour_shown)
            self.jour_note.configure(text=f"Выгружено строк: {len(self.jour_shown)}. Файл открывается в Excel.",
                                     fg=T[OK + "_text"])
        except OSError as err:
            self.jour_note.configure(text=f"Не удалось записать файл: {err}", fg=T[BAD + "_text"])

    # ---------- лицензия ----------
    def _lic_badge(self):
        s = self.lic
        if not s["ok"]:
            self.nav[4].set_badge("!", tone=BAD)
        elif s["kind"] == "trial" or (s["days"] is not None and s["days"] <= 30):
            self.nav[4].set_badge(f"{s['days']} дн.", tone=WARN)
        else:
            self.nav[4].set_badge("")

    def _build_license(self, note="", note_tone=None):
        self._clear(self.lic_box)
        page = self.pages[4]
        s = self.lic
        tone = OK if s["kind"] == "license" else (WARN if s["ok"] else BAD)
        bg = T[tone + "_bg"]
        c = Card(self.lic_box, fill=bg, border=T[tone + "_line"], padx=26, pady=22)
        c.pack(fill="x")
        top = tk.Frame(c.body, bg=bg)
        top.pack(fill="x")
        disc(top, 54, T[tone], GLYPH[tone], font=(FONT, 20, "bold")).pack(side="left", anchor="n")
        tb = tk.Frame(top, bg=bg)
        tb.pack(side="left", fill="x", expand=True, padx=(px(16), 0))
        tk.Label(tb, text=s["title"], fg=T[tone + "_text"], bg=bg, font=(FONT_H, 17, "bold")).pack(anchor="w")
        lb = tk.Label(tb, text=s["text"], fg=T["text"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        lb.pack(anchor="w", pady=(px(2), 0))
        page.wrap.append((lb, px(140)))
        tf = tk.Frame(c.body, bg=bg)
        tf.pack(fill="x", pady=(px(18), 0))
        for i, (a, b) in enumerate((("Версия программы", VERSION),
                                    ("Лицензия выдана", s["name"] or "пробный период"),
                                    ("Действует до", s["until"]),
                                    ("Код этого компьютера", machine_code()))):
            _, _, val = tile(tf, i, a, b, line=T[tone + "_line"])
            page.wrap.append((val, px(60), 4))

        k = Card(self.lic_box, padx=26, pady=20)
        k.pack(fill="x", pady=(px(16), 0))
        bg = T["card"]
        tk.Label(k.body, text="Лицензионный ключ", fg=T["text"], bg=bg, font=(FONT_H, 13, "bold")).pack(anchor="w")
        lb = tk.Label(k.body, text="Ключ выдаётся на этот компьютер. Сообщите продавцу код компьютера, получите "
                      "ключ, вставьте его сюда и нажмите «Активировать»." + (f" Продавец: {SELLER}." if SELLER else ""),
                      fg=T["muted"], bg=bg, font=(FONT, 10), justify="left", anchor="w")
        lb.pack(fill="x", pady=(px(4), px(14)))
        page.wrap.append((lb, px(90)))
        box = Card(k.body, fill=T["field"], border=T["line"], radius=10, padx=14, pady=11)
        box.pack(fill="x")
        self.lic_key = tk.StringVar()
        ent = tk.Entry(box.body, textvariable=self.lic_key, font=(MONO, 11), relief="flat", bd=0, bg=T["field"],
                       fg=T["text"], insertbackground=T["accent"], highlightthickness=0)
        ent.pack(fill="x")
        ent.bind("<FocusIn>", lambda e: box.set_border(T["accent"]))
        ent.bind("<FocusOut>", lambda e: box.set_border(T["line"]))
        ent.bind("<Return>", lambda e: self.license_activate())
        tk.Frame(k.body, bg=T["line"], height=max(1, px(1))).pack(fill="x", pady=(px(18), px(14)))
        act = tk.Frame(k.body, bg=bg)
        act.pack(fill="x")
        RoundButton(act, "Активировать", self.license_activate, kind="primary").pack(side="right")
        RoundButton(act, "Вставить из буфера", self.license_paste, kind="ghost").pack(side="right", padx=(0, px(10)))
        RoundButton(act, "Скопировать код", self.license_copy, kind="ghost").pack(side="right", padx=(0, px(10)))
        self.lic_note = tk.Label(act, text=note, fg=T[note_tone + "_text"] if note_tone else T["muted"], bg=bg,
                                 font=(FONT, 10, "bold" if note else "normal"), justify="left", anchor="w")
        self.lic_note.pack(side="left")
        page.wrap.append((self.lic_note, px(560)))
        page.refresh()

    def _lic_say(self, text, tone=None):
        self.lic_note.configure(text=text, fg=T[tone + "_text"] if tone else T["muted"], font=(FONT, 10, "bold"))
        self.pages[4].refresh()

    def license_copy(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(machine_code())
        self._lic_say(f"Код {machine_code()} скопирован — отправьте его продавцу.", OK)

    def license_paste(self):
        try:
            self.lic_key.set(re.sub(r"\s+", "", self.root.clipboard_get()))
            self._lic_say("Ключ вставлен. Нажмите «Активировать».")
        except tk.TclError:
            self._lic_say("В буфере обмена нет текста. Сначала скопируйте ключ.", WARN)

    def license_activate(self):
        if not self.lic_key.get().strip():
            self._lic_say("Сначала вставьте ключ в поле.", WARN)
            return
        err = save_license(self.lic_key.get())
        if err:
            self._lic_say(err, BAD)
            return
        self.lic = license_state()
        self._lic_badge()
        self._build_license("Ключ принят. Программа активирована.", OK)
        if not self.busy and not self.report:   # убрать экран «Пробный период закончился»
            self._build_placeholder()
            self.set_dot("#64748B")

    # ---------- отчёт ----------
    def save(self):
        self._build_rest()
        if not self.report and not any(v.get() for _, v, _ in self.manual):
            messagebox.showinfo("Отчёт", "Сначала выполните проверку.")
            return
        name = f"proverka_{datetime.now():%Y-%m-%d_%H-%M}.txt"
        path = filedialog.asksaveasfilename(initialfile=name, defaultextension=".txt")
        if not path:
            return
        try:
            Path(path).write_text("\n".join(self._report_lines()), encoding="utf-8")
        except OSError as e:
            messagebox.showerror("Отчёт", f"Не удалось сохранить отчёт: {e}\n\nВыберите другую папку.")
            return
        self.status.configure(text="Отчёт сохранён")
        if self.entry:   # в журнал — результаты ручных тестов, в папку reports — тот же отчёт
            self.entry["manual_bad"] = [n for n, v, _ in self.manual if v.get() == "bad"]
            rows = journal_load()
            for i in range(len(rows) - 1, -1, -1):
                if rows[i].get("t") == self.entry["t"]:
                    rows[i] = self.entry
                    journal_save(rows)
                    break
            self._write_report()
            self._journal_fill()


# ------------------------------------------------------ элементы дизайна ---
class Card(tk.Canvas):
    """Карточка со скруглёнными углами; содержимое кладётся в .body."""

    def __init__(self, master, fill=None, border=None, radius=14, padx=22, pady=18, width=None, stretch=False):
        self.fill = fill or T["card"]
        self.border = border or T["line"]
        self.base = master.cget("bg")
        self.stretch = stretch   # рисовать фон на всю отведённую высоту (карточки в ряд — одной высоты)
        self.r = px(radius)
        self.inset = max(1, int(self.r * 0.3) + 1)   # чтобы прямоугольное содержимое не залезало на углы
        super().__init__(master, bg=self.base, highlightthickness=0, bd=0, height=px(20), width=width or px(200))
        self.frame = tk.Frame(self, bg=self.fill)
        self.body = tk.Frame(self.frame, bg=self.fill, padx=max(0, px(padx) - self.inset),
                             pady=max(0, px(pady) - self.inset))
        self.body.pack(fill="both", expand=True)
        self._win = self.create_window(self.inset, self.inset, window=self.frame, anchor="nw")
        self._pending, self._drawn, self._iw = False, None, None
        self.bind("<Configure>", self._layout)
        self.frame.bind("<Configure>", self._layout)

    def _layout(self, e=None):
        # Пачка событий <Configure> → одна перерисовка, когда окно освободится
        if not self._pending:
            self._pending = True
            self.after_idle(self._do_layout)

    def _do_layout(self):
        self._pending = False
        if not self.winfo_exists():
            return
        w = self.winfo_width()
        if w < 10:
            return
        if self._iw != w - 2 * self.inset:
            self._iw = w - 2 * self.inset
            self.itemconfigure(self._win, width=self._iw)
        h = self.frame.winfo_reqheight() + 2 * self.inset
        if int(float(self.cget("height"))) != h:
            self.configure(height=h)
        if self.stretch:
            h = max(h, self.winfo_height())
        key = (w, h, self.border)
        if key == self._drawn:      # размер и цвет не менялись — перерисовывать нечего
            return
        self._drawn = key
        self.delete("shape")
        draw_round(self, 0, 0, w, h, self.r, self.fill, self.border, self.base)
        self.tag_lower("shape")

    def set_border(self, color):
        if color != self.border:
            self.border = color
            self._layout()


class RoundButton(tk.Canvas):
    KINDS = {
        # фон, текст, наведение, рамка, нажатие
        "primary": ("accent", "#FFFFFF", "accent_dark", None, "#3730A3"),
        "secondary": ("accent_soft", "accent_dark", "accent_softer", None, "#C7D2FE"),
        "ghost": ("card", "text", "field", "line", "#E6EAF2"),
        "side": ("side_hover", "side_text", "side_active", "side_line", "#24305A"),
    }

    def __init__(self, master, text, command, kind="primary", big=False, width=None):
        self.c_bg, self.c_fg, self.c_hov, self.c_border, self.c_press = (
            T.get(x, x) if x else None for x in self.KINDS[kind])
        self.font = (FONT, 11 if big else 10, "bold")
        self.H = px(48 if big else 40)   # не меньше 40 px — удобно попадать
        self.W = width or _measure(self.font, text) + px(44 if big else 32)
        self.base = master.cget("bg")
        super().__init__(master, width=self.W, height=self.H, bg=self.base, highlightthickness=0, bd=0,
                         cursor="hand2", takefocus=1)
        self.text, self.cmd, self.on, self.hover, self.down = text, command, True, False, False
        self.focused = False
        # клавиатура: Tab — перейти к кнопке (видна рамка), Enter / пробел — нажать
        self.ring = "#A5B4FC" if kind in ("primary", "side") else T["accent"]
        self.bind("<FocusIn>", lambda e: self._set_focus(True))
        self.bind("<FocusOut>", lambda e: self._set_focus(False))
        self.bind("<Return>", lambda e: self.on and self.cmd())
        self.bind("<space>", lambda e: self.on and self.cmd())
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<ButtonPress-1>", self._press)
        self.bind("<ButtonRelease-1>", self._release)
        self._draw()

    def _set_hover(self, h):
        self.hover = h
        self._draw()

    def _set_focus(self, f):
        self.focused = f
        self._draw()

    def _press(self, e):
        if self.on:
            self.down = True
            self._draw()

    def _release(self, e):
        # команда — при отпускании над кнопкой; увёл мышь в сторону — нажатие отменено
        was, self.down = self.down, False
        inside = 0 <= e.x < self.W and 0 <= e.y < self.H
        self._draw()
        if was and inside and self.on:
            self.cmd()

    def _draw(self):
        self.delete("all")
        pressed = self.down and self.hover and self.on
        fill = self.c_press if pressed else (self.c_hov if (self.hover or not self.on) else self.c_bg)
        # рамка фокуса 2 px — видно, какая кнопка выбрана с клавиатуры
        draw_round(self, 0, 0, self.W, self.H, px(10), fill, self.ring if self.focused else self.c_border, self.base,
                   bw=px(2) if self.focused else None)
        dy = 1 if pressed else 0   # текст «проседает» на 1 px — ощущение нажатия
        self.create_text(self.W / 2, self.H / 2 + dy, text=self.text, fill=self.c_fg, font=self.font)

    def set_text(self, t):
        self.text = t
        self._draw()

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
                         cursor="hand2", takefocus=1)
        self.icon, self.text, self.cmd = icon, text, command
        self.active = self.hover = self.focused = False
        self.bind("<FocusIn>", lambda e: self._set(focused=True))
        self.bind("<FocusOut>", lambda e: self._set(focused=False))
        self.bind("<Return>", lambda e: self.cmd())
        self.bind("<space>", lambda e: self.cmd())
        self.badge, self.tone = "", None
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False))
        self.bind("<Button-1>", lambda e: self.cmd())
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
        base = T["side_active"] if self.active else (T["side_hover"] if self.hover else T["side"])
        if self.active or self.hover or self.focused:
            # рамка фокуса — когда пункт выбран клавишей Tab
            draw_round(self, 0, 0, W, H, px(10), base, "#A5B4FC" if self.focused else None, T["side"])
        if self.active:
            draw_round(self, 0, px(12), px(4), H - 2 * px(12), px(2), T["accent_light"], None, base)
        self.create_text(px(27), H / 2, text=self.icon, anchor="center", font=(FONT, 12),
                         fill=T["accent_light"] if self.active else T["side_muted"])
        self.create_text(px(48), H / 2, text=self.text, anchor="w",
                         font=(FONT, 10, "bold" if self.active else "normal"),
                         fill="#FFFFFF" if self.active else T["side_text"])
        if self.badge:
            f = (FONT, 8, "bold")
            bh = px(20)
            bw = max(bh, _measure(f, self.badge) + px(14))
            x, y = W - px(12) - bw, (H - bh) // 2
            draw_round(self, x, y, bw, bh, bh // 2, T[self.tone] if self.tone else T["side_line"], None, base)
            self.create_text(x + bw / 2, y + bh / 2, text=self.badge, fill="#FFFFFF", font=f)


class Segmented(tk.Frame):
    OPTS = (("ok", "✓ Работает", OK), ("bad", "✕ Брак", BAD), ("na", "— Нет", INFO))

    def __init__(self, master, var, on_change, card=None):
        super().__init__(master, bg=master.cget("bg"))
        self.var, self.on_change, self.card, self.hover = var, on_change, card, None
        self.btns = {}   # val → (x, lbl, kind, w)
        self.font = (FONT, 10, "bold")
        self.h, self.pad, gap, x = px(40), px(3), px(6), 0   # холст 40 px, кнопка 34 px
        for val, lbl, kind in self.OPTS:
            w = _measure(self.font, lbl) + px(26)
            self.btns[val] = (x, lbl, kind, w)
            x += w + gap
        # все три кнопки на одном холсте: меньше окон — окно строится и прокручивается быстрее
        self.c = _canvas(self, x - gap, self.h)
        self.c.configure(cursor="hand2", takefocus=1)
        self.c.pack(side="left")
        # клавиатура: Tab — на переключатель, ←/→ — выбрать вариант, пробел/Enter — отметить
        self.kf = False
        self.c.bind("<FocusIn>", lambda e: self._kfocus(True))
        self.c.bind("<FocusOut>", lambda e: self._kfocus(False))
        self.c.bind("<Left>", lambda e: self._move(-1))
        self.c.bind("<Right>", lambda e: self._move(1))
        self.c.bind("<space>", lambda e: self.hover and self.pick(self.hover))
        self.c.bind("<Return>", lambda e: self.hover and self.pick(self.hover))
        self.down = None
        self.c.bind("<ButtonPress-1>", self._press)
        self.c.bind("<ButtonRelease-1>", self._release)
        self.c.bind("<Motion>", lambda e: self._hover(self._at(e.x)))
        self.c.bind("<Leave>", lambda e: self._hover(None))
        self.refresh()

    def _kfocus(self, f):
        self.kf = f
        self.hover = (self.var.get() or "ok") if f else None
        self.refresh()

    def _move(self, d):
        keys = list(self.btns)
        i = keys.index(self.hover) if self.hover in keys else 0
        self.hover = keys[(i + d) % len(keys)]
        self.refresh()

    def _press(self, e):
        self.down = self._at(e.x)
        self.refresh()

    def _release(self, e):
        v, self.down = self.down, None
        if v and v == self._at(e.x) and 0 <= e.y < self.h:
            self.pick(v)
        else:
            self.refresh()

    def _at(self, ex):
        return next((v for v, (x, _, _, w) in self.btns.items() if x <= ex < x + w), None)

    def _hover(self, v):
        if v != self.hover:
            self.hover = v
            self.refresh()

    def pick(self, v):
        self.var.set("" if self.var.get() == v else v)
        self.refresh()
        self.on_change()

    def refresh(self):
        cur = self.var.get()
        c, pad = self.c, self.pad
        h = self.h - 2 * pad
        c.delete("all")
        for val, (x, lbl, kind, w) in self.btns.items():
            if val == cur:
                fill, fg, line = T[kind], "#FFFFFF", T[kind]
            elif val == self.down:
                fill, fg, line = T[kind + "_tint"], T[kind], T[kind + "_line"]
            elif val == self.hover:
                fill, fg, line = T[kind + "_bg"], T[kind], T[kind + "_line"]
            else:
                fill, fg, line = T["card"], T["muted"], T["line"]
            if self.kf and val == self.hover:   # рамка фокуса клавиатуры
                line = T["accent"]
            draw_round(c, x, pad, w, h, px(9), fill, line)
            c.create_text(x + w / 2, pad + h / 2, text=lbl, fill=fg, font=self.font)
        if self.card:
            self.card.set_border({"ok": T[OK + "_line"], "bad": T[BAD + "_line"]}.get(cur, T["line"]))


class Scroll(tk.Frame):
    """Прокручиваемая страница; переносит длинный текст по ширине."""

    def __init__(self, master):
        super().__init__(master, bg=T["bg"])
        self.canvas = tk.Canvas(self, bg=T["bg"], highlightthickness=0, bd=0)
        sb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview, style="Slim.Vertical.TScrollbar")
        self.inner = tk.Frame(self.canvas, bg=T["bg"])
        self.wrap = []   # (label, отступ в px[, делитель ширины])
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.bind("<Configure>", self._resize)
        self.sb = sb
        self.canvas.configure(yscrollcommand=self._sb_set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

    def _sb_set(self, lo, hi):
        self.sb.set(lo, hi)
        style = "Hidden.Vertical.TScrollbar" if float(lo) <= 0 and float(hi) >= 1 else "Slim.Vertical.TScrollbar"
        if str(self.sb.cget("style")) != style:
            self.sb.configure(style=style)

    def wheel(self, e):
        if self.canvas.yview() == (0.0, 1.0):
            return
        step = -e.delta if sys.platform == "darwin" else -e.delta / 120 * 3
        self.canvas.yview_scroll(int(step) or (1 if step > 0 else -1), "units")

    def top(self):
        self.canvas.yview_moveto(0)

    def _resize(self, e):
        self.canvas.itemconfigure(self.win, width=e.width - px(14))
        self.width = e.width
        self.refresh()

    def refresh(self):
        w = getattr(self, "width", 800)
        self.wrap = [x for x in self.wrap if x[0].winfo_exists()]
        for item in self.wrap:
            lab, off = item[0], item[1]
            div = item[2] if len(item) > 2 else 1
            lab.configure(wraplength=max(px(200 if div < 3 else 80), int(w / div) - off))


def dump_report(path):
    """Проверка без окна: «phone_check.py --dump файл.txt». Для отладки и разбора жалоб из филиалов."""
    out = [f"PhoneCheck — проверка без окна, {datetime.now():%d.%m.%Y %H:%M}"]
    t0 = time.time()

    def log(msg):
        out.append(f"[{time.time() - t0:5.1f} с] {msg}")

    def block(name, fn, limit):
        try:
            rows = run_limited(fn, limit)
        except Exception as e:
            rows = [(WARN, "NOTE", f"{e.__class__.__name__}: {e}")]
        out.append(f"=== {name} ===")
        if not rows:
            out.append("не найден")
        for st, k, v in rows or []:
            out.append(f"[{ICONS.get(st, '?')}] {k}: {v}")

    block("iPhone", lambda: check_iphone(log), IPHONE_TOTAL_TIMEOUT + 30)
    block("Android", lambda: check_android(find_adb() or download_adb(log), log), ANDROID_TOTAL_TIMEOUT)
    Path(path).write_text("\n".join(out) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--rfs":
        run_rfs_windows(sys.argv[2:4])
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--make-version":
        print(make_version(" ".join(sys.argv[2:])))
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        # пробный запуск перед установкой обновления: окно строится целиком и закрывается; ошибка — код не 0
        root = tk.Tk()
        root.withdraw()
        root.report_callback_exception = lambda *a: os._exit(3)
        app = App(root)
        app._build_rest()
        root.update()
        root.destroy()
        sys.exit(0)
    if len(sys.argv) > 2 and sys.argv[1] == "--dump":
        dump_report(sys.argv[2])
        sys.exit(0)
    if IS_WIN:
        try:  # чёткий текст на экранах 125–150 %
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()
