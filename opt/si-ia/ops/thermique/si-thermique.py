#!/usr/bin/python3
"""Thermal reports and an Ollama unload guard for the EXEMPLE station."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

CONF = Path("/etc/si-ia/thermique.env")
STATE_DIR = Path("/var/lib/si-ia/thermique")
STATE_FILE = STATE_DIR / "etat.json"
AUDIT_FILE = STATE_DIR / "journal.jsonl"
REPORT_FILE = STATE_DIR / "dernier-rapport.md"
OPENWEBUI = "si-ia-open-webui-1"
OLLAMA_API = "http://127.0.0.1:11434"
CPU_TJMAX = 95.0  # AMD specifies Tjmax=95 C for Ryzen 9 7950X.


def config() -> dict[str, str]:
    result = {
        "THERMIQUE_USER_ID": "",
        "THERMIQUE_CHAT_ID": "",
        "THERMIQUE_CPU_STOP_C": "95",
        "THERMIQUE_CPU_STOP_S": "120",
        "THERMIQUE_CPU_EMERGENCY_C": "98",
        "THERMIQUE_GPU_MARGIN_C": "5",
        "THERMIQUE_GPU_STOP_S": "60",
        "THERMIQUE_COOL_MARGIN_C": "8",
    }
    try:
        for line in CONF.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if re.fullmatch(r"THERMIQUE_[A-Z0-9_]+", key.strip()):
                result[key.strip()] = value.strip().strip("\"'")
    except OSError:
        pass
    return result


def read_number(path: Path) -> float | None:
    try:
        return int(path.read_text().strip()) / 1000.0
    except (OSError, ValueError):
        return None


def hwmon_rows() -> list[dict]:
    rows = []
    for h in Path("/sys/class/hwmon").glob("hwmon*"):
        try:
            name = (h / "name").read_text().strip()
        except OSError:
            continue
        try:
            dev = (h / "device").resolve()
        except OSError:
            dev = h
        pci = dev.name if re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", dev.name) else ""
        for inp in h.glob("temp*_input"):
            value = read_number(inp)
            if value is None or value < -50 or value > 250:
                continue
            stem = inp.name.removesuffix("_input")
            try:
                label = (h / f"{stem}_label").read_text().strip()
            except OSError:
                label = stem
            rows.append({
                "hwmon": str(h), "name": name, "pci": pci, "label": label,
                "c": round(value, 3),
                "critical_c": read_number(h / f"{stem}_crit"),
                "emergency_c": read_number(h / f"{stem}_emergency"),
            })
    return rows


def dedicated_gpu() -> dict | None:
    candidates = []
    for card in Path("/sys/class/drm").glob("card[0-9]*"):
        if not re.fullmatch(r"card\d+", card.name):
            continue
        dev = card / "device"
        try:
            if (dev / "driver").resolve().name != "amdgpu":
                continue
            vram = int((dev / "mem_info_vram_total").read_text().strip())
            real = dev.resolve()
        except (OSError, ValueError):
            continue
        if vram:
            candidates.append((vram, real))
    if not candidates:
        return None
    vram, dev = max(candidates, key=lambda item: item[0])
    pci = dev.name
    hwmons = list((dev / "hwmon").glob("hwmon*"))
    metrics = {}
    for h in hwmons:
        for inp in h.glob("temp*_input"):
            try:
                label = (h / (inp.name.removesuffix("_input") + "_label")).read_text().strip().lower()
            except OSError:
                continue
            c = read_number(inp)
            if c is None:
                continue
            stem = inp.name.removesuffix("_input")
            metrics[label] = {
                "c": round(c, 3),
                "critical_c": read_number(h / f"{stem}_crit"),
                "emergency_c": read_number(h / f"{stem}_emergency"),
            }
    friendly = f"AMD GPU ({pci})"
    lspci = shutil.which("lspci")
    if lspci:
        try:
            p = subprocess.run([lspci, "-s", pci], capture_output=True, text=True, timeout=3, check=False)
            if p.returncode == 0 and p.stdout.strip():
                friendly = p.stdout.strip().split(": ", 1)[-1]
        except (OSError, subprocess.TimeoutExpired):
            pass
    return {"pci": pci, "name": friendly, "vram_bytes": vram, "metrics": metrics}


def cpu_sensors(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r["name"] == "k10temp"]


def cpu_tctl(rows: list[dict]) -> float | None:
    values = cpu_sensors(rows)
    return next((r["c"] for r in values if r["label"].lower() == "tctl"),
                values[0]["c"] if values else None)


def cpu_trip_points(rows: list[dict], cfg: dict) -> list[dict]:
    result = []
    for row in cpu_sensors(rows):
        result.append({
            "key": f"cpu:{row['label'].lower()}", "label": f"CPU {row['label']}",
            "temp_c": row["c"], "trip_c": float(cfg["THERMIQUE_CPU_STOP_C"]),
            "emergency_c": float(cfg["THERMIQUE_CPU_EMERGENCY_C"]),
            "duration_s": float(cfg["THERMIQUE_CPU_STOP_S"]),
        })
    return result


def loaded_models() -> list[str]:
    try:
        req = urllib.request.Request(OLLAMA_API + "/api/ps", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as response:
            body = json.load(response)
        return [str(item.get("name")) for item in body.get("models", []) if item.get("name")]
    except Exception:
        return []


def snapshot() -> dict:
    rows = hwmon_rows()
    return {
        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "hote": os.uname().nodename,
        "cpu": {"modele": "AMD Ryzen 9 7950X", "tctl_c": cpu_tctl(rows),
                "tccd_c": {r["label"]: r["c"] for r in cpu_sensors(rows) if r["label"].lower().startswith("tccd")},
                "tjmax_c": CPU_TJMAX},
        "gpu": dedicated_gpu(),
        "capteurs": rows,
        "modeles_ollama": loaded_models(),
    }


def append_audit(event: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
    if AUDIT_FILE.exists() and AUDIT_FILE.stat().st_size > 10 * 1024 * 1024:
        AUDIT_FILE.replace(AUDIT_FILE.with_suffix(".jsonl.1"))
    with AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    os.chmod(AUDIT_FILE, 0o640)


def read_state() -> dict:
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o640)
    tmp.replace(STATE_FILE)


def gpu_trip_points(gpu: dict | None, cfg: dict) -> list[dict]:
    if not gpu:
        return []
    margin = float(cfg["THERMIQUE_GPU_MARGIN_C"])
    result = []
    for label, metric in gpu["metrics"].items():
        critical = metric.get("critical_c")
        if critical is None:
            continue
        emergency = metric.get("emergency_c")
        result.append({
            "key": f"gpu:{label}", "label": f"GPU {label}", "temp_c": metric["c"],
            "trip_c": critical - margin,
            "emergency_c": emergency - 2 if emergency is not None else critical,
            "duration_s": float(cfg["THERMIQUE_GPU_STOP_S"]),
        })
    return result


def other_trip_points(rows: list[dict], cfg: dict) -> list[dict]:
    """Use exposed critical limits for non-CPU, non-GPU devices such as DIMMs/NVMe."""
    margin = float(cfg["THERMIQUE_GPU_MARGIN_C"])
    result = []
    for row in rows:
        critical = row.get("critical_c")
        if row["name"] in ("k10temp", "amdgpu") or critical is None:
            continue
        emergency = row.get("emergency_c")
        result.append({
            "key": f"{row['name']}:{row['pci']}:{row['label']}",
            "label": f"{row['name']} {row['label']}", "temp_c": row["c"],
            "trip_c": critical - margin,
            "emergency_c": emergency - 2 if emergency is not None else critical + 3,
            "duration_s": float(cfg["THERMIQUE_GPU_STOP_S"]),
        })
    return result


def thermal_decision(temp_c: float, trip_c: float, emergency_c: float, high_s: float, duration_s: float) -> bool:
    return temp_c >= emergency_c or (temp_c >= trip_c and high_s >= duration_s)


def stop_loaded_models(reason: str) -> list[dict]:
    models = loaded_models()
    results = []
    cli = shutil.which("ollama") or "/usr/local/bin/ollama"
    for name in models:
        try:
            p = subprocess.run([cli, "stop", name], capture_output=True, text=True, timeout=30, check=False)
            results.append({"modele": name, "code": p.returncode, "erreur": p.stderr.strip()[:300]})
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append({"modele": name, "code": -1, "erreur": str(exc)[:300]})
    event = {"date": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "evenement": "dechargement_thermique",
             "raison": reason, "modeles": results}
    append_audit(event)
    print(json.dumps(event, ensure_ascii=False), flush=True)
    return results


def guard() -> int:
    cfg, now, snap = config(), time.time(), snapshot()
    state = read_state()
    high_since = state.get("depassements") if isinstance(state.get("depassements"), dict) else {}
    points = cpu_trip_points(snap["capteurs"], cfg)
    points.extend(gpu_trip_points(snap["gpu"], cfg))
    points.extend(other_trip_points(snap["capteurs"], cfg))

    triggers = []
    for point in points:
        key, temp, trip = point["key"], point["temp_c"], point["trip_c"]
        if temp < trip:
            high_since.pop(key, None)
            continue
        since = high_since.setdefault(key, now)
        duration = now - float(since)
        if thermal_decision(temp, trip, point["emergency_c"], duration, point["duration_s"]):
            triggers.append({**point, "duree_depassement_s": round(duration, 1),
                             "urgence": temp >= point["emergency_c"]})

    state["depassements"] = high_since
    state["derniere_mesure"] = snap["date"]
    state["derniers_capteurs"] = {p["key"]: p["temp_c"] for p in points}
    tripped = bool(state.get("dechargement_actif"))
    cool_margin = float(cfg["THERMIQUE_COOL_MARGIN_C"])
    by_key = {p["key"]: p for p in points}
    sources = state.get("sources_dechargement") or []
    cool = bool(points) and all(
        p["temp_c"] < p["trip_c"] - cool_margin for p in points
    ) and all(key in by_key for key in sources)
    if tripped and cool:
        state["dechargement_actif"] = False
        state.pop("raison_dechargement", None)
        state.pop("sources_dechargement", None)
        append_audit({"date": snap["date"], "evenement": "retour_temperature_normale", "mesures": state["derniers_capteurs"]})
        print("Retour sous les seuils de refroidissement; le garde thermique est réarmé.", flush=True)
        tripped = False

    if triggers and not tripped:
        reason = "; ".join(f"{p['label']}={p['temp_c']:.1f}°C (seuil {p['trip_c']:.1f}°C, {p['duree_depassement_s']:.0f}s)" for p in triggers)
        state["dechargement_actif"] = True
        state["raison_dechargement"] = reason
        state["date_dechargement"] = snap["date"]
        state["sources_dechargement"] = [p["key"] for p in triggers]
        stop_loaded_models(reason)
        tripped = True
    elif tripped:
        # Keep models unloaded while hot; a new request must not immediately reload one.
        unsafe = not cool
        if unsafe and loaded_models():
            stop_loaded_models("maintien de la protection; seuil de refroidissement non atteint")

    write_state(state)
    return 0


def report_text(snap: dict, state: dict, cfg: dict) -> str:
    lines = ["## Rapport de surveillance thermique EXEMPLE", f"Horodatage : {snap['date']}", "",
             "### Processeur", f"- {snap['cpu']['modele']} — Tctl : {fmt(snap['cpu']['tctl_c'])} °C (Tjmax AMD : 95 °C)"]
    for label, value in snap["cpu"]["tccd_c"].items():
        lines.append(f"- {label} : {value:.1f} °C")
    lines += [f"- Déchargement thermique : {float(cfg['THERMIQUE_CPU_STOP_C']):.1f} °C maintenus {int(float(cfg['THERMIQUE_CPU_STOP_S']))} s; urgence à {float(cfg['THERMIQUE_CPU_EMERGENCY_C']):.1f} °C.", "", "### GPU dédié"]
    gpu = snap["gpu"]
    if gpu:
        lines.append(f"- {gpu['name']} — VRAM : {gpu['vram_bytes'] / (1024**3):.1f} Gio")
        for label, metric in gpu["metrics"].items():
            limits = f"; critique {metric['critical_c']:.0f} °C" if metric.get("critical_c") is not None else ""
            lines.append(f"- {label} : {metric['c']:.1f} °C{limits}")
        lines.append(f"- Protection : seuil à 5 °C sous la limite critique exposée par le pilote; maintien {int(float(cfg['THERMIQUE_GPU_STOP_S']))} s.")
    else:
        lines.append("- Carte AMD dédiée ou capteurs GPU indisponibles.")
    lines += ["", "### Autres capteurs"]
    dedicated_pci = (snap["gpu"] or {}).get("pci")
    others = [r for r in snap["capteurs"] if r["name"] != "k10temp" and
              not (r["name"] == "amdgpu" and r["pci"] == dedicated_pci)]
    if others:
        for row in others:
            label = f"{row['name']} {row['pci']} {row['label']}".strip()
            limits = f"; critique {row['critical_c']:.0f} °C" if row.get("critical_c") is not None else ""
            lines.append(f"- {label} : {row['c']:.1f} °C{limits}")
    else:
        lines.append("- Aucun autre capteur disponible.")
    lines += ["", "### Exécution", f"- Modèles Ollama chargés : {', '.join(snap['modeles_ollama']) if snap['modeles_ollama'] else 'aucun / API indisponible'}",
              f"- Protection thermique : {'active — ' + str(state.get('raison_dechargement', '')) if state.get('dechargement_actif') else 'armée'}",
              "- Surveillance de protection : toutes les 30 secondes; rapport au démarrage puis toutes les 4 heures.",
              "- Un dépassement décharge les modèles Ollama; Ollama et les autres services restent actifs."]
    return "\n".join(lines)


def fmt(value) -> str:
    return "indisponible" if value is None else f"{value:.1f}"


def publish_to_openwebui(text: str, cfg: dict) -> str:
    # Run inside the existing Open WebUI container and use its chat model layer, so
    # reports are stored as ordinary, searchable messages in a single user chat.
    code = r'''import asyncio,json,os,sqlite3,sys,time
from pathlib import Path
os.environ["WEBUI_SECRET_KEY"]=Path("/app/backend/.webui_secret_key").read_text().strip()
sys.path.insert(0,"/app/backend")
from uuid import uuid4
from open_webui.models.chats import ChatForm,Chats
from open_webui.models.users import Users
TITLE="Surveillance thermique — station EXEMPLE"
async def main():
 d=json.load(sys.stdin)
 c=sqlite3.connect("file:/app/backend/data/webui.db?mode=ro",uri=True)
 admins=c.execute("select id from user where role='admin' order by created_at").fetchall();c.close()
 uid=d.get("user_id") or (admins[0][0] if len(admins)==1 else "")
 if not uid or not any(row[0]==uid for row in admins): raise RuntimeError("utilisateur admin absent ou ambigu")
 user=await Users.get_user_by_id(uid)
 if not user: raise RuntimeError("compte Open WebUI absent")
 chat_id=d.get("chat_id") or ""
 chat=await Chats.get_chat_by_id_and_user_id(chat_id,uid) if chat_id else None
 if chat is None:
  form=ChatForm(chat={"title":TITLE,"models":["routeur.si-auto"],"history":{"messages":{},"currentId":None}})
  chat=await Chats.insert_new_chat(str(uuid4()),uid,form)
  if chat is None: raise RuntimeError("création du fil Open WebUI refusée")
  chat_id=chat.id
 current=((chat.chat or {}).get("history") or {}).get("currentId")
 user_id,assistant_id=str(uuid4()),str(uuid4()); now=int(time.time())
 ask={"id":user_id,"role":"user","user_id":uid,"parentId":current,"childrenIds":[],"content":"Rapport automatique de température de la station.","timestamp":now,"done":True}
 ans={"id":assistant_id,"role":"assistant","user_id":uid,"parentId":user_id,"childrenIds":[],"content":d["report"],"timestamp":now,"done":True,"model":"Surveillance thermique"}
 await Chats.upsert_message_to_chat_by_id_and_message_id(chat_id,user_id,ask)
 await Chats.upsert_message_to_chat_by_id_and_message_id(chat_id,assistant_id,ans)
 print(json.dumps({"chat_id":chat_id,"message_id":assistant_id}))
asyncio.run(main())'''
    payload = json.dumps({"user_id": cfg.get("THERMIQUE_USER_ID", ""), "chat_id": cfg.get("THERMIQUE_CHAT_ID", ""), "report": text}, ensure_ascii=False)
    proc = subprocess.run(["docker", "exec", "-i", OPENWEBUI, "python", "-c", code], input=payload + "\n", text=True,
                          capture_output=True, timeout=60, check=False)
    if proc.returncode:
        raise RuntimeError((proc.stderr or proc.stdout or "erreur docker exec")[-1500:])
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    return result["chat_id"]


def save_chat_id(chat_id: str) -> None:
    cfg = config()
    if cfg.get("THERMIQUE_CHAT_ID") == chat_id:
        return
    lines = CONF.read_text(encoding="utf-8").splitlines() if CONF.exists() else []
    lines = [line for line in lines if not line.startswith("THERMIQUE_CHAT_ID=")]
    lines.append(f"THERMIQUE_CHAT_ID={chat_id}")
    tmp = CONF.with_suffix(".env.tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(CONF)


def make_report() -> int:
    cfg = config()
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o750)
    snap, state = snapshot(), read_state()
    text = report_text(snap, state, cfg)
    REPORT_FILE.write_text(text + "\n", encoding="utf-8")
    os.chmod(REPORT_FILE, 0o640)
    append_audit({"date": snap["date"], "evenement": "rapport_thermique", "mesures": snap})
    last_error = None
    for attempt in range(4):
        try:
            chat_id = publish_to_openwebui(text, cfg)
            save_chat_id(chat_id)
            print(f"Rapport publié dans le fil Open WebUI {chat_id}", flush=True)
            return 0
        except Exception as exc:
            last_error = str(exc)
            if attempt < 3:
                time.sleep(5)
    append_audit({"date": snap["date"], "evenement": "echec_publication_rapport", "erreur": last_error})
    print(f"Rapport local créé; publication Open WebUI en échec : {last_error}", file=sys.stderr, flush=True)
    return 1


def main(argv: list[str]) -> int:
    if os.geteuid() != 0:
        print("root requis", file=sys.stderr)
        return 2
    if not argv or argv[0] == "report":
        return make_report()
    if argv[0] == "guard":
        return guard()
    if argv[0] == "sample":
        print(json.dumps(snapshot(), ensure_ascii=False, indent=2))
        return 0
    print("usage: si-thermique.py [report|guard|sample]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
