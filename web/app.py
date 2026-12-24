import asyncio
import csv
import json
import os
import re
import socket
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

RECORDINGS_DIR = Path(os.environ.get("RECORDINGS_DIR", "/data/recordings"))
CONFIG_PATH = Path(os.environ.get("CONFIG_PATH", "/config/config.json"))
TALKGROUPS_PATH = Path(os.environ.get("TALKGROUPS_PATH", "/config/talkgroups.csv"))
SOAPY_HOST = os.environ.get("SOAPY_HOST", "192.168.1.147")
SOAPY_PORT = int(os.environ.get("SOAPY_PORT", "55132"))
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "7"))

app = FastAPI(title="Butler County PA P25 Scanner")

P25_ALGIDS = {
    "0x80": "Clear",
    "0x81": "DES-OFB",
    "0x83": "3DES",
    "0x84": "AES-256",
    "0x85": "AES-128",
    "0x9f": "DES-XL",
    "0xa0": "ADP/RC4",
    "0xaa": "ADP/RC4",
}

# In-memory cache of discovered calls keyed by relative json path
calls_by_id: Dict[str, dict] = {}
talkgroups_map: Dict[int, dict] = {}
tg_encryption: Dict[int, dict] = {}
active_websockets: Set[WebSocket] = set()
last_scan_time: float = 0.0


def scan_encryption_logs() -> None:
    log_dir = RECORDINGS_DIR / "logs"
    if not log_dir.exists():
        return
    pat = re.compile(
        r"TG:\s*.*?\(\s*(\d+)\s*\).*?Encrypted voice on the channel\s*-\s*algid:\s*(0x[0-9a-fA-F]+)\s+keyid:\s*(0x[0-9a-fA-F]+)",
        re.I,
    )
    for lp in sorted(log_dir.glob("*.log"), key=lambda p: p.stat().st_mtime):
        try:
            with lp.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if "algid:" not in line:
                        continue
                    m = pat.search(line)
                    if not m:
                        continue
                    tg_id = int(m.group(1))
                    algid = m.group(2).lower()
                    keyid = m.group(3).lower()
                    tg_encryption[tg_id] = {
                        "algid": algid,
                        "alg_name": P25_ALGIDS.get(algid, f"ALGID {algid}"),
                        "keyid": keyid,
                    }
        except Exception:
            pass


def load_talkgroups() -> Dict[int, dict]:
    tgs: Dict[int, dict] = {}
    if not TALKGROUPS_PATH.exists():
        return tgs
    try:
        with TALKGROUPS_PATH.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                dec = (row.get("Decimal") or "").strip()
                if not dec.isdigit():
                    continue
                tg_id = int(dec)
                tgs[tg_id] = {
                    "id": tg_id,
                    "hex": (row.get("Hex") or "").strip(),
                    "mode": (row.get("Mode") or "").strip(),
                    "alpha_tag": (row.get("Alpha Tag") or "").strip(),
                    "description": (row.get("Description") or "").strip(),
                    "tag": (row.get("Tag") or "").strip(),
                    "category": (row.get("Category") or "Other").strip(),
                    "priority": int(row["Priority"]) if (row.get("Priority") or "").strip().isdigit() else 5,
                }
    except Exception as exc:
        print(f"Error loading talkgroups: {exc}")
    return tgs


def classify_category(tg_id: int, tg_info: Optional[dict], mode_or_enc: bool) -> str:
    if tg_info and tg_info.get("category"):
        cat = tg_info["category"].lower()
        if "fire" in cat:
            return "Fire"
        if "ems" in cat or "med" in cat or "ambul" in cat:
            return "EMS"
        if "law" in cat or "police" in cat or "sheriff" in cat:
            return "Law"
        return tg_info["category"]
    if mode_or_enc:
        return "Law"
    if 1800 <= tg_id <= 1849:
        return "Fire"
    if 1850 <= tg_id <= 1899:
        return "EMS"
    return "Other"


def find_audio_file(json_path: Path) -> Optional[Path]:
    base = str(json_path)[:-len(json_path.suffix)] if json_path.suffix else str(json_path)
    for ext in (".m4a", ".wav", ".mp3", ".ogg"):
        candidate = Path(f"{base}{ext}")
        if candidate.exists() and candidate.stat().st_size > 0:
            return candidate
    return None


def parse_call_json(json_path: Path) -> Optional[dict]:
    try:
        raw = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None

    rel_id = str(json_path.relative_to(RECORDINGS_DIR))
    tg_id = int(raw.get("talkgroup") or 0)
    tg_info = talkgroups_map.get(tg_id)
    encrypted = bool(raw.get("encrypted", 0))
    audio_path = find_audio_file(json_path)

    start_ts = raw.get("start_time") or json_path.stat().st_mtime
    stop_ts = raw.get("stop_time") or start_ts
    call_len = raw.get("call_length")
    if call_len is None:
        call_len = max(0.0, float(stop_ts) - float(start_ts))

    freq_hz = raw.get("freq") or 0
    freq_mhz = round(float(freq_hz) / 1e6, 4) if float(freq_hz) > 1e6 else float(freq_hz)

    alpha = (
        raw.get("talkgroup_tag")
        or (tg_info["alpha_tag"] if tg_info else "")
        or f"TG {tg_id}"
    )
    desc = (
        raw.get("talkgroup_description")
        or (tg_info["description"] if tg_info else "")
        or f"ICORRS Talkgroup {tg_id}"
    )
    category = classify_category(tg_id, tg_info, encrypted)

    # Extract unique source radio IDs
    sources = []
    seen_src = set()
    for s in raw.get("srcList") or []:
        sid = s.get("src")
        if sid is not None and sid not in seen_src:
            seen_src.add(sid)
            sources.append(sid)

    audio_rel = str(audio_path.relative_to(RECORDINGS_DIR)) if audio_path else None

    return {
        "id": rel_id,
        "talkgroup": tg_id,
        "alpha_tag": alpha,
        "description": desc,
        "group_tag": raw.get("talkgroup_group_tag") or (tg_info["tag"] if tg_info else ""),
        "category": category,
        "start_time": float(start_ts),
        "stop_time": float(stop_ts),
        "timestamp_iso": datetime.fromtimestamp(float(start_ts)).isoformat(),
        "duration": round(float(call_len), 1),
        "freq_mhz": freq_mhz,
        "encrypted": encrypted,
        "emergency": bool(raw.get("emergency", 0)),
        "audio_file": audio_rel,
        "audio_url": f"/api/audio/{audio_rel}" if audio_rel else None,
        "src_count": len(sources),
        "sources": sources[:8],
    }


def scan_recordings() -> List[dict]:
    global last_scan_time
    new_calls: List[dict] = []
    if not RECORDINGS_DIR.exists():
        return new_calls
    try:
        for jp in RECORDINGS_DIR.rglob("*.json"):
            rel_id = str(jp.relative_to(RECORDINGS_DIR))
            if rel_id in calls_by_id:
                # Update audio_url if audio appeared slightly after json
                if not calls_by_id[rel_id]["audio_file"]:
                    af = find_audio_file(jp)
                    if af:
                        ar = str(af.relative_to(RECORDINGS_DIR))
                        calls_by_id[rel_id]["audio_file"] = ar
                        calls_by_id[rel_id]["audio_url"] = f"/api/audio/{ar}"
                        new_calls.append(calls_by_id[rel_id])
                continue
            parsed = parse_call_json(jp)
            if parsed:
                calls_by_id[rel_id] = parsed
                new_calls.append(parsed)
    except Exception as exc:
        print(f"Scan error: {exc}")
    last_scan_time = time.time()
    return new_calls


def check_soapy_reachable() -> dict:
    t0 = time.time()
    try:
        with socket.create_connection((SOAPY_HOST, SOAPY_PORT), timeout=1.5):
            ms = round((time.time() - t0) * 1000, 1)
            return {"reachable": True, "host": SOAPY_HOST, "port": SOAPY_PORT, "latency_ms": ms}
    except Exception as exc:
        return {"reachable": False, "host": SOAPY_HOST, "port": SOAPY_PORT, "error": str(exc)}


def load_config_summary() -> dict:
    if not CONFIG_PATH.exists():
        return {}
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        sys0 = (cfg.get("systems") or [{}])[0]
        src0 = (cfg.get("sources") or [{}])[0]
        return {
            "system_name": sys0.get("shortName", "butler_icorrs"),
            "modulation": sys0.get("modulation", "qpsk"),
            "type": sys0.get("type", "p25"),
            "control_channels_mhz": [round(f / 1e6, 4) for f in (sys0.get("control_channels") or [])],
            "center_mhz": round((src0.get("center") or 0) / 1e6, 4),
            "sample_rate_msps": round((src0.get("rate") or 0) / 1e6, 2),
            "gain": src0.get("gain"),
        }
    except Exception:
        return {}


async def broadcast_calls(new_calls: List[dict]) -> None:
    if not new_calls or not active_websockets:
        return
    dead: List[WebSocket] = []
    for call in sorted(new_calls, key=lambda c: c["start_time"]):
        payload = json.dumps({"type": "call", "data": call})
        for ws in list(active_websockets):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
    for ws in dead:
        active_websockets.discard(ws)


def cleanup_old_files() -> int:
    """Delete recordings and logs older than RETENTION_DAYS."""
    if RETENTION_DAYS <= 0 or not RECORDINGS_DIR.exists():
        return 0
    cutoff = time.time() - (RETENTION_DAYS * 86400)
    removed = 0
    exts = {".wav", ".m4a", ".mp3", ".ogg", ".json", ".log"}
    try:
        for p in RECORDINGS_DIR.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in exts:
                continue
            try:
                if p.stat().st_mtime < cutoff:
                    rel_id = str(p.relative_to(RECORDINGS_DIR))
                    p.unlink(missing_ok=True)
                    calls_by_id.pop(rel_id, None)
                    removed += 1
            except Exception as exc:
                print(f"Cleanup skip {p}: {exc}")
        # Prune empty date subdirectories (keep root and logs/)
        logs_dir = (RECORDINGS_DIR / "logs").resolve()
        for d in sorted(RECORDINGS_DIR.rglob("*"), key=lambda x: len(x.parts), reverse=True):
            if d.is_dir() and d.resolve() != logs_dir:
                try:
                    if not any(d.iterdir()):
                        d.rmdir()
                except Exception:
                    pass
    except Exception as exc:
        print(f"Cleanup error: {exc}")
    if removed:
        print(f"Retention cleanup removed {removed} file(s) older than {RETENTION_DAYS} days")
    return removed


async def cleanup_loop() -> None:
    while True:
        await asyncio.to_thread(cleanup_old_files)
        await asyncio.sleep(3600)


async def watcher_loop() -> None:
    while True:
        await asyncio.to_thread(scan_encryption_logs)
        new_calls = await asyncio.to_thread(scan_recordings)
        if new_calls:
            await broadcast_calls(new_calls)
        await asyncio.sleep(1.5)


@app.on_event("startup")
async def on_startup() -> None:
    global talkgroups_map
    talkgroups_map = load_talkgroups()
    cleanup_old_files()
    scan_encryption_logs()
    scan_recordings()
    asyncio.create_task(watcher_loop())
    asyncio.create_task(cleanup_loop())


def load_decoder_status() -> dict:
    log_dir = RECORDINGS_DIR / "logs"
    result = {
        "log_file": None,
        "locked": False,
        "control_channel": None,
        "decode_rate": None,
        "site_info": None,
        "system_info": None,
        "recent_lines": [],
    }
    if not log_dir.exists():
        return result
    logs = sorted(log_dir.glob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not logs:
        return result
    latest = logs[0]
    result["log_file"] = latest.name
    try:
        with latest.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 24576))
            text = f.read().decode("utf-8", errors="ignore")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        result["recent_lines"] = lines[-30:]
        for ln in reversed(lines):
            if result["control_channel"] is None:
                m = re.search(r"(?:Started with|Retuning to) Control Channel:\s*([\d.]+\s*MHz)", ln)
                if m:
                    result["control_channel"] = m.group(1)
            if result["decode_rate"] is None:
                m = re.search(r"freq:\s*([\d.]+\s*MHz)\s+Control Channel Message Decode Rate:\s*([^\s,]+)", ln)
                if m:
                    result["control_channel"] = result["control_channel"] or m.group(1)
                    result["decode_rate"] = m.group(2)
            if result["site_info"] is None:
                m = re.search(r"Decoding System Site\s+(.*)", ln)
                if m:
                    result["site_info"] = m.group(1).strip()
            if result["system_info"] is None:
                m = re.search(r"Decoding System ID\s+(.*)", ln)
                if m:
                    result["system_info"] = m.group(1).strip()
                    result["locked"] = True
        if result["system_info"] and result["decode_rate"] not in ("0/sec", None):
            result["locked"] = True
    except Exception:
        pass
    return result


@app.get("/api/status")
async def api_status():
    soapy = await asyncio.to_thread(check_soapy_reachable)
    decoder = await asyncio.to_thread(load_decoder_status)
    total = len(calls_by_id)
    encrypted = sum(1 for c in calls_by_id.values() if c["encrypted"])
    clear = total - encrypted
    return {
        "soapy": soapy,
        "decoder": decoder,
        "config": load_config_summary(),
        "encryption_by_tg": {str(k): v for k, v in sorted(tg_encryption.items())},
        "stats": {
            "total_calls": total,
            "clear_calls": clear,
            "encrypted_calls": encrypted,
            "talkgroups_loaded": len(talkgroups_map),
            "last_scan": last_scan_time,
        },
        "location": "Butler County, PA (ICORRS Site 009 Simulcast)",
        "system_ids": {"wacn": "BEE00", "sys_id": "152", "nac": "150"},
    }


@app.get("/api/calls")
async def api_calls(
    limit: int = Query(150, ge=1, le=500),
    category: str = Query("all"),
    q: str = Query(""),
    hide_encrypted: bool = Query(False),
):
    items = list(calls_by_id.values())
    if category and category.lower() != "all":
        cat_l = category.lower()
        items = [c for c in items if c["category"].lower() == cat_l]
    if hide_encrypted:
        items = [c for c in items if not c["encrypted"]]
    if q.strip():
        needle = q.strip().lower()
        items = [
            c
            for c in items
            if needle in str(c["talkgroup"]).lower()
            or needle in c["alpha_tag"].lower()
            or needle in c["description"].lower()
            or needle in str(c["freq_mhz"]).lower()
        ]
    items.sort(key=lambda c: c["start_time"], reverse=True)
    enriched = []
    for c in items[:limit]:
        enc_info = tg_encryption.get(c["talkgroup"]) if c["encrypted"] else None
        if enc_info:
            c = dict(c)
            c["encryption_type"] = enc_info["alg_name"]
            c["encryption_algid"] = enc_info["algid"]
            c["encryption_keyid"] = enc_info["keyid"]
        enriched.append(c)
    return {"calls": enriched, "total": len(items)}


@app.get("/api/talkgroups")
async def api_talkgroups():
    items = sorted(talkgroups_map.values(), key=lambda t: t["id"])
    return {"talkgroups": items}


@app.get("/api/audio/{filepath:path}")
async def api_audio(filepath: str):
    target = (RECORDINGS_DIR / filepath).resolve()
    try:
        target.relative_to(RECORDINGS_DIR.resolve())
    except ValueError:
        raise HTTPException(status_code=403, detail="Invalid path")
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Audio file not found")
    media_type = "audio/mp4" if target.suffix.lower() == ".m4a" else "audio/wav"
    return FileResponse(target, media_type=media_type)


@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_websockets.add(websocket)
    try:
        await websocket.send_text(json.dumps({"type": "connected", "count": len(calls_by_id)}))
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_websockets.discard(websocket)
    except Exception:
        active_websockets.discard(websocket)


app.mount("/", StaticFiles(directory=str(Path(__file__).parent / "static"), html=True), name="static")
