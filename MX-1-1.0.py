"""
MX-1 1.0 — Personal Intelligence Workspace
===========================================
Single-file learning build: front-end + backend services.

INSTALL (macOS):
    python3 -m pip install customtkinter psutil

RUN:
    python3 MX-1-1.0-GoogleHome-Web.py

BACKEND STATUS:
- Ollama: local API integration at 127.0.0.1:11434.
- Weather: Open-Meteo, no API key; user-selected city only (no extra IP geolocation service).
- Music: macOS Music / Spotify controls + Safari / Chrome web-tab metadata.
- PIN: salted PBKDF2-HMAC-SHA256 hash in ~/.mx1/settings.json.
- Smart home: model-detected light/plug requests can open Google Home for web
  after user confirmation. Device control is completed manually in the browser.
  This build does not send commands directly to physical devices.

EDITING GUIDE:
Search for "FRONTEND EDIT ZONE" to change visual layout, colors, labels, cards,
spacing and animations. Backend logic is in the SERVICE / BACKEND area.

"""


from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import platform
import queue
import subprocess
import threading
import time
import tkinter as tk
from tkinter import messagebox
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import customtkinter as ctk

try:
    import psutil
except ImportError:
    psutil = None


# ============================================================
# FRONTEND EDIT ZONE 1 — APP IDENTITY, THEME AND WINDOW
# Change the visual identity here.
# ============================================================
APP_NAME = "MX-1"
APP_VERSION = "1.0"
APP_SUBTITLE = "PERSONAL INTELLIGENCE WORKSPACE"
WINDOW_SIZE = "1180x760"
MIN_WINDOW_SIZE = (920, 620)

BG = "#070B14"
SIDEBAR = "#0B1220"
PANEL = "#101A2B"
PANEL_ALT = "#142238"
PANEL_HOVER = "#1A2B43"
BORDER = "#20344D"
CYAN = "#16D9E8"
BLUE = "#278BFF"
PURPLE = "#A78BFA"
GREEN = "#39D99A"
YELLOW = "#F4C76B"
RED = "#FF405B"
WHITE = "#EAF4FF"
MUTED = "#8297B2"
MUTED_2 = "#5E728B"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


# ============================================================
# BACKEND / SERVICE ZONE 1 — PATHS AND API CONFIGURATION
# ============================================================
DATA_DIR = Path.home() / ".mx1"
SETTINGS_FILE = DATA_DIR / "settings.json"
CHAT_FILE = DATA_DIR / "chat_history.json"

OLLAMA_BASE_URL = os.environ.get("MX1_OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_TAGS_URL = f"{OLLAMA_BASE_URL}/api/tags"
OLLAMA_CHAT_URL = f"{OLLAMA_BASE_URL}/api/chat"

GEOCODING_URL = "https://geocoding-api.open-meteo.com/v1/search"
WEATHER_URL = "https://api.open-meteo.com/v1/forecast"
GOOGLE_HOME_WEB_URL = "https://home.google.com/"
SPOTIFY_WEB_URL = "https://open.spotify.com/"
YOUTUBE_MUSIC_WEB_URL = "https://music.youtube.com/"

WEATHER_DESCRIPTIONS = {
    0: "Açık", 1: "Çoğunlukla açık", 2: "Parçalı bulutlu", 3: "Kapalı",
    45: "Sisli", 48: "Yoğun sis", 51: "Hafif çisenti", 53: "Çisenti",
    55: "Yoğun çisenti", 56: "Donan çisenti", 57: "Yoğun donan çisenti",
    61: "Hafif yağmur", 63: "Yağmurlu", 65: "Kuvvetli yağmur",
    66: "Hafif donan yağmur", 67: "Kuvvetli donan yağmur", 71: "Hafif kar",
    73: "Kar yağışlı", 75: "Yoğun kar", 77: "Kar taneleri", 80: "Hafif sağanak",
    81: "Sağanak", 82: "Kuvvetli sağanak", 85: "Hafif kar sağanağı",
    86: "Kuvvetli kar sağanağı", 95: "Gök gürültülü fırtına",
    96: "Dolu ihtimalli fırtına", 99: "Kuvvetli dolulu fırtına",
}


# ============================================================
# BACKEND / SERVICE ZONE 2 — SETTINGS AND PIN SECURITY
# ============================================================
class SettingsStore:
    """Loads and saves non-secret app preferences in ~/.mx1/settings.json."""

    def __init__(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        try:
            DATA_DIR.chmod(0o700)
        except OSError:
            pass
        self.data: dict[str, Any] = {}
        self.load()

    def load(self) -> dict[str, Any]:
        try:
            if SETTINGS_FILE.exists():
                loaded = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data = loaded
        except (OSError, json.JSONDecodeError):
            self.data = {}
        return self.data

    def save(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        temp_path = SETTINGS_FILE.with_suffix(".tmp")
        temp_path.write_text(
            json.dumps(self.data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        try:
            temp_path.chmod(0o600)
        except OSError:
            pass
        temp_path.replace(SETTINGS_FILE)

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self.data[key] = value
        self.save()


class PinSecurity:
    """Stores a salted PBKDF2 hash; never stores the PIN as plain text."""

    ITERATIONS = 310_000

    def __init__(self, store: SettingsStore) -> None:
        self.store = store

    def is_configured(self) -> bool:
        return bool(self.store.get("pin_hash") and self.store.get("pin_salt"))

    def set_pin(self, pin: str) -> tuple[bool, str]:
        if not pin.isdigit() or not 4 <= len(pin) <= 8:
            return False, "PIN 4–8 rakamdan oluşmalı."
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, self.ITERATIONS)
        self.store.data["pin_salt"] = salt.hex()
        self.store.data["pin_hash"] = digest.hex()
        self.store.data["pin_iterations"] = self.ITERATIONS
        self.store.data["pin_length"] = len(pin)
        self.store.save()
        return True, "PIN güvenli biçimde kaydedildi."

    def verify(self, pin: str) -> bool:
        salt_hex = self.store.get("pin_salt")
        hash_hex = self.store.get("pin_hash")
        if not salt_hex or not hash_hex:
            return False
        try:
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(hash_hex)
            iterations = int(self.store.get("pin_iterations", self.ITERATIONS))
            actual = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, iterations)
            return hmac.compare_digest(actual, expected)
        except (ValueError, TypeError):
            return False


# ============================================================
# BACKEND / SERVICE ZONE 3 — WEATHER API
# ============================================================
class WeatherService:
    """Open-Meteo weather service. No weather API key is required."""

    # These presets allow common Turkish cities to work even if the geocoding
    # endpoint is temporarily unavailable. Coordinates are city-centre estimates.
    CITY_COORDINATES = {
        "ankara": (39.9334, 32.8597, "Ankara", "Türkiye"),
        "istanbul": (41.0082, 28.9784, "İstanbul", "Türkiye"),
        "i̇stanbul": (41.0082, 28.9784, "İstanbul", "Türkiye"),
        "izmir": (38.4237, 27.1428, "İzmir", "Türkiye"),
        "i̇zmir": (38.4237, 27.1428, "İzmir", "Türkiye"),
        "bursa": (40.1885, 29.0610, "Bursa", "Türkiye"),
        "antalya": (36.8969, 30.7133, "Antalya", "Türkiye"),
        "eskisehir": (39.7667, 30.5256, "Eskişehir", "Türkiye"),
        "eskişehir": (39.7667, 30.5256, "Eskişehir", "Türkiye"),
        "konya": (37.8746, 32.4932, "Konya", "Türkiye"),
        "adana": (37.0000, 35.3213, "Adana", "Türkiye"),
        "samsun": (41.2867, 36.3300, "Samsun", "Türkiye"),
        "trabzon": (41.0027, 39.7168, "Trabzon", "Türkiye"),
        "gaziantep": (37.0662, 37.3833, "Gaziantep", "Türkiye"),
        "diyarbakir": (37.9144, 40.2306, "Diyarbakır", "Türkiye"),
        "diyarbakır": (37.9144, 40.2306, "Diyarbakır", "Türkiye"),
        "kayseri": (38.7312, 35.4787, "Kayseri", "Türkiye"),
        "mersin": (36.8121, 34.6415, "Mersin", "Türkiye"),
    }

    @staticmethod
    def _get_json(url: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = urlencode(params or {})
        request_url = f"{url}?{query}" if query else url
        request = urllib.request.Request(
            request_url,
            headers={
                "User-Agent": "MX-1/1.0 (personal desktop app)",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=18) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            raise RuntimeError(f"Hava servisi HTTP {exc.code}: {detail or exc.reason}") from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise RuntimeError(
                f"İnternet bağlantısı kurulamadı ({reason}). Wi-Fi ve DNS bağlantını kontrol et."
            ) from exc
        except TimeoutError as exc:
            raise RuntimeError("Hava servisi zaman aşımına uğradı. Biraz sonra tekrar dene.") from exc
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Hava servisi geçerli JSON verisi döndürmedi.") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("Hava servisinden beklenmeyen veri geldi.")
        if payload.get("error"):
            raise RuntimeError(str(payload.get("reason") or "Konum servisi isteği reddetti."))
        return payload

    def _fetch_coordinates(
        self, latitude: float, longitude: float, city: str, country: str,
        location_source: str = "Şehir araması",
    ) -> dict[str, Any]:
        weather = self._get_json(
            WEATHER_URL,
            {
                "latitude": latitude,
                "longitude": longitude,
                "current": (
                    "temperature_2m,relative_humidity_2m,apparent_temperature,"
                    "precipitation,weather_code,wind_speed_10m"
                ),
                "daily": "weather_code,temperature_2m_max,temperature_2m_min",
                "forecast_days": 5,
                "timezone": "auto",
                "wind_speed_unit": "kmh",
            },
        )
        current = weather.get("current") or {}
        daily = weather.get("daily") or {}
        try:
            code = int(current.get("weather_code", -1))
        except (TypeError, ValueError):
            code = -1

        forecast = []
        dates = daily.get("time", [])
        highs = daily.get("temperature_2m_max", [])
        lows = daily.get("temperature_2m_min", [])
        codes = daily.get("weather_code", [])
        for index, date in enumerate(dates[:5]):
            try:
                day_code = int(codes[index]) if index < len(codes) else -1
            except (TypeError, ValueError):
                day_code = -1
            forecast.append({
                "date": date,
                "high": highs[index] if index < len(highs) else None,
                "low": lows[index] if index < len(lows) else None,
                "description": WEATHER_DESCRIPTIONS.get(day_code, "Bilinmiyor"),
            })

        if not current:
            raise RuntimeError("Hava servisi güncel hava verisi döndürmedi.")

        return {
            "city": city,
            "country": country,
            "time": current.get("time", ""),
            "temperature": current.get("temperature_2m"),
            "feels_like": current.get("apparent_temperature"),
            "humidity": current.get("relative_humidity_2m"),
            "wind": current.get("wind_speed_10m"),
            "precipitation": current.get("precipitation"),
            "description": WEATHER_DESCRIPTIONS.get(code, "Bilinmiyor"),
            "forecast": forecast,
            "location_source": location_source,
        }

    def fetch(self, city: str) -> dict[str, Any]:
        city = city.strip()
        if not city:
            raise ValueError("Bir şehir adı yazmalısın.")

        preset = self.CITY_COORDINATES.get(city.casefold())
        if preset:
            latitude, longitude, city_name, country = preset
        else:
            geo = self._get_json(
                GEOCODING_URL,
                {"name": city, "count": 5, "language": "tr", "format": "json"},
            )
            results = geo.get("results") or []
            if not results:
                raise ValueError(
                    f"'{city}' için şehir bulunamadı. Şehir adını Türkçe veya İngilizce yazmayı dene."
                )
            # Prefer a Turkish match for Turkish city queries; otherwise use first result.
            place = next(
                (item for item in results if item.get("country_code") == "TR"),
                results[0],
            )
            latitude = float(place["latitude"])
            longitude = float(place["longitude"])
            city_name = place.get("name", city)
            country = place.get("country", "")

        return self._fetch_coordinates(latitude, longitude, city_name, country)

# ============================================================
# BACKEND / SERVICE ZONE 4 — OLLAMA AND SAFE COMMAND ROUTING
# ============================================================
class OllamaService:
    """Local Ollama client. No cloud AI endpoint is used."""

    def list_models(self) -> list[str]:
        request = urllib.request.Request(OLLAMA_TAGS_URL, headers={"User-Agent": "MX-1/1.0"})
        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))
        return sorted({item.get("name", "") for item in data.get("models", []) if item.get("name")})

    def chat_or_plan(self, model: str, user_text: str, history: list[dict[str, str]]) -> dict[str, Any]:
        """Ask the selected model for either a chat reply or a constrained action proposal."""
        system_text = (
            "Sen MX-1'in Türkçe konuşan yerel yardımcı modelisin. "
            "Yalnızca JSON döndür. Normal sorular için: "
            '{"type":"chat","reply":"cevap"}. '
            "Kullanıcı açıkça desteklenen bir akıllı ev ışığını veya prizi açıp kapatmak isterse: "
            '{"type":"device_action","action":"turn_on veya turn_off",'
            '"device":"kullanıcının söylediği cihaz adı","device_type":"light veya plug",'
            '"reply":"kullanıcıya kısa açıklama"}. '
            "Yalnızca ışık ve priz için eylem öner. Kapı kilidi, kamera, alarm, ocak, "
            "ısıtıcı veya güvenlik sistemlerine komut üretme. Emin değilsen normal chat yanıtı ver. "
            "JSON dışında metin yazma. Cihaz komutu yalnızca öneridir; MX-1 ayrıca onay isteyecek."
        )
        messages = [{"role": "system", "content": system_text}]
        messages.extend(history[-12:])
        messages.append({"role": "user", "content": user_text})
        body = json.dumps({
            "model": model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.2},
        }).encode("utf-8")
        request = urllib.request.Request(
            OLLAMA_CHAT_URL,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=120) as response:
            data = json.loads(response.read().decode("utf-8"))
        content = data.get("message", {}).get("content", "")
        try:
            result = json.loads(content)
        except json.JSONDecodeError:
            return {"type": "chat", "reply": content or "Model boş yanıt verdi."}
        if not isinstance(result, dict):
            return {"type": "chat", "reply": str(content)}
        if result.get("type") == "device_action":
            action = result.get("action")
            device_type = result.get("device_type")
            device = str(result.get("device", "")).strip()[:80]
            if action not in {"turn_on", "turn_off"} or device_type not in {"light", "plug"} or not device:
                return {"type": "chat", "reply": "Bu cihaz komutu güvenli biçimde doğrulanamadı."}
            return {
                "type": "device_action",
                "action": action,
                "device_type": device_type,
                "device": device,
                "reply": str(result.get("reply", "Cihaz komutu önerildi."))[:300],
            }
        return {"type": "chat", "reply": str(result.get("reply", "Yanıt alınamadı."))[:5000]}


class GoogleHomeBridge:
    """Explicit adapter boundary for a future, genuinely configured connector.

    Google Home's official Home APIs are currently mobile-platform APIs. Its Home
    MCP server is Early Access and has separate account/project/client requirements.
    This class intentionally does not pretend that a generic Python POST is the
    Google Home API. A real approved MCP client or user's trusted bridge must be
    implemented here before physical devices can be controlled.
    """

    def __init__(self) -> None:
        self.connected = False

    def connection_label(self) -> str:
        return "NOT CONFIGURED"

    def execute(self, action: str, device: str, device_type: str) -> tuple[bool, str]:
        if action not in {"turn_on", "turn_off"}:
            return False, "Bu eylem izin verilen komut listesinde değil."
        if device_type not in {"light", "plug"}:
            return False, "Şimdilik yalnızca ışık ve priz komutları destekleniyor."
        return False, (
            "Google Home bağlantısı henüz yapılandırılmadı. Bu sürüm gerçek cihazlara "
            "komut göndermedi. Önce resmî ve yetkili bir MCP/bridge bağlantısı eklemeliyiz."
        )


# ============================================================
# BACKEND / SERVICE ZONE 5 — macOS MUSIC CONTROL
# ============================================================
class MusicService:
    """Read playback metadata from Music/Spotify or the active Safari/Chrome tab."""

    NATIVE_PLAYERS = {"Music", "Spotify"}
    WEB_PLAYERS = {"Safari Web", "Chrome Web"}

    def _run(self, script: str) -> str:
        if platform.system() != "Darwin":
            raise RuntimeError("Müzik entegrasyonu bu sürümde macOS içindir.")
        completed = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or "AppleScript işlemi başarısız oldu."
            raise RuntimeError(detail)
        return completed.stdout.strip()

    def now_playing(self, player: str) -> dict[str, str]:
        if player == "Music":
            script = """
            if application "Music" is not running then return "APP_NOT_RUNNING"
            tell application "Music"
                if player state is stopped then return "NOT_PLAYING"
                set t to current track
                return (name of t as text) & "|||" & (artist of t as text) & "|||" & (album of t as text) & "|||" & (player state as text)
            end tell
            """
            kind = "native"
        elif player == "Spotify":
            script = """
            if application "Spotify" is not running then return "APP_NOT_RUNNING"
            tell application "Spotify"
                if player state is stopped then return "NOT_PLAYING"
                set t to current track
                return (name of t as text) & "|||" & (artist of t as text) & "|||" & (album of t as text) & "|||" & (player state as text)
            end tell
            """
            kind = "native"
        elif player == "Safari Web":
            script = """
            if application "Safari" is not running then return "BROWSER_NOT_RUNNING"
            tell application "Safari"
                if (count of windows) is 0 then return "NO_TAB"
                set t to current tab of front window
                return (name of t as text) & "|||" & (URL of t as text)
            end tell
            """
            kind = "browser"
        elif player == "Chrome Web":
            script = """
            if application "Google Chrome" is not running then return "BROWSER_NOT_RUNNING"
            tell application "Google Chrome"
                if (count of windows) is 0 then return "NO_TAB"
                set t to active tab of front window
                return (title of t as text) & "|||" & (URL of t as text)
            end tell
            """
            kind = "browser"
        else:
            raise ValueError("Desteklenmeyen müzik kaynağı.")

        raw = self._run(script)
        if raw == "APP_NOT_RUNNING":
            return {"kind": kind, "title": "Uygulama açık değil", "detail": player}
        if raw == "BROWSER_NOT_RUNNING":
            return {"kind": kind, "title": "Tarayıcı açık değil", "detail": player}
        if raw == "NO_TAB":
            return {"kind": kind, "title": "Açık sekme bulunamadı", "detail": player}
        if raw == "NOT_PLAYING":
            return {"kind": kind, "title": "Şu anda müzik çalmıyor", "detail": player}

        parts = [part.strip() for part in raw.split("|||")]
        if kind == "native":
            title = parts[0] if len(parts) > 0 else "Bilinmeyen parça"
            artist = parts[1] if len(parts) > 1 else "Sanatçı bilgisi yok"
            album = parts[2] if len(parts) > 2 else ""
            state = parts[3] if len(parts) > 3 else "unknown"
            state_tr = {"playing": "Çalıyor", "paused": "Duraklatıldı", "stopped": "Durdu"}.get(state, state)
            detail = f"{artist}" + (f" · {album}" if album else "") + f" · {state_tr}"
            return {"kind": kind, "title": title, "detail": detail, "state": state}

        title = parts[0] if parts else "Sekme başlığı okunamadı"
        url = parts[1] if len(parts) > 1 else ""
        return {
            "kind": kind,
            "title": title or "Başlıksız sekme",
            "detail": f"Tarayıcı sekmesi · {url}",
            "url": url,
            "state": "unknown",
        }

    def control(self, player: str, action: str) -> str:
        if player not in self.NATIVE_PLAYERS:
            raise RuntimeError(
                "Tarayıcı müzik sekmesinde parça kontrolü bu sürümde desteklenmiyor. "
                "Oynat/duraklat kontrolleri için Music veya Spotify masaüstü uygulamasını seç."
            )
        commands = {
            "Music": {
                "play_pause": 'tell application "Music" to playpause',
                "next": 'tell application "Music" to next track',
                "previous": 'tell application "Music" to previous track',
            },
            "Spotify": {
                "play_pause": 'tell application "Spotify" to playpause',
                "next": 'tell application "Spotify" to next track',
                "previous": 'tell application "Spotify" to previous track',
            },
        }
        if action not in commands[player]:
            raise ValueError("Bilinmeyen müzik komutu.")
        result = self._run(commands[player][action])
        return result or "Komut gönderildi."


# ============================================================
# BACKEND / SERVICE ZONE 6 — CHAT HISTORY AND SYSTEM INFO
# ============================================================
def load_chat_history() -> list[dict[str, str]]:
    try:
        if CHAT_FILE.exists():
            data = json.loads(CHAT_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [
                    {"role": item["role"], "content": item["content"]}
                    for item in data[-80:]
                    if isinstance(item, dict)
                    and item.get("role") in {"user", "assistant"}
                    and isinstance(item.get("content"), str)
                ]
    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        pass
    return []


def save_chat_history(history: list[dict[str, str]]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CHAT_FILE.write_text(
        json.dumps(history[-80:], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    try:
        CHAT_FILE.chmod(0o600)
    except OSError:
        pass


# ============================================================
# FRONTEND EDIT ZONE 2 — MAIN APPLICATION AND PAGE SHELL
# Visual hierarchy, navigation and header can be freely redesigned.
# ============================================================
class MX1App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} {APP_VERSION} | Matrix eXecutor")
        # Responsive initial size: fit the available Mac display, then center.
        self.update_idletasks()
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        window_w = min(1180, max(900, int(screen_w * 0.92)))
        window_h = min(760, max(620, int(screen_h * 0.86)))
        window_w = min(window_w, screen_w)
        window_h = min(window_h, screen_h)
        pos_x = max(0, (screen_w - window_w) // 2)
        pos_y = max(0, (screen_h - window_h) // 2)
        self.geometry(f"{window_w}x{window_h}+{pos_x}+{pos_y}")
        self.minsize(min(MIN_WINDOW_SIZE[0], screen_w), min(MIN_WINDOW_SIZE[1], screen_h))
        self.configure(fg_color=BG)

        # Backend services
        self.store = SettingsStore()
        self.pin_security = PinSecurity(self.store)
        self.weather_service = WeatherService()
        self.ollama = OllamaService()
        self.smart_home = GoogleHomeBridge()
        self.music_service = MusicService()

        # App state
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.closing = False
        self.active_page = "Dashboard"
        self.started_at = time.monotonic()
        self.core_angle = 0.0
        self.core_pulse = 0
        self.boot_started = time.monotonic()
        self.boot_finished = False
        self.lock_visible = False
        self.pin_value = ""
        self.pin_attempts = 0
        self.pin_blocked_until = 0.0
        self.weather_busy = False
        self.ai_busy = False
        self.models: list[str] = []
        self.selected_model = self.store.get("selected_model", "")
        self.weather_data: dict[str, Any] | None = None
        self.weather_city = self.store.get("weather_city", "Ankara")
        self.chat_history = load_chat_history()
        self.music_player = self.store.get("music_player", "Music")
        if self.music_player not in {"Music", "Spotify", "Safari Web", "Chrome Web"}:
            self.music_player = "Music"
        self.music_poll_after_id = None
        self.music_poll_busy = False

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main_shell()
        self.show_page("Dashboard")
        self._update_clock()
        self._animate_core()
        self._poll_events()
        self._update_telemetry()
        self.after(250, self._show_boot_overlay)

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.bind_all("<Command-q>", lambda _event: self.on_close())
        self.bind_all("<Command-Q>", lambda _event: self.on_close())

        # Initial backend calls run in worker threads; the UI stays responsive.
        self.refresh_models()
        self.request_weather(self.weather_city, quiet=True)

    # ========================================================
    # FRONTEND EDIT ZONE 3 — REUSABLE VISUAL COMPONENTS
    # Change cards, button styles, labels and spacing here.
    # ========================================================
    def _label(self, parent, text: str, size: int = 12, color: str = WHITE,
               weight: str = "normal", **kwargs):
        return ctk.CTkLabel(
            parent,
            text=text,
            text_color=color,
            font=ctk.CTkFont(size=size, weight=weight),
            **kwargs,
        )

    def _card(self, parent, **kwargs):
        return ctk.CTkFrame(
            parent,
            fg_color=PANEL,
            corner_radius=16,
            border_width=1,
            border_color=BORDER,
            **kwargs,
        )

    def _section_title(self, parent, title: str, subtitle: str | None = None):
        wrap = ctk.CTkFrame(parent, fg_color="transparent")
        self._label(wrap, title, 18, WHITE, "bold").pack(anchor="w")
        if subtitle:
            self._label(wrap, subtitle, 11, MUTED).pack(anchor="w", pady=(3, 0))
        return wrap

    def _button(self, parent, text: str, command, *, fg=PANEL_ALT,
                hover=PANEL_HOVER, color=WHITE, width=None, height=38,
                anchor="center"):
        # CustomTkinter expects width to be a number; passing None
        # causes a TypeError during widget scaling on recent versions.
        button_width = 140 if width is None else width
        return ctk.CTkButton(
            parent, text=text, command=command, width=button_width, height=height,
            corner_radius=10, fg_color=fg, hover_color=hover,
            text_color=color, anchor=anchor,
            font=ctk.CTkFont(size=12, weight="bold"),
        )

    def _clear_content(self) -> None:
        # Grid weights belong to the parent frame and survive child destruction.
        # Reset them before building the next page so one page cannot distort another.
        columns, rows = self.content.grid_size()
        for child in self.content.winfo_children():
            child.destroy()
        for row in range(max(rows, 12)):
            self.content.grid_rowconfigure(row, weight=0, minsize=0)
        for column in range(max(columns, 8)):
            self.content.grid_columnconfigure(column, weight=0, minsize=0)

    def _build_sidebar(self) -> None:
        # FRONTEND EDIT ZONE — left navigation / logo
        self.sidebar = ctk.CTkFrame(self, width=225, corner_radius=0,
                                    fg_color=SIDEBAR, border_width=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=19, pady=(25, 4))
        logo = ctk.CTkFrame(brand, width=42, height=42, corner_radius=12,
                           fg_color="#10334A", border_width=1, border_color="#1D7186")
        logo.pack(side="left", padx=(0, 10))
        logo.pack_propagate(False)
        self._label(logo, "M", 25, CYAN, "bold").place(relx=0.5, rely=0.48, anchor="center")
        brand_text = ctk.CTkFrame(brand, fg_color="transparent")
        brand_text.pack(side="left", fill="y")
        self._label(brand_text, "MX-1", 23, CYAN, "bold").pack(anchor="w")
        self._label(brand_text, "VERSION 1.0", 9, MUTED, "bold").pack(anchor="w")
        self._label(self.sidebar, APP_SUBTITLE, 8, MUTED_2, "bold").pack(
            anchor="w", padx=21, pady=(8, 23)
        )
        self._label(self.sidebar, "WORKSPACE", 9, MUTED_2, "bold").pack(
            anchor="w", padx=20, pady=(0, 8)
        )

        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        navigation = [
            ("Dashboard", "⌂", "Komut Merkezi"),
            ("AI Chat", "◈", "AI Sohbet"),
            ("Smart Home", "⌂", "Akıllı Ev"),
            ("Weather", "☼", "Hava Durumu"),
            ("System", "▦", "Sistem İzleme"),
            ("Music", "♫", "Müzik"),
        ]
        for key, glyph, label in navigation:
            button = ctk.CTkButton(
                self.sidebar,
                text=f"  {glyph}    {label}", height=42, corner_radius=10,
                anchor="w", fg_color="transparent", hover_color=PANEL_HOVER,
                text_color=WHITE, font=ctk.CTkFont(size=12, weight="bold"),
                command=lambda page=key: self.show_page(page),
            )
            button.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[key] = button

        ctk.CTkFrame(self.sidebar, fg_color="transparent").pack(fill="both", expand=True)
        self._button(self.sidebar, "⚙   Ayarlar", lambda: self.show_page("Settings"),
                     fg="transparent", hover=PANEL_HOVER, anchor="w").pack(
                         fill="x", padx=12, pady=(5, 3))
        self._button(self.sidebar, "🔒   Ekranı Kilitle", self.open_lock_screen,
                     fg="#321724", hover="#552033", color="#FF8A9B", anchor="w").pack(
                         fill="x", padx=12, pady=3)
        ctk.CTkFrame(self.sidebar, height=1, fg_color=BORDER).pack(
            fill="x", padx=16, pady=(15, 12))
        status = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        status.pack(fill="x", padx=19, pady=(0, 18))
        self._label(status, "●", 12, GREEN, "bold").pack(side="left")
        self._label(status, "  MX-1 1.0", 10, MUTED, "bold").pack(side="left")

    def _build_main_shell(self) -> None:
        # FRONTEND EDIT ZONE — top header and content frame
        self.main = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.main.grid(row=0, column=1, sticky="nsew", padx=(0, 14), pady=12)
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(1, weight=1)

        self.header = ctk.CTkFrame(self.main, height=76, fg_color=PANEL,
                                   corner_radius=15, border_width=1, border_color=BORDER)
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        self.header.grid_columnconfigure(0, weight=1)
        left = ctk.CTkFrame(self.header, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w", padx=20, pady=13)
        self.page_title = self._label(left, "COMMAND CENTER", 17, WHITE, "bold")
        self.page_title.pack(anchor="w")
        self.page_subtitle = self._label(left, APP_SUBTITLE, 10, MUTED)
        self.page_subtitle.pack(anchor="w", pady=(2, 0))
        right = ctk.CTkFrame(self.header, fg_color="transparent")
        right.grid(row=0, column=1, sticky="e", padx=18)
        self.connection_dot = self._label(right, "●", 10, YELLOW, "bold")
        self.connection_dot.pack(side="left", padx=(0, 6))
        self.connection_text = self._label(right, "CHECKING SERVICES", 9, MUTED, "bold")
        self.connection_text.pack(side="left", padx=(0, 18))
        self.clock_label = self._label(right, "--:--:--", 16, CYAN, "bold")
        self.clock_label.pack(side="left")
        self._button(right, "🔒", self.open_lock_screen, fg="#321724",
                     hover="#552033", color="#FF8A9B", width=42, height=36).pack(
                         side="left", padx=(15, 0))
        self.content = ctk.CTkFrame(self.main, fg_color="transparent", corner_radius=0)
        self.content.grid(row=1, column=0, sticky="nsew")

    def show_page(self, page: str) -> None:
        self.active_page = page
        for key, button in self.nav_buttons.items():
            button.configure(
                fg_color="#103044" if key == page else "transparent",
                text_color=CYAN if key == page else WHITE,
            )
        titles = {
            "Dashboard": ("COMMAND CENTER", "MX-1 personal intelligence workspace"),
            "AI Chat": ("AI CONVERSATION", "Selected local Ollama model"),
            "Smart Home": ("SMART HOME", "Google Home connector status and device control"),
            "Weather": ("WEATHER CENTER", "Current conditions and five-day forecast"),
            "System": ("SYSTEM MONITOR", "Live local device telemetry"),
            "Music": ("MUSIC CONTROL", "Music, Spotify and active Safari / Chrome web tab"),
            "Settings": ("SETTINGS", "MX-1 1.0 configuration"),
        }
        title, subtitle = titles.get(page, (page.upper(), APP_SUBTITLE))
        self.page_title.configure(text=title)
        self.page_subtitle.configure(text=subtitle)
        self._clear_content()
        builders = {
            "Dashboard": self._build_dashboard,
            "AI Chat": self._build_chat_page,
            "Smart Home": self._build_smart_home_page,
            "Weather": self._build_weather_page,
            "System": self._build_system_page,
            "Music": self._build_music_page,
            "Settings": self._build_settings_page,
        }
        builders.get(page, self._build_dashboard)()
        if page == "Music":
            self._start_music_poll()
        else:
            self._stop_music_poll()

    # ========================================================
    # FRONTEND EDIT ZONE 4 — DASHBOARD / HOME PAGE
    # Adjust dashboard layout, cards and labels in this section.
    # ========================================================
    def _build_dashboard(self) -> None:
        self.content.grid_columnconfigure(0, weight=3)
        self.content.grid_columnconfigure(1, weight=2)
        self.content.grid_rowconfigure(0, weight=1)
        left = ctk.CTkFrame(self.content, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(0, weight=3)
        left.grid_rowconfigure(1, weight=2)
        right = ctk.CTkFrame(self.content, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        right.grid_columnconfigure(0, weight=1)

        core = self._card(left)
        core.grid(row=0, column=0, sticky="nsew", pady=(0, 12))
        self._label(core, "NEURAL INTERFACE", 10, MUTED, "bold").pack(
            anchor="w", padx=18, pady=(16, 0))
        self.core_canvas = tk.Canvas(core, bg=PANEL, highlightthickness=0, height=260)
        self.core_canvas.pack(fill="both", expand=True, padx=8, pady=4)
        self.core_status_label = self._label(core, "SYSTEM STANDBY", 13, CYAN, "bold")
        self.core_status_label.pack(pady=(0, 3))
        self._label(core, "MX-1 1.0  /  LOCAL INTELLIGENCE", 10, MUTED).pack(pady=(0, 15))
        self.core_canvas.bind("<Configure>", lambda _event: self._draw_core())

        bottom = ctk.CTkFrame(left, fg_color="transparent")
        bottom.grid(row=1, column=0, sticky="nsew")
        for col in range(2):
            bottom.grid_columnconfigure(col, weight=1)
        self._build_dashboard_weather_card(bottom).grid(
            row=0, column=0, sticky="nsew", padx=(0, 6))
        self._build_dashboard_home_card(bottom).grid(
            row=0, column=1, sticky="nsew", padx=(6, 0))

        weather_card = self._card(right)
        weather_card.pack(fill="x", pady=(0, 12))
        bar = ctk.CTkFrame(weather_card, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=(15, 3))
        self._label(bar, "WEATHER / CITY", 10, MUTED, "bold").pack(side="left")
        self.weather_dashboard_city = self._label(bar, self.weather_city.upper(), 10, CYAN, "bold")
        self.weather_dashboard_city.pack(side="right")
        self.weather_dashboard_temp = self._label(weather_card, "--°", 38, CYAN, "bold")
        self.weather_dashboard_temp.pack(anchor="w", padx=16)
        self.weather_dashboard_desc = self._label(weather_card, "Weather data loading...", 11, WHITE)
        self.weather_dashboard_desc.pack(anchor="w", padx=17, pady=(0, 8))
        self.weather_dashboard_meta = self._label(weather_card, "Humidity --% · Wind -- km/h", 10, MUTED)
        self.weather_dashboard_meta.pack(anchor="w", padx=16, pady=(0, 12))
        self._button(weather_card, "Open weather details  →", lambda: self.show_page("Weather"),
                     fg="#103044", hover="#174A60", color=CYAN).pack(
                         fill="x", padx=14, pady=(0, 14))

        ai_card = self._card(right)
        ai_card.pack(fill="x", pady=(0, 12))
        self._label(ai_card, "LOCAL AI ENGINE", 10, MUTED, "bold").pack(
            anchor="w", padx=16, pady=(15, 7))
        self.dashboard_model_label = self._label(
            ai_card, self.selected_model or "Model not selected", 17, PURPLE, "bold")
        self.dashboard_model_label.pack(anchor="w", padx=16)
        self._label(ai_card, "Ollama · Local API", 10, MUTED).pack(anchor="w", padx=16, pady=(2, 13))
        self._button(ai_card, "Open AI Chat  →", lambda: self.show_page("AI Chat"),
                     fg="#282044", hover="#392D60", color="#C9B6FF").pack(
                         fill="x", padx=14, pady=(0, 14))

        quick = self._card(right)
        quick.pack(fill="both", expand=True)
        self._label(quick, "QUICK ACCESS", 10, MUTED, "bold").pack(
            anchor="w", padx=16, pady=(15, 9))
        self._button(quick, "⌂   Smart Home", lambda: self.show_page("Smart Home"), anchor="w").pack(
            fill="x", padx=13, pady=4)
        self._button(quick, "♫   Music Control", lambda: self.show_page("Music"), anchor="w").pack(
            fill="x", padx=13, pady=4)
        self._button(quick, "⚙   Settings", lambda: self.show_page("Settings"), anchor="w").pack(
            fill="x", padx=13, pady=4)
        self._label(quick, "Weather and Ollama use live local/API services. Smart home remains disabled until a real connector is configured.",
                    9, MUTED_2, wraplength=270, justify="left").pack(
                        anchor="w", padx=16, pady=(12, 15))

        # Re-apply cached live weather after returning to the Dashboard page.
        if self.weather_data:
            self._display_weather(self.weather_data)

    def _build_dashboard_weather_card(self, parent):
        card = self._card(parent)
        self._label(card, "WEATHER SNAPSHOT", 10, MUTED, "bold").pack(
            anchor="w", padx=15, pady=(13, 7))
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=15)
        self.dashboard_mini_temp = self._label(row, "--°", 29, CYAN, "bold")
        self.dashboard_mini_temp.pack(side="left")
        self._label(row, "☼", 24, YELLOW, "bold").pack(side="right")
        self.dashboard_mini_city = self._label(card, self.weather_city, 10, MUTED)
        self.dashboard_mini_city.pack(anchor="w", padx=15, pady=(0, 12))
        return card

    def _build_dashboard_home_card(self, parent):
        card = self._card(parent)
        self._label(card, "SMART HOME", 10, MUTED, "bold").pack(
            anchor="w", padx=15, pady=(13, 7))
        self._label(card, "Google Home", 19, WHITE, "bold").pack(anchor="w", padx=15)
        self._label(card, "Connector not configured", 10, YELLOW).pack(
            anchor="w", padx=15, pady=(1, 12))
        return card

    # ============================================================
    # FRONTEND EDIT ZONE 5 — NEURAL CORE ANIMATION
    # ============================================================
    def _draw_core(self) -> None:
        canvas = getattr(self, "core_canvas", None)
        if canvas is None or not canvas.winfo_exists():
            return
        canvas.delete("all")
        width = max(canvas.winfo_width(), 100)
        height = max(canvas.winfo_height(), 100)
        cx, cy = width / 2, height / 2
        radius = min(width, height) * 0.29
        for scale, color, dash, line in [
            (1.57, "#1D3D58", (3, 7), 1), (1.32, BLUE, (), 2),
            (1.00, CYAN, (), 2), (0.70, "#235879", (), 2),
        ]:
            r = radius * scale
            canvas.create_oval(cx-r, cy-r, cx+r, cy+r, outline=color, dash=dash, width=line)
        canvas.create_arc(cx-radius*1.32, cy-radius*1.32,
                          cx+radius*1.32, cy+radius*1.32,
                          start=self.core_angle, extent=105, style="arc", outline=CYAN, width=4)
        canvas.create_arc(cx-radius*1.57, cy-radius*1.57,
                          cx+radius*1.57, cy+radius*1.57,
                          start=-self.core_angle*1.35, extent=75,
                          style="arc", outline=PURPLE, width=3)
        pulse = 1 + 0.06 * math.sin(self.core_pulse / 4)
        pr = radius * 0.39 * pulse
        canvas.create_oval(cx-pr, cy-pr, cx+pr, cy+pr,
                           fill="#0D3F5B", outline=CYAN, width=2)
        canvas.create_oval(cx-8, cy-8, cx+8, cy+8, fill="#E9FFFF", outline=CYAN, width=1)
        canvas.create_text(cx, cy+radius*1.88, text="MX-1 / NEURAL CORE",
                           fill=MUTED, font=("Menlo", 9))

    def _animate_core(self) -> None:
        if self.closing or not self.winfo_exists():
            return
        self.core_angle = (self.core_angle + 3) % 360
        self.core_pulse += 1
        if self.active_page == "Dashboard":
            self._draw_core()
        self.after(55, self._animate_core)

    # ============================================================
    # FRONTEND EDIT ZONE 6 — AI CHAT PAGE
    # BACKEND connection is implemented in _send_message / OllamaService.
    # ============================================================
    def _build_chat_page(self) -> None:
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)
        shell = self._card(self.content)
        shell.grid(row=0, column=0, sticky="nsew")
        shell.grid_columnconfigure(0, weight=1)
        shell.grid_rowconfigure(1, weight=1)
        top = ctk.CTkFrame(shell, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=17, pady=14)
        self._label(top, "LOCAL AI CONSOLE", 11, MUTED, "bold").pack(side="left")
        initial_models = self.models or ["Ollama offline"]
        self.model_menu = ctk.CTkOptionMenu(
            top, values=initial_models, command=self._on_model_selected,
            fg_color="#17324B", button_color="#12627A", button_hover_color="#167F99",
            dropdown_fg_color=PANEL_ALT, width=210,
        )
        self.model_menu.set(self.selected_model if self.selected_model in self.models else initial_models[0])
        self.model_menu.pack(side="right")
        self._button(top, "↻", self.refresh_models, width=38, height=32).pack(
            side="right", padx=(0, 8))

        self.chat_log = ctk.CTkTextbox(
            shell, corner_radius=12, fg_color="#090F1B", text_color=WHITE,
            font=ctk.CTkFont(family="Menlo", size=12), wrap="word",
        )
        self.chat_log.grid(row=1, column=0, sticky="nsew", padx=15, pady=(0, 12))
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", "MX-1  /  LOCAL AI CONSOLE\n────────────────────────────────────────\n")
        for item in self.chat_history:
            speaker = "YOU" if item["role"] == "user" else "MX-1"
            self.chat_log.insert("end", f"\n{speaker}: {item['content']}\n")
        self.chat_log.configure(state="disabled")

        composer = ctk.CTkFrame(shell, fg_color="transparent")
        composer.grid(row=2, column=0, sticky="ew", padx=15, pady=(0, 10))
        composer.grid_columnconfigure(0, weight=1)
        self.chat_entry = ctk.CTkEntry(
            composer, height=45, placeholder_text="MX-1'e mesaj yaz...",
            fg_color="#090F1B", border_color=BORDER, text_color=WHITE,
        )
        self.chat_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.chat_entry.bind("<Return>", self._send_message)
        self.send_button = self._button(
            composer, "GÖNDER  ➤", self._send_message,
            fg="#075D77", hover="#087D99", color=WHITE, width=112, height=45,
        )
        self.send_button.grid(row=0, column=1)
        self.chat_status = self._label(shell, "Local Ollama · Model actions require confirmation and a configured home connector.",
                                       9, MUTED_2, wraplength=900)
        self.chat_status.grid(row=3, column=0, sticky="w", padx=18, pady=(0, 10))

    def _chat_append(self, speaker: str, text: str) -> None:
        if not hasattr(self, "chat_log") or not self.chat_log.winfo_exists():
            return
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", f"\n{speaker}: {text}\n")
        self.chat_log.see("end")
        self.chat_log.configure(state="disabled")

    def _on_model_selected(self, model: str) -> None:
        if model and model in self.models:
            self.selected_model = model
            self.store.set("selected_model", model)
            if hasattr(self, "dashboard_model_label"):
                self.dashboard_model_label.configure(text=model)

    def refresh_models(self) -> None:
        self.connection_text.configure(text="CHECKING OLLAMA")
        self.connection_dot.configure(text_color=YELLOW)
        threading.Thread(target=self._models_worker, daemon=True).start()

    def _models_worker(self) -> None:
        try:
            self.events.put(("models_ok", self.ollama.list_models()))
        except Exception as exc:
            self.events.put(("models_error", str(exc)))

    def _send_message(self, _event=None) -> None:
        if self.ai_busy or not hasattr(self, "chat_entry"):
            return
        text = self.chat_entry.get().strip()
        if not text:
            return
        if not self.selected_model or self.selected_model not in self.models:
            self.chat_status.configure(text="Önce çalışan Ollama bağlantısından bir model seçmelisin.", text_color=YELLOW)
            return
        self.chat_entry.delete(0, "end")
        self._chat_append("YOU", text)
        self.chat_history.append({"role": "user", "content": text})
        self.ai_busy = True
        self.send_button.configure(state="disabled", text="İŞLENİYOR...")
        self.chat_status.configure(text=f"{self.selected_model} yanıt hazırlıyor...", text_color=CYAN)
        history_for_model = self.chat_history[-12:-1]
        threading.Thread(
            target=self._ai_worker,
            args=(self.selected_model, text, history_for_model),
            daemon=True,
        ).start()

    def _ai_worker(self, model: str, text: str, history: list[dict[str, str]]) -> None:
        try:
            result = self.ollama.chat_or_plan(model, text, history)
            self.events.put(("ai_result", result))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            self.events.put(("ai_error", f"Ollama bağlantı/istek hatası: {exc}"))
        except Exception as exc:
            self.events.put(("ai_error", str(exc)))

    def _handle_ai_result(self, result: dict[str, Any]) -> None:
        self.ai_busy = False
        if hasattr(self, "send_button") and self.send_button.winfo_exists():
            self.send_button.configure(state="normal", text="GÖNDER  ➤")
        if result.get("type") == "device_action":
            action = result["action"]
            device = result["device"]
            action_tr = "aç" if action == "turn_on" else "kapat"

            approved = messagebox.askyesno(
                "MX-1 · Google Home'a geç",
                f'Seçili model, "{device} cihazını {action_tr}" isteğini algıladı.\n\n'
                "Google Home web sayfasını açayım mı?\n"
                "Not: MX-1 şu anda cihazı doğrudan kontrol etmiyor; işlemi Google Home'da sen tamamlayacaksın.",
            )

            if approved:
                opened = self._open_url(GOOGLE_HOME_WEB_URL)
                if opened:
                    reply = (
                        f"Google Home açıldı. İstek: {device} cihazını {action_tr}.\n"
                        "Cihazı Google Home sayfasından kendin kontrol edebilirsin. "
                        "MX-1 bu sürümde cihaza doğrudan komut göndermedi."
                    )
                    status_text = "Google Home tarayıcıda açıldı · manuel kontrol gerekli."
                    status_color = GREEN
                else:
                    reply = (
                        "Google Home sayfası açılamadı. Şu adresi tarayıcıda açabilirsin: "
                        + GOOGLE_HOME_WEB_URL
                    )
                    status_text = "Tarayıcı açılamadı."
                    status_color = YELLOW
            else:
                reply = "Google Home'a geçiş iptal edildi; hiçbir cihazda işlem yapılmadı."
                status_text = "Akıllı ev isteği iptal edildi."
                status_color = MUTED

            self._chat_append("MX-1", reply)
            self.chat_history.append({"role": "assistant", "content": reply})
            save_chat_history(self.chat_history)
            if hasattr(self, "chat_status") and self.chat_status.winfo_exists():
                self.chat_status.configure(text=status_text, text_color=status_color)
            return

        reply = str(result.get("reply", "Model boş yanıt verdi."))
        self._chat_append("MX-1", reply)
        self.chat_history.append({"role": "assistant", "content": reply})
        save_chat_history(self.chat_history)
        if hasattr(self, "chat_status") and self.chat_status.winfo_exists():
            self.chat_status.configure(text=f"Yanıt {self.selected_model} modelinden alındı.", text_color=GREEN)

    def _device_worker(self, action: str, device: str, device_type: str) -> None:
        ok, message = self.smart_home.execute(action, device, device_type)
        self.events.put(("device_result", {"ok": ok, "message": message}))

    # ============================================================
    # FRONTEND EDIT ZONE 7 — SMART HOME PAGE
    # Visual section only; physical device execution is in GoogleHomeBridge.
    # ============================================================
    def _build_smart_home_page(self) -> None:
        self.content.grid_columnconfigure(0, weight=1)
        self._section_title(
            self.content, "Your Home",
            "Google Home web handoff · manual device control",
        ).grid(row=0, column=0, sticky="w", pady=(3, 14))

        status = self._card(self.content)
        status.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        bar = ctk.CTkFrame(status, fg_color="transparent")
        bar.pack(fill="x", padx=17, pady=13)
        self._label(bar, "GOOGLE HOME WEB", 10, MUTED, "bold").pack(side="left")
        ctk.CTkLabel(
            bar, text="WEB HANDOFF", text_color=GREEN,
            fg_color="#14352B", corner_radius=8, padx=10, pady=6,
            font=ctk.CTkFont(size=9, weight="bold"),
        ).pack(side="right")

        info = self._card(self.content)
        info.grid(row=2, column=0, sticky="ew", pady=(0, 14))
        self._label(info, "CONNECTOR STATUS", 10, MUTED, "bold").pack(
            anchor="w", padx=17, pady=(16, 7))
        self._label(
            info,
            "Bu sürüm, Google Home web sayfasını açarak kontrolü sana devreder. "
            "Cihazların önce Google Home mobil uygulamasına eklenmiş olması gerekir. "
            "Web'de yalnızca desteklenen cihazlar ve kontroller kullanılabilir; MX-1 henüz "
            "doğrudan cihaz komutu göndermiyor.",
            11, WHITE, justify="left", wraplength=850,
        ).pack(anchor="w", padx=17, pady=(0, 14))
        self._button(
            info, "GOOGLE HOME'U AÇ  ↗",
            lambda: self._open_url(GOOGLE_HOME_WEB_URL),
            fg="#103044", hover="#174A60", color=CYAN,
        ).pack(anchor="w", padx=14, pady=(0, 8))
        self._button(
            info, "Developer Docs  ↗",
            lambda: self._open_url("https://developers.home.google.com/"),
            fg=PANEL_ALT, hover=PANEL_HOVER, color=WHITE,
        ).pack(anchor="w", padx=14, pady=(0, 14))

        action = self._card(self.content)
        action.grid(row=3, column=0, sticky="ew")
        self._label(action, "MODEL COMMAND EXAMPLE", 10, MUTED, "bold").pack(
            anchor="w", padx=17, pady=(16, 7))
        self._label(
            action,
            'AI Sohbet bölümünde "MX-1, lambayı aç" yazabilirsin. Seçili Ollama modeli '
            "isteği yapılandırılmış komut önerisine dönüştürür. Gerçek cihaz bağlantısı kurulmadığı "
            "için bu sürüm fiziksel cihaza komut göndermez.",
            11, WHITE, justify="left", wraplength=850,
        ).pack(anchor="w", padx=17, pady=(0, 15))

    # ============================================================
    # FRONTEND EDIT ZONE 8 — WEATHER PAGE / WEATHER CARDS
    # Actual API data arrives through the backend event queue.
    # ============================================================
    def _build_weather_page(self) -> None:
        self.content.grid_columnconfigure(0, weight=1)
        self._section_title(
            self.content, "Weather Center", "Live weather from Open-Meteo",
        ).grid(row=0, column=0, sticky="w", pady=(3, 14))

        search = self._card(self.content)
        search.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        search.grid_columnconfigure(0, weight=1)
        self.weather_city_entry = ctk.CTkEntry(
            search, height=42, placeholder_text="Şehir adı (ör. Ankara)",
            fg_color="#090F1B", border_color=BORDER, text_color=WHITE,
        )
        self.weather_city_entry.grid(row=0, column=0, sticky="ew", padx=(15, 8), pady=14)
        self.weather_city_entry.insert(0, self.weather_city)
        self.weather_city_entry.bind("<Return>", self._on_weather_enter)
        self.weather_search_button = self._button(
            search, "ŞEHRİ GETİR", self._search_weather,
            fg="#075D77", hover="#087D99", color=WHITE, width=130, height=42,
        )
        self.weather_search_button.grid(row=0, column=1, padx=(0, 15), pady=14)
        self.weather_status = self._label(search, "Hazır", 9, MUTED)
        self.weather_status.grid(row=1, column=0, columnspan=2, sticky="w", padx=17, pady=(0, 3))
        self._label(
            search,
            "Gizlilik: Konum otomatik alınmaz. Yalnızca yazdığın şehir Open-Meteo Geocoding ve Forecast servislerine gönderilir. Hava verisi Open-Meteo tarafından sağlanır (CC BY 4.0).",
            9, MUTED_2, wraplength=820, justify="left",
        ).grid(row=2, column=0, columnspan=2, sticky="w", padx=17, pady=(0, 12))

        current = self._card(self.content)
        current.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        current.grid_columnconfigure(0, weight=1)
        top = ctk.CTkFrame(current, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=20, pady=(17, 3))
        self.weather_location_label = self._label(top, "CITY / COUNTRY", 11, MUTED, "bold")
        self.weather_location_label.pack(side="left")
        self.weather_update_label = self._label(top, "WAITING FOR DATA", 9, YELLOW, "bold")
        self.weather_update_label.pack(side="right")
        middle = ctk.CTkFrame(current, fg_color="transparent")
        middle.grid(row=1, column=0, sticky="ew", padx=20, pady=(5, 18))
        self.weather_temperature_label = self._label(middle, "--°", 58, CYAN, "bold")
        self.weather_temperature_label.pack(side="left", padx=(0, 22))
        details = ctk.CTkFrame(middle, fg_color="transparent")
        details.pack(side="left", fill="y", pady=8)
        self.weather_description_label = self._label(details, "Weather loading...", 18, WHITE, "bold")
        self.weather_description_label.pack(anchor="w")
        self.weather_feels_label = self._label(details, "Hissedilen --°", 11, MUTED)
        self.weather_feels_label.pack(anchor="w", pady=(6, 0))

        metrics = ctk.CTkFrame(self.content, fg_color="transparent")
        metrics.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        for col in range(4):
            metrics.grid_columnconfigure(col, weight=1)
        self.weather_metric_labels: dict[str, ctk.CTkLabel] = {}
        for col, icon, title, key, initial in [
            (0, "◌", "NEM", "humidity", "--%"),
            (1, "≋", "RÜZGÂR", "wind", "-- km/sa"),
            (2, "☂", "YAĞIŞ", "precipitation", "-- mm"),
            (3, "◉", "GÜNCELLEME", "time", "--"),
        ]:
            card = self._card(metrics)
            card.grid(row=0, column=col, sticky="nsew", padx=5)
            self._label(card, icon, 22, CYAN, "bold").pack(anchor="w", padx=14, pady=(13, 4))
            self._label(card, title, 9, MUTED, "bold").pack(anchor="w", padx=14)
            label = self._label(card, initial, 14, WHITE, "bold")
            label.pack(anchor="w", padx=14, pady=(4, 14))
            self.weather_metric_labels[key] = label

        forecast = self._card(self.content)
        forecast.grid(row=4, column=0, sticky="ew")
        self._label(forecast, "5 GÜNLÜK TAHMİN", 10, MUTED, "bold").pack(
            anchor="w", padx=17, pady=(15, 12))
        self.forecast_row = ctk.CTkFrame(forecast, fg_color="transparent")
        self.forecast_row.pack(fill="x", padx=10, pady=(0, 15))
        self._populate_forecast(None)
        self._label(
            self.content,
            "Weather data: Open-Meteo · CC BY 4.0 · Non-commercial free endpoint, no API key required.",
            9, MUTED_2, wraplength=820, justify="left",
        ).grid(row=5, column=0, sticky="w", pady=(8, 0), padx=4)
        if self.weather_data:
            self._display_weather(self.weather_data)

    def _populate_forecast(self, forecast: list[dict[str, Any]] | None) -> None:
        if not hasattr(self, "forecast_row") or not self.forecast_row.winfo_exists():
            return
        for child in self.forecast_row.winfo_children():
            child.destroy()
        if not forecast:
            self._label(self.forecast_row, "Tahmin verisi bekleniyor...", 10, MUTED).pack(pady=12)
            return
        for item in forecast:
            day = str(item.get("date", ""))[-5:]
            high = item.get("high")
            low = item.get("low")
            hi = f"{high:.0f}°" if isinstance(high, (int, float)) else "--"
            lo = f"{low:.0f}°" if isinstance(low, (int, float)) else "--"
            card = ctk.CTkFrame(self.forecast_row, fg_color=PANEL_ALT, corner_radius=11)
            card.pack(side="left", fill="both", expand=True, padx=4)
            self._label(card, day, 9, MUTED, "bold").pack(pady=(10, 5))
            self._label(card, "☼", 20, YELLOW, "bold").pack(pady=2)
            self._label(card, hi, 12, WHITE, "bold").pack(pady=(4, 0))
            self._label(card, lo, 10, MUTED).pack(pady=(0, 10))

    def _on_weather_enter(self, _event=None) -> None:
        self._search_weather()

    def _search_weather(self) -> None:
        if self.weather_busy or not hasattr(self, "weather_city_entry"):
            return
        city = self.weather_city_entry.get().strip()
        if not city:
            self.weather_status.configure(text="Bir şehir adı yazmalısın.", text_color=RED)
            return
        self.request_weather(city)

    def request_weather(self, city: str, quiet: bool = False) -> None:
        if self.weather_busy:
            return
        self.weather_busy = True
        self.weather_city = city
        self.store.set("weather_city", city)
        if hasattr(self, "weather_status") and self.weather_status.winfo_exists():
            self.weather_status.configure(text=f"{city} için hava durumu alınıyor...", text_color=CYAN)
        if hasattr(self, "weather_search_button") and self.weather_search_button.winfo_exists():
            self.weather_search_button.configure(state="disabled", text="BEKLEYİN...")
        threading.Thread(target=self._weather_worker, args=(city,), daemon=True).start()

    def _weather_worker(self, city: str) -> None:
        try:
            result = self.weather_service.fetch(city)
            self.events.put(("weather_ok", result))
        except Exception as exc:
            self.events.put(("weather_error", str(exc)))

    def _display_weather(self, data: dict[str, Any]) -> None:
        self.weather_data = data
        city_label = f"{data.get('city', '')}, {data.get('country', '')}".strip(", ")
        temp = data.get("temperature")
        feels = data.get("feels_like")
        temp_text = f"{temp:.0f}°" if isinstance(temp, (int, float)) else "--°"
        feels_text = f"Hissedilen {feels:.0f}°" if isinstance(feels, (int, float)) else "Hissedilen --°"
        humidity = data.get("humidity")
        wind = data.get("wind")
        rain = data.get("precipitation")
        time_text = str(data.get("time", "--"))[-5:]

        if hasattr(self, "weather_location_label") and self.weather_location_label.winfo_exists():
            self.weather_location_label.configure(text=city_label.upper())
            self.weather_temperature_label.configure(text=temp_text)
            self.weather_description_label.configure(text=data.get("description", "Bilinmiyor"))
            self.weather_feels_label.configure(text=feels_text)
            self.weather_update_label.configure(text="OPEN-METEO LIVE DATA", text_color=GREEN)
            values = {
                "humidity": f"{humidity}%" if humidity is not None else "--%",
                "wind": f"{wind} km/sa" if wind is not None else "-- km/sa",
                "precipitation": f"{rain} mm" if rain is not None else "-- mm",
                "time": time_text,
            }
            for key, value in values.items():
                label = self.weather_metric_labels.get(key)
                if label and label.winfo_exists():
                    label.configure(text=value)
            self._populate_forecast(data.get("forecast"))

        if hasattr(self, "weather_status") and self.weather_status.winfo_exists():
            self.weather_status.configure(
                text=f"Güncellendi: {data.get('time', '')} · Open-Meteo",
                text_color=GREEN,
            )
        if hasattr(self, "weather_dashboard_temp") and self.weather_dashboard_temp.winfo_exists():
            self.weather_dashboard_temp.configure(text=temp_text)
            self.weather_dashboard_city.configure(text=city_label.upper())
            self.weather_dashboard_desc.configure(text=data.get("description", "Bilinmiyor"))
            self.weather_dashboard_meta.configure(
                text=f"Nem {humidity if humidity is not None else '--'}% · Rüzgâr {wind if wind is not None else '--'} km/sa")
        if hasattr(self, "dashboard_mini_temp") and self.dashboard_mini_temp.winfo_exists():
            self.dashboard_mini_temp.configure(text=temp_text)
            self.dashboard_mini_city.configure(text=city_label)

    # ============================================================
    # FRONTEND EDIT ZONE 9 — SYSTEM MONITOR PAGE
    # ============================================================
    def _build_system_page(self) -> None:
        # The title stays at the top. Metric cards live in their own expanding grid,
        # preventing inherited Dashboard grid weights from pushing content down.
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=0)
        self.content.grid_rowconfigure(1, weight=1)

        title = self._section_title(
            self.content,
            "System Telemetry",
            "Live local device status · MX-1 1.0",
        )
        title.grid(row=0, column=0, sticky="w", padx=6, pady=(4, 16))

        metric_grid = ctk.CTkFrame(self.content, fg_color="transparent")
        metric_grid.grid(row=1, column=0, sticky="nsew")
        for column in range(2):
            metric_grid.grid_columnconfigure(column, weight=1, uniform="system_columns")
        for row in range(3):
            metric_grid.grid_rowconfigure(row, weight=1, uniform="system_rows")

        self.system_values: dict[str, ctk.CTkLabel] = {}
        metrics = [
            ("os", "OPERATING SYSTEM", f"{platform.system()} {platform.release()}", "Platform running MX-1"),
            ("python", "PYTHON RUNTIME", platform.python_version(), "Python interpreter version"),
            ("cpu", "CPU USAGE", "--", "Current processor utilization"),
            ("ram", "MEMORY USAGE", "--", "Current system memory utilization"),
            ("uptime", "MX-1 UPTIME", "00:00:00", "Time since this session started"),
            ("ollama", "OLLAMA MODELS", "Checking...", "Locally installed model count"),
        ]

        for index, (key, label_text, value, description) in enumerate(metrics):
            row, column = divmod(index, 2)
            card = self._card(metric_grid)
            card.grid(row=row, column=column, sticky="nsew", padx=6, pady=6)
            self._label(card, label_text, 10, MUTED, "bold").pack(
                anchor="w", padx=18, pady=(18, 7)
            )
            value_label = self._label(card, value, 22, CYAN, "bold")
            value_label.pack(anchor="w", padx=18)
            self._label(card, description, 10, MUTED_2).pack(
                anchor="w", padx=18, pady=(5, 14)
            )
            self.system_values[key] = value_label

    def _update_telemetry(self) -> None:
        if self.closing or not self.winfo_exists():
            return
        try:
            if psutil:
                cpu = psutil.cpu_percent(interval=None)
                ram = psutil.virtual_memory().percent
                if hasattr(self, "system_values"):
                    self.system_values.get("cpu", self.page_title).configure(text=f"{cpu:.0f}%")
                    self.system_values.get("ram", self.page_title).configure(text=f"{ram:.0f}%")
            if hasattr(self, "system_values"):
                elapsed = int(time.monotonic() - self.started_at)
                h, rem = divmod(elapsed, 3600)
                m, s = divmod(rem, 60)
                self.system_values.get("uptime", self.page_title).configure(text=f"{h:02}:{m:02}:{s:02}")
                self.system_values.get("ollama", self.page_title).configure(
                    text=f"{len(self.models)} model(s)" if self.models else "Not connected")
        except (tk.TclError, AttributeError):
            pass
        self.after(2500, self._update_telemetry)

    # ============================================================
    # FRONTEND EDIT ZONE 10 — MUSIC PAGE
    # Service calls are handled by MusicService in a worker thread.
    # ============================================================
    def _build_music_page(self) -> None:
        self.content.grid_columnconfigure(0, weight=1)
        self._section_title(
            self.content, "Music Center",
            "Desktop players + Safari / Chrome web-tab detection",
        ).grid(row=0, column=0, sticky="w", pady=(3, 14))

        card = self._card(self.content)
        card.grid(row=1, column=0, sticky="ew")
        self._label(card, "PLAYBACK SOURCE", 10, MUTED, "bold").pack(
            anchor="w", padx=18, pady=(18, 7))
        self.music_menu = ctk.CTkOptionMenu(
            card,
            values=["Music", "Spotify", "Safari Web", "Chrome Web"],
            command=self._on_music_player,
            fg_color="#17324B", button_color="#12627A", dropdown_fg_color=PANEL_ALT,
            width=190,
        )
        self.music_menu.set(self.music_player)
        self.music_menu.pack(anchor="w", padx=18)

        self._label(card, "NOW PLAYING / ACTIVE BROWSER TAB", 9, MUTED, "bold").pack(
            anchor="w", padx=18, pady=(20, 6))
        self.music_now_label = self._label(
            card, "Şu an çalan parça bilgisi bekleniyor...", 16, WHITE, "bold",
            wraplength=760, justify="left",
        )
        self.music_now_label.pack(anchor="w", padx=18, pady=(0, 5))
        self.music_detail_label = self._label(
            card, "Sanatçı / albüm / oynatma durumu burada görünür.",
            10, MUTED, wraplength=760, justify="left",
        )
        self.music_detail_label.pack(anchor="w", padx=18, pady=(0, 12))

        controls = ctk.CTkFrame(card, fg_color="transparent")
        controls.pack(fill="x", padx=13, pady=(0, 10))
        for col in range(3):
            controls.grid_columnconfigure(col, weight=1)
        self.music_control_buttons = {}
        button_specs = [
            ("previous", "⏮ Önceki", 0),
            ("play_pause", "▶ / ⏸ Oynat-Duraklat", 1),
            ("next", "Sonraki ⏭", 2),
        ]
        for action, title, col in button_specs:
            button = self._button(
                controls, title, lambda a=action: self._music_action(a),
                fg="#075D77" if action == "play_pause" else PANEL_ALT,
                hover="#087D99" if action == "play_pause" else PANEL_HOVER,
                width=120, height=40,
            )
            button.grid(row=0, column=col, sticky="ew", padx=5, pady=4)
            self.music_control_buttons[action] = button

        bottom = ctk.CTkFrame(card, fg_color="transparent")
        bottom.pack(fill="x", padx=13, pady=(0, 8))
        for col in range(3):
            bottom.grid_columnconfigure(col, weight=1)
        self._button(bottom, "ŞİMDİ ÇALANI YENİLE", lambda: self._music_action("now_playing"),
                     fg="#18304A", hover="#234565", color=CYAN).grid(
            row=0, column=0, sticky="ew", padx=5, pady=4)
        self._button(bottom, "SPOTIFY WEB'İ AÇ", lambda: self._open_url(SPOTIFY_WEB_URL),
                     fg=PANEL_ALT, hover=PANEL_HOVER).grid(
            row=0, column=1, sticky="ew", padx=5, pady=4)
        self._button(bottom, "YOUTUBE MUSIC'İ AÇ", lambda: self._open_url(YOUTUBE_MUSIC_WEB_URL),
                     fg=PANEL_ALT, hover=PANEL_HOVER).grid(
            row=0, column=2, sticky="ew", padx=5, pady=4)

        self.music_status = self._label(
            card,
            "Music / Spotify masaüstü: parça, sanatçı ve oynatma durumu. "
            "Safari / Chrome Web: yalnızca etkin sekmenin başlığı ve adresi okunur; "
            "tarayıcıdaki gerçek oynatma durumu her siteden alınamaz.",
            10, MUTED, wraplength=900, justify="left",
        )
        self.music_status.pack(anchor="w", padx=18, pady=(4, 16))
        self._update_music_controls_state()

    def _on_music_player(self, selected: str) -> None:
        self.music_player = selected
        self.store.set("music_player", selected)
        self._update_music_controls_state()
        self._music_action("now_playing")

    def _update_music_controls_state(self) -> None:
        is_native = self.music_player in MusicService.NATIVE_PLAYERS
        for button in getattr(self, "music_control_buttons", {}).values():
            try:
                button.configure(state="normal" if is_native else "disabled")
            except tk.TclError:
                pass

    def _music_action(self, action: str) -> None:
        if action != "now_playing" and self.music_player not in MusicService.NATIVE_PLAYERS:
            if hasattr(self, "music_status") and self.music_status.winfo_exists():
                self.music_status.configure(
                    text="Web oynatıcısında bu sürüm yalnızca etkin sekme bilgisini okuyabilir. "
                         "Oynatma kontrollerini tarayıcıdan kullan.",
                    text_color=YELLOW,
                )
            return
        if action == "now_playing":
            if self.music_poll_busy:
                return
            self.music_poll_busy = True
            if hasattr(self, "music_status") and self.music_status.winfo_exists():
                self.music_status.configure(text="Çalan medya bilgisi okunuyor...", text_color=CYAN)
        elif hasattr(self, "music_status") and self.music_status.winfo_exists():
            self.music_status.configure(text="Müzik uygulamasına komut gönderiliyor...", text_color=CYAN)
        threading.Thread(
            target=self._music_worker,
            args=(self.music_player, action),
            daemon=True,
        ).start()

    def _music_worker(self, player: str, action: str) -> None:
        try:
            if action == "now_playing":
                result = self.music_service.now_playing(player)
                self.events.put(("music_info", result))
            else:
                result = self.music_service.control(player, action)
                self.events.put(("music_ok", {"action": action, "result": result}))
        except Exception as exc:
            self.events.put(("music_error", str(exc)))

    def _start_music_poll(self) -> None:
        self._stop_music_poll()
        self._music_poll_tick()

    def _stop_music_poll(self) -> None:
        if self.music_poll_after_id is not None:
            try:
                self.after_cancel(self.music_poll_after_id)
            except tk.TclError:
                pass
            self.music_poll_after_id = None

    def _music_poll_tick(self) -> None:
        if self.closing or self.active_page != "Music":
            self.music_poll_after_id = None
            return
        if not self.music_poll_busy:
            self.music_poll_busy = True
            threading.Thread(
                target=self._music_worker,
                args=(self.music_player, "now_playing"),
                daemon=True,
            ).start()
        self.music_poll_after_id = self.after(6000, self._music_poll_tick)

    # ============================================================
    # FRONTEND EDIT ZONE 11 — SETTINGS PAGE / PIN SETUP
    # ============================================================
    def _build_settings_page(self) -> None:
        self.content.grid_columnconfigure(0, weight=1)
        self._section_title(self.content, "Workspace Settings", "Appearance, local preferences and lock setup").pack(
            anchor="w", pady=(3, 14))
        appearance = self._card(self.content)
        appearance.pack(fill="x", pady=(0, 12))
        self._label(appearance, "APPEARANCE", 10, MUTED, "bold").pack(anchor="w", padx=17, pady=(15, 9))
        row = ctk.CTkFrame(appearance, fg_color="transparent")
        row.pack(fill="x", padx=17, pady=(0, 15))
        self._label(row, "Color mode", 12, WHITE).pack(side="left")
        appearance_menu = ctk.CTkOptionMenu(
            row, values=["Dark", "Light", "System"], command=ctk.set_appearance_mode,
            fg_color="#17324B", button_color="#12627A",
        )
        appearance_menu.set("Dark")
        appearance_menu.pack(side="right")

        weather = self._card(self.content)
        weather.pack(fill="x", pady=(0, 12))
        self._label(weather, "DEFAULT WEATHER CITY", 10, MUTED, "bold").pack(
            anchor="w", padx=17, pady=(15, 7))
        weather_row = ctk.CTkFrame(weather, fg_color="transparent")
        weather_row.pack(fill="x", padx=17, pady=(0, 15))
        self.settings_city_entry = ctk.CTkEntry(weather_row, height=38, placeholder_text="Ankara")
        self.settings_city_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.settings_city_entry.insert(0, self.weather_city)
        self._button(weather_row, "Kaydet ve yenile", self._save_weather_city,
                     fg="#075D77", hover="#087D99", width=145).pack(side="right")

        pin = self._card(self.content)
        pin.pack(fill="x", pady=(0, 12))
        self._label(pin, "APPLICATION PIN", 10, MUTED, "bold").pack(
            anchor="w", padx=17, pady=(15, 6))
        self._label(pin, "İlk kullanımda 4–8 rakam belirle. PIN düz metin yerine salt + PBKDF2 özeti olarak saklanır.",
                    10, MUTED, wraplength=850).pack(anchor="w", padx=17, pady=(0, 9))
        pin_row = ctk.CTkFrame(pin, fg_color="transparent")
        pin_row.pack(fill="x", padx=17, pady=(0, 8))
        self.pin_entry = ctk.CTkEntry(pin_row, height=38, placeholder_text="Yeni PIN (4–8 rakam)", show="•")
        self.pin_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.pin_confirm_entry = ctk.CTkEntry(pin, height=38, placeholder_text="PIN'i tekrar yaz", show="•")
        self.pin_confirm_entry.pack(fill="x", padx=17, pady=(0, 8))
        self._button(pin_row, "PIN kaydet", self._save_pin, fg="#5B2032",
                     hover="#7B2942", color="#FFB4C0", width=125).pack(side="right")
        self.pin_status = self._label(pin, "PIN configured" if self.pin_security.is_configured() else "PIN henüz ayarlanmadı.",
                                      10, GREEN if self.pin_security.is_configured() else YELLOW)
        self.pin_status.pack(anchor="w", padx=17, pady=(0, 15))

        preview = self._card(self.content)
        preview.pack(fill="x", pady=(0, 12))
        self._label(preview, "STARTUP / LOCK", 10, MUTED, "bold").pack(
            anchor="w", padx=17, pady=(15, 10))
        self._button(preview, "▶   EM açılış animasyonunu tekrar oynat", self.replay_boot_animation,
                     fg="#103044", hover="#174A60", color=CYAN).pack(fill="x", padx=14, pady=4)
        self._button(preview, "🔒   Tam ekran kilit", self.open_lock_screen,
                     fg="#321724", hover="#552033", color="#FF8A9B").pack(
                         fill="x", padx=14, pady=(4, 15))

        info = self._card(self.content)
        info.pack(fill="x")
        self._label(info, "INTEGRATION NOTES", 10, MUTED, "bold").pack(anchor="w", padx=17, pady=(15, 5))
        self._label(
            info,
            "Ollama: local API · Weather: Open-Meteo (no key) · Music: macOS AppleScript + browser tab metadata. "
            "Google Home: not connected in this build; see GoogleHomeBridge in BACKEND section. "
            "The PIN is an app-level screen lock, not a macOS security boundary.",
            10, WHITE, justify="left", wraplength=850,
        ).pack(anchor="w", padx=17, pady=(0, 15))

    def _save_weather_city(self) -> None:
        city = self.settings_city_entry.get().strip()
        if city:
            self.request_weather(city)
            self.show_page("Weather")

    def _save_pin(self) -> None:
        pin = self.pin_entry.get().strip()
        confirmation = self.pin_confirm_entry.get().strip()
        if pin != confirmation:
            self.pin_status.configure(text="PIN girişleri eşleşmiyor.", text_color=RED)
            return
        ok, message = self.pin_security.set_pin(pin)
        self.pin_status.configure(text=message, text_color=GREEN if ok else RED)
        if ok:
            self.pin_entry.delete(0, "end")
            self.pin_confirm_entry.delete(0, "end")

    # ============================================================
    # FRONTEND EDIT ZONE 12 — EM BOOT ANIMATION
    # You can change timing, labels, rings and colors here.
    # ============================================================
    def _show_boot_overlay(self) -> None:
        if self.closing:
            return
        self.boot_started = time.monotonic()
        self.boot_overlay = ctk.CTkFrame(self, fg_color="#050912", corner_radius=0)
        self.boot_overlay.place(relx=0, rely=0, relwidth=1, relheight=1)
        center = ctk.CTkFrame(self.boot_overlay, fg_color="transparent")
        center.place(relx=0.5, rely=0.47, anchor="center")
        self.boot_canvas = tk.Canvas(center, width=260, height=260, bg="#050912", highlightthickness=0)
        self.boot_canvas.pack()
        self._label(center, "MX-1", 34, CYAN, "bold").pack(pady=(4, 0))
        self._label(center, "MATRIX EXECUTOR  ·  VERSION 1.0", 10, MUTED, "bold").pack(pady=(1, 20))
        self.boot_progress = ctk.CTkProgressBar(center, width=300, height=5,
                                                progress_color=CYAN, fg_color="#1A2A3E")
        self.boot_progress.pack()
        self.boot_progress.set(0)
        self.boot_status = self._label(center, "INITIALIZING NEURAL CORE...", 9, MUTED, "bold")
        self.boot_status.pack(pady=(10, 0))
        self._button(self.boot_overlay, "INTRO'YU ATLA  →", self._finish_boot,
                     fg="#103044", hover="#174A60", color=CYAN, width=130).place(
                         relx=0.97, rely=0.95, anchor="se")
        self._animate_boot()

    def _animate_boot(self) -> None:
        if self.boot_finished or self.closing or not self.boot_overlay.winfo_exists():
            return
        elapsed = time.monotonic() - self.boot_started
        progress = min(elapsed / 3.2, 1.0)
        self.boot_progress.set(progress)
        messages = [
            (0.0, "INITIALIZING NEURAL CORE..."),
            (0.32, "LOADING INTERFACE MODULES..."),
            (0.65, "CONNECTING LOCAL SERVICES..."),
            (0.90, "SYSTEM READY"),
        ]
        for threshold, message in reversed(messages):
            if progress >= threshold:
                self.boot_status.configure(text=message)
                break
        canvas = self.boot_canvas
        canvas.delete("all")
        cx = cy = 130
        angle = elapsed * 90
        for radius, color, start, extent in [
            (83, "#23425E", 0, 290), (66, CYAN, angle, 105),
            (49, BLUE, -angle * 1.4, 145), (31, PURPLE, angle * 1.9, 90),
        ]:
            canvas.create_arc(cx-radius, cy-radius, cx+radius, cy+radius,
                              start=start, extent=extent, style="arc", outline=color, width=3)
        pulse = 13 + 3 * math.sin(elapsed * 5)
        canvas.create_oval(cx-pulse, cy-pulse, cx+pulse, cy+pulse,
                           fill="#DDFEFF", outline=CYAN, width=2)
        if progress >= 1:
            self._finish_boot()
        else:
            self.after(35, self._animate_boot)

    def _finish_boot(self) -> None:
        if self.boot_finished:
            return
        self.boot_finished = True
        try:
            self.boot_overlay.destroy()
        except tk.TclError:
            pass

    def replay_boot_animation(self) -> None:
        if hasattr(self, "boot_overlay") and self.boot_overlay.winfo_exists():
            self.boot_overlay.destroy()
        self.boot_finished = False
        self._show_boot_overlay()

    # ============================================================
    # FRONTEND EDIT ZONE 13 — FULL-SCREEN PIN LOCK SCREEN
    # App-level lock only. Cmd+Q still exits the program.
    # ============================================================
    def open_lock_screen(self) -> None:
        if self.lock_visible:
            return
        if not self.pin_security.is_configured():
            from tkinter import messagebox
            messagebox.showinfo("MX-1 PIN", "Önce Ayarlar sayfasından bir PIN belirlemelisin.")
            self.show_page("Settings")
            return
        self.lock_visible = True
        self.pin_value = ""
        fullscreen_value = self.attributes("-fullscreen")
        self._lock_was_fullscreen = fullscreen_value in (True, 1, "1", "true")
        self.attributes("-fullscreen", True)
        self.lock_overlay = ctk.CTkFrame(self, fg_color="#12070D", corner_radius=0)
        self.lock_overlay.place(relx=0, rely=0, relwidth=1, relheight=1)
        self.lock_canvas = tk.Canvas(self.lock_overlay, bg="#12070D", highlightthickness=0)
        self.lock_canvas.place(relx=0, rely=0, relwidth=1, relheight=1)
        center = ctk.CTkFrame(self.lock_overlay, fg_color="#1B0B13", corner_radius=20,
                              border_width=1, border_color="#8B263D",
                              width=410)
        center.place(relx=0.5, rely=0.5, anchor="center")
        center.pack_propagate(False)
        center.configure(height=460)
        self.lock_warning = self._label(center, "⚠", 42, RED, "bold")
        self.lock_warning.pack(pady=(24, 4))
        self._label(center, "MX-1 LOCKED", 26, "#FF6278", "bold").pack()
        self._label(center, "SYSTEM ACCESS RESTRICTED", 10, "#C68B98", "bold").pack(pady=(4, 18))
        self.pin_display = self._label(center, "○  ○  ○  ○", 20, "#FF91A0", "bold")
        self.pin_display.pack(pady=(0, 16))
        keypad = ctk.CTkFrame(center, fg_color="transparent")
        keypad.pack(padx=25)
        for index, digit in enumerate("123456789"):
            row, col = divmod(index, 3)
            self._button(keypad, digit, lambda value=digit: self._pin_press(value),
                         fg="#35121E", hover="#652035", color=WHITE,
                         width=92, height=42).grid(row=row, column=col, padx=4, pady=4)
        self._button(keypad, "CLEAR", self._pin_clear, fg="#421523",
                     hover="#652035", color="#FF91A0", width=92).grid(
                         row=3, column=0, padx=4, pady=4)
        self._button(keypad, "0", lambda: self._pin_press("0"), fg="#35121E",
                     hover="#652035", color=WHITE, width=92).grid(
                         row=3, column=1, padx=4, pady=4)
        self._button(keypad, "⌫", self._pin_backspace, fg="#421523",
                     hover="#652035", color="#FF91A0", width=92).grid(
                         row=3, column=2, padx=4, pady=4)
        self.lock_message = self._label(center, "PIN REQUIRED", 10, "#C68B98")
        self.lock_message.pack(pady=(15, 18))
        self.bind_all("<Key>", self._lock_keypress)
        self.lock_overlay.focus_set()
        self._animate_lock_pulse()

    def _lock_keypress(self, event) -> None:
        if not self.lock_visible:
            return
        if event.char.isdigit():
            self._pin_press(event.char)
        elif event.keysym == "BackSpace":
            self._pin_backspace()
        elif event.keysym == "Escape":
            self._pin_clear()

    def _pin_press(self, digit: str) -> None:
        if time.monotonic() < self.pin_blocked_until:
            self.lock_message.configure(
                text="TOO MANY ATTEMPTS · PLEASE WAIT",
                text_color=RED,
            )
            return
        if len(self.pin_value) >= 8:
            return
        self.pin_value += digit
        self._update_pin_display()
        # The configured PIN can be 4–8 digits. Verify once the saved length
        # is reached; only a salted PBKDF2 hash is stored on disk.
        configured_length = int(self.store.get("pin_length", 0) or 0)
        if configured_length and len(self.pin_value) == configured_length:
            if self.pin_security.verify(self.pin_value):
                self.pin_attempts = 0
                self.lock_message.configure(text="ACCESS GRANTED", text_color=GREEN)
                self.after(450, self._close_lock_screen)
            else:
                self.pin_attempts += 1
                if self.pin_attempts >= 5:
                    self.pin_blocked_until = time.monotonic() + 30
                    self.lock_message.configure(
                        text="TOO MANY ATTEMPTS · WAIT 30 SECONDS",
                        text_color=RED,
                    )
                    self.after(30_000, self._reset_pin_lockout)
                else:
                    self.lock_message.configure(text="INCORRECT PIN · TRY AGAIN", text_color=RED)
                    self.after(700, self._pin_clear)

    def _reset_pin_lockout(self) -> None:
        if self.closing or not self.lock_visible:
            return
        self.pin_attempts = 0
        self.pin_blocked_until = 0.0
        self.lock_message.configure(text="PIN REQUIRED", text_color="#C68B98")
        self._pin_clear()

    def _pin_clear(self) -> None:
        self.pin_value = ""
        self._update_pin_display()

    def _pin_backspace(self) -> None:
        self.pin_value = self.pin_value[:-1]
        self._update_pin_display()

    def _update_pin_display(self) -> None:
        if self.lock_visible and hasattr(self, "pin_display"):
            length = int(self.store.get("pin_length", 4) or 4)
            dots = "  ".join("●" if i < len(self.pin_value) else "○" for i in range(length))
            self.pin_display.configure(text=dots)

    def _animate_lock_pulse(self) -> None:
        if not self.lock_visible or not self.lock_overlay.winfo_exists():
            return
        phase = int(time.monotonic() * 3) % 2
        color = RED if phase else "#7D1F35"
        self.lock_warning.configure(text_color=color)
        self.lock_canvas.delete("all")
        width = self.lock_canvas.winfo_width()
        height = self.lock_canvas.winfo_height()
        if width > 10 and height > 10:
            self.lock_canvas.create_rectangle(8, 8, width-8, height-8,
                                              outline=color, width=3)
        self.after(350, self._animate_lock_pulse)

    def _close_lock_screen(self) -> None:
        if not self.lock_visible:
            return
        self.lock_visible = False
        try:
            self.unbind_all("<Key>")
            self.lock_overlay.destroy()
        except tk.TclError:
            pass
        self.attributes("-fullscreen", self._lock_was_fullscreen)

    # ============================================================
    # BACKEND / SERVICE ZONE 7 — EVENT QUEUE, CLOCK AND SHUTDOWN
    # Workers never directly access Tk widgets; all updates are on main thread.
    # ============================================================
    def _poll_events(self) -> None:
        if self.closing:
            return
        try:
            while True:
                event_type, payload = self.events.get_nowait()
                if event_type == "models_ok":
                    self.models = payload
                    if self.models:
                        if self.selected_model not in self.models:
                            self.selected_model = self.models[0]
                        self.store.set("selected_model", self.selected_model)
                        self.connection_dot.configure(text_color=GREEN)
                        self.connection_text.configure(text="OLLAMA ONLINE")
                    else:
                        self.selected_model = ""
                        self.connection_dot.configure(text_color=YELLOW)
                        self.connection_text.configure(text="NO LOCAL MODEL")
                    if hasattr(self, "model_menu") and self.model_menu.winfo_exists():
                        values = self.models or ["No models found"]
                        self.model_menu.configure(values=values)
                        self.model_menu.set(self.selected_model or values[0])
                    if hasattr(self, "dashboard_model_label") and self.dashboard_model_label.winfo_exists():
                        self.dashboard_model_label.configure(text=self.selected_model or "No model found")
                elif event_type == "models_error":
                    self.models = []
                    self.connection_dot.configure(text_color=RED)
                    self.connection_text.configure(text="OLLAMA OFFLINE")
                    if hasattr(self, "model_menu") and self.model_menu.winfo_exists():
                        self.model_menu.configure(values=["Ollama offline"])
                        self.model_menu.set("Ollama offline")
                    if hasattr(self, "chat_status") and self.chat_status.winfo_exists():
                        self.chat_status.configure(text=f"Ollama bağlantısı kurulamadı: {payload}", text_color=RED)
                elif event_type == "weather_ok":
                    self.weather_busy = False
                    self._display_weather(payload)
                    if hasattr(self, "weather_search_button") and self.weather_search_button.winfo_exists():
                        self.weather_search_button.configure(state="normal", text="ŞEHRİ GETİR")
                elif event_type == "weather_error":
                    self.weather_busy = False
                    if hasattr(self, "weather_status") and self.weather_status.winfo_exists():
                        self.weather_status.configure(text=f"Hava durumu alınamadı: {payload}", text_color=RED)
                    if hasattr(self, "weather_search_button") and self.weather_search_button.winfo_exists():
                        self.weather_search_button.configure(state="normal", text="ŞEHRİ GETİR")
                elif event_type == "ai_result":
                    self._handle_ai_result(payload)
                elif event_type == "ai_error":
                    self.ai_busy = False
                    if hasattr(self, "send_button") and self.send_button.winfo_exists():
                        self.send_button.configure(state="normal", text="GÖNDER  ➤")
                    self._chat_append("MX-1", payload)
                    if hasattr(self, "chat_status") and self.chat_status.winfo_exists():
                        self.chat_status.configure(text=payload, text_color=RED)
                elif event_type == "device_result":
                    data = payload
                    if hasattr(self, "chat_status") and self.chat_status.winfo_exists():
                        self.chat_status.configure(text=data["message"], text_color=GREEN if data["ok"] else YELLOW)
                    self._chat_append("MX-1", data["message"])
                    self.chat_history.append({"role": "assistant", "content": data["message"]})
                    save_chat_history(self.chat_history)
                    self.ai_busy = False
                    if hasattr(self, "send_button") and self.send_button.winfo_exists():
                        self.send_button.configure(state="normal", text="GÖNDER  ➤")
                elif event_type == "music_info":
                    self.music_poll_busy = False
                    if hasattr(self, "music_now_label") and self.music_now_label.winfo_exists():
                        self.music_now_label.configure(text=payload.get("title", "Bilinmiyor"))
                    if hasattr(self, "music_detail_label") and self.music_detail_label.winfo_exists():
                        self.music_detail_label.configure(text=payload.get("detail", ""))
                    if hasattr(self, "music_status") and self.music_status.winfo_exists():
                        if payload.get("kind") == "browser":
                            self.music_status.configure(
                                text="Tarayıcı sekme bilgisi okundu. Sayfanın gerçekten ses çalıp çalmadığı her web sitesinde doğrulanamaz.",
                                text_color=YELLOW,
                            )
                        else:
                            self.music_status.configure(
                                text=f"Kaynak: {self.music_player} · Otomatik yenileme açık",
                                text_color=GREEN,
                            )
                elif event_type == "music_ok":
                    if hasattr(self, "music_status") and self.music_status.winfo_exists():
                        self.music_status.configure(text=f"Komut gönderildi: {payload['result']}", text_color=GREEN)
                    # Refresh metadata shortly after a playback action.
                    self.after(700, lambda: self._music_action("now_playing") if self.active_page == "Music" else None)
                elif event_type == "music_error":
                    self.music_poll_busy = False
                    if hasattr(self, "music_status") and self.music_status.winfo_exists():
                        self.music_status.configure(text=f"Müzik bilgisi / kontrolü alınamadı: {payload}", text_color=RED)
        except queue.Empty:
            pass
        except tk.TclError:
            pass
        self.after(100, self._poll_events)

    def _update_clock(self) -> None:
        if self.closing or not self.winfo_exists():
            return
        self.clock_label.configure(text=datetime.now().strftime("%H:%M:%S"))
        self.after(1000, self._update_clock)

    def _open_url(self, url: str) -> bool:
        """Open a URL in the user's default browser."""
        import webbrowser
        try:
            return bool(webbrowser.open(url, new=2))
        except Exception:
            return False

    def on_close(self) -> None:
        self.closing = True
        self._stop_music_poll()
        try:
            self.destroy()
        except tk.TclError:
            pass


if __name__ == "__main__":
    app = MX1App()
    app.mainloop()
