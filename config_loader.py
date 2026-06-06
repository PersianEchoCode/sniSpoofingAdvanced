# config_loader.py
import base64
import binascii
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


LOCAL_V2RAY_HOST = "127.0.0.1"
LOCAL_V2RAY_PORT = 40443
REQUIRED_REMOTE_V2RAY_PORT = 443
SUPPORTED_V2RAY_SCHEMES = ("trojan://", "vless://", "vmess://")


def safe_console_write(message):
    stream = getattr(sys, "stdout", None)
    if stream is None:
        return
    try:
        stream.write(f"{message}\n")
        stream.flush()
    except Exception:
        pass


def get_exe_dir():
    """Returns the directory where the .exe (or script) is located."""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return get_source_dir()


def get_source_dir():
    """Return the source directory that contains this module."""
    return os.path.dirname(os.path.abspath(__file__))


def get_bundle_dir():
    """Return the active runtime bundle directory for packaged assets."""
    if getattr(sys, "frozen", False):
        bundle_dir = getattr(sys, "_MEIPASS", None)
        if bundle_dir:
            return bundle_dir
    return get_source_dir()


def resolve_bundled_asset_path(*path_parts):
    """Resolve an immutable bundled asset from bundle, exe, or source directories."""
    relative_path = os.path.join(*path_parts)
    candidate_dirs = [
        get_bundle_dir(),
        get_exe_dir(),
        get_source_dir(),
    ]
    seen_dirs = set()

    for base_dir in candidate_dirs:
        normalized_base_dir = os.path.normcase(os.path.abspath(base_dir))
        if normalized_base_dir in seen_dirs:
            continue
        seen_dirs.add(normalized_base_dir)
        candidate_path = os.path.join(base_dir, relative_path)
        if os.path.exists(candidate_path):
            return candidate_path

    return os.path.join(get_bundle_dir(), relative_path)


def is_supported_v2ray_url(value):
    """Return True when the line is a supported client config URL."""
    candidate = (value or "").strip().lower()
    return candidate.startswith(SUPPORTED_V2RAY_SCHEMES)


def is_web_url(value):
    """Return True when the line points to a remote subscription page."""
    candidate = (value or "").strip().lower()
    return candidate.startswith(("http://", "https://"))


def dedupe_preserve_order(values):
    """Remove duplicates while preserving the original order."""
    deduped_values = []
    seen = set()

    for value in values:
        normalized_value = (value or "").strip()
        if not normalized_value or normalized_value in seen:
            continue
        seen.add(normalized_value)
        deduped_values.append(normalized_value)

    return deduped_values


def decode_base64_text(encoded_text):
    """Decode standard or URL-safe base64 text when possible."""
    compact_text = "".join((encoded_text or "").split())
    if not compact_text:
        return None

    padded_text = compact_text + ("=" * (-len(compact_text) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(padded_text).decode("utf-8", errors="ignore")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
    return None


def decode_subscription_payload(payload_text):
    """Decode subscription payloads that may be plain text or base64 encoded."""
    if re.search(r"(?:trojan|vless|vmess)://", payload_text or "", flags=re.IGNORECASE):
        return payload_text

    decoded_payload = decode_base64_text(payload_text)
    if decoded_payload and re.search(r"(?:trojan|vless|vmess)://", decoded_payload, flags=re.IGNORECASE):
        return decoded_payload

    return payload_text


def extract_v2ray_configs_from_text(payload_text):
    """Extract supported config URLs from plain text or subscription payloads."""
    decoded_payload = decode_subscription_payload(payload_text)
    if not decoded_payload:
        return []

    matches = re.findall(r"(?im)(?:trojan|vless|vmess)://\S+", decoded_payload)
    cleaned_matches = [
        match.strip().rstrip('\'",;')
        for match in matches
    ]
    return dedupe_preserve_order(cleaned_matches)


def fetch_remote_text(url, timeout=15):
    """Fetch UTF-8 text content from a subscription URL."""
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        return response.read().decode(charset, errors="ignore")


def fetch_remote_v2ray_configs(url):
    """Fetch and extract supported v2ray configs from a remote subscription source."""
    try:
        payload_text = fetch_remote_text(url)
    except (urllib.error.URLError, OSError, ValueError) as e:
        safe_console_write(f"Error fetching v2ray configs from {url}: {e}")
        return []

    return extract_v2ray_configs_from_text(payload_text)


def get_vmess_remote_port(url):
    """Extract the original remote port from a vmess URL payload."""
    encoded_payload = url[len("vmess://"):]
    if "#" in encoded_payload:
        encoded_payload = encoded_payload.split("#", 1)[0]

    decoded_payload = decode_base64_text(encoded_payload)
    if not decoded_payload:
        return None

    try:
        vmess_data = json.loads(decoded_payload)
    except json.JSONDecodeError:
        return None

    raw_port = vmess_data.get("port") or vmess_data.get("server_port")
    try:
        return int(raw_port)
    except (TypeError, ValueError):
        return None


def get_original_v2ray_port(url):
    """Return the original upstream port from a supported v2ray config URL."""
    normalized_url = (url or "").strip()
    if not normalized_url:
        return None

    lowered_url = normalized_url.lower()
    if lowered_url.startswith("vmess://"):
        return get_vmess_remote_port(normalized_url)

    try:
        parsed = urllib.parse.urlsplit(normalized_url)
    except ValueError:
        return None

    if parsed.scheme not in ("trojan", "vless"):
        return None

    return parsed.port


def has_required_remote_port(url, required_port=REQUIRED_REMOTE_V2RAY_PORT):
    """Return True only for configs whose original upstream port matches the requirement."""
    return get_original_v2ray_port(url) == required_port


def is_local_v2ray_endpoint(url, target_host=LOCAL_V2RAY_HOST, target_port=LOCAL_V2RAY_PORT):
    """Return True when the config already points to the local SNI-Spoofing listener."""
    normalized_url = (url or "").strip()
    if not normalized_url:
        return False

    lowered_url = normalized_url.lower()
    local_host_aliases = {str(target_host).strip().lower(), "localhost"}

    if lowered_url.startswith("vmess://"):
        encoded_payload = normalized_url[len("vmess://"):]
        if "#" in encoded_payload:
            encoded_payload = encoded_payload.split("#", 1)[0]

        decoded_payload = decode_base64_text(encoded_payload)
        if not decoded_payload:
            return False

        try:
            vmess_data = json.loads(decoded_payload)
        except json.JSONDecodeError:
            return False

        remote_host = (
            vmess_data.get("add")
            or vmess_data.get("address")
            or vmess_data.get("server")
            or ""
        ).strip().lower()
        raw_port = vmess_data.get("port") or vmess_data.get("server_port")
        try:
            remote_port = int(raw_port)
        except (TypeError, ValueError):
            return False
        return remote_host in local_host_aliases and remote_port == int(target_port)

    try:
        parsed = urllib.parse.urlsplit(normalized_url)
    except ValueError:
        return False

    if parsed.scheme not in ("trojan", "vless"):
        return False

    remote_host = (parsed.hostname or "").strip().lower()
    return remote_host in local_host_aliases and parsed.port == int(target_port)


def normalize_vmess_url(url, target_host=LOCAL_V2RAY_HOST, target_port=LOCAL_V2RAY_PORT):
    """Rewrite the vmess server address so clients connect to the local app."""
    encoded_payload = url[len("vmess://"):]
    fragment = ""
    if "#" in encoded_payload:
        encoded_payload, fragment = encoded_payload.split("#", 1)

    decoded_payload = decode_base64_text(encoded_payload)
    if not decoded_payload:
        return None

    try:
        vmess_data = json.loads(decoded_payload)
    except json.JSONDecodeError:
        return None

    for address_key in ("add", "address", "server"):
        if address_key in vmess_data:
            vmess_data[address_key] = target_host
    for port_key in ("port", "server_port"):
        if port_key in vmess_data:
            vmess_data[port_key] = str(target_port)

    if "add" not in vmess_data:
        vmess_data["add"] = target_host
    if "port" not in vmess_data:
        vmess_data["port"] = str(target_port)

    normalized_payload = base64.urlsafe_b64encode(
        json.dumps(vmess_data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).decode("utf-8").rstrip("=")

    normalized_url = f"vmess://{normalized_payload}"
    if fragment:
        normalized_url = f"{normalized_url}#{fragment}"
    return normalized_url


def normalize_v2ray_url(url, target_host=LOCAL_V2RAY_HOST, target_port=LOCAL_V2RAY_PORT):
    """Rewrite supported config URLs to point at the local SNI-Spoofing app."""
    normalized_url = (url or "").strip()
    if not normalized_url:
        return None

    lowered_url = normalized_url.lower()
    if lowered_url.startswith("vmess://"):
        return normalize_vmess_url(normalized_url, target_host=target_host, target_port=target_port)

    parsed = urllib.parse.urlsplit(normalized_url)
    if parsed.scheme not in ("trojan", "vless"):
        return None

    userinfo = ""
    if "@" in parsed.netloc:
        userinfo = parsed.netloc.rsplit("@", 1)[0]

    new_netloc = f"{target_host}:{target_port}"
    if userinfo:
        new_netloc = f"{userinfo}@{new_netloc}"

    return urllib.parse.urlunsplit(
        (parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment)
    )


def save_v2ray_config_list(config_urls, file_path):
    """Persist normalized config URLs for client usage next to the app."""
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            f.write("\n".join(config_urls))
            if config_urls:
                f.write("\n")
        return True
    except Exception as e:
        safe_console_write(f"Error saving v2ray configs to {file_path}: {e}")
        return False


def load_v2ray_config_lines(file_path):
    """Read non-empty, non-comment lines from the selected v2ray source file."""
    with open(file_path, "r", encoding="utf-8-sig") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]


def load_v2ray_configs_from_path(file_path):
    """Expand and normalize supported configs from a single source file."""
    try:
        raw_entries = load_v2ray_config_lines(file_path)
    except Exception as e:
        safe_console_write(f"Error loading v2ray configs from {file_path}: {e}")
        return []

    expanded_configs = []
    for entry in raw_entries:
        if is_web_url(entry):
            expanded_configs.extend(fetch_remote_v2ray_configs(entry))
        elif is_supported_v2ray_url(entry):
            expanded_configs.append(entry)

    normalized_configs = []
    for config_url in dedupe_preserve_order(expanded_configs):
        if is_local_v2ray_endpoint(config_url):
            normalized_configs.append(config_url.strip())
            continue

        if not has_required_remote_port(config_url):
            continue

        normalized_url = normalize_v2ray_url(config_url)
        if normalized_url:
            normalized_configs.append(normalized_url)

    return dedupe_preserve_order(normalized_configs)

def load_config():
    config_path = os.path.join(get_exe_dir(), 'config.json')
    default_config = {
        "LISTEN_HOST": "0.0.0.0",
        "LISTEN_PORT": 40443,
        "CONNECT_IP": "",
        "CONNECT_PORT": 443,
        "FAKE_SNI": "",
        "VERIFIED_LIST": [],
        "COMMUNITY_DOMAINS_URLS": [
            "https://raw.githubusercontent.com/therealaleph/sni-spoofing-rust/refs/heads/main/data/scan-snis.txt"
        ],
        "LOG_LANGUAGE": "en",
        "SCAN_RETRY_DELAY_SECONDS": 60,
        "ROUTE_FAILURE_THRESHOLD": 3,
        "ROUTE_RECOVERY_WAVE_COOLDOWN_SECONDS": 15,
        "ROUTE_MAX_RECOVERY_WAVES": 3,
        "ROUTE_SUCCESS_RESET_THRESHOLD": 3,
        "ROUTE_SUCCESS_STABILITY_WINDOW_SECONDS": 15,
        "ROUTE_HEALTH_WINDOW_SECONDS": 30,
        "ROUTE_UNHEALTHY_FAILURE_BUDGET": 8,
        "ROUTE_MIN_SUCCESS_RATIO": 0.5,
        "ROUTE_MIN_OBSERVATIONS": 8,
        "ROUTE_HEALTH_MIN_SUCCESS_EVENT_INTERVAL_SECONDS": 2.0,
        "ROUTE_MIN_ACTIVE_SECONDS_BEFORE_HEALTH_RESCAN": 60.0,
        "ROUTE_RECENT_CLIENT_ACTIVITY_GRACE_SECONDS": 10.0,
        "XRAY_SHORT_CIRCUIT_MIN_CLIENT_EVENTS": 2,
        "XRAY_SHORT_CIRCUIT_MIN_ROUTE_AGE_SECONDS": 1.5,
    }

    if not os.path.exists(config_path) or os.path.getsize(config_path) == 0:
        save_config(default_config)
        return default_config

    try:
        with open(config_path, 'r') as f:
            data = json.load(f)
            # Ensure all keys exist (for backward compatibility)
            updated = False
            for key, value in default_config.items():
                if key not in data:
                    data[key] = value
                    updated = True
            
            if updated:
                save_config(data)
            return data
    except Exception:
        return default_config

def save_config(config):
    config_path = os.path.join(get_exe_dir(), 'config.json')
    try:
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        safe_console_write(f"Error saving config: {e}")

def load_raw_domains(filename='domains.txt'):
    file_path = os.path.join(get_exe_dir(), filename)
    
    # Default high-probability domains (Seed Domains) for cold start in Iran
    seed_domains =[
    "hcaptcha.com",
    "security.vercel.com",
    "accounts.hcaptcha.com",
    "analytics.hcaptcha.com",
    "api.hcaptcha.com",
    "assets.hcaptcha.com",
    "billing.hcaptcha.com",
    "challenge-tasks.hcaptcha.com",
    "code.visualstudio.com",
    "dashboard.hcaptcha.com",
    "email.hcaptcha.com",
    "health-check.hcaptcha.com",
    "imgs.hcaptcha.com",
    "imgs2.hcaptcha.com",
    "imgs3.hcaptcha.com",
    "js.hcaptcha.com",
    "loader.hcaptcha.com",
    "newassets.hcaptcha.com",
    "primary.hcaptcha.com",
    "proxy.hcaptcha.com",
    "sciencedirect.com",
    "serverless.hcaptcha.com",
    "sourceforge.net",
    "speed.cloudflare.com",
    "speedtest.net",
    "static.cloudflareinsights.com",
    "stats.hcaptcha.com",
    "tg.hcaptcha.com",
    "three-cust.hcaptcha.com",
    ]   

    if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write("# Seed Domains for Emergency Use\n")
                f.write('\n'.join(seed_domains))
            return seed_domains
        except:
            return seed_domains
    
    try:
        with open(file_path, 'r', encoding='utf-8-sig') as f:
            domains = []
            for line in f:
                clean_line = line.strip().encode('ascii', 'ignore').decode('ascii')
                if clean_line and not clean_line.startswith('#'):
                    domains.append(clean_line)
            
            # If after filtering it's still empty, use seeds
            if not domains:
                return seed_domains
            return domains
    except Exception:
        return seed_domains

def load_v2ray_configs(filename='v2ray.txt'):
    """
    Loads v2ray configurations with priority:
    1. External file next to EXE (User provided)
    2. Internal bundled file (Default fallback)
    """
    # 1. Check for external file next to EXE (or in current source dir)
    external_path = os.path.join(get_exe_dir(), filename)
    
    # 2. Check for internal bundled file (inside _MEIPASS)
    internal_path = resolve_bundled_asset_path(filename)
    
    candidate_paths = []
    seen_paths = set()
    for candidate_path in (external_path, internal_path):
        normalized_candidate = os.path.normcase(os.path.abspath(candidate_path))
        if normalized_candidate in seen_paths:
            continue
        seen_paths.add(normalized_candidate)
        candidate_paths.append(candidate_path)

    for candidate_path in candidate_paths:
        if not os.path.exists(candidate_path) or os.path.getsize(candidate_path) == 0:
            continue

        normalized_configs = load_v2ray_configs_from_path(candidate_path)
        if normalized_configs:
            return normalized_configs

        safe_console_write(
            f"No usable v2ray configs found in {candidate_path}; trying the next source if available."
        )

    return []
