# connectivity_test.py
import asyncio
import base64
import binascii
import json
import os
import socket
import tempfile
import time
import urllib.parse
from typing import Optional, Union

from config_loader import get_exe_dir, resolve_bundled_asset_path
from connection_errors import describe_socket_not_ready_error, describe_operation_aborted_error
from socket_setup import bind_socket_with_refresh
from xray_validation import is_success_http_code
from utils.packet_templates import ClientHelloMaker
from fake_tcp import FakeInjectiveConnection
from state_manager import state

XRAY_VALIDATION_POLL_SECONDS = 0.25
XRAY_STARTUP_GRACE_SECONDS = 2


def _active_route_confirmed_by_client(
    validation_route_key,
    validation_started_at: float,
    min_client_activity_events: int,
    min_client_route_age_seconds: float,
) -> bool:
    """Return True when live client traffic already proved the current route works."""
    return state.has_client_activity_since(
        validation_route_key,
        validation_started_at,
        min_events=min_client_activity_events,
        min_confirmation_age_seconds=min_client_route_age_seconds,
    )


async def _sleep_with_client_activity_probe(
    delay_seconds: float,
    validation_route_key,
    validation_started_at: float,
    min_client_activity_events: int,
    min_client_route_age_seconds: float,
) -> bool:
    """Sleep in short intervals so Xray validation can stop once real client traffic appears."""
    deadline = time.monotonic() + max(0.0, delay_seconds)
    while True:
        if _active_route_confirmed_by_client(
            validation_route_key,
            validation_started_at,
            min_client_activity_events,
            min_client_route_age_seconds,
        ):
            return True

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _active_route_confirmed_by_client(
                validation_route_key,
                validation_started_at,
                min_client_activity_events,
                min_client_route_age_seconds,
            )

        await asyncio.sleep(min(XRAY_VALIDATION_POLL_SECONDS, remaining))


async def _wait_for_curl_or_live_client(
    curl_proc,
    validation_route_key,
    validation_started_at: float,
    min_client_activity_events: int,
    min_client_route_age_seconds: float,
):
    """Wait for curl unless a real client already confirms the route is usable."""
    communicate_task = asyncio.create_task(curl_proc.communicate())
    try:
        while True:
            if communicate_task.done():
                stdout, _ = await communicate_task
                return stdout, False

            if _active_route_confirmed_by_client(
                validation_route_key,
                validation_started_at,
                min_client_activity_events,
                min_client_route_age_seconds,
            ):
                communicate_task.cancel()
                return b"", True

            await asyncio.sleep(XRAY_VALIDATION_POLL_SECONDS)
    finally:
        if not communicate_task.done():
            communicate_task.cancel()

async def test_config(sni: Union[bytes, str], ip: str, port: int, log_func) -> bool:
    """Tests if a specific SNI and IP combination works."""
    loop = asyncio.get_running_loop()
    if isinstance(sni, str):
        sni_bytes = sni.encode()
        sni_str = sni
    else:
        sni_bytes = sni
        sni_str = sni.decode()
    
    fake_data = ClientHelloMaker.get_client_hello_with(os.urandom(32), os.urandom(32), sni_bytes,
                                                       os.urandom(32))

    test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    test_sock.setblocking(False)
    fake_conn = None
    try:
        # Use state for interface tracking
        bound_ip, bind_warning_message = bind_socket_with_refresh(
            test_sock,
            state.interface_ipv4,
            ip,
        )

        # Update state if needed
        if bound_ip and bound_ip != state.interface_ipv4:
            state.interface_ipv4 = bound_ip
        if bind_warning_message and bind_warning_message not in state.interface_bind_warnings_seen:
            state.interface_bind_warnings_seen.add(bind_warning_message)
            log_func(bind_warning_message, "WARNING")

        src_port = test_sock.getsockname()[1]
        fake_conn = FakeInjectiveConnection(test_sock, bound_ip, ip, src_port, port,
                                            fake_data, "wrong_seq", test_sock)
        state.fake_injective_connections[fake_conn.id] = fake_conn
        
        try:
            connect_coro = loop.sock_connect(test_sock, (ip, port))
            await asyncio.wait_for(connect_coro, timeout=3)
            
            wait_coro = fake_conn.t2a_event.wait()
            await asyncio.wait_for(wait_coro, timeout=3)
            
            if fake_conn.t2a_msg == "fake_data_ack_recv":
                return True
        except Exception as e:
            if isinstance(e, OSError) and getattr(e, "winerror", None) == 10038 and fake_conn and fake_conn.t2a_msg == "unexpected_close":
                log_func(describe_socket_not_ready_error(ip, port, fake_conn.close_reason), "DEBUG")
            elif isinstance(e, OSError) and getattr(e, "winerror", None) == 995 and fake_conn and fake_conn.t2a_msg == "unexpected_close":
                log_func(describe_operation_aborted_error(ip, port, fake_conn.close_reason), "DEBUG")
            
    except Exception as e:
        if isinstance(e, OSError) and getattr(e, "winerror", None) == 10049:
            # This specific error is handled by retry logic above. If it reaches here, it's a double failure
            log_func(
                f"Test for {sni_str} on {ip} failed after retries because Windows could not find a valid local interface for this route. "
                "Check the network connection and try again once the interface is stable.",
                "WARNING",
            )
        elif not (isinstance(e, OSError) and getattr(e, "winerror", None) in [6, 64, 10054]):
            log_func(f"Error while testing {sni_str} on {ip}: {e}", "DEBUG")
    finally:
        if fake_conn:
            fake_conn.monitor = False
            if fake_conn.id in state.fake_injective_connections:
                del state.fake_injective_connections[fake_conn.id]
        try:
            test_sock.close()
        except:
            pass
            
    return False

def trojan_url_to_config(url: str, local_port: int = 10808) -> Optional[dict]:
    """Converts a Trojan URL to a minimal Xray JSON config."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != 'trojan':
            return None
        
        password = parsed.username
        remote_host = parsed.hostname
        remote_port = parsed.port
        query = urllib.parse.parse_qs(parsed.query)
        
        sni = query.get('sni', [remote_host])[0]
        security = query.get('security', ['none'])[0]
        network = query.get('type', ['tcp'])[0]
        path = query.get('path', [''])[0]
        host = query.get('host', [''])[0]
        allow_insecure = query.get('allowInsecure', ['0'])[0] == '1'
        fp = query.get('fp', [''])[0]

        return {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "port": local_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True}
            }],
            "outbounds": [{
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": remote_host,
                        "port": remote_port,
                        "password": password
                    }]
                },
                "streamSettings": {
                    "network": network,
                    "security": security,
                    "tlsSettings": {
                        "serverName": sni,
                        "allowInsecure": allow_insecure,
                        "fingerprint": fp
                    } if security == "tls" else None,
                    "wsSettings": {
                        "path": path,
                        "headers": {"Host": host}
                    } if network == "ws" else None
                }
            }]
        }
    except Exception:
        return None

def vless_url_to_config(url: str, local_port: int = 10808) -> Optional[dict]:
    """Converts a VLESS URL to a minimal Xray JSON config."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != 'vless':
            return None
        
        uuid = parsed.username
        remote_host = parsed.hostname
        remote_port = parsed.port
        query = urllib.parse.parse_qs(parsed.query)
        
        sni = query.get('sni', [remote_host])[0]
        security = query.get('security', ['none'])[0]
        network = query.get('type', ['tcp'])[0]
        path = query.get('path', [''])[0]
        host = query.get('host', [''])[0]
        allow_insecure = query.get('allowInsecure', ['0'])[0] == '1'
        fp = query.get('fp', [''])[0]
        flow = query.get('flow', [''])[0]

        return {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "port": local_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": remote_host,
                        "port": remote_port,
                        "users": [{
                            "id": uuid,
                            "encryption": "none",
                            "flow": flow
                        }]
                    }]
                },
                "streamSettings": {
                    "network": network,
                    "security": security,
                    "tlsSettings": {
                        "serverName": sni,
                        "allowInsecure": allow_insecure,
                        "fingerprint": fp
                    } if security == "tls" else None,
                    "wsSettings": {
                        "path": path,
                        "headers": {"Host": host}
                    } if network == "ws" else None
                }
            }]
        }
    except Exception:
        return None


def decode_vmess_payload(encoded_payload: str) -> Optional[str]:
    """Decode a vmess base64 payload using standard or URL-safe alphabets."""
    compact_payload = "".join((encoded_payload or "").split())
    if not compact_payload:
        return None

    padded_payload = compact_payload + ("=" * (-len(compact_payload) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(padded_payload).decode("utf-8", errors="ignore")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
    return None


def vmess_url_to_config(url: str, local_port: int = 10808) -> Optional[dict]:
    """Converts a vmess URL to a minimal Xray JSON config."""
    try:
        encoded_payload = url[len("vmess://"):]
        if "#" in encoded_payload:
            encoded_payload = encoded_payload.split("#", 1)[0]

        decoded_payload = decode_vmess_payload(encoded_payload)
        if not decoded_payload:
            return None

        vmess_data = json.loads(decoded_payload)
        remote_host = vmess_data.get("add") or vmess_data.get("address") or vmess_data.get("server")
        remote_port = int(vmess_data.get("port") or vmess_data.get("server_port") or 0)
        uuid = vmess_data.get("id")
        if not remote_host or not remote_port or not uuid:
            return None

        network = (vmess_data.get("net") or "tcp").lower()
        host = vmess_data.get("host", "")
        path = vmess_data.get("path", "")
        tls_enabled = str(vmess_data.get("tls", "")).lower() == "tls"
        security = "tls" if tls_enabled else "none"
        sni = vmess_data.get("sni") or host or remote_host
        fingerprint = vmess_data.get("fp", "")
        encryption = vmess_data.get("scy") or "auto"
        alter_id = int(vmess_data.get("aid") or 0)
        alpn = [
            item.strip()
            for item in str(vmess_data.get("alpn", "")).split(",")
            if item.strip()
        ]

        stream_settings = {
            "network": network,
            "security": security,
        }
        if security == "tls":
            stream_settings["tlsSettings"] = {
                "serverName": sni,
                "fingerprint": fingerprint,
                "alpn": alpn or None,
            }
        if network == "ws":
            stream_settings["wsSettings"] = {
                "path": path,
                "headers": {"Host": host} if host else {},
            }
        elif network in ("http", "h2"):
            stream_settings["httpSettings"] = {
                "host": [item.strip() for item in host.split(",") if item.strip()],
                "path": path,
            }
        elif network == "grpc":
            stream_settings["grpcSettings"] = {
                "serviceName": path,
            }

        return {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "port": local_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True}
            }],
            "outbounds": [{
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": remote_host,
                        "port": remote_port,
                        "users": [{
                            "id": uuid,
                            "alterId": alter_id,
                            "security": encryption,
                        }]
                    }]
                },
                "streamSettings": stream_settings,
            }]
        }
    except Exception:
        return None


def build_xray_config_from_url(url: str, local_proxy_port: int) -> Optional[dict]:
    """Build the temporary Xray config for each supported client URL."""
    lowered_url = (url or "").lower()
    if lowered_url.startswith("trojan://"):
        return trojan_url_to_config(url, local_proxy_port)
    if lowered_url.startswith("vless://"):
        return vless_url_to_config(url, local_proxy_port)
    if lowered_url.startswith("vmess://"):
        return vmess_url_to_config(url, local_proxy_port)
    return None


def save_connected_configs(config_urls, filename: str = "connected.txt") -> Optional[str]:
    """Persist successfully tested client configs for direct user consumption."""
    connected_path = os.path.join(get_exe_dir(), filename)
    unique_configs = []
    seen = set()
    for config_url in config_urls:
        normalized_url = (config_url or "").strip()
        if not normalized_url or normalized_url in seen:
            continue
        seen.add(normalized_url)
        unique_configs.append(normalized_url)

    with open(connected_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(unique_configs))
        if unique_configs:
            handle.write("\n")
    return connected_path

async def test_xray_connectivity(
    v2ray_configs,
    log_func,
    min_client_activity_events: int = 1,
    min_client_route_age_seconds: float = 0.0,
) -> bool:
    """Validate all provided configs with Xray and export successful ones."""
    if not v2ray_configs:
        log_func("xray_validation_skipped_no_configs", level="WARNING")
        log_func("xray_validation_skipped_service_ready", level="INFO")
        log_func("xray_validation_skipped_client_hint", level="INFO")
        return True

    state.pause_auto_rescan("xray_validation")
    try:
        validation_route_key = state.get_working_route_key()
        validation_started_at = time.monotonic()
        xray_path = resolve_bundled_asset_path('Xray', 'xray.exe')
        xray_dir = os.path.dirname(xray_path)
        
        if not os.path.exists(xray_path):
            log_func("xray_engine_missing", level="ERROR", path=xray_path)
            return False

        unique_configs = []
        seen_configs = set()
        for config_url in v2ray_configs:
            normalized_url = (config_url or "").strip()
            if not normalized_url or normalized_url in seen_configs:
                continue
            seen_configs.add(normalized_url)
            unique_configs.append(normalized_url)

        max_retries = len(unique_configs)
        successful_configs = []
        connected_path = os.path.join(get_exe_dir(), "connected.txt")
        if os.path.exists(connected_path):
            try:
                os.remove(connected_path)
            except OSError:
                pass

        for i, url in enumerate(unique_configs, start=1):
            if _active_route_confirmed_by_client(
                validation_route_key,
                validation_started_at,
                min_client_activity_events,
                min_client_route_age_seconds,
            ):
                log_func("xray_validation_short_circuit", level="INFO")
                return True

            local_proxy_port = 10808

            xray_config = build_xray_config_from_url(url, local_proxy_port)
            if not xray_config:
                log_func("xray_fail", level="WARNING", i=i, code="INVALID")
                continue

            log_func("xray_retry", level="INFO", i=i, max=max_retries)

            with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".json", encoding="utf-8") as tf:
                json.dump(xray_config, tf)
                temp_config_path = tf.name

            try:
                process = await asyncio.create_subprocess_exec(
                    xray_path, 'run', '-config', temp_config_path,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    cwd=xray_dir
                )
                route_confirmed_by_client = await _sleep_with_client_activity_probe(
                    XRAY_STARTUP_GRACE_SECONDS,
                    validation_route_key,
                    validation_started_at,
                    min_client_activity_events,
                    min_client_route_age_seconds,
                )
                if route_confirmed_by_client:
                    log_func("xray_validation_short_circuit", level="INFO")
                    return True
                
                try:
                    curl_proc = None
                    curl_cmd = [
                        'curl', '-s', '-o', 'NUL', '-w', '%{http_code}',
                        '--socks5', f'127.0.0.1:{local_proxy_port}',
                        '--max-time', '10',
                        'http://www.google.com/generate_204'
                    ]
                    curl_proc = await asyncio.create_subprocess_exec(
                        *curl_cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.DEVNULL
                    )
                    stdout, route_confirmed_by_client = await _wait_for_curl_or_live_client(
                        curl_proc,
                        validation_route_key,
                        validation_started_at,
                        min_client_activity_events,
                        min_client_route_age_seconds,
                    )
                    if route_confirmed_by_client:
                        log_func("xray_validation_short_circuit", level="INFO")
                        return True
                    http_code = stdout.decode().strip()
                    
                    if is_success_http_code(http_code):
                        log_func("xray_success")
                        successful_configs.append(url)
                    else:
                        log_func("xray_fail", level="WARNING", i=i, code=http_code or '000')
                except Exception as e:
                    log_func("xray_test_execution_error", level="DEBUG", index=i, error=e)
                finally:
                    try:
                        if curl_proc is not None:
                            curl_proc.terminate()
                            await curl_proc.wait()
                    except:
                        pass
                    try:
                        process.terminate()
                        await process.wait()
                    except: pass
            finally:
                if os.path.exists(temp_config_path):
                    try:
                        os.remove(temp_config_path)
                    except: pass

        if successful_configs:
            try:
                connected_path = save_connected_configs(successful_configs)
                log_func("connected_configs_saved", "SUCCESS", count=len(successful_configs), path=connected_path)
                log_func("connected_configs_hint", "INFO")
            except Exception as e:
                log_func("connected_save_error", "ERROR", error=e)
            return True

        log_func("-" * 50, "ERROR")
        log_func("xray_all_fail", level="ERROR", max=max_retries)
        log_func("xray_suggestion_1", level="INFO")
        log_func("xray_suggestion_2", level="INFO")
        log_func("xray_suggestion_3", level="INFO")
        log_func("-" * 50, "ERROR")
        
        return False
    finally:
        state.resume_auto_rescan("xray_validation")
