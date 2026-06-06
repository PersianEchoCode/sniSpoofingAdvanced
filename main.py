import asyncio
import os
import socket
import sys
import traceback
import threading
import time
from datetime import datetime

from utils.terminal import setup_terminal_encoding, safe_print
from utils.i18n import translator

# Initialize terminal for Unicode-friendly console output.
setup_terminal_encoding()

# Emergency logging for EXE startup issues
def emergency_log(msg):
    try:
        with open("crash_report.txt", "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now()}] {msg}\n")
    except:
        pass

try:
    from connection_errors import (
        describe_connect_error,
        describe_operation_aborted_error,
        describe_runtime_socket_error,
        describe_socket_not_ready_error,
    )
    from notification_sound import play_notification_sound_once
    from socket_setup import bind_socket_with_refresh
    from state_manager import state
    from scanner import scanner_task
    from connectivity_test import test_config
    from config_loader import (
        load_config, get_exe_dir, save_config, 
        load_v2ray_configs, load_raw_domains
    )
    from utils.network_tools import get_default_interface_ipv4
    from utils.packet_templates import ClientHelloMaker
    from fake_tcp import FakeInjectiveConnection, FakeTcpInjector
except Exception as e:
    emergency_log(f"CRITICAL IMPORT ERROR: {e}")
    emergency_log(traceback.format_exc())
    sys.exit(1)

APP_BANNER_LINES = [
    "-" * 50,
    "Telegram: @gheychiAmoozesh",
    "-" * 50,
]

LOG_TEMPLATES = {
    "xray_success": "تست اتصال با Xray با موفقیت انجام شد.",
    "verified_check": "در حال بررسی {count} ورودی تاییدشده از config.json.",
    "scanner_start": "اسکن از domains.txt با {count} دامنه شروع شد.",
    "fetching_online": "در حال دریافت دامین‌های جدید از منابع آنلاین.",
    "neighbor_test": "در حال تست همسایه‌ای روی {count} IP موفق قبلی.",
    "direct_probing": "در حال تست مستقیم IPهای Anycast کلادفلر.",
    "no_domain": "هیچ دامنه یا IP سالمی پیدا نشد.",
    "scanner_retry_wait": "هیچ نتیجه‌ای پیدا نشد. اسکن بعد از {seconds} ثانیه دوباره شروع می‌شود.",
    "scanner_retry_start": "زمان انتظار تمام شد؛ اسکن دوباره از ابتدا شروع می‌شود.",
    "server_listen": "سرور روی {host}:{port} در حال گوش دادن است.",
    "connection_still_stable": "اتصال فعلی همچنان پایدار است.",
    "route_recovery_hold": "دامنه فعلی {sni} با IP {ip} موقتاً ناپایدار شد (موج {wave} از {max_waves}). فعلاً همین مسیر حفظ می‌شود.",
    "scanner_force_rescan": "دامنه فعلی بعد از {count} موج ناموفق پایدار نشد؛ اسکن کامل دوباره شروع می‌شود.",
}

CONNECT_ATTEMPT_TIMEOUT_SECONDS = 5
LOG_REPEAT_WINDOW_SECONDS = 2
LOG_REPEAT_STATE = {}

def emit_log(level, rendered_message):
    timestamp = datetime.now().strftime("%H:%M:%S")
    display_icons = {
        "INFO": "ℹ️",
        "DEBUG": ">>",
        "WARNING": "⚠️",
        "ERROR": "❌",
        "SUCCESS": "✅",
        "CLIENT": "👤"
    }

    icon = display_icons.get(level, "🔹")
    formatted_message = f"[{timestamp}] {icon} {rendered_message}"
    safe_console_write(formatted_message)

    try:
        log_file = os.path.join(get_exe_dir(), 'logs.log')
        full_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(log_file, 'a', encoding='utf-8') as f:
            f.write(f"[{full_timestamp}] [{level}] {rendered_message}\n")
    except:
        pass

def flush_expired_repeated_logs(now_monotonic):
    expired_keys = []
    for key, entry in LOG_REPEAT_STATE.items():
        if entry["suppressed_count"] <= 0:
            continue
        if (now_monotonic - entry["last_seen_at"]) < LOG_REPEAT_WINDOW_SECONDS:
            continue

        level, rendered_message = key
        emit_log(
            level,
            translator.t(
                "log_repeat_summary",
                count=entry["suppressed_count"],
                seconds=LOG_REPEAT_WINDOW_SECONDS,
                message=rendered_message,
            ),
        )
        entry["suppressed_count"] = 0
        expired_keys.append(key)

    for key in expired_keys:
        LOG_REPEAT_STATE.pop(key, None)

def safe_console_write(message=""):
    safe_print(message)

def render_log_message(message, **kwargs):
    if message == "domain_found":
        sni = kwargs.get("sni", "unknown")
        ip = kwargs.get("ip")
        if ip:
            return translator.t('domain_found_full', sni=sni, ip=ip)
        return translator.t('domain_found_basic', sni=sni)

    if message == "client_connected":
        addr = kwargs.get("addr", "unknown")
        sni = kwargs.get("sni", "unknown")
        return translator.t('client_connected', addr=addr, sni=sni)

    return translator.t(message, **kwargs)

def log(message, level="INFO", **kwargs):
    now_monotonic = time.monotonic()
    flush_expired_repeated_logs(now_monotonic)
    rendered_message = render_log_message(message, **kwargs)
    repeat_key = (level, rendered_message)
    if level in {"DEBUG", "WARNING", "ERROR"}:
        repeat_entry = LOG_REPEAT_STATE.get(repeat_key)
        if repeat_entry and (now_monotonic - repeat_entry["first_seen_at"]) < LOG_REPEAT_WINDOW_SECONDS:
            repeat_entry["suppressed_count"] += 1
            repeat_entry["last_seen_at"] = now_monotonic
            return

        LOG_REPEAT_STATE[repeat_key] = {
            "first_seen_at": now_monotonic,
            "last_seen_at": now_monotonic,
            "suppressed_count": 0,
        }

    emit_log(level, rendered_message)

def sync_bound_interface(bound_ip, warning_message=None):
    """Keep the preferred local IPv4 in sync with the actual bound address."""
    if bound_ip and bound_ip != state.interface_ipv4:
        state.interface_ipv4 = bound_ip
    if warning_message and warning_message not in state.interface_bind_warnings_seen:
        state.interface_bind_warnings_seen.add(warning_message)
        log(warning_message, "WARNING")

# Load the config
config = load_config()

# Update translator language from config
translator.language = config.get("LOG_LANGUAGE", "en")

LISTEN_HOST = config["LISTEN_HOST"]
LISTEN_PORT = config["LISTEN_PORT"]
DEFAULT_FAKE_SNI = config["FAKE_SNI"].encode() if config["FAKE_SNI"] else b""
DEFAULT_CONNECT_IP = config["CONNECT_IP"]
CONNECT_PORT = config["CONNECT_PORT"]
SCAN_RETRY_DELAY_SECONDS = max(5, int(config.get("SCAN_RETRY_DELAY_SECONDS", 60) or 60))
ROUTE_FAILURE_THRESHOLD = max(3, int(config.get("ROUTE_FAILURE_THRESHOLD", 3) or 3))
ROUTE_RECOVERY_WAVE_COOLDOWN_SECONDS = max(
    5, int(config.get("ROUTE_RECOVERY_WAVE_COOLDOWN_SECONDS", 15) or 15)
)
ROUTE_MAX_RECOVERY_WAVES = max(1, int(config.get("ROUTE_MAX_RECOVERY_WAVES", 3) or 3))
ROUTE_SUCCESS_RESET_THRESHOLD = max(1, int(config.get("ROUTE_SUCCESS_RESET_THRESHOLD", 3) or 3))
ROUTE_SUCCESS_STABILITY_WINDOW_SECONDS = max(
    5, int(config.get("ROUTE_SUCCESS_STABILITY_WINDOW_SECONDS", 30) or 30)
)
ROUTE_HEALTH_WINDOW_SECONDS = max(
    5, int(config.get("ROUTE_HEALTH_WINDOW_SECONDS", 45) or 45)
)
ROUTE_UNHEALTHY_FAILURE_BUDGET = max(
    1, int(config.get("ROUTE_UNHEALTHY_FAILURE_BUDGET", 12) or 12)
)
ROUTE_MIN_SUCCESS_RATIO = min(
    max(0.0, float(config.get("ROUTE_MIN_SUCCESS_RATIO", 0.2) or 0.2)),
    1.0,
)
ROUTE_MIN_OBSERVATIONS = max(
    1, int(config.get("ROUTE_MIN_OBSERVATIONS", 12) or 12)
)
ROUTE_HEALTH_MIN_SUCCESS_EVENT_INTERVAL_SECONDS = max(
    0.0,
    float(config.get("ROUTE_HEALTH_MIN_SUCCESS_EVENT_INTERVAL_SECONDS", 2.0) or 2.0),
)
ROUTE_MIN_ACTIVE_SECONDS_BEFORE_HEALTH_RESCAN = max(
    0.0,
    float(config.get("ROUTE_MIN_ACTIVE_SECONDS_BEFORE_HEALTH_RESCAN", 60.0) or 60.0),
)
ROUTE_RECENT_CLIENT_ACTIVITY_GRACE_SECONDS = max(
    0.0,
    float(config.get("ROUTE_RECENT_CLIENT_ACTIVITY_GRACE_SECONDS", 10.0) or 10.0),
)

# Initialize state
if DEFAULT_FAKE_SNI and DEFAULT_CONNECT_IP:
    state.update_working_config(DEFAULT_FAKE_SNI, DEFAULT_CONNECT_IP)
else:
    state.clear_working_config()
state.interface_ipv4 = get_default_interface_ipv4(DEFAULT_CONNECT_IP if DEFAULT_CONNECT_IP else "1.1.1.1")

DATA_MODE = "tls"
BYPASS_METHOD = "wrong_seq"

scanner_lock = asyncio.Lock()
raw_domains_list = load_raw_domains('domains.txt')
v2ray_configs = load_v2ray_configs('v2ray.txt')

def cancel_scheduled_scanner_retry():
    """Cancels any pending delayed re-scan."""
    task = state.scanner_retry_task
    if not task:
        return

    try:
        current_task = asyncio.current_task()
    except RuntimeError:
        current_task = None

    if task is current_task:
        state.scanner_retry_task = None
        return

    if not task.done():
        task.cancel()
    state.scanner_retry_task = None

async def delayed_scanner_retry(delay_seconds):
    """Sleeps for the configured delay and then starts a new scan cycle."""
    try:
        log("scanner_retry_wait", seconds=delay_seconds)
        await asyncio.sleep(delay_seconds)
        log("scanner_retry_start")
        await run_scanner()
    except asyncio.CancelledError:
        pass
    finally:
        if state.scanner_retry_task is asyncio.current_task():
            state.scanner_retry_task = None

def schedule_scanner_retry(delay_seconds=SCAN_RETRY_DELAY_SECONDS):
    """Schedules exactly one delayed re-scan."""
    if state.scanner_retry_task and not state.scanner_retry_task.done():
        return False

    state.scanner_retry_task = asyncio.create_task(delayed_scanner_retry(delay_seconds))
    return True

async def run_scanner():
    """Wrapper to run the scanner task from scanner module."""
    return await scanner_task(
        config, v2ray_configs, raw_domains_list, CONNECT_PORT,
        scanner_lock, log, play_notification_sound_once,
        cancel_scheduled_scanner_retry, schedule_scanner_retry
    )

async def relay_main_loop(
    sock_1: socket.socket,
    sock_2: socket.socket,
    peer_task: asyncio.Task,
    first_prefix_data: bytes,
    connection_label: str = "current connection",
    route_key=None,
    mark_route_activity: bool = False,
):
    try:
        loop = asyncio.get_running_loop()
        route_activity_recorded = False
        while True:
            try:
                data = await loop.sock_recv(sock_1, 65575)
                if not data:
                    break
                if mark_route_activity and route_key and not route_activity_recorded:
                    # Only count the first successful server-to-client payload as proof that this route really works.
                    state.note_client_activity(route_key)
                    if not state.is_auto_rescan_paused():
                        state.note_successful_connect(
                            route_key,
                            success_reset_threshold=ROUTE_SUCCESS_RESET_THRESHOLD,
                            stability_window_seconds=ROUTE_SUCCESS_STABILITY_WINDOW_SECONDS,
                            health_window_seconds=ROUTE_HEALTH_WINDOW_SECONDS,
                            min_success_event_interval_seconds=ROUTE_HEALTH_MIN_SUCCESS_EVENT_INTERVAL_SECONDS,
                        )
                    route_activity_recorded = True
                if first_prefix_data:
                    data = first_prefix_data + data
                    first_prefix_data = b""
                await loop.sock_sendall(sock_2, data)
            except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
                break
            except Exception as e:
                if isinstance(e, OSError) and getattr(e, "winerror", None) in [121, 10054, 10060, 64]:
                    log(describe_runtime_socket_error(e, connection_label), "DEBUG")
                break
    finally:
        try:
            sock_1.close()
        except: pass
        try:
            sock_2.close()
        except: pass
        if peer_task and not peer_task.done():
            peer_task.cancel()

async def handle(incoming_sock: socket.socket, incoming_remote_addr):
    try:
        loop = asyncio.get_running_loop()
        
        with state.config_lock:
            active_sni = state.current_working_sni
            active_ip = state.current_working_ip

        if not active_ip:
            incoming_sock.close()
            return

        active_route_key = (active_sni, active_ip)

        fake_data = ClientHelloMaker.get_client_hello_with(os.urandom(32), os.urandom(32), active_sni,
                                                           os.urandom(32))
        
        outgoing_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        outgoing_sock.setblocking(False)
        bound_ip, bind_warning_message = bind_socket_with_refresh(
            outgoing_sock,
            state.interface_ipv4,
            active_ip,
        )
        sync_bound_interface(bound_ip, bind_warning_message)
        
        outgoing_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        outgoing_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 11)
        outgoing_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 2)
        outgoing_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        src_port = outgoing_sock.getsockname()[1]
        
        fake_injective_conn = FakeInjectiveConnection(outgoing_sock, bound_ip, active_ip, src_port, CONNECT_PORT,
                                                      fake_data, BYPASS_METHOD, incoming_sock)
        state.fake_injective_connections[fake_injective_conn.id] = fake_injective_conn
        try:
            await asyncio.wait_for(
                loop.sock_connect(outgoing_sock, (active_ip, CONNECT_PORT)),
                timeout=CONNECT_ATTEMPT_TIMEOUT_SECONDS,
            )
        except Exception as e:
            should_track_failure = not state.is_auto_rescan_paused()
            current_failure_count = 0
            should_hold_route = False
            should_force_rescan = False
            recovery_wave_count = 0
            if should_track_failure:
                route_age_seconds = state.get_route_age_seconds(active_route_key)
                had_recent_client_activity = state.has_recent_client_activity(
                    active_route_key,
                    ROUTE_RECENT_CLIENT_ACTIVITY_GRACE_SECONDS,
                )
                allow_adaptive_rescan = (
                    route_age_seconds >= ROUTE_MIN_ACTIVE_SECONDS_BEFORE_HEALTH_RESCAN
                    and not had_recent_client_activity
                )
                current_failure_count, should_hold_route, should_force_rescan, recovery_wave_count = state.record_connect_failure(
                    active_route_key,
                    threshold=ROUTE_FAILURE_THRESHOLD,
                    max_recovery_waves=ROUTE_MAX_RECOVERY_WAVES,
                    wave_cooldown_seconds=ROUTE_RECOVERY_WAVE_COOLDOWN_SECONDS,
                    health_window_seconds=ROUTE_HEALTH_WINDOW_SECONDS,
                    unhealthy_failure_budget=ROUTE_UNHEALTHY_FAILURE_BUDGET,
                    min_success_ratio=ROUTE_MIN_SUCCESS_RATIO,
                    min_observations=ROUTE_MIN_OBSERVATIONS,
                    allow_adaptive_rescan=allow_adaptive_rescan,
                )
            health_snapshot = state.get_recent_route_health_snapshot()
            force_rescan_reason = state.get_last_force_rescan_reason()
            
            if isinstance(e, OSError) and getattr(e, "winerror", None) == 10038 and fake_injective_conn.t2a_msg == "unexpected_close":
                log(describe_socket_not_ready_error(active_ip, CONNECT_PORT, fake_injective_conn.close_reason), "WARNING")
            elif isinstance(e, OSError) and getattr(e, "winerror", None) == 995 and fake_injective_conn.t2a_msg == "unexpected_close":
                log(describe_operation_aborted_error(active_ip, CONNECT_PORT, fake_injective_conn.close_reason), "WARNING")
            else:
                log_level = "ERROR" if should_track_failure else "DEBUG"
                log(describe_connect_error(active_ip, CONNECT_PORT, e), log_level)
            
            fake_injective_conn.monitor = False
            if fake_injective_conn.id in state.fake_injective_connections:
                del state.fake_injective_connections[fake_injective_conn.id]
            outgoing_sock.close()
            incoming_sock.close()
            
            if should_hold_route:
                sni_display = active_sni.decode() if isinstance(active_sni, bytes) else active_sni
                health_total = int(health_snapshot.get("total", 0))
                if health_total >= ROUTE_MIN_OBSERVATIONS:
                    log(
                        "route_recovery_hold_health",
                        level="WARNING",
                        sni=sni_display,
                        ip=active_ip,
                        wave=recovery_wave_count,
                        max_waves=ROUTE_MAX_RECOVERY_WAVES,
                        failures=int(health_snapshot.get("failures", 0)),
                        total=health_total,
                        success_percent=int(round(health_snapshot.get("success_ratio", 0.0) * 100)),
                    )
                else:
                    log(
                        "route_recovery_hold",
                        level="WARNING",
                        sni=sni_display,
                        ip=active_ip,
                        wave=recovery_wave_count,
                        max_waves=ROUTE_MAX_RECOVERY_WAVES,
                    )

            if should_force_rescan:
                cleared_route = state.clear_working_config_if_matches(active_route_key)
                if cleared_route:
                    # Only abandon the current route after repeated failure waves, not on short-lived jitter.
                    if force_rescan_reason == "health_budget":
                        log(
                            "scanner_force_rescan_health",
                            level="WARNING",
                            failures=int(health_snapshot.get("failures", 0)),
                            total=int(health_snapshot.get("total", 0)),
                            success_percent=int(round(health_snapshot.get("success_ratio", 0.0) * 100)),
                            failure_budget=ROUTE_UNHEALTHY_FAILURE_BUDGET,
                            min_success_percent=int(round(ROUTE_MIN_SUCCESS_RATIO * 100)),
                        )
                    else:
                        log("scanner_force_rescan", level="WARNING", count=recovery_wave_count)
                    if not state.is_scanner_running:
                        cancel_scheduled_scanner_retry()
                        asyncio.create_task(run_scanner())
            return

        try:
            await asyncio.wait_for(fake_injective_conn.t2a_event.wait(), 2)
            if fake_injective_conn.t2a_msg == "unexpected_close":
                raise ValueError("unexpected close")
            if fake_injective_conn.t2a_msg == "fake_data_ack_recv":
                pass
            else:
                log(f"Unexpected connection state from injector: {fake_injective_conn.t2a_msg}", "DEBUG")
                raise ValueError(f"impossible t2a msg: {fake_injective_conn.t2a_msg}")
        except Exception:
            fake_injective_conn.monitor = False
            if fake_injective_conn.id in state.fake_injective_connections:
                del state.fake_injective_connections[fake_injective_conn.id]
            outgoing_sock.close()
            incoming_sock.close()
            return

        fake_injective_conn.monitor = False
        if fake_injective_conn.id in state.fake_injective_connections:
            del state.fake_injective_connections[fake_injective_conn.id]

        sni_display = active_sni.decode() if isinstance(active_sni, bytes) else active_sni
        log("client_connected", level="CLIENT", addr=f"{incoming_remote_addr[0]}:{incoming_remote_addr[1]}", sni=sni_display)

        oti_task = asyncio.create_task(
            relay_main_loop(
                outgoing_sock,
                incoming_sock,
                asyncio.current_task(),
                b"",
                "outbound relay",
                route_key=active_route_key,
                mark_route_activity=True,
            )
        )
        await relay_main_loop(incoming_sock, outgoing_sock, oti_task, b"", "inbound relay")

    except asyncio.CancelledError:
        pass
    except Exception as e:
        if isinstance(e, OSError) and getattr(e, "winerror", None) in [64, 10054, 10060]:
            log(describe_runtime_socket_error(e, "traffic relay"), "DEBUG")
        else:
            log(f"Error while processing client connection: {e}", "DEBUG")
    finally:
        try:
            incoming_sock.close()
        except: pass

def silence_event_loop_errors(loop, context):
    exception = context.get('exception')
    if isinstance(exception, OSError):
        if getattr(exception, "winerror", None) in [6, 64, 10054]:
            return
    loop.default_exception_handler(context)

async def main():
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(silence_event_loop_errors)
    
    asyncio.create_task(run_scanner())
    
    mother_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mother_sock.setblocking(False)
    mother_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mother_sock.bind((LISTEN_HOST, LISTEN_PORT))
    mother_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    mother_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 11)
    mother_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 2)
    mother_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    mother_sock.listen()
    log("server_listen", host=LISTEN_HOST, port=LISTEN_PORT)
    
    while True:
        try:
            incoming_sock, addr = await loop.sock_accept(mother_sock)
            incoming_sock.setblocking(False)
            incoming_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            incoming_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 11)
            incoming_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 2)
            incoming_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
            asyncio.create_task(handle(incoming_sock, addr))
        except OSError as e:
            if getattr(e, "winerror", None) == 64:
                continue
            if getattr(e, "winerror", None) in [10054, 10060]:
                log(describe_runtime_socket_error(e, "accepting a new client"), "WARNING")
            else:
                log(f"Network error while accepting a client: {e}", "WARNING")
        except Exception as e:
            log(f"Unexpected error in the main loop: {e}", "ERROR")
            await asyncio.sleep(1)

def run_injector_safely(w_filter, connections):
    """Runs the WinDivert injector and restarts it if it crashes."""
    import time
    while True:
        try:
            injector = FakeTcpInjector(w_filter, connections)
            injector.run()
        except Exception as e:
            log(f"WinDivert injector stopped with an error: {e}. Restarting it...", "ERROR")
            time.sleep(2)

if __name__ == "__main__":
    # Capture only port-related traffic so a local interface change does not break packet matching.
    w_filter = f"tcp and (tcp.DstPort == {CONNECT_PORT} or tcp.SrcPort == {CONNECT_PORT})"
    threading.Thread(target=run_injector_safely, args=(w_filter, state.fake_injective_connections), daemon=True).start()
    
    for banner_line in APP_BANNER_LINES:
        safe_console_write(banner_line)
    log("app_started")
    log("support_us")
    
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        safe_console_write()
        log("user_interrupt", "INFO")
        log("goodbye", "INFO")
        sys.exit(0)
    except Exception as e:
        log("critical_error", "ERROR", error=str(e))
        traceback.print_exc()
        sys.exit(1)
