# notification_sound.py
import ctypes
import os
import shutil
import sys
import tempfile
import threading


NOTIFICATION_SOUND_FILE = "sound.mp3"
_notification_sound_started = False
_notification_sound_lock = threading.Lock()


def resolve_runtime_asset_path(
    filename,
    *,
    bundle_dir=None,
    executable_dir=None,
    module_dir=None,
):
    """Return the most likely runtime path for a bundled asset."""
    active_bundle_dir = bundle_dir if bundle_dir is not None else getattr(sys, "_MEIPASS", None)
    if active_bundle_dir:
        bundled_path = os.path.join(active_bundle_dir, filename)
        if os.path.exists(bundled_path):
            return bundled_path

    active_executable_dir = executable_dir if executable_dir is not None else os.path.dirname(sys.executable)
    executable_path = os.path.join(active_executable_dir, filename)
    if os.path.exists(executable_path):
        return executable_path

    active_module_dir = module_dir if module_dir is not None else os.path.dirname(os.path.abspath(__file__))
    return os.path.join(active_module_dir, filename)


def get_mci_error_message(error_code, *, winmm=None):
    """Return the human-readable Windows MCI error message."""
    active_winmm = winmm if winmm is not None else ctypes.windll.winmm
    buffer = ctypes.create_unicode_buffer(256)
    if active_winmm.mciGetErrorStringW(error_code, buffer, len(buffer)):
        return buffer.value
    return f"MCI error code {error_code}"


def prepare_sound_file_for_playback(
    source_path,
    *,
    frozen=None,
    bundle_dir=None,
):
    """Return a playable path and whether it should be deleted after playback."""
    is_frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    active_bundle_dir = bundle_dir if bundle_dir is not None else getattr(sys, "_MEIPASS", None)

    if not is_frozen or not active_bundle_dir:
        return source_path, False

    normalized_source_path = os.path.normcase(os.path.abspath(source_path))
    normalized_bundle_dir = os.path.normcase(os.path.abspath(active_bundle_dir))
    if not normalized_source_path.startswith(normalized_bundle_dir):
        return source_path, False

    temp_handle, temp_path = tempfile.mkstemp(prefix="sni-spoofing-", suffix=".mp3")
    os.close(temp_handle)
    shutil.copyfile(source_path, temp_path)
    return temp_path, True


def reset_notification_sound_state():
    """Reset the one-shot notification flag for tests."""
    global _notification_sound_started
    with _notification_sound_lock:
        _notification_sound_started = False


def _play_notification_sound_worker(logger):
    """Play the notification sound on Windows without blocking the main thread."""
    if sys.platform != "win32":
        return

    sound_path = resolve_runtime_asset_path(NOTIFICATION_SOUND_FILE)
    if not os.path.exists(sound_path):
        logger(f"فایل اعلان صوتی یافت نشد: {sound_path}", "WARNING")
        return

    playback_path = sound_path
    should_delete_playback_path = False
    alias = "sni_spoofing_notification"
    winmm = ctypes.windll.winmm
    try:
        playback_path, should_delete_playback_path = prepare_sound_file_for_playback(sound_path)
        winmm.mciSendStringW(f"close {alias}", None, 0, None)
        open_result = winmm.mciSendStringW(
            f'open "{playback_path}" type mpegvideo alias {alias}',
            None,
            0,
            None,
        )
        if open_result != 0:
            raise RuntimeError(get_mci_error_message(open_result, winmm=winmm))

        play_result = winmm.mciSendStringW(f"play {alias} wait", None, 0, None)
        if play_result != 0:
            raise RuntimeError(get_mci_error_message(play_result, winmm=winmm))
    except Exception as error:
        logger(f"پخش اعلان صوتی ناموفق بود: {error} | path={playback_path}", "WARNING")
    finally:
        winmm.mciSendStringW(f"close {alias}", None, 0, None)
        if should_delete_playback_path and os.path.exists(playback_path):
            try:
                os.remove(playback_path)
            except OSError:
                pass


def play_notification_sound_once(logger=None):
    """Start one background playback for the success notification sound."""
    global _notification_sound_started

    active_logger = logger if logger is not None else (lambda *_args, **_kwargs: None)

    with _notification_sound_lock:
        if _notification_sound_started:
            return False
        _notification_sound_started = True

    threading.Thread(
        target=_play_notification_sound_worker,
        args=(active_logger,),
        daemon=True,
    ).start()
    return True
