# utils/terminal.py
import sys
import io
import ctypes

def setup_terminal_encoding():
    """
    Configures the terminal to support UTF-8 and Persian characters on Windows.
    """
    if sys.platform == 'win32':
        # Enable Virtual Terminal Processing (VT100) for better ANSI/Unicode support
        try:
            kernel32 = ctypes.windll.kernel32
            h_out = kernel32.GetStdHandle(-11) # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint()
            if kernel32.GetConsoleMode(h_out, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                kernel32.SetConsoleMode(h_out, mode.value | 0x0004)
        except Exception:
            pass

        # Set Console Code Page to UTF-8 (65001)
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleCP(65001)
            kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass

        # Reconfigure stdout and stderr to use UTF-8
        try:
            if sys.stdout is not None:
                sys.stdout.reconfigure(encoding='utf-8', line_buffering=True)
            if sys.stderr is not None:
                sys.stderr.reconfigure(encoding='utf-8', line_buffering=True)
        except AttributeError:
            # Fallback for older Python versions
            if sys.stdout is not None:
                sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', line_buffering=True)
            if sys.stderr is not None:
                sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', line_buffering=True)

def safe_print(message):
    """
    Writes a message to stdout safely, handling potential encoding issues.
    """
    try:
        sys.stdout.write(f"{message}\n")
        sys.stdout.flush()
    except Exception:
        try:
            # Fallback to ascii if utf-8 fails for some reason
            print(message.encode('ascii', 'replace').decode('ascii'))
        except:
            pass
