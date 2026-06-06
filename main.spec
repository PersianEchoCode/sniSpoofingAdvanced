# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
import sysconfig

PROJECT_ROOT = Path(globals().get("SPECPATH", Path.cwd())).resolve()
PURELIB_PATH = Path(sysconfig.get_paths()["purelib"])
WINDIVERT_PATH = PURELIB_PATH / "pydivert" / "windivert_dll"
ICON_PATH = PROJECT_ROOT / "assets" / "app.ico"

datas = [
    (str(PROJECT_ROOT / "config.json"), "."),
    (str(PROJECT_ROOT / "domains.txt"), "."),
    (str(PROJECT_ROOT / "sound.mp3"), "."),
    (str(PROJECT_ROOT / "v2ray.txt"), "."),
    (str(PROJECT_ROOT / "Xray"), "Xray"),
]
binaries = [
    (str(WINDIVERT_PATH / "WinDivert64.dll"), "pydivert/windivert_dll"),
    (str(WINDIVERT_PATH / "WinDivert64.sys"), "pydivert/windivert_dll"),
]
hiddenimports = [
    'scanner',
    'connectivity_test',
    'state_manager',
    'connection_errors',
    'socket_setup',
    'config_loader',
    'notification_sound',
    'xray_validation',
    'fake_tcp',
    'injecter',
    'monitor_connection',
    'utils.network_tools',
    'utils.packet_templates',
    'utils.terminal',
    'utils.i18n',
    'pydivert'
]


a = Analysis(
    ['main.py'],
    pathex=[str(PROJECT_ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['pydivert.tests'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='GheychiAmoozesh',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH),
    uac_admin=True,
)
