# -*- mode: python ; coding: utf-8 -*-
import os, shutil
try:
    import PyInstaller.building.utils, PyInstaller.building.api
    _orig_make_clean_dir = PyInstaller.building.utils._make_clean_directory
    def _safe_make_clean_dir(path):
        try:
            _orig_make_clean_dir(path)
        except Exception as e:
            if os.path.exists(path):
                for item in os.listdir(path):
                    item_path = os.path.join(path, item)
                    try:
                        if os.path.isdir(item_path):
                            shutil.rmtree(item_path, ignore_errors=True)
                        else:
                            os.remove(item_path)
                    except Exception:
                        pass
    PyInstaller.building.utils._make_clean_directory = _safe_make_clean_dir
    PyInstaller.building.api._make_clean_directory = _safe_make_clean_dir
except Exception:
    pass

_optional_datas = [('app_icon.ico', '.')]
for _cfg in ('app_settings.yaml', 'config.yaml'):
    if os.path.exists(_cfg):
        _optional_datas.append((_cfg, '.'))

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=_optional_datas,
    hiddenimports=['win32com', 'win32com.client', 'pythoncom', 'pywintypes', 'openpyxl', 'et_xmlfile', 'PIL', 'matplotlib', 'tkinter', 'unittest'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='NOC_Network_Monitor',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['app_icon.ico'],
    uac_admin=False,
    uac_uiaccess=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='NOC_Network_Monitor',
)
