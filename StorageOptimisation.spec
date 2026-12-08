from pathlib import Path

from PyInstaller.utils.hooks import collect_all


root = Path(SPECPATH).resolve()
streamlit_data, streamlit_binaries, streamlit_hidden = collect_all("streamlit")
datas = [
    *streamlit_data,
    (str(root / "config.example.json"), "."),
    (str(root / "storage_optimiser" / "dashboard.py"), "storage_optimiser"),
    (str(root / "test_data"), "test_data"),
]

analysis = Analysis(
    [str(root / "storage_optimiser" / "launcher.py")],
    pathex=[str(root)],
    binaries=streamlit_binaries,
    datas=datas,
    hiddenimports=[*streamlit_hidden, "storage_optimiser.dashboard"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "ruff"],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(analysis.pure)

exe = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="StorageOptimisation",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)

bundle = COLLECT(
    exe,
    analysis.binaries,
    analysis.datas,
    strip=False,
    upx=False,
    name="StorageOptimisation",
)
