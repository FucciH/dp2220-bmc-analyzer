from PyInstaller.utils.hooks import collect_data_files

# Includes native tkdnd DLLs, pkgIndex.tcl and Tcl scripts inside the package.
datas = collect_data_files("tkinterdnd2")
