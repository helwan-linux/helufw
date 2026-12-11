#!/usr/bin/env python3
"""HelUfw - a friendly, powerful graphical manager for UFW (Helwan Linux).

Usage:
    helufw            start the GUI (asks for your password once)
    helufw --demo     try the GUI with a fake firewall (no root, nothing changes)
    helufw --helper   internal: privileged helper started through pkexec
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    args = sys.argv[1:]
    if "--helper" in args:
        import helufw_core
        helufw_core.helper_main()
        return 0
    if "--version" in args:
        import helufw_core
        print(f"HelUfw {helufw_core.VERSION}")
        return 0

    try:
        from PyQt5.QtWidgets import QApplication
        from PyQt5.QtCore import Qt
    except ImportError:
        sys.stderr.write("HelUfw needs PyQt5.  Install it with:  sudo pacman -S python-pyqt5\n")
        return 1

    import helufw_core as core
    from helufw_ui import MainWindow

    demo = "--demo" in args
    if demo:
        client = core.LocalClient(core.MockUfw())
    elif os.geteuid() == 0:
        client = core.LocalClient(core.RealUfw())
    else:
        client = core.HelperClient()

    app = QApplication(sys.argv)
    app.setApplicationName("HelUfw")
    app.setOrganizationName("Helwan")
    win = MainWindow(client, demo=demo)
    win.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
