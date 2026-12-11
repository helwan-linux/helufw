# Maintainer: Helwan Linux <https://github.com/helwan-linux>

pkgname=helufw
pkgver=1.0.0
pkgrel=1
pkgdesc="A friendly, powerful GUI firewall manager for UFW (PyQt5)"
arch=('any')
url="https://github.com/helwan-linux/helufw"
license=('GPL3')
depends=('python' 'python-pyqt5' 'ufw' 'polkit' 'iproute2')
makedepends=('git')
source=("$pkgname::git+$url.git#branch=main")
sha256sums=('SKIP')

package() {
  # Application files (helufw.py, helufw_core.py, helufw_ui.py, helufw_i18n.py, icons)
  install -d "$pkgdir/opt/$pkgname"
  cp -r "$srcdir/$pkgname/HelUfw/"* "$pkgdir/opt/$pkgname/"
  chmod 755 "$pkgdir/opt/$pkgname/helufw.py"

  # Launcher
  install -d "$pkgdir/usr/bin"
  ln -sf "/opt/$pkgname/helufw.py" "$pkgdir/usr/bin/helufw"

  # Desktop entry + icon
  install -Dm644 "$srcdir/$pkgname/HelUfw/helufw.desktop" "$pkgdir/usr/share/applications/helufw.desktop"
  install -Dm644 "$srcdir/$pkgname/HelUfw/helufw_icon_256.png" "$pkgdir/usr/share/pixmaps/helufw.png"
  install -Dm644 "$srcdir/$pkgname/HelUfw/helufw_icon_256.png" \
    "$pkgdir/usr/share/icons/hicolor/256x256/apps/helufw.png"
}
