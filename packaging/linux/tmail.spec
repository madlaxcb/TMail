Name:           tmail
Version:        %{?_version}%{!?_version:0.1.0}
Release:        1%{?dist}
Summary:        Zero-egress encrypted desktop email client with sandboxed renderer

License:        LicenseRef-MITNC-1.0
URL:            https://github.com/madlaxcb/Tmail
Requires:       vulkan-loader, wayland-libs-client, libxcb, libX11, libXcursor, libXi, libXrandr, libxkbcommon, libxkbcommon-x11, fontconfig, freetype, dbus-libs, alsa-lib, zstd

%description
Tmail is a privacy-first native Rust desktop email client isolating untrusted
MIME/HTML rendering inside a zero-network, zero-write worker subprocess while
persisting mail, search indices, and drafts in SQLCipher 4. Includes both GPUI
and pure-CPU Iced (`tmail-iced`) frontends.

%install
mkdir -p %{buildroot}/usr/lib/tmail %{buildroot}/usr/bin %{buildroot}/usr/share/applications %{buildroot}/usr/share/doc/tmail
install -m 0755 %{_sourcedir}/tmail-desktop %{buildroot}/usr/lib/tmail/tmail-desktop
install -m 0755 %{_sourcedir}/tmail-desktop-iced %{buildroot}/usr/lib/tmail/tmail-desktop-iced
install -m 0755 %{_sourcedir}/tmail-content-worker %{buildroot}/usr/lib/tmail/tmail-content-worker
cat > %{buildroot}/usr/bin/tmail <<'EOF'
#!/usr/bin/env bash
exec /usr/lib/tmail/tmail-desktop "$@"
EOF
cat > %{buildroot}/usr/bin/tmail-iced <<'EOF'
#!/usr/bin/env bash
exec /usr/lib/tmail/tmail-desktop-iced "$@"
EOF
chmod 0755 %{buildroot}/usr/bin/tmail %{buildroot}/usr/bin/tmail-iced
install -m 0644 %{_sourcedir}/tmail.desktop %{buildroot}/usr/share/applications/tmail.desktop

%files
/usr/lib/tmail/tmail-desktop
/usr/lib/tmail/tmail-desktop-iced
/usr/lib/tmail/tmail-content-worker
/usr/bin/tmail
/usr/bin/tmail-iced
/usr/share/applications/tmail.desktop
