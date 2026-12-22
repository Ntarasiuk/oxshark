#!/bin/sh
# Builds Oxshark.app from release binaries: packaging/macos.sh TARGET_DIR OUT_DIR
set -eu
bin=$1; out=$2; root=$(cd "$(dirname "$0")/.." && pwd); app=$out/Oxshark.app
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin/oxshark-gui" "$bin/oxshark" "$app/Contents/MacOS/"
set=$(mktemp -d)/icon.iconset; mkdir "$set"
for s in 16 32 128 256 512; do
  sips -z $s $s "$root/crates/oxshark-gui/assets/icon.png" --out "$set/icon_${s}x$s.png" >/dev/null
  sips -z $((s * 2)) $((s * 2)) "$root/crates/oxshark-gui/assets/icon.png" --out "$set/icon_${s}x$s@2x.png" >/dev/null
done
iconutil -c icns "$set" -o "$app/Contents/Resources/icon.icns"
cat > "$app/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Oxshark</string>
<key>CFBundleIdentifier</key><string>io.github.ntarasiuk.oxshark</string>
<key>CFBundleExecutable</key><string>oxshark-gui</string>
<key>CFBundleIconFile</key><string>icon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
P
codesign --force --deep -s - "$app"
