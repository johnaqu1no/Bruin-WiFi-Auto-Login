#!/bin/zsh
# Builds build/Bruin WiFi Auto-Login.app and a disk image to share it,
# build/Bruin-WiFi-Auto-Login.dmg.
# VERSION sets the app version (CI passes the tag without the leading v).
set -euo pipefail
cd "${0:A:h}"
VERSION="${VERSION:-1.0.2}"
APP="build/Bruin WiFi Auto-Login.app"
DMG="build/Bruin-WiFi-Auto-Login.dmg"
rm -rf build && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# Universal binary so it runs on both Apple Silicon and Intel Macs.
for arch in arm64 x86_64; do
  swiftc -O -swift-version 5 -target $arch-apple-macos13 main.swift Portal.swift -o "build/BruinWiFiAutoLogin-$arch"
done
lipo -create build/BruinWiFiAutoLogin-arm64 build/BruinWiFiAutoLogin-x86_64 -output "$APP/Contents/MacOS/BruinWiFiAutoLogin"
rm build/BruinWiFiAutoLogin-*
cp assets/AppIcon.icns "$APP/Contents/Resources/"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>gg.lode.ucla</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleName</key><string>Bruin WiFi Auto-Login</string>
  <key>CFBundleExecutable</key><string>BruinWiFiAutoLogin</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST

# Developer ID signature when one is in the keychain (needed to share it), ad-hoc otherwise.
IDENTITY=$(security find-identity -v -p codesigning | awk -F'"' '/Developer ID Application/{print $2; exit}')
if [[ -n "$IDENTITY" ]]; then
  codesign --force --deep --options runtime --timestamp -s "$IDENTITY" "$APP"
else
  echo "no Developer ID found, signing ad-hoc (other Macs will block this build)"
  codesign --force --deep -s - "$APP"
fi

# Notarize so other Macs open it without a Gatekeeper warning. CI passes the
# NOTARY_* secrets; locally the "ucla-notary" keychain profile is used.
# NOTARIZE=0 skips it for quick local builds.
NOTARY_ARGS=()
if [[ -n "${NOTARY_APPLE_ID:-}" ]]; then
  NOTARY_ARGS=(--apple-id "$NOTARY_APPLE_ID" --password "$NOTARY_PASSWORD" --team-id "$NOTARY_TEAM_ID")
elif xcrun notarytool history --keychain-profile ucla-notary >/dev/null 2>&1; then
  NOTARY_ARGS=(--keychain-profile ucla-notary)
fi
NOTARIZING=0
[[ -n "$IDENTITY" && "${NOTARIZE:-1}" != 0 && ${#NOTARY_ARGS} -gt 0 ]] && NOTARIZING=1
if (( NOTARIZING )); then
  ditto -c -k --keepParent "$APP" build/notarize.zip
  xcrun notarytool submit build/notarize.zip "${NOTARY_ARGS[@]}" --wait
  xcrun stapler staple "$APP"
  rm build/notarize.zip
fi

# Disk image with the app next to an Applications shortcut, so people drag it in.
mkdir -p build/dmg
cp -R "$APP" build/dmg/
ln -s /Applications build/dmg/Applications
hdiutil create -volname "Bruin WiFi Auto-Login" -srcfolder build/dmg -fs HFS+ -format UDZO -ov "$DMG" >/dev/null
rm -rf build/dmg
if [[ -n "$IDENTITY" ]]; then
  codesign --force --timestamp -s "$IDENTITY" "$DMG"
fi
if (( NOTARIZING )); then
  xcrun notarytool submit "$DMG" "${NOTARY_ARGS[@]}" --wait
  xcrun stapler staple "$DMG"
fi
echo "built $APP v$VERSION and $DMG"
