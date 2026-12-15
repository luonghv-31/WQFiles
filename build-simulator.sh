#!/usr/bin/env bash
# Builds WQFiles.app for the iOS 17 Simulator on an Intel Mac (x86_64-simulator, ad-hoc signed).
# This is for local/manual testing in a Simulator only — it is NOT the
# release build (see build.sh for the device IPA). No preflight gate here.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"
# Simulator-only build target: iOS 17, x86_64 (Intel Mac host — the
# Simulator runs as a native process on the host CPU, so an Intel Mac runs
# the x86_64 slice of the simulator runtime, not arm64-simulator).
SIM_IOS_VERSION=17.0
SIM_ARCH=x86_64
OUT_APP=${WQFILES_SIM_APP:-"$ROOT/build-sim/WQFiles.app"}
# Packaged as Payload/WQFiles.app so it's a single file to download — NOT a
# real device IPA. Unzip it (or just rename to .zip) to get WQFiles.app, then
# either drag it onto the Simulator window or:
#   xcrun simctl install booted /path/to/WQFiles.app
OUT_IPA=${WQFILES_SIM_IPA:-"$ROOT/WQFiles-simulator.ipa"}

plist_value() { plutil -extract "$1" raw -o - "$2"; }
fail() { echo "simulator build failed: $*" >&2; exit 1; }

OUT=$(mktemp -d "$ROOT/.WQFiles-sim-build.XXXXXX")
cleanup() { [[ -d "$OUT" ]] && rm -rf -- "$OUT"; }
trap cleanup EXIT

APP="$OUT/WQFiles.app"
mkdir -p "$APP"
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
SWIFT_TARGET="$SIM_ARCH-apple-ios$SIM_IOS_VERSION-simulator"
SWIFT_OBJECT="$OUT/WQShortcutsIntents.o"
SWIFT_COMPAT_LIBS="$(dirname "$(dirname "$(xcrun --sdk iphonesimulator --find swiftc)")")/lib/swift/iphonesimulator"

cat > "$OUT/appintents-protocols.json" <<'JSON'
["AppIntent","EntityQuery","AppEntity","TransientEntity","AppEnum","AppShortcutProviding","AppShortcutsProvider","AnyResolverProviding","AppIntentsPackage","DynamicOptionsProvider","_IntentValueRepresentable","_AssistantIntentsProvider","_GenerativeFunctionExtractable","IntentValueQuery","Resolver"]
JSON

xcrun --sdk iphonesimulator swiftc -target "$SWIFT_TARGET" -sdk "$SDK" -module-name WQFiles -parse-as-library -O \
    -swift-version 5 -warnings-as-errors -module-cache-path "$OUT/ModuleCache" -import-objc-header WQShortcuts.h \
    -emit-const-values-path "$OUT/WQShortcutsIntents.swiftconstvalues" \
    -Xfrontend -const-gather-protocols-file -Xfrontend "$OUT/appintents-protocols.json" \
    -c WQShortcuts.swift -o "$SWIFT_OBJECT"
[[ -f "$SWIFT_OBJECT" && -f "$OUT/WQShortcutsIntents.swiftconstvalues" ]] || fail "swiftc wrote no Shortcuts object or constant values"

# -Wno-deprecated-declarations: with a 17.0 minimum, the SDK now treats
# APIs deprecated as of iOS 17 (e.g. traitCollectionDidChange:) as a hard
# -Werror failure. The source still targets 15.0 for the real device build
# (build.sh), so this is a Simulator-build-only relaxation, not a source fix.
xcrun --sdk iphonesimulator clang -fobjc-arc -fmodules -fmodules-cache-path="$OUT/ModuleCache" -arch "$SIM_ARCH" \
    -mios-simulator-version-min="$SIM_IOS_VERSION" \
    -isysroot "$SDK" -Wall -Wextra -Werror -Wno-deprecated-declarations -O0 -g ${WQ_EXTRA_CFLAGS:-} \
    -framework UIKit -framework Foundation -framework Security -framework UniformTypeIdentifiers -framework JavaScriptCore \
    -weak_framework AppIntents \
    WQCore.m WQAccess.m WQScanTask.m WQLocalization.m WQLaunchServices.m WQUI.m WQSharing.m WQApps.m WQCache.m WQPlistEditor.m WQHexViewer.m WQSQLiteViewer.m WQSQLiteSave.m WQHealth.m WQTrash.m WQArchive.m WQSyntax.m WQMediaStream.m WQWebServer.m WQTheme.m WQInspector.m WQShortcuts.m WQCrash.m WQHotdog.m WQActivation.m main.m "$SWIFT_OBJECT" \
    -L "$SDK/usr/lib/swift" -L "$SWIFT_COMPAT_LIBS" -Xlinker -rpath -Xlinker /usr/lib/swift -lsqlite3 -lz -o "$APP/WQFiles"

cp Info.plist "$APP/Info.plist"
# Device Info.plist says MinimumOSVersion 15.0 (release build policy); this
# Simulator build's binary is actually built with a 17.0 minimum, so the
# plist has to say 17.0 too, or Simulator could try to install it on an
# iOS <17 runtime and crash on a missing symbol instead of refusing to install.
/usr/libexec/PlistBuddy -c "Set :MinimumOSVersion $SIM_IOS_VERSION" "$APP/Info.plist"

SWIFT_TOOLCHAIN=$(dirname "$(dirname "$(dirname "$(xcrun --sdk iphonesimulator --find swiftc)")")")
XCODE_BUILD=$(xcodebuild -version 2>/dev/null | awk '/Build version/ { print $3 }') || true
printf '%s\n' "$ROOT/WQShortcuts.swift" > "$OUT/appintents-sources.txt"
printf '%s\n' "$OUT/WQShortcutsIntents.swiftconstvalues" > "$OUT/appintents-constvalues.txt"
xcrun appintentsmetadataprocessor --output "$APP" --toolchain-dir "$SWIFT_TOOLCHAIN" --module-name WQFiles \
    --sdk-root "$SDK" --xcode-version "${XCODE_BUILD:-unknown}" --platform-family iOS \
    --deployment-target "$SIM_IOS_VERSION" --target-triple "$SWIFT_TARGET" \
    --source-file-list "$OUT/appintents-sources.txt" --swift-const-vals-list "$OUT/appintents-constvalues.txt" \
    --force >"$OUT/appintents.log" 2>&1 || { cat "$OUT/appintents.log" >&2; fail "the Shortcuts metadata could not be written"; }

ICON_CATALOG="$OUT/Icons.xcassets"
mkdir -p "$ICON_CATALOG/AppIcon.appiconset"
cp icons/AppIcon1024.png icons/AppIcon1024-dark.png icons/AppIcon1024-tinted.png "$ICON_CATALOG/AppIcon.appiconset/"
cat > "$ICON_CATALOG/Contents.json" <<'JSON'
{ "info" : { "author" : "xcode", "version" : 1 } }
JSON
cat > "$ICON_CATALOG/AppIcon.appiconset/Contents.json" <<'JSON'
{
  "images" : [
    { "filename" : "AppIcon1024.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" },
    { "appearances" : [ { "appearance" : "luminosity", "value" : "dark" } ],
      "filename" : "AppIcon1024-dark.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" },
    { "appearances" : [ { "appearance" : "luminosity", "value" : "tinted" } ],
      "filename" : "AppIcon1024-tinted.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" }
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
JSON
xcrun actool "$ICON_CATALOG" --compile "$APP" --platform iphonesimulator \
    --minimum-deployment-target "$SIM_IOS_VERSION" --target-device iphone --target-device ipad \
    --app-icon AppIcon --output-partial-info-plist "$OUT/icon-info.plist" \
    --errors --warnings --output-format human-readable-text >/dev/null || fail "actool could not compile the app icon"
[[ -f "$APP/Assets.car" ]] || fail "actool wrote no Assets.car"
for key in CFBundleIcons 'CFBundleIcons~ipad'; do
    /usr/libexec/PlistBuddy -c "Delete :$key" "$APP/Info.plist" >/dev/null 2>&1 || true
done
/usr/libexec/PlistBuddy -c "Merge $OUT/icon-info.plist" "$APP/Info.plist" >/dev/null

for lproj in "$ROOT"/*.lproj; do
    [[ -d "$lproj" ]] && cp -R "$lproj" "$APP/"
done
if compgen -G "$ROOT/themes/*.wqtheme" >/dev/null; then
    mkdir -p "$APP/Themes"
    cp "$ROOT"/themes/*.wqtheme "$APP/Themes/"
fi
if compgen -G "$ROOT/RELEASE_NOTES_*.md" >/dev/null; then
    mkdir -p "$APP/ReleaseNotes"
    cp "$ROOT"/RELEASE_NOTES_*.md "$APP/ReleaseNotes/"
fi
plutil -convert binary1 "$APP/Info.plist"

# Simulator apps just need an ad-hoc signature (no real provisioning/App
# Group entitlement required to install & launch in the Simulator).
codesign -f -s - "$APP"

mkdir -p "$(dirname "$OUT_APP")"
rm -rf "$OUT_APP"
cp -R "$APP" "$OUT_APP"
echo "wrote $OUT_APP"

# Also zip it up as Payload/WQFiles.app, named .ipa only so it's one file to
# download. Install by unzipping and using simctl install / drag-and-drop —
# this will NOT install through a normal sideloading tool.
PAYLOAD_DIR=$(mktemp -d "$ROOT/.WQFiles-sim-payload.XXXXXX")
mkdir -p "$PAYLOAD_DIR/Payload"
cp -R "$APP" "$PAYLOAD_DIR/Payload/WQFiles.app"
rm -f "$OUT_IPA"
(cd "$PAYLOAD_DIR" && zip -qry "$OUT_IPA" Payload)
rm -rf "$PAYLOAD_DIR"
echo "wrote $OUT_IPA (unzip to get WQFiles.app for the Simulator)"
