#!/bin/bash

# AEON Engine DMG Packager for macOS
set -e

APP_NAME="AEON"
BINARY_NAME="aeon"
VERSION="0.1.3"
DMG_NAME="aeon-engine-macos.dmg"
STAGING_DIR="AEON_Release"

echo "🚀 Starting packaging for $APP_NAME v$VERSION..."

# 1. Build release binary
echo "🏗️ Building release binary..."
cd "$(dirname "$0")/.."
cargo build --release --bin aeon
cd - > /dev/null

# 2. Setup Staging Directory
echo "📂 Preparing staging directory..."
rm -rf "$STAGING_DIR"
mkdir -p "$STAGING_DIR"
cp aeon-engine/target/release/aeon "$STAGING_DIR/"
cp README.md "$STAGING_DIR/" 2>/dev/null || true

# 3. Create DMG
echo "💿 Creating DMG..."
rm -f "$DMG_NAME"
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGING_DIR" -ov -format UDZO "$DMG_NAME"

# 4. Cleanup
echo "🧹 Cleaning up..."
rm -rf "$STAGING_DIR"

echo "✅ Success! Disk image created: $DMG_NAME"
