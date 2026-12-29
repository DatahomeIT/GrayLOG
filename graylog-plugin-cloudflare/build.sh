#!/usr/bin/env bash
# Usage: GRAYLOG_JAR=/usr/share/graylog-server/graylog.jar ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${GRAYLOG_JAR:?Set GRAYLOG_JAR to the path of graylog.jar (Graylog 7.1.9 or newer)}"
VERSION=$(sed -n 's/^version=//p' src/main/resources/*/graylog-plugin.properties)
rm -rf build && mkdir -p build/classes
javac --release 21 -proc:none -cp "$GRAYLOG_JAR" -d build/classes $(find src/main/java -name '*.java')
cp -r src/main/resources/. build/classes/
printf 'Graylog-Plugin-Properties-Path: cz.datahome.graylog.graylog-plugin-cloudflare\nImplementation-Title: Graylog Cloudflare API Input\nImplementation-Version: %s\n' "$VERSION" > build/manifest.mf
jar --create --file "build/graylog-plugin-cloudflare-$VERSION.jar" --manifest build/manifest.mf -C build/classes .
echo "Built build/graylog-plugin-cloudflare-$VERSION.jar"
