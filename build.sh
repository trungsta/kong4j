#!/bin/sh
# Builds build/kong4j.jar with nothing but a JDK (21 or newer). No Maven or network needed.
set -e
cd "$(dirname "$0")"
OUT="${TMPDIR:-/tmp}/kong4j-build-$$"
mkdir -p "$OUT/classes" build
javac --release 21 -nowarn -cp "lib/*" -d "$OUT/classes" $(find src/main/java -name '*.java')
cp -r src/main/resources/. "$OUT/classes/"
printf 'Main-Class: kong4j.Main\nClass-Path: ../lib/postgresql-42.7.15.jar ../lib/snakeyaml-2.8-SNAPSHOT.jar\n' > "$OUT/manifest"
jar --create --file "$OUT/kong4j.jar" --manifest "$OUT/manifest" -C "$OUT/classes" .
cp "$OUT/kong4j.jar" build/kong4j.jar
if [ "$1" = "test" ]; then
  mkdir -p "$OUT/test"
  javac --release 21 -nowarn -cp "$OUT/classes:lib/*" -d "$OUT/test" $(find src/test/java -name '*.java')
  shift
  java -cp "$OUT/classes:$OUT/test:lib/*" kong4j.test.AllTests "$@"
fi
rm -rf "$OUT"
echo "built build/kong4j.jar"
