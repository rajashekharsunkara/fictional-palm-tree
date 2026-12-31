#!/usr/bin/env bash
# Personal lab build only. A new temporary signer is used per build.
set -euo pipefail
src=$(cd "$(dirname "$0")/android" && pwd)
dest=$(realpath -m "$1")
mkdir -p "$dest"
if [[ -e "$dest/auth.apk" || -e "$dest/signer.txt" ]]; then
    echo "Use a fresh lab build folder" >&2
    exit 1
fi
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
tools="$sdk/build-tools/36.0.0"
android="$sdk/platforms/android-36/android.jar"
umask 077
tmp=$(mktemp -d)
trap 'python3 -c "import shutil,sys; shutil.rmtree(sys.argv[1])" "$tmp"' EXIT
cd "$tmp"
mkdir classes
java -m jdk.compiler/com.sun.tools.javac.Main -source 8 -target 8 -bootclasspath "$android:$tools/core-lambda-stubs.jar" -d classes "$src/AuthLab.java" "$src/Proof.java"
java -m jdk.jartool/sun.tools.jar.Main cf classes.jar -C classes .
"$tools/d8" --min-api 31 --lib "$android" --output . classes.jar
"$tools/aapt2" link -I "$android" --manifest "$src/AndroidManifest.xml" -o raw.apk
python3 -c 'import zipfile; z=zipfile.ZipFile("raw.apk","a"); z.write("classes.dex"); z.close()'
"$tools/zipalign" -f 4 raw.apk aligned.apk
LAB_PASS=$(openssl rand -hex 24)
export LAB_PASS
keytool -genkeypair -alias lab -keyalg EC -groupname secp256r1 -dname "CN=CC Auth Lab 47" \
    -validity 30 -keystore lab.p12 -storepass:env LAB_PASS
"$tools/apksigner" sign --ks lab.p12 --ks-pass env:LAB_PASS --out auth.apk aligned.apk
unset LAB_PASS
"$tools/apksigner" verify --verbose --print-certs auth.apk > report.txt
"$tools/aapt2" dump permissions auth.apk >> report.txt
cat report.txt
mapfile -t permissions < <(grep 'uses-permission' report.txt)
[[ ${#permissions[@]} -eq 1 && "${permissions[0]}" == "uses-permission: name='android.permission.USE_BIOMETRIC'" ]]
awk '/^Signer #1 certificate SHA-256 digest:/{print $NF}' report.txt > signer.txt
grep -Ex '[0-9a-f]{64}' signer.txt
sha256sum auth.apk
cp auth.apk signer.txt "$dest/"
