[app]
title = Alysion Replay Downloader
package.name = alysionreplay
package.domain = dev.alysion
source.dir = .
source.include_exts = py,txt,md
source.exclude_dirs = tests,.git,.github,__pycache__,replays,.venv
version = 0.1.0
# protobuf and certifi are needed at runtime (schema decode, CA bundle). p4a installs
# recipe-less pure-Python requirements with pip, so a missing recipe is not the cause
# of the current build failure; the captured log decides that. See README > Known gaps.
requirements = python3,protobuf,certifi
orientation = portrait
fullscreen = 0
android.permissions = INTERNET
android.api = 35
android.minapi = 24
android.ndk_api = 24
# build-tools is NOT a buildozer key it reads: p4a computes the version from what is already
# installed and otherwise asks sdkmanager for build-tools;38.0.0rc1, which does not exist.
# CI pre-installs build-tools 35.0.1 into the SDK dir before building. See android.yml.
android.archs = arm64-v8a, armeabi-v7a
android.accept_sdk_license = True
android.allow_backup = False
# the app is already a local http.server page, so the webview bootstrap is the fit
p4a.bootstrap = webview
p4a.port = 8765

[buildozer]
log_level = 2
warn_on_root = 1
