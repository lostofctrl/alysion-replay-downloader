[app]
title = Alysion Replay Downloader
package.name = alysionreplay
package.domain = dev.alysion
source.dir = .
source.include_exts = py,txt,md
source.exclude_dirs = tests,.git,.github,__pycache__,replays,.venv
version = 0.1.0
# protobuf and certifi are pure-python wheels, so p4a can install them into the
# target interpreter as-is.
requirements = python3,protobuf,certifi
orientation = portrait
fullscreen = 0
android.permissions = INTERNET
# Pin the whole toolchain to the p4a release these settings were written for.
# On p4a master, pyjnius and android became PyProjectRecipes that pip-install a
# prebuilt wheel with --only-binary=:all: --platform=android_...; neither package
# publishes such a wheel, so the build dies with "No matching distribution found".
# v2024.01.21 compiles both from source instead.
android.api = 33
# minapi must equal ndk_api or p4a aborts with "--minsdk argument does not match the
# api that is compiled against"; 21 is the minimum this NDK supports.
android.minapi = 21
android.ndk = 25b
android.ndk_api = 21
# buildozer clones p4a itself; -b works for a tag as well as a branch
p4a.branch = v2024.01.21
# the app is already a local http.server page, so the webview bootstrap is the fit
p4a.bootstrap = webview
p4a.port = 8765

[buildozer]
log_level = 2
warn_on_root = 1
