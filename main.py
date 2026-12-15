"""Android entry point.

python-for-android's webview bootstrap runs this file and points a WebView at
127.0.0.1:<port>. Everything else lives in replay_downloader.py.

The schema is loaded on the page rather than from a flag: an installed app has no shell
argument, and the schema is derived from the game client, so it is not redistributed here.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import replay_downloader as rd  # noqa: E402


def main():
    # Android has no C++ protobuf extension; force the pure-Python implementation before
    # protobuf is imported, or the import fails at startup.
    os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
    rd.ensure_ca_bundle()
    # The WebView loads http://localhost:<port>, so this must equal p4a.port in
    # buildozer.spec. The bootstrap writes no port into the app, so the default is the
    # single source of truth; --port overrides it when the launcher passes one.
    port = int(os.environ.get("ALYSION_PORT", "8765"))
    if "--port" in sys.argv:
        try:
            port = int(sys.argv[sys.argv.index("--port") + 1])
        except (IndexError, ValueError):
            pass
    # ANDROID_PRIVATE is the app's own writable directory; expanduser("~") is a fallback.
    base = os.environ.get("ANDROID_PRIVATE") or os.path.expanduser("~")
    rd.serve(None, os.path.join(base, "alysion-replays"), port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
