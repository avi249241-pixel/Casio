"""Local launcher. Defaults to demo; live inbox access requires an explicit source."""
import argparse
import os
import webbrowser
from pathlib import Path

from app import DEMO_INBOX_PATH, create_server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", choices=["demo", "usb", "fallback"], nargs="?", default="demo")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    local = Path(os.environ["LOCALAPPDATA"]) / "Casio"
    usb = Path("F:/Casio")
    inbox = {
        "demo": DEMO_INBOX_PATH,
        "usb": usb / "handoffs/voice_inbox.jsonl",
        "fallback": local / "fallback/voice_inbox.jsonl",
    }[args.source]
    if args.source == "usb" and not usb.is_dir():
        parser.error("Connect the Casio drive at F: or use the fallback launcher.")
    db = (usb if args.source == "usb" else local) / "review" / (args.source + ".sqlite3")
    mode = "demo" if args.source == "demo" else "inbox"
    server = create_server(inbox, db, 0, mode)
    url = f"http://127.0.0.1:{server.bound_port}/"
    print(f"Casio Inbox ({args.source}) listening on {url}", flush=True)
    print("Keep this window open. Press Ctrl+C to stop.", flush=True)
    try:
        if not args.no_browser:
            webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.store.close()


if __name__ == "__main__":
    main()

