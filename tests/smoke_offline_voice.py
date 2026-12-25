"""Offline integration check using in-memory speech and a private temporary inbox."""
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch


def main():
    import numpy as np
    import sounddevice
    from comtypes.client import CreateObject

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    hub_cache = os.environ.get("HF_HUB_CACHE") or r"F:\SkydiveLocal\cache\huggingface\hub"
    with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {
        "CASIO_ROOT": td, "TEMP": td, "LOCALAPPDATA": td, "HF_HUB_OFFLINE": "1",
        "HF_HUB_CACHE": hub_cache, "QT_QPA_PLATFORM": "offscreen",
    }):
        import casio_voice_mcp
        import hud_app
        import mic_listener
        import skydive_daemon
        import voice_engine

        voice = CreateObject("SAPI.SpVoice")

        def sample(sentence):
            stream = CreateObject("SAPI.SpMemoryStream")
            stream.Format.Type = 18
            voice.AudioOutputStream = stream
            voice.Speak(sentence, 0)
            pcm = np.frombuffer(bytes(stream.GetData()), dtype="<i2")
            return np.concatenate([pcm.astype(np.float32) / 32768, np.zeros(22400, dtype=np.float32)])

        command = sample("Hey Casio. Check status.")
        unrelated = sample("The weather is sunny today.")

        class Input:
            def __init__(self, **options):
                self.callback = options["callback"]

            def start(self):
                def feed():
                    for i in range(0, len(command), 1600):
                        block = command[i:i + 1600].reshape(-1, 1)
                        self.callback(block, len(block), None, None)
                        time.sleep(0.1)

                self.thread = threading.Thread(target=feed, daemon=True)
                self.thread.start()

            def close(self):
                self.thread.join(timeout=2)

        with patch.object(hud_app, "apply_acrylic_backdrop"):
            ui = hud_app.launch_hud()
        app, widget = ui["app"], ui["widget"]
        peak = 0
        outcome = []

        def run():
            outcome.append(skydive_daemon.main())

        with (
            patch.object(sounddevice, "InputStream", Input),
            patch.object(sounddevice, "query_hostapis", return_value=[]),
            patch.object(sounddevice, "query_devices", return_value={"default_samplerate": 16000, "max_input_channels": 1}),
            patch.object(skydive_daemon, "DoubleEscKillSwitch") as switch,
            patch.object(sys, "argv", ["daemon", "--voice", "--max-seconds", "45"]),
        ):
            switch.return_value.start.return_value = {"ok": True}
            switch.return_value.stop.return_value = {"ok": True}
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            try:
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline and worker.is_alive():
                    app.processEvents()
                    if widget.width() == 340:
                        image = widget.grab().toImage()
                        peak = max(peak, sum(image.pixelColor(x, y).blue() > 150
                                             for x in range(12, 96) for y in range(65, 105)))
                    if mic_listener.get_mic_status().get("wake_acknowledgements") and not voice_engine.is_speaking():
                        break
                    time.sleep(0.05)
                assert mic_listener.get_mic_status().get("wake_acknowledgements") == 1
                assert peak > 0, "No waveform pixels"
                print("PASS: synthetic capture, offline Whisper, fast-path status, SAPI reply and HUD", peak)
            finally:
                widget._request_stop()
                worker.join(timeout=5)
                for _ in range(12):
                    app.processEvents()
                    time.sleep(0.05)
                voice_engine._DEFAULT_ENGINE.shutdown()
                widget.hide()
                app.quit()
            assert outcome == [0], outcome
            print("PASS: HUD stop ended capture")
        listener = mic_listener.CasioMicListener()
        assert not listener.process_frame(unrelated, 16000)["activated"]
        listener.stop()
        print("PASS: unrelated phrase ignored")


if __name__ == "__main__":
    main()
