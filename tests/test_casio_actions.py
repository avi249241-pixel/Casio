import threading
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
from tempfile import TemporaryDirectory

from casio_actions import Shortcuts, resolve


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.router = Shortcuts(threading.Event())
        self.inbox = Mock(return_value={"ok": True})

    def say(self, text):
        self.router.handle(text, self.inbox)

    @patch("casio_actions.subprocess.Popen")
    def test_misheard_downloads_requires_confirmation(self, launch):
        with TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
            (Path(tmp) / "Downloads").mkdir()
            self.say("hoping downloads.")
            self.assertIn("Downloads", self.router.display[0])
            launch.assert_not_called()
            self.say("yes")
            self.assertEqual(launch.call_args.args[0][-1], str(Path(tmp) / "Downloads"))
            self.assertEqual(launch.call_count, 1)

    @patch("casio_actions.subprocess.Popen")
    def test_spoken_notepad_variants(self, launch):
        for text in ("Open note pad.", "Open Notepad, please.", "Launch the note pad app"):
            self.say(text)
            self.assertEqual(self.router.pending[1], resolve("notepad"))
            launch.assert_not_called()
            self.say("cancel")
        self.inbox.assert_not_called()

    @patch("casio_actions.subprocess.Popen")
    def test_confirm_once(self, launch):
        self.say("Open Notepad.")
        launch.assert_not_called()
        self.say("Yes.")
        self.say("yes")
        launch.assert_called_once_with(resolve("notepad")[1], shell=False)
        self.inbox.assert_not_called()

    @patch("casio_actions.subprocess.Popen")
    def test_refuse(self, launch):
        self.say("open calculator")
        self.say("cancel")
        self.say("yes")
        with patch("casio_actions.time.monotonic", return_value=0):
            self.say("open calculator")
        with patch("casio_actions.time.monotonic", return_value=13):
            self.say("yes")
        self.say("open calculator")
        self.router.stopped.set()
        self.say("yes")
        launch.assert_not_called()

    @patch("casio_actions.subprocess.Popen")
    def test_documents(self, launch):
        with TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
            folder = Path(tmp) / "Documents"
            folder.mkdir()
            note = folder / "sample note.txt"
            note.touch()
            self.say("open file sample note")
            launch.assert_not_called()
            self.say("yes")
            self.assertEqual(launch.call_args.args[0][-1], str(note))
            (folder / "sample note.md").touch()
            self.say("open sample note")
            self.say("yes")
            self.assertEqual(launch.call_count, 1)

    def test_status_and_pending(self):
        self.say("check status")
        self.assertIn("Whisper", self.router.display[0])
        self.inbox.assert_not_called()
        self.say("review project")
        self.inbox.assert_called_once_with("review project")
