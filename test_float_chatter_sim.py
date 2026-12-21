import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app import Hub, PLCLink
from storage import Storage


class FloatChatterSimulationTest(unittest.TestCase):
    def test_alarm_for_each_float_after_six_changes_then_clears(self):
        with TemporaryDirectory() as directory:
            storage = Storage(Path(directory) / "simulation.db")
            with closing(storage.conn):
                link = PLCLink(sim=True)
                hub = Hub(link, storage)
                for input_number in range(13, 18):
                    with self.subTest(input=input_number):
                        self.check_float(hub, link, input_number)

    def check_float(self, hub, link, input_number):
        address = f"I{input_number}"
        target = next(
            device_id for device_id, device in hub.cfg["process"]["devices"].items()
            if device_id.startswith("float_") and device["addr"] == address
        )
        rule_id = f"float_chatter:{target}"
        start = (input_number - 13) * 120

        def poll(second, value):
            vm = link.poll(hub.cfg)
            vm[1] &= 0x0F
            vm[2] &= 0xFE
            byte, bit = divmod(input_number - 1, 8)
            vm[byte] |= value << bit
            with patch("app.time.monotonic", return_value=start + second):
                hub.state = hub.build(vm)
            self.assertEqual(hub.state["full"]["I"][input_number - 1], value)
            return {
                alarm["rule_id"]: alarm for alarm in hub.payload_dict()["alarms"]
                if alarm["rule_id"].startswith("float_chatter:")
            }

        self.assertEqual(poll(0, 0), {})
        for change in range(1, 6):
            self.assertEqual(poll(change, change % 2), {})

        active = poll(6, 0)
        self.assertEqual(set(active), {rule_id})
        self.assertEqual(active[rule_id]["target"], target)
        self.assertEqual(active[rule_id]["severity"], "warning")
        self.assertEqual(poll(60, 0)[rule_id]["id"], active[rule_id]["id"])
        self.assertEqual(poll(61, 0), {})
        self.assertNotIn(rule_id, hub.db.open_or_get_active_alarms())
        history = [row for row in hub.db.list_alarms() if row["rule_id"] == rule_id]
        self.assertEqual(len(history), 1)
        self.assertIsNotNone(history[0]["cleared_at"])


if __name__ == "__main__":
    unittest.main()
