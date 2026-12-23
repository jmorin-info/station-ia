import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "si_thermique", Path(__file__).parents[1] / "si-thermique.py"
)
thermique = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(thermique)


class ThermalDecisionTests(unittest.TestCase):
    def test_cpu_below_tjmax_does_not_trip(self):
        self.assertFalse(thermique.thermal_decision(94.9, 95, 98, 600, 120))

    def test_cpu_requires_sustained_tjmax(self):
        self.assertFalse(thermique.thermal_decision(95, 95, 98, 119, 120))
        self.assertTrue(thermique.thermal_decision(95, 95, 98, 120, 120))

    def test_emergency_threshold_is_immediate(self):
        self.assertTrue(thermique.thermal_decision(98, 95, 98, 0, 120))

    def test_gpu_threshold_uses_driver_critical_limit_and_margin(self):
        gpu = {"metrics": {"junction": {"c": 60, "critical_c": 110, "emergency_c": 115}}}
        points = thermique.gpu_trip_points(gpu, {"THERMIQUE_GPU_MARGIN_C": "5", "THERMIQUE_GPU_STOP_S": "60"})
        self.assertEqual(points[0]["trip_c"], 105)
        self.assertEqual(points[0]["emergency_c"], 113)
        self.assertEqual(points[0]["duration_s"], 60)


if __name__ == "__main__":
    unittest.main()
