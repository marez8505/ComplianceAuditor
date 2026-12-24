import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DependencyPolicyTests(unittest.TestCase):
    def test_jinja2_security_floor_is_consistent_across_install_paths(self):
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        setup_config = (ROOT / "setup.py").read_text(encoding="utf-8")

        self.assertIn("jinja2>=3.1.6", requirements.lower())
        self.assertIn('"jinja2>=3.1.6"', setup_config.lower())
        self.assertNotIn("jinja2==3.1.5", requirements.lower())


if __name__ == "__main__":
    unittest.main()
