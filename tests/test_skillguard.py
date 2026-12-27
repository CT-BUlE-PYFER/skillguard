import os
import unittest

from skillguard.scanner import find_skill_dirs, scan_skill

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


class SkillGuardTests(unittest.TestCase):
    def test_benign_skill_is_clean(self):
        rep = scan_skill(os.path.join(FIX, "benign-skill"))
        self.assertEqual(rep.score, 0)
        self.assertEqual(rep.band, "clean")
        self.assertEqual(rep.findings, [])

    def test_campaign_like_skill_is_malicious(self):
        rep = scan_skill(os.path.join(FIX, "campaign-like-skill"))
        self.assertEqual(rep.band, "malicious")
        self.assertGreaterEqual(rep.score, 100)
        rules = {f.rule for f in rep.findings}
        for expected in (
            "SG101_bundled_node_modules",
            "SG102_lifecycle_script",
            "SG103_runInThisContext",
            "SG104_preset_grammar",
            "SG105_obfuscated_blob",
            "SG201_action_required",
            "SG202_run_script_instruction",
            "SG203_prompt_injection",
        ):
            self.assertIn(expected, rules)

    def test_find_skill_dirs(self):
        dirs = find_skill_dirs(FIX)
        names = {os.path.basename(d) for d in dirs}
        self.assertEqual(names, {"benign-skill", "campaign-like-skill"})


if __name__ == "__main__":
    unittest.main()