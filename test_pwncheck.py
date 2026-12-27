import unittest
import pwncheck as pc

# Известный факт: SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
FAKE_RESPONSE = (
    "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"
    "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n"
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"
)


class TestHIBP(unittest.TestCase):
    def test_sha1(self):
        self.assertEqual(pc.sha1_hex("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")

    def test_found(self):
        self.assertEqual(pc.check_pwned("password", lambda p: FAKE_RESPONSE), 3861493)

    def test_not_found(self):
        self.assertEqual(pc.check_pwned("x9$Lq!2vZp#Rt7mW", lambda p: FAKE_RESPONSE), 0)

    def test_padding_is_zero(self):
        self.assertEqual(pc.parse_range_response(FAKE_RESPONSE, "F" * 35), 0)

    def test_only_prefix_leaves_machine(self):
        sent = []
        pc.check_pwned("password", lambda p: sent.append(p) or FAKE_RESPONSE)
        self.assertEqual(sent, ["5BAA6"])
        self.assertNotIn("password", sent[0].lower())


class TestStrength(unittest.TestCase):
    def test_common_is_very_weak(self):
        self.assertEqual(pc.analyze("password").score, 0)

    def test_leet_variation_detected(self):
        self.assertLessEqual(pc.analyze("P@ssw0rd").score, 1)

    def test_repeat_and_sequence_penalized(self):
        self.assertLess(pc.analyze("aaaaaaaaaaaa").entropy, pc.analyze("xkqzmvbtnpwy").entropy)
        self.assertLess(pc.analyze("abcdefgh1234").entropy, pc.analyze("hxqzmvbt8265").entropy)

    def test_keyboard_walk(self):
        self.assertLessEqual(pc.analyze("qwertyuiop").score, 1)

    def test_long_random_is_strong(self):
        self.assertGreaterEqual(pc.analyze("x9$Lq!2vZp#Rt7mWkB4&").score, 3)


class TestGenerator(unittest.TestCase):
    def test_generated_is_strong_and_has_all_classes(self):
        for _ in range(20):
            pw = pc.generate(20)
            self.assertEqual(len(pw), 20)
            self.assertTrue(any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                            and any(c.isdigit() for c in pw))
            self.assertGreaterEqual(pc.analyze(pw).score, 3)


if __name__ == "__main__":
    unittest.main()
