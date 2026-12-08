"""安全加固相关的单元测试（脱敏 / 攻击家族聚类 / 配置安全默认值）。

运行：python -m unittest discover -s tests -v
无外部依赖，不调 LLM、不连雷池。
"""
import unittest

from aiwaf import config
from aiwaf.family import family_of
from aiwaf.miss_collector import SENSITIVE_HEADERS, _redact_body, _redact_headers


class TestMissCollectorRedaction(unittest.TestCase):
    """采集器落盘前的敏感字段脱敏。"""

    def test_sensitive_headers_redacted(self):
        out = _redact_headers({"Authorization": "Bearer abc",
                               "Cookie": "sid=123",
                               "User-Agent": "mozilla"})
        self.assertEqual(out["Authorization"], "[REDACTED]")
        self.assertEqual(out["Cookie"], "[REDACTED]")
        self.assertEqual(out["User-Agent"], "mozilla")  # 非敏感保留

    def test_header_redaction_case_insensitive(self):
        out = _redact_headers({"authorization": "x", "COOKIE": "y",
                               "X-Api-Key": "z"})
        self.assertEqual(out["authorization"], "[REDACTED]")
        self.assertEqual(out["COOKIE"], "[REDACTED]")
        self.assertEqual(out["X-Api-Key"], "[REDACTED]")

    def test_all_sensitive_headers_covered(self):
        for h in SENSITIVE_HEADERS:
            out = _redact_headers({h: "secret"})
            self.assertEqual(out[h], "[REDACTED]", h)

    def test_body_form_redacted(self):
        out = _redact_body("user=admin&password=hunter2&token=zzz&x=1")
        self.assertIn("password=[REDACTED]", out)
        self.assertIn("token=[REDACTED]", out)
        self.assertIn("user=admin", out)   # 非敏感键保留
        self.assertIn("x=1", out)

    def test_body_json_redacted(self):
        out = _redact_body('{"password":"secret123","name":"tom"}')
        self.assertIn('"password":"[REDACTED]"', out)
        self.assertIn('"name":"tom"', out)  # 非敏感键保留

    def test_body_empty_or_none(self):
        self.assertEqual(_redact_body(""), "")
        self.assertIsNone(_redact_body(None))


class TestFamilyClustering(unittest.TestCase):
    """攻击家族聚类：把样本归入语法家族，供「一家族一规则」泛化。"""

    def test_time_based_sqli(self):
        self.assertEqual(family_of("sqli", "1 AND sleep(5)"), "time_based")

    def test_ssti(self):
        self.assertEqual(family_of("ssti", "#{7*7}"), "ssti")
        self.assertEqual(family_of("ssti", "${7*7}"), "ssti")

    def test_traversal_including_encoded(self):
        self.assertEqual(family_of("traversal", "../../etc/passwd"), "traversal")
        self.assertEqual(family_of("traversal", "%2e%2e/%2e%2e/etc/passwd"),
                         "traversal")

    def test_ssrf_metadata(self):
        self.assertEqual(
            family_of("ssrf", "http://169.254.169.254/latest/meta-data/"), "ssrf")

    def test_unmatched_falls_back_to_other(self):
        self.assertEqual(family_of("xss", "hello world"), "xss:other")

    def test_unknown_category_other(self):
        self.assertEqual(family_of("unknown", "random text"), "unknown:other")


class TestConfigDefaults(unittest.TestCase):
    """安全默认值：默认应偏向保守，不依赖外部环境变量。"""

    def test_ssl_verify_default_on(self):
        # 默认开启证书校验；自签证书场景需显式 SSL_VERIFY=0
        self.assertTrue(config.SSL_VERIFY)

    def test_run_mode_default_human_review(self):
        # 默认不自动下发规则，观察期达标转人工审批
        self.assertEqual(config.RUN_MODE, "human-review")

    def test_promote_guard_default_enabled(self):
        # 转正前正常流量回放（防误杀最后闸门）默认开启
        self.assertTrue(config.PROMOTE_GUARD_ENABLED)

    def test_regex_timeout_set(self):
        # 正则硬超时默认有值（>0），防 ReDoS 卡死
        self.assertGreater(config.REGEX_TIMEOUT, 0)

    def test_normal_pool_fail_closed(self):
        # 正常池不足 NORMAL_POOL_MIN 时不转正（fail-closed）
        self.assertGreater(config.NORMAL_POOL_MIN, 0)


if __name__ == "__main__":
    unittest.main()
