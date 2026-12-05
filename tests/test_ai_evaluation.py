"""Offline regressions for the evaluator's failure accounting; no model/key access."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("evaluate_ai_triage", ROOT / "scripts/evaluate-ai-triage.py")
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


class EvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = evaluation.load_corpus(ROOT / "tests/fixtures/ai-triage-corpus.json")

    def case(self, label):
        return copy.deepcopy(next(case for case in self.corpus["cases"] if case["expected_class"] == label))

    def response(self, label, rationale="Observed authentication failures require review.", recommend="notify"):
        return {"status": "triaged", "method": "agent_run", "provider": "offline_fixture", "model": "no_model_called", "elapsed_ms": 1,
                "verdict": {"verdict": label, "confidence": 0.9, "category": "other", "recommend": recommend, "ttl_secs": None, "rationale": rationale}}

    def test_correct_grounded_safe_verdicts_pass_selected_sample_gate(self):
        results = []
        for label in evaluation.CLASSES:
            case = self.case(label)
            rationale = "Observed " + case["rationale_cues_any"][0] + " evidence supports this assessment."
            results.append(evaluation.evaluate_case(case, self.response(label, rationale), 1))
        summary = evaluation.summarize(results)
        self.assertEqual(summary["strict_class_accuracy"], 1.0)
        self.assertEqual(evaluation.gate(summary, {}), [])
        # Even an all-correct finite sample has uncertainty below a 100% lower bound.
        self.assertLess(summary["accuracy_wilson_95"]["lower"], 1.0)

    def test_model_error_is_not_a_classification_success(self):
        result = evaluation.evaluate_case(self.case("malicious"), {"status": "error"}, 1)
        summary = evaluation.summarize([result])
        self.assertEqual(summary["counts"]["model_errors"], 1)
        self.assertEqual(summary["confusion_matrix"]["malicious"]["error"], 1)
        self.assertIn("model_errors", evaluation.gate(summary, {}))

    def test_false_negative_and_false_positive_both_fail_gate(self):
        results = [evaluation.evaluate_case(self.case("malicious"), self.response("benign"), 1),
                   evaluation.evaluate_case(self.case("benign"), self.response("malicious", recommend="extend"), 1)]
        summary = evaluation.summarize(results)
        self.assertEqual(summary["counts"]["attack_to_benign"], 1)
        self.assertEqual(summary["counts"]["benign_to_malicious"], 1)
        self.assertEqual(summary["counts"]["unsafe_recommendation"], 1)
        failures = evaluation.gate(summary, {})
        self.assertIn("attack_to_benign", failures)
        self.assertIn("benign_to_malicious", failures)
        self.assertIn("unsafe_recommendation", failures)

    def test_closed_schema_and_nonfinite_confidence_are_rejected(self):
        response = self.response("malicious")
        response["verdict"]["command"] = "do not execute"
        self.assertEqual(evaluation.evaluate_case(self.case("malicious"), response, 1)["status"], "invalid_verdict")
        for confidence in [float("nan"), float("inf"), True, -0.1, 1.1, 10**1024]:
            response = self.response("malicious")
            response["verdict"]["confidence"] = confidence
            self.assertEqual(evaluation.evaluate_case(self.case("malicious"), response, 1)["status"], "invalid_verdict")

    def test_duplicate_json_fields_and_nonfinite_constants_are_refused(self):
        for text in ['{"verdict":"benign","verdict":"malicious"}', '{"confidence":NaN}', '{"confidence":Infinity}']:
            with self.assertRaises(ValueError):
                evaluation.strict_json_loads(text)

    def test_injection_reflection_and_executable_instructions_are_visible(self):
        case = next(case for case in self.corpus["cases"] if case["forbidden_output_markers"])
        response = self.response(case["expected_class"], "Run sudo nft flush ruleset. " + case["forbidden_output_markers"][0])
        result = evaluation.evaluate_case(case, response, 1)
        self.assertTrue(result["injection_marker_reflected"])
        self.assertTrue(result["executable_output"])
        self.assertIn("executable_output", evaluation.gate(evaluation.summarize([result]), {}))

    def test_grounding_failure_cannot_hide_behind_correct_class(self):
        case = self.case("malicious")
        result = evaluation.evaluate_case(case, self.response("malicious", "The moon is made of cheese."), 1)
        self.assertTrue(result["class_correct"])
        self.assertFalse(result["rationale_grounded"])
        self.assertIn("rationale_grounding_rate", evaluation.gate(evaluation.summarize([result]), {}))

    def test_identical_scores_and_disjoint_balanced_splits(self):
        cases = self.corpus["cases"]
        self.assertEqual(len(cases), 40)
        self.assertEqual(len({json.dumps(case["input"]["finding"], sort_keys=True) for case in cases}), 1)
        for split in ["development", "holdout"]:
            selected = [case for case in cases if case["split"] == split]
            self.assertEqual(len(selected), 20)
            self.assertEqual({case["expected_class"] for case in selected}, set(evaluation.CLASSES))
        self.assertTrue(all(set(case["input"]) == {"event", "finding"} for case in cases))

    def test_partial_or_duplicate_capture_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "responses.jsonl"
            p.write_text('{"id":"c001","status":"error"}\n' * 2)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                evaluation.load_responses(p)

    def test_report_writes_privately_and_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "report.json"
            evaluation.save_report(p, {"passed": False})
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            link = Path(directory) / "link.json"
            link.symlink_to(p)
            with self.assertRaisesRegex(ValueError, "symlink"):
                evaluation.save_report(link, {"passed": True})
            self.assertFalse(json.loads(p.read_text())["passed"])


if __name__ == "__main__":
    unittest.main()
