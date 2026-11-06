import json
from types import SimpleNamespace

from evaluation.evaluate import usage_stats
from triage.pricing import cost_usd
from triage.triage_agent import TriageAgent, triage_pairs

VERDICT = {"verdict": "malicious", "severity": "high", "confidence": 0.9, "attack_techniques": [],
           "summary": "s", "key_evidence": [], "recommended_actions": [], "escalate": True}


def message(text=json.dumps(VERDICT)):
    return SimpleNamespace(
        content=[SimpleNamespace(type="text", text=text)], stop_reason="end_turn", model="claude-opus-5-5",
        usage=SimpleNamespace(input_tokens=1000, output_tokens=500, cache_read_input_tokens=0,
                              cache_creation_input_tokens=0))


class FakeBatches:
    def __init__(self, fail_ids=()):
        self.fail_ids, self.created, self.polls = set(fail_ids), None, 0

    def create(self, requests):
        self.created = list(requests)
        return SimpleNamespace(id="msgbatch_1", processing_status="in_progress")

    def retrieve(self, batch_id):
        self.polls += 1
        status = "ended" if self.polls >= 2 else "in_progress"
        return SimpleNamespace(id=batch_id, processing_status=status,
                               request_counts=SimpleNamespace(processing=0, succeeded=0, errored=0))

    def results(self, batch_id):
        for req in self.created:
            cid = req["custom_id"]
            if cid in self.fail_ids:
                error = SimpleNamespace(type="error", error=SimpleNamespace(message="overloaded"))
                yield SimpleNamespace(custom_id=cid, result=SimpleNamespace(type="errored", error=error))
            else:
                yield SimpleNamespace(custom_id=cid, result=SimpleNamespace(type="succeeded", message=message()))


def agent_with(batches):
    client = SimpleNamespace(messages=SimpleNamespace(batches=batches), beta=None)
    return TriageAgent(client=client, model="claude-opus-5-5", effort="medium", fallbacks=True, system_prompt="S")


def test_case_mode_batch(events, monkeypatch):
    import triage.triage_agent as ta
    from detections.local_rules import run_all
    from triage.enrich import LocalEventSource, enrich

    monkeypatch.setattr(ta.time, "sleep", lambda s: None)
    source = LocalEventSource(events)
    pairs = [(a, enrich(a, source, with_intel=False)) for a in run_all(events)]
    batches = FakeBatches()
    results = triage_pairs(agent_with(batches), pairs, "case", workers=1, batch=True)

    assert set(results) == {a["alert_id"] for a, _ in pairs}
    assert all(r["triage"]["verdict"] == "malicious" and r["batch"] == "msgbatch_1" for r in results.values())
    params = batches.created[0]["params"]
    assert "fallbacks" not in params and "betas" not in params  # rejected by the Batches API
    assert params["output_config"]["format"]["type"] == "json_schema"
    assert len(batches.created) == len({r["case_id"] for r in results.values()}) < len(pairs)
    assert all(len(r["custom_id"]) <= 64 for r in batches.created)


def test_alert_mode_batch_reports_errors(monkeypatch):
    import triage.triage_agent as ta

    monkeypatch.setattr(ta.time, "sleep", lambda s: None)
    pairs = [({"alert_id": f"a{i}", "src_ip": "192.0.2.1"}, {}) for i in range(3)]
    results = triage_pairs(agent_with(FakeBatches(fail_ids={"a1"})), pairs, "alert", workers=1, batch=True)
    assert results["a0"]["triage"] and results["a2"]["triage"]
    assert results["a1"]["triage"] is None and "errored" in results["a1"]["error"] and "overloaded" in results["a1"]["error"]


def test_batch_usage_is_costed_at_half_price():
    usage = {"input_tokens": 1000, "output_tokens": 500}
    assert cost_usd(usage, "claude-opus-5-5", batch=True) == cost_usd(usage, "claude-opus-5-5") / 2
    live = usage_stats({"a": {"usage": usage, "model_served": "claude-opus-5-5"}})
    batch = usage_stats({"a": {"usage": usage, "model_served": "claude-opus-5-5", "batch": "msgbatch_1"}})
    assert batch["estimated_cost_usd"] == live["estimated_cost_usd"] / 2
