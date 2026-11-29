import json
from pathlib import Path
import tempfile
import unittest

from tests.support import DeskCase
from transcodedesk.cli import FIXTURES, OPERATIONS, fixture
from transcodedesk.evidence import remeasure_seal, remeasure_status
from transcodedesk.store import audit, connect, initialize, record, snapshot

ORIGINAL = {"pressure": 2400, "time": 1100, "state": "BYPASS"}
ENCODED = {"pressure": 2, "time": 2, "state": "OK"}


class RemeasureDesk:
    """A production desk plus the re-measurement recorder's own custody ledger.

    The custody side only hands the desk sealed local files; the desk re-reads
    the custody SQLite read-only when it registers a notice, admits a
    completion, or registers a revocation.
    """

    def __init__(self, test):
        scratch = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        test.addCleanup(scratch.cleanup)
        self.test = test
        self.root = Path(scratch.name)
        self.desk_path = self.root / "desk.sqlite"
        self.custody_path = self.root / "custody.sqlite"
        self.reopen()
        test.addCleanup(self.close)

    def reopen(self):
        self.close()
        self.desk = connect(self.desk_path)
        self.custody = connect(self.custody_path)
        initialize(self.desk)
        initialize(self.custody)

    def close(self):
        for name in ("desk", "custody"):
            db = getattr(self, name, None)
            if db is not None:
                db.close()
                setattr(self, name, None)

    def send(self, side, operation, expected, **data):
        result = record(getattr(self, side), OPERATIONS, operation, data)
        self.test.assertEqual(result["decision"], expected, result)
        return result

    def load_demo(self):
        for event in fixture(FIXTURES / "demo.jsonl"):
            record(self.desk, OPERATIONS, event["operation"], event["data"])

    def open_high_risk_case(self):
        self.send("desk", "codec.install", "profile_installed", profile="valve-fixed", actor="encoder",
                  source_unit="Pa", target_unit="kPa", source_epoch_us=1000000, target_epoch_us=999500,
                  source_tick="us", target_tick="ms", rounding="nearest_even", target_min=-1000, target_max=1000,
                  enums=[{"source": "HIGH", "target": "OK", "representative": True},
                         {"source": "BYPASS", "target": "OK", "representative": False}])
        encoded = self.send("desk", "codec.encode", "encoded_with_loss", id="valve-a", profile="valve-fixed",
                            actor="encoder", risk="high", payload=ORIGINAL)
        self.test.assertEqual(encoded["encoded"], ENCODED)
        self.send("desk", "review.policy", "review_policy_installed", policy="valve-safety", actor="supervisor",
                  reviewer="auditor", profile="valve-fixed", pressure_max_pa="400", time_max_us=400,
                  enum_max=1, direction="any", roundtrip="witness_allowed")
        self.send("desk", "review.file", "review_opened", case="valve-case", policy="valve-safety",
                  actor="supervisor", transcode="valve-a")

    def request_remeasurement(self, request="req-1"):
        accepted = self.send("custody", "evidence.remeasure_accept", "remeasurement_accepted",
                             request=request, instrument="recorder-2", subject="valve-a", profile="valve-fixed")
        return accepted["notice"]

    def deliver(self, name, document):
        """Transport one sealed document as a local file, read back by the receiver."""
        path = self.root / name
        path.write_text(json.dumps(document, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        return json.loads(path.read_text(encoding="utf-8"))

    def prepared_delivery(self, request="req-1"):
        return {"request": request, "instrument": "recorder-2", "subject": "valve-a", "profile": "valve-fixed",
                "original": ORIGINAL, "encoded": ENCODED,
                "seal": remeasure_seal(request, "recorder-2", "valve-a", "valve-fixed", ORIGINAL, ENCODED)}

    def journal(self, side):
        return list(getattr(self, side).execute("SELECT operation, input, outcome FROM command_journal ORDER BY position"))

    def verify(self):
        for path in (self.desk_path, self.custody_path):
            result = audit(path, OPERATIONS)
            self.test.assertTrue(result["verified"], result)


class Remeasure(unittest.TestCase):
    def test_acceptance_notice_without_real_capture_keeps_high_risk_case_held(self):
        desk = RemeasureDesk(self)
        desk.load_demo()
        desk.open_high_risk_case()
        notice = desk.request_remeasurement()
        desk.send("desk", "evidence.remeasure_notice", "remeasurement_notice_registered",
                  notice=desk.deliver("notice.json", notice), custody=str(desk.custody_path))
        # 只有受理通知、没有实际复测：同一输出字 OK 仍有两个可能原词，案件不得获准。
        enum_loss = next(row for row in snapshot(desk.desk)["assessment_axes"]
                         if row["review_case"] == "valve-case" and row["axis"] == "enum")
        self.assertEqual(enum_loss["magnitude"], "1")
        held = desk.send("desk", "review.decide", "review_held", case="valve-case", actor="auditor",
                         remeasurement="req-1")
        self.assertEqual(held["reason"], "remeasurement_pending")
        unknown = desk.send("desk", "review.decide", "review_held", case="valve-case", actor="auditor",
                            remeasurement="req-0")
        self.assertEqual(unknown["reason"], "remeasurement_unknown")
        # 复测仪持久化真实读数并交付后，同一案件才获准。
        captured = desk.send("custody", "evidence.remeasure_capture", "remeasurement_captured",
                             request="req-1", actor="recorder-2", original=ORIGINAL, encoded=ENCODED)
        completed = desk.send("custody", "evidence.remeasure_complete", "remeasurement_completed",
                              request="req-1", actor="recorder-2")
        self.assertFalse(completed["closed"])
        desk.send("desk", "evidence.remeasure_admit", "remeasurement_admitted",
                  delivery=desk.deliver("delivery.json", completed["delivery"]), custody=str(desk.custody_path))
        accepted = desk.send("desk", "review.decide", "review_accepted", case="valve-case", actor="auditor",
                             remeasurement="req-1")
        self.assertEqual(accepted["mode"], "remeasurement_roundtrip")
        self.assertEqual(accepted["encoded"], ENCODED)
        self.assertEqual(accepted["reconstructed_hash"],
                         next(row for row in snapshot(desk.desk)["transcodes"] if row["id"] == "valve-a")["original_hash"])
        self.assertEqual(accepted["seal"], captured["seal"])
        verdict = next(row for row in snapshot(desk.desk)["verdicts"]
                       if row["review_case"] == "valve-case" and row["verdict"] == "review_accepted")
        self.assertEqual((verdict["witness"], verdict["evidence_seal"]), (None, captured["seal"]))
        desk.verify()

    def test_restart_distinguishes_persisted_capture_from_identical_prepared_files(self):
        runs = {}
        for name, persist in (("persisted", True), ("prepared", False)):
            desk = RemeasureDesk(self)
            desk.load_demo()
            desk.open_high_risk_case()
            notice = desk.request_remeasurement()
            notice_file = desk.deliver("notice.json", notice)
            # 受理和答复文件在同样时点写入；两路内容相同。
            response_file = desk.deliver("response.json", desk.prepared_delivery())
            if persist:
                # 这一路复测仪在退出前已把实证持久化到自己的台账。
                desk.send("custody", "evidence.remeasure_capture", "remeasurement_captured",
                          request="req-1", actor="recorder-2", original=ORIGINAL, encoded=ENCODED)
            # 值班关闭复测；另一路此时只准备了相同结果内容，尚未持久采集。
            desk.send("custody", "evidence.remeasure_close", "remeasurement_closed",
                      request="req-1", actor="duty-officer")
            desk.reopen()  # 进程重开
            desk.send("desk", "evidence.remeasure_notice", "remeasurement_notice_registered",
                      notice=notice_file, custody=str(desk.custody_path))
            first = desk.send("desk", "review.decide", "review_held", case="valve-case", actor="auditor",
                              remeasurement="req-1")
            self.assertEqual(first["reason"], "remeasurement_pending")
            if persist:
                # 完成答复迟于关结才送出：以实际材料完成为生效边界，仍可核准。
                completed = desk.send("custody", "evidence.remeasure_complete", "remeasurement_completed",
                                      request="req-1", actor="recorder-2")
                self.assertTrue(completed["closed"])
                self.assertEqual(completed["delivery"], response_file)
                delivered = desk.deliver("delivery.json", completed["delivery"])
                admitted = desk.send("desk", "evidence.remeasure_admit", "remeasurement_admitted",
                                     delivery=delivered, custody=str(desk.custody_path))
                final = desk.send("desk", "review.decide", "review_accepted", case="valve-case", actor="auditor",
                                  remeasurement="req-1")
            else:
                # 复测仪重开后无法补开完成回执：实证从未持久化。
                desk.send("custody", "evidence.remeasure_complete", "remeasurement_not_captured",
                          request="req-1", actor="recorder-2")
                delivered = response_file
                admitted = desk.send("desk", "evidence.remeasure_admit", "custody_capture_missing",
                                     delivery=delivered, custody=str(desk.custody_path))
                final = desk.send("desk", "review.decide", "review_held", case="valve-case", actor="auditor",
                                  remeasurement="req-1")
            runs[name] = {"desk": desk, "delivered": delivered, "notice": notice_file,
                          "admitted": admitted, "final": final}
        # 两路交给审核台的结果文本、编码字与受理登记记录完全相同。
        self.assertEqual(runs["persisted"]["delivered"], runs["prepared"]["delivered"])
        self.assertEqual(runs["persisted"]["notice"], runs["prepared"]["notice"])
        self.assertEqual(snapshot(runs["persisted"]["desk"].desk)["remeasure_notices"],
                         snapshot(runs["prepared"]["desk"].desk)["remeasure_notices"])
        # 机器说明差异：保管台账里是否存在持久化的真实观测。
        self.assertTrue(remeasure_status(runs["persisted"]["desk"].custody, "req-1")["captured"])
        self.assertFalse(remeasure_status(runs["prepared"]["desk"].custody, "req-1")["captured"])
        self.assertEqual(snapshot(runs["prepared"]["desk"].desk)["remeasure_admissions"], [])
        self.assertEqual(runs["persisted"]["final"]["mode"], "remeasurement_roundtrip")
        self.assertEqual(runs["prepared"]["final"]["reason"], "remeasurement_pending")
        # 已确认案例可回看到基于哪次真实观测：采集先于关结，完成答复迟于关结。
        custody_ops = [entry["operation"] for entry in runs["persisted"]["desk"].journal("custody")]
        self.assertLess(custody_ops.index("evidence.remeasure_capture"), custody_ops.index("evidence.remeasure_close"))
        self.assertLess(custody_ops.index("evidence.remeasure_close"), custody_ops.index("evidence.remeasure_complete"))
        desk_ops = [entry["operation"] for entry in runs["persisted"]["desk"].journal("desk")]
        self.assertLess(desk_ops.index("evidence.remeasure_notice"), desk_ops.index("evidence.remeasure_admit"))
        self.assertLess(desk_ops.index("evidence.remeasure_admit"), len(desk_ops) - 1 - desk_ops[::-1].index("review.decide"))
        for run in runs.values():
            run["desk"].verify()

    def test_revocation_duplicate_delivery_and_fresh_remeasurement(self):
        desk = RemeasureDesk(self)
        desk.load_demo()
        desk.open_high_risk_case()
        notice = desk.request_remeasurement()
        desk.send("custody", "evidence.remeasure_capture", "remeasurement_captured",
                  request="req-1", actor="recorder-2", original=ORIGINAL, encoded=ENCODED)
        completed = desk.send("custody", "evidence.remeasure_complete", "remeasurement_completed",
                              request="req-1", actor="recorder-2")
        delivery_file = desk.deliver("delivery.json", completed["delivery"])
        desk.send("desk", "evidence.remeasure_notice", "remeasurement_notice_registered",
                  notice=desk.deliver("notice.json", notice), custody=str(desk.custody_path))
        desk.send("desk", "evidence.remeasure_admit", "remeasurement_admitted",
                  delivery=delivery_file, custody=str(desk.custody_path))
        approved = desk.send("desk", "review.decide", "review_accepted", case="valve-case", actor="auditor",
                             remeasurement="req-1")
        # 合法保管方撤销这份复测；验收台登记撤销通知。
        revoked = desk.send("custody", "evidence.remeasure_revoke", "remeasurement_revoked",
                            request="req-1", actor="recorder-2", reason="media-degraded")
        desk.send("desk", "evidence.remeasure_revocation", "remeasurement_revocation_registered",
                  revocation=desk.deliver("revocation.json", revoked["revocation"]), custody=str(desk.custody_path))
        # 使用同一物理出站字的新案件不得借旧采集文件自动获准。
        desk.send("desk", "review.file", "review_opened", case="valve-case-2", policy="valve-safety",
                  actor="supervisor", transcode="valve-a")
        held = desk.send("desk", "review.decide", "review_held", case="valve-case-2", actor="auditor",
                         remeasurement="req-1")
        self.assertEqual(held["reason"], "remeasurement_revoked")
        # 旧进程重开后送第二份同编号完成消息：不得覆盖关结/撤销后的新承诺。
        desk.reopen()
        desk.send("custody", "evidence.remeasure_complete", "remeasurement_revoked",
                  request="req-1", actor="recorder-2")
        desk.send("desk", "evidence.remeasure_admit", "remeasurement_admission_exists",
                  delivery=delivery_file, custody=str(desk.custody_path))
        admissions = snapshot(desk.desk)["remeasure_admissions"]
        self.assertEqual([row["request"] for row in admissions], ["req-1"])
        self.assertEqual(snapshot(desk.desk)["remeasure_revocations"],
                         [{"request": "req-1", "reason": "media-degraded"}])
        # 旧核准仍能回读实际用过的证据（历史结果）。
        verdict = next(row for row in snapshot(desk.desk)["verdicts"]
                       if row["review_case"] == "valve-case" and row["verdict"] == "review_accepted")
        self.assertEqual(verdict["evidence_seal"], approved["seal"])
        historical = remeasure_status(desk.custody, "req-1")
        self.assertEqual(historical["revoked_reason"], "media-degraded")
        self.assertEqual((historical["seal"], historical["original"], historical["encoded"]),
                         (approved["seal"], ORIGINAL, ENCODED))
        # 仅有继续的独立重采才可改变新案。
        notice2 = desk.request_remeasurement("req-2")
        desk.send("custody", "evidence.remeasure_capture", "remeasurement_captured",
                  request="req-2", actor="recorder-2", original=ORIGINAL, encoded=ENCODED)
        completed2 = desk.send("custody", "evidence.remeasure_complete", "remeasurement_completed",
                               request="req-2", actor="recorder-2")
        desk.send("desk", "evidence.remeasure_notice", "remeasurement_notice_registered",
                  notice=desk.deliver("notice2.json", notice2), custody=str(desk.custody_path))
        desk.send("desk", "evidence.remeasure_admit", "remeasurement_admitted",
                  delivery=desk.deliver("delivery2.json", completed2["delivery"]), custody=str(desk.custody_path))
        approved2 = desk.send("desk", "review.decide", "review_accepted", case="valve-case-2", actor="auditor",
                              remeasurement="req-2")
        # 新旧正常读取分别给出实际当前与历史结果。
        current = remeasure_status(desk.custody, "req-2")
        self.assertIsNone(current["revoked_reason"])
        self.assertEqual(current["seal"], approved2["seal"])
        self.assertNotEqual(current["seal"], historical["seal"])
        desk.verify()


class Vertical(DeskCase):
    def test_one_axis_breach_blocks_high_risk_before_witness_check(self):
        outcomes = self.load("demo",end=15)
        self.assertEqual(outcomes[11]["reason"], "witness_required")
        self.assertEqual(outcomes[12]["exceeded"], ["time"])
        self.assertEqual(outcomes[14]["reason"], "native_roundtrip_required")
        self.assertEqual(len(self.state("witnesses")), 0)
        budget = next(row for row in self.state("assessment_axes") if row["review_case"] == "fast-clock" and row["axis"] == "time")
        self.assertEqual(budget["magnitude"], "400")
        self.verify()

    def test_high_risk_native_round_trip_restores_all_source_fields(self):
        events = self.load("demo",end=14)
        result = events[-1]
        self.assertEqual(result["mode"], "native_roundtrip")
        self.assertEqual(result["encoded"], {"pressure":240,"time":11,"state":"STOP"})
        job = next(row for row in self.state("transcodes") if row["id"] == "vessel-b")
        self.assertEqual(result["reconstructed_hash"], job["original_hash"])
        self.assertIsNone(next(row for row in self.state("verdicts") if row["review_case"] == "secure")["witness"])
        self.verify()

    def test_revoked_or_wrong_evidence_holds_until_independent_replacement_after_restart(self):
        results = self.load("demo",end=23)
        self.assertEqual(results[18]["reason"], "witness_binding_mismatch")
        self.assertEqual(results[-1]["reason"], "revoked_witness")
        self.reopen()
        results = self.load("demo",start=23)
        self.assertEqual(results[1]["reason"], "witness_authority_missing")
        self.assertEqual(results[-1]["mode"], "witness_roundtrip")
        self.assertEqual(results[-1]["encoded"], {"pressure":2,"time":2,"state":"OK"})
        verdicts = sorted((r for r in self.state('verdicts') if r['review_case'] == 'supervise'),
                          key=lambda row: row['number'])
        self.assertEqual([v["verdict"] for v in verdicts], ["review_held"]*4+["review_accepted"])
        self.assertEqual((verdicts[-1]["witness"],verdicts[-1]["evidence_seal"]), ("backup-seal",results[0]["seal"]))
        self.verify()

    def test_two_independently_authorized_profiles_accept_same_source_with_different_safe_words(self):
        self.load("demo",end=1)
        original = {"pressure":2400,"time":1100,"state":"BYPASS"}
        for name, owner, reviewer, steward, mode, direction, expected, pressure_budget in (
                ("monitoring","quality","control","warehouse","floor","no_over",{"pressure":2,"time":1,"state":"OK"},"400"),
                ("safety-valve","safety","inspector","evidence-office","ceil","no_under",{"pressure":3,"time":2,"state":"OK"},"600")):
            with self.subTest(name=name):
                self.send("codec.install", "profile_installed", profile=name, actor="encoder", source_unit="Pa", target_unit="kPa",
                          source_epoch_us=1000000,target_epoch_us=999500,source_tick="us",target_tick="ms",rounding=mode,
                          target_min=-1000,target_max=1000,enums=[{"source":"NORMAL","target":"OK","representative":True},
                                                                {"source":"BYPASS","target":"OK","representative":False}])
                result = self.send("codec.encode", "encoded_with_loss", id=name, profile=name, actor="encoder", risk="high",
                                   payload=original)
                self.assertEqual(result["encoded"], expected)
                self.send("review.policy", "review_policy_installed", policy=name, actor=owner, reviewer=reviewer,
                          profile=name, pressure_max_pa=pressure_budget,time_max_us=600,enum_max=1,direction=direction,
                          roundtrip="witness_allowed")
                self.send("review.file", "review_opened", case=name, policy=name, actor=owner, transcode=name)
                self.send("evidence.vault", "vault_registered", vault=name, actor=steward)
                self.send("evidence.capture", "witness_captured", vault=name, witness=name, subject=name, profile=name, actor=steward,
                          original=original, encoded=expected)
                self.send("evidence.grant", "witness_access_granted", witness=name, actor=steward, recipient=reviewer)
                final = self.send("review.decide", "review_accepted", case=name, actor=reviewer, witness=name)
                self.assertEqual(final["encoded"], expected)
        self.assertEqual(len({row["original_hash"] for row in self.state("transcodes")}),1)
        self.assertEqual(len({row["encoded_hash"] for row in self.state("transcodes")}),2)
        self.send("review.file", "review_profile_mismatch", case="bad", policy="safety-valve", actor="safety", transcode="monitoring")
        self.verify()


class Replay(DeskCase):
    def test_erasing_materialized_witness_grant_breaks_audit(self):
        self.load("demo")
        self.verify()
        result = self.corrupt("DELETE FROM witness_grants WHERE witness='backup-seal'")
        self.assertIn({"kind":"business_state","table":"witness_grants","actual_rows":2,"expected_rows":3}, result)

    def test_altered_input_and_decision_detected_independently(self):
        self.load("demo")
        result = self.corrupt("UPDATE command_journal SET input=replace(input,'damaged-media','dropped') WHERE operation='evidence.revoke'")
        self.assertIn("command_integrity", {d["kind"] for d in result})
        self.assertIn("decision", {d["kind"] for d in result})
        self.assertIn("witnesses", {d.get("table") for d in result})
        result = self.corrupt("UPDATE command_journal SET outcome='{}' WHERE position=1")
        self.assertTrue(any(d.get("position") == 1 and d["kind"] == "decision" for d in result))

    def test_confused_deputy_cannot_self_certify_reverse_even_with_correct_values(self):
        self.load("demo", end=12)
        payload = {"pressure":2400,"time":1100,"state":"BYPASS"}
        encoded = {"pressure":2,"time":2,"state":"OK"}
        for steward in ("encoder", "supervisor", "separate"):
            self.send("evidence.vault", "vault_registered", vault=steward, actor=steward)
            self.send("evidence.capture", "witness_captured", witness=steward, vault=steward, actor=steward,
                      profile="compact", subject="vessel-a", original=payload, encoded=encoded)
            self.send("evidence.grant", "witness_access_granted", witness=steward, actor=steward, recipient="auditor")
        for steward in ("encoder","supervisor"):
            outcome = self.send("review.decide", "review_held", case="supervise", actor="auditor", witness=steward)
            self.assertEqual(outcome["reason"], "witness_authority_missing")
        valid = self.send("review.decide", "review_accepted", case="supervise", actor="auditor", witness="separate")
        self.assertEqual(valid["mode"], "witness_roundtrip")
        self.verify()
