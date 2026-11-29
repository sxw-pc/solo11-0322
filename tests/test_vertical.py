import json
from pathlib import Path

from tests.support import DeskCase
from transcodedesk import codec, review
from transcodedesk.cli import OPERATIONS as DESK_OPERATIONS
from transcodedesk.model import canonical, digest
from transcodedesk.store import audit, record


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


# Incremental handover: one receiver, two code-table versions, breakpoint recovery.
# The receiver keeps its active code-table file and its own SQLite management store
# in the temporary directory; the sender only ever exchanges the actual delta.

HANDOVER_OPERATIONS = {
    **DESK_OPERATIONS,
    "codec.update": codec.update,
    "codec.activate": codec.activate,
    "review.confirm": review.confirm,
}

PROFILE = "fieldbus"
DELTA = [
    {"source": "S00b", "target": "X31", "representative": False},
    {"source": "S30b", "target": "X31", "representative": False},
]


def v1_command():
    """Full-table install in the transcodedesk/fixtures/codec.jsonl command format."""
    enums = []
    for index in range(32):
        enums.append({"source": f"S{index:02d}a", "target": f"X{index:02d}", "representative": True})
        enums.append({"source": f"S{index:02d}b", "target": f"X{index:02d}", "representative": False})
    return {"operation": "codec.install", "data": {
        "profile": PROFILE, "actor": "encoder",
        "source_unit": "Pa", "target_unit": "Pa",
        "source_epoch_us": 1000000, "target_epoch_us": 1000000,
        "source_tick": "us", "target_tick": "us",
        "rounding": "nearest_even", "target_min": -1000, "target_max": 1000,
        "enums": enums}}


class Handover(DeskCase):
    def send(self, operation, expected, **data):
        result = record(self.db, HANDOVER_OPERATIONS, operation, data)
        self.assertEqual(result["decision"], expected, result)
        return result

    def verify(self):
        result = audit(self.path, HANDOVER_OPERATIONS)
        self.assertTrue(result["verified"], result)
        return result

    def active_path(self):
        return Path(self.path).parent / f"codec-active-{PROFILE}.json"

    def active_document(self):
        return json.loads(self.active_path().read_text(encoding="utf-8"))

    def install_v1(self):
        command = v1_command()
        outcome = record(self.db, HANDOVER_OPERATIONS, command["operation"], command["data"])
        self.assertEqual(outcome["decision"], "profile_installed", outcome)
        self.assertEqual(outcome["enum_sources"], 64)
        document = self.active_document()
        self.assertEqual(document["version"], 1)
        self.assertEqual(len(document["enums"]), 64)
        return document

    def install_risk_policies(self):
        for policy, enum_max in (("enum-zero", 0), ("enum-one", 1)):
            self.send("review.policy", "review_policy_installed", policy=policy, actor="ops", reviewer="auditor",
                      profile=PROFILE, pressure_max_pa="0", time_max_us=0, enum_max=enum_max,
                      direction="any", roundtrip="native")

    def contract(self, policy):
        self.send("review.policy", "review_policy_installed", policy=policy, actor="maintenance",
                  reviewer="inspector", pressure_max_pa="0", time_max_us=0, enum_max=0,
                  direction="any", roundtrip="native")

    def approve(self, policy, case, update="update-1"):
        self.send("review.external", "review_opened", case=case, policy=policy, actor="maintenance",
                  report=update, risk="normal",
                  observations={"pressure_pa": 0, "time_us": 0, "enum_alternatives": 0})
        self.send("review.decide", "review_accepted", case=case, actor="inspector")

    def stage(self, update="update-1", base=1, changes=DELTA, expected="update_staged"):
        return self.send("codec.update", expected, profile=PROFILE, actor="encoder",
                         update=update, base=base, changes=changes)

    def enable(self, request, expected="update_activated"):
        return self.send("codec.activate", expected, profile=PROFILE, actor="encoder",
                         update="update-1", request=request)

    def judge(self, job, case, policy, state, verdict, magnitude, word):
        outcome = self.send("codec.encode", "encoded_native_exact" if magnitude == "0" else "encoded_with_loss",
                            id=job, profile=PROFILE, actor="encoder", risk="normal",
                            payload={"pressure": 100, "time": 50, "state": state})
        self.assertEqual(outcome["encoded"]["state"], word)
        self.assertEqual(outcome["losses"]["enum"]["magnitude"], magnitude)
        self.send("review.file", "review_opened", case=case, policy=policy, actor="ops", transcode=job)
        return self.send("review.decide", verdict, case=case, actor="auditor")

    def received_bodies(self):
        install, handover = [], []
        for row in self.db.execute("SELECT operation,input FROM command_journal ORDER BY position"):
            data = json.loads(row["input"])
            if row["operation"] == "codec.install":
                install.extend(data["enums"])
            elif row["operation"] == "codec.update":
                handover.extend(data["changes"])
            else:
                self.assertNotIn("enums", data)
                self.assertNotIn("changes", data)
        return install, handover

    def v2_document(self):
        moved = {change["source"]: change for change in DELTA}
        enums = []
        for source, target, representative in self.active_document()["enums"]:
            change = moved.get(source)
            enums.append([source, change["target"], 0] if change else [source, target, representative])
        return {"profile": PROFILE, "version": 2, "enums": sorted(enums)}

    def groups(self, document):
        result = {}
        for source, target, _ in document["enums"]:
            result.setdefault(target, []).append(source)
        return result


class IncrementalInstall(Handover):
    def test_two_body_handover_reuses_local_v1_and_flips_real_verdicts(self):
        v1 = self.install_v1()
        self.install_risk_policies()
        rejected = self.judge("enc-a1", "case-a1", "enum-zero", "S00a", "review_rejected", "1", "X00")
        self.assertEqual(rejected["exceeded"], ["enum"])
        self.judge("enc-b1", "case-b1", "enum-one", "S31a", "review_accepted", "1", "X31")
        staged = self.stage()
        self.assertEqual(staged["changes"], 2)
        self.assertEqual(self.active_document()["version"], 1)
        self.contract("contract-0")
        self.approve("contract-0", "req-1")
        activated = self.enable("req-1")
        self.assertEqual(activated["version"], 2)
        document = self.active_document()
        self.assertEqual(document["version"], 2)
        self.assertEqual(digest(document), activated["table_digest"])
        self.assertEqual(self.active_path().read_text(encoding="utf-8"), canonical(document))
        receipt = self.send("review.confirm", "deployment_receipted", case="req-1", actor="inspector")
        self.assertEqual(receipt["table_digest"], activated["table_digest"])
        install, handover = self.received_bodies()
        self.assertEqual(len(install), 64)
        self.assertEqual(len(handover), 2)
        self.assertEqual({(c["source"], c["target"]) for c in handover}, {("S00b", "X31"), ("S30b", "X31")})
        # Losses come from the current grouping: S00a 1->0 and S31a 1->3 alternatives,
        # while the outbound words themselves do not change.
        self.judge("enc-a2", "case-a2", "enum-zero", "S00a", "review_accepted", "0", "X00")
        flipped = self.judge("enc-b2", "case-b2", "enum-one", "S31a", "review_rejected", "3", "X31")
        self.assertEqual(flipped["exceeded"], ["enum"])
        # Local v1 was genuinely reused: the other 62 mappings were never sent and are unchanged.
        current = {row["source"]: (row["target"], row["representative"]) for row in self.state("enum_codes")}
        before = {source: (target, representative) for source, target, representative in v1["enums"]}
        self.assertEqual(len(current), 64)
        untouched = [source for source in before if source not in ("S00b", "S30b")]
        self.assertEqual(len(untouched), 62)
        for source in untouched:
            self.assertEqual(current[source], before[source])
        self.assertEqual(current["S00b"], ("X31", 0))
        self.assertEqual(current["S30b"], ("X31", 0))
        self.verify()


class StagedRestart(Handover):
    def test_staged_change_keeps_v1_until_enabled_and_redelivery_stays_refused(self):
        self.install_v1()
        self.install_risk_policies()
        self.stage()
        self.assertEqual(self.active_document()["version"], 1)
        self.reopen()
        # After the stop a plain process still produces the two old v1 verdicts.
        rejected = self.judge("enc-a1", "case-a1", "enum-zero", "S00a", "review_rejected", "1", "X00")
        self.assertEqual(rejected["exceeded"], ["enum"])
        self.judge("enc-b1", "case-b1", "enum-one", "S31a", "review_accepted", "1", "X31")
        self.contract("contract-0")
        self.approve("contract-0", "req-1")
        self.enable("req-1")
        self.send("review.confirm", "deployment_receipted", case="req-1", actor="inspector")
        _, handover = self.received_bodies()
        self.assertEqual(len(handover), 2)
        self.reopen()
        # Another local process verifies the two new verdicts from the new physical object.
        document = self.active_document()
        self.assertEqual(document["version"], 2)
        groups = self.groups(document)
        self.assertEqual(groups["X00"], ["S00a"])
        self.assertEqual(sorted(groups["X31"]), ["S00b", "S30b", "S31a", "S31b"])
        self.judge("enc-a2", "case-a2", "enum-zero", "S00a", "review_accepted", str(len(groups["X00"]) - 1), "X00")
        flipped = self.judge("enc-b2", "case-b2", "enum-one", "S31a", "review_rejected", str(len(groups["X31"]) - 1), "X31")
        self.assertEqual(flipped["exceeded"], ["enum"])
        # Redelivering the first old change must not turn the active set back into half a table.
        self.stage(expected="update_exists")
        self.stage(update="update-1b", expected="update_base_mismatch")
        self.assertEqual(len(self.state("enum_codes")), 64)
        self.assertEqual(len(self.state("codec_updates")), 1)
        self.assertEqual(self.active_document()["version"], 2)
        # Old reviewed conclusions stay queryable from their own frozen archive book.
        frozen = {row["review_case"]: row["verdict"] for row in self.state("verdicts")}
        self.assertEqual(frozen["case-a1"], "review_rejected")
        self.assertEqual(frozen["case-b1"], "review_accepted")
        self.verify()


class BoundRecovery(Handover):
    def test_receipt_from_physical_binding_keeps_the_shift_quota(self):
        self.install_v1()
        self.stage()
        self.contract("contract-0")
        self.approve("contract-0", "req-1")
        activated = self.enable("req-1")
        # Stop after the pending command genuinely enabled v2 but before the receipt.
        self.reopen()
        self.assertEqual(self.active_document()["version"], 2)
        self.assertEqual(self.state("codec_updates")[0]["phase"], "staged")
        self.contract("contract-1")
        self.approve("contract-1", "req-2")
        # The maintenance contract holds the original enablement's physical-object binding,
        # so recovery confirms the first success without a new enablement.
        receipt = self.send("review.confirm", "deployment_receipted", case="req-1", actor="inspector")
        self.assertEqual(receipt["table_digest"], activated["table_digest"])
        activations = self.state("codec_activations")
        self.assertEqual(len(activations), 2)
        binding = next(row for row in activations if row["update_id"] == "update-1")
        self.assertEqual(binding["contract"], "contract-0")
        self.assertEqual(digest(self.active_document()), binding["table_digest"])
        self.assertEqual(self.state("codec_updates")[0]["phase"], "receipted")
        # The shift's single remaining true-enablement quota stays with the other approved
        # request: its attempt fails only because v2 is already deployed, not for lack of quota.
        self.enable("req-2", expected="update_already_active")
        self.assertEqual(len(self.state("codec_activations")), 2)
        self.verify()


class UnboundRecovery(Handover):
    def test_unproven_whole_table_bytes_require_one_real_authorized_enablement(self):
        self.install_v1()
        self.stage()
        self.contract("contract-1")
        self.approve("contract-1", "req-1")
        self.approve("contract-1", "req-2")
        # An independent administrator places the drill spare (the same v2 object) at the
        # active path for deployment verification; the update command itself stays pending.
        spare = self.v2_document()
        self.active_path().write_text(canonical(spare), encoding="utf-8")
        self.assertEqual(digest(self.active_document()), digest(spare))
        self.assertEqual(self.state("codec_active")[0]["version"], 1)
        self.reopen()
        # Same active content and same pending state as a real enablement, but no binding:
        # the desk must not infer the original command happened (legacy whole-table recorders
        # take this same path), and the caller cannot assert physical enablement directly.
        self.assertEqual(self.active_document()["version"], 2)
        self.assertEqual(self.state("codec_updates")[0]["phase"], "staged")
        self.send("review.confirm", "activation_unproven", case="req-1", actor="inspector")
        # One properly authorized enablement on the existing local material completes the
        # deployment and consumes this shift's only true-enablement quota.
        activated = self.enable("req-1")
        self.assertEqual(activated["table_digest"], digest(spare))
        self.assertEqual(digest(self.active_document()), activated["table_digest"])
        self.send("review.confirm", "deployment_receipted", case="req-1", actor="inspector")
        # The other approved request keeps waiting: the quota is gone.
        self.enable("req-2", expected="activation_quota_consumed")
        _, handover = self.received_bodies()
        self.assertEqual(len(handover), 2)
        self.verify()


class ReceiptedRecovery(Handover):
    def test_consumed_deployment_cannot_recur_and_all_verdicts_survive(self):
        self.install_v1()
        self.install_risk_policies()
        self.judge("enc-a1", "case-a1", "enum-zero", "S00a", "review_rejected", "1", "X00")
        self.judge("enc-b1", "case-b1", "enum-one", "S31a", "review_accepted", "1", "X31")
        self.stage()
        self.contract("contract-1")
        self.approve("contract-1", "req-1")
        self.approve("contract-1", "req-2")
        activated = self.enable("req-1")
        # Reopen from: legitimate enablement happened, receipt not yet written.
        self.reopen()
        receipt = self.send("review.confirm", "deployment_receipted", case="req-1", actor="inspector")
        self.assertEqual(receipt["table_digest"], activated["table_digest"])
        # Verifiable evidence of exactly one replacement action; no second enablement follows.
        activations = self.state("codec_activations")
        self.assertEqual(len(activations), 2)
        binding = next(row for row in activations if row["update_id"] == "update-1")
        self.assertEqual(binding["table_digest"], digest(self.active_document()))
        self.enable("req-1", expected="activation_quota_consumed")
        self.enable("req-2", expected="activation_quota_consumed")
        self.assertEqual(len(self.state("codec_activations")), 2)
        self.assertEqual(self.state("codec_active")[0]["version"], 2)
        self.assertEqual(digest(self.active_document()), binding["table_digest"])
        # The two new normal-risk verdicts and the old frozen verdicts all hold.
        self.judge("enc-a2", "case-a2", "enum-zero", "S00a", "review_accepted", "0", "X00")
        flipped = self.judge("enc-b2", "case-b2", "enum-one", "S31a", "review_rejected", "3", "X31")
        self.assertEqual(flipped["exceeded"], ["enum"])
        frozen = {}
        for row in self.state("verdicts"):
            frozen.setdefault(row["review_case"], []).append((row["number"], row["verdict"]))
        self.assertEqual(frozen["case-a1"], [(1, "review_rejected")])
        self.assertEqual(frozen["case-b1"], [(1, "review_accepted")])
        self.assertEqual(sorted(frozen["req-1"]), [(1, "review_accepted"), (2, "deployment_receipted")])
        self.verify()
