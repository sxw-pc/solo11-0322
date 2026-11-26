from tests.support import DeskCase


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
