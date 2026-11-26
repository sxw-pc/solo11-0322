from fractions import Fraction

from tests.support import DeskCase
from transcodedesk.wire import quantize


class Codec(DeskCase):
    def test_independent_codec_applies_exact_quantities_and_rejects_invalid_profile_or_packet(self):
        outcomes = self.load("codec")
        self.assertEqual([o["decision"] for o in outcomes], ["profile_installed", "enum_reverse_ambiguous",
                         "unknown_source_enum", "encoded_with_loss", "target_overflow"])
        loss = outcomes[3]["losses"]
        self.assertEqual(outcomes[3]["encoded"], {"pressure":2,"time":2,"state":"OK"})
        self.assertEqual(outcomes[3]["native_reverse"], {"pressure":2000,"time":1500,"state":"NORMAL"})
        self.assertEqual([loss[axis]["signed_error"] for axis in ("pressure","time","enum")], ["-400","400","1"])
        self.assertEqual(len(self.state("transcodes")), 1)
        self.verify()

    def test_signed_ties_and_non_aligned_epoch_use_exact_fraction(self):
        for numerator, answer in ((-7,-4),(-5,-2),(-3,-2),(-1,0),(1,0),(3,2),(5,2),(7,4)):
            with self.subTest(numerator=numerator):
                self.assertEqual(quantize(Fraction(numerator,2),"nearest_even"), answer)
        self.assertEqual(quantize(Fraction(-1,3),"floor"), -1)
        self.assertEqual(quantize(Fraction(-1,3),"ceil"), 0)
        self.load("codec",end=1)
        result = self.send("codec.encode", "encoded_with_loss", id="a", profile="compact", actor="encoder", risk="normal",
                           payload={"pressure":-2500,"time":-1000,"state":"ISOLATED"})
        self.assertEqual(result["encoded"], {"pressure":-2,"time":0,"state":"STOP"})
        self.assertEqual(result["losses"]["pressure"]["signed_error"], "500")
        self.assertEqual(result["losses"]["time"]["signed_error"], "500")
        self.verify()

    def test_enum_collision_counts_even_if_native_representative_matches(self):
        self.load("codec",end=1)
        source = {"pressure":1000,"time":500,"state":"NORMAL"}
        result = self.send("codec.encode", "encoded_with_loss", id="ambiguous", profile="compact", actor="encoder",
                           risk="high", payload=source)
        self.assertEqual(result["native_reverse"], source)
        self.assertEqual(result["losses"]["enum"]["magnitude"], "1")
        self.assertFalse(self.state("transcodes")[0]["native_exact"])
        self.verify()

    def test_fractional_pressure_is_persisted_without_coercion(self):
        self.send("codec.install", "profile_installed", profile="milli", actor="engineer", source_unit="mPa",
                  target_unit="Pa", source_epoch_us=0, target_epoch_us=0, source_tick="s", target_tick="s",
                  rounding="nearest_even", target_min=-1000, target_max=1000,
                  enums=[{"source":"ON","target":"active","representative":True}])
        result = self.send("codec.encode", "encoded_with_loss", id="tiny", profile="milli", actor="engineer", risk="normal",
                           payload={"pressure":1234,"time":-5,"state":"ON"})
        self.assertEqual(result["losses"]["pressure"]["signed_error"], "-117/500")
        self.assertEqual(result["native_reverse"]["pressure"], 1000)
        self.send("codec.encode", "invalid_integer", id="bad", profile="milli", actor="engineer", risk="normal",
                  payload={"pressure":True,"time":-5,"state":"ON"})
        self.verify()


class Custody(DeskCase):
    def test_standalone_capture_grant_and_revocation_keep_original_evidence(self):
        outcomes = self.load("evidence")
        self.assertEqual([o["decision"] for o in outcomes], ["vault_registered","custody_authority_required",
                         "witness_captured","independent_recipient_required","witness_access_granted",
                         "witness_revoked","witness_already_revoked"])
        fact = self.state("witnesses")[0]
        self.assertEqual(fact["seal"], outcomes[2]["seal"])
        self.assertEqual(fact["revoked_reason"], "damaged-media")
        self.assertEqual(self.state("witness_grants")[0]["recipient"], "auditor")
        self.verify()

    def test_forged_custody_and_duplicate_witness_are_rejected(self):
        self.load("evidence",end=3)
        args = dict(vault="locker", witness="carrier", actor="custodian", subject="other", profile="compact",
                    original={"pressure":1,"time":2,"state":"a"}, encoded={"pressure":2,"time":3,"state":"x"})
        self.send("evidence.capture", "witness_exists", **args)
        self.send("evidence.grant", "custody_authority_required", witness="carrier", actor="encoder", recipient="auditor")
        self.send("evidence.revoke", "custody_authority_required", witness="carrier", actor="auditor", reason="x")
        self.assertEqual(self.state("witnesses")[0]["subject"], "peer")
        self.verify()


class Review(DeskCase):
    def test_external_reviews_can_bound_normal_losses_but_never_certify_high_risk(self):
        results = self.load("review")
        self.assertEqual(results[2]["mode"], "bounded_loss")
        self.assertEqual(results[4]["exceeded"], ["time"])
        self.assertEqual(results[6]["reason"], "external_roundtrip_unavailable")
        self.send("review.decide", "review_already_final", case="lab-ok", actor="auditor")
        self.verify()

    def test_loss_axes_and_direction_cannot_offset_one_another(self):
        self.send("review.policy", "review_policy_installed", policy="positive", actor="owner", reviewer="checker",
                  pressure_max_pa="1/2", time_max_us=0, enum_max=0, direction="no_under", roundtrip="native")
        readings = {"pressure_pa":"-1/2","time_us":0,"enum_alternatives":1}
        self.send("review.external", "review_opened", case="field", policy="positive", actor="owner", report="external",
                  risk="normal", observations=readings)
        self.send("review.decide", "review_authority_required", case="field", actor="owner")
        outcome = self.send("review.decide", "review_rejected", case="field", actor="checker")
        self.assertEqual(outcome["exceeded"], ["enum","pressure_direction"])
        self.send("review.policy", "independent_reviewer_required", policy="bad", actor="owner", reviewer="owner",
                  pressure_max_pa="0", time_max_us=0, enum_max=0, direction="any", roundtrip="native")
        self.verify()
