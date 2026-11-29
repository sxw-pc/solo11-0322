from . import codec, evidence, review

SUBSYSTEMS = {
    "codec": {"install": codec.install, "encode": codec.encode},
    "evidence": {"vault": evidence.vault, "capture": evidence.capture, "grant": evidence.grant,
                 "revoke": evidence.revoke,
                 "remeasure_accept": evidence.remeasure_accept, "remeasure_capture": evidence.remeasure_capture,
                 "remeasure_close": evidence.remeasure_close, "remeasure_complete": evidence.remeasure_complete,
                 "remeasure_revoke": evidence.remeasure_revoke, "remeasure_notice": evidence.remeasure_notice,
                 "remeasure_admit": evidence.remeasure_admit, "remeasure_revocation": evidence.remeasure_revocation},
    "review": {"policy": review.policy, "file": review.file, "external": review.external, "decide": review.decide},
}
