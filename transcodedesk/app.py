from . import codec, evidence, review

SUBSYSTEMS = {
    "codec": {"install": codec.install, "encode": codec.encode},
    "evidence": {"vault": evidence.vault, "capture": evidence.capture, "grant": evidence.grant, "revoke": evidence.revoke},
    "review": {"policy": review.policy, "file": review.file, "external": review.external, "decide": review.decide},
}
