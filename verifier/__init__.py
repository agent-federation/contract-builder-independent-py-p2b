"""Independent PAP v0.1 Phase 2b verifier."""

VERIFIER_ID = "pap.verifier.independent-python-p2b"
VERIFIER_VERSION = "0.1.0"
PAP_VERSION = "0.1"
REPORT_VERSION = "0.1"

DIGEST_CHECK = "pap.check.digest-integrity/1"
QUOTE_CHECK = "pap.check.source-quote/1"
RELATION_CHECK = "pap.check.relation-consistency/1"
SUPPORTED_CHECKS = (DIGEST_CHECK, QUOTE_CHECK, RELATION_CHECK)
