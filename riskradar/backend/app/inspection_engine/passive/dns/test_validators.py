"""Focused unit tests for passive DNS validators and DNSSEC semantics."""
from .dnssec import summarize_dnssec
from .models import DNSRecordEvidence
from .normalization import normalize_domain
from .validators import validate_dmarc, validate_records, validate_spf


def record(kind, value, resolver="1.1.1.1", authenticated=False):
    return DNSRecordEvidence(
        record_type=kind, values=[value], rcode="NOERROR", resolver=resolver,
        authenticated_data=authenticated,
    )


def test_domain_normalization():
    assert normalize_domain("Example.COM.") == "example.com"


def test_rejects_ip_url_and_single_label():
    for value in ("127.0.0.1", "https://example.com", "localhost"):
        try:
            normalize_domain(value)
        except ValueError:
            continue
        raise AssertionError(f"Expected invalid domain: {value}")


def test_spf_hard_fail():
    assert validate_spf("v=spf1 include:mail.example -all").status == "pass"


def test_spf_soft_fail_is_warning():
    assert validate_spf("v=spf1 ~all").status == "warning"


def test_spf_multiple_records_is_error():
    assert validate_spf("v=spf1 -all", ["v=spf1 -all", "v=spf1 ~all"]).status == "error"


def test_spf_missing_is_warning():
    assert validate_spf(None).status == "warning"


def test_dmarc_enforcement_policy():
    assert validate_dmarc("v=DMARC1; p=reject").status == "pass"


def test_dmarc_monitoring_is_warning():
    assert validate_dmarc("v=DMARC1; p=none").status == "warning"


def test_dmarc_duplicate_tag_is_error():
    assert validate_dmarc("v=DMARC1; p=reject; p=none").status == "error"


def test_invalid_mx_value_is_reported():
    results = validate_records([record("MX", "not-an-mx")])
    assert any(item.check == "mx_format" and item.status == "error" for item in results)


def test_invalid_caa_tag_is_reported():
    results = validate_records([record("CAA", "0 invalid-tag ca.example")])
    assert any(item.check == "caa_format" and item.status == "warning" for item in results)


def test_dnssec_ad_signal_is_separate_from_record_presence():
    records = [
        record("DNSKEY", "example DNSKEY", "8.8.8.8", authenticated=True),
        record("RRSIG", "example RRSIG", "8.8.8.8", authenticated=True),
        record("DNSKEY", "example DNSKEY", "1.1.1.1", authenticated=True),
        record("RRSIG", "example RRSIG", "1.1.1.1", authenticated=True),
    ]
    result = summarize_dnssec(records)
    assert result["configured"] is True
    assert result["validated"] is True
    assert result["validation_status"] == "validated_by_recursive_resolver"


def test_dnssec_presence_without_ad_is_indeterminate():
    result = summarize_dnssec([record("DNSKEY", "example DNSKEY")])
    assert result["configured"] is True
    assert result["validated"] is None
    assert result["validation_status"] == "indeterminate"



def test_valid_srv_record_shape():
    results = validate_records([record("SRV", "10 20 5060 sip.example.com.")])
    assert not any(item.check == "srv_format" for item in results)


def test_invalid_srv_record_shape():
    results = validate_records([record("SRV", "priority weight port")])
    assert any(item.check == "srv_format" and item.status == "error" for item in results)


def test_valid_tlsa_record_shape():
    results = validate_records([record("TLSA", "3 1 1 aabbccdd")])
    assert not any(item.check == "tlsa_format" for item in results)


def test_invalid_ds_record_shape():
    results = validate_records([record("DS", "not-a-keytag 8 2 xyz")])
    assert any(item.check == "ds_format" and item.status == "error" for item in results)


def test_dmarc_version_tag_must_be_first():
    assert validate_dmarc("p=reject; v=DMARC1").status == "error"


def test_spf_all_mechanism_must_be_last():
    assert validate_spf("v=spf1 -all include:example.com").status == "error"



def test_single_dnssec_ad_signal_is_not_enough_for_confirmed_status():
    result = summarize_dnssec([
        record("DNSKEY", "example DNSKEY", "8.8.8.8", authenticated=True),
    ])
    assert result["validated"] is None
    assert result["validation_status"] == "indeterminate"
