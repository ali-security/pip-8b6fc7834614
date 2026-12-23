"""Tests for the CA bundle shipped with pip's vendored certifi."""

from __future__ import annotations

import hashlib
import os
import ssl
import sys

import pytest

from pip._vendor import certifi

# SHA-256 fingerprint of "emSign ECC Root CA - G3", distrusted (CVE-2026-133949).
EMSIGN_ECC_ROOT_CA_G3_SHA256 = (
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
)

# Number of certificates in the pip 24.0 bundle, minus the removed root.
EXPECTED_CERT_COUNT = 141 - 1


def _bundle_der_certs() -> list[bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=certifi.where())
    return ctx.get_ca_certs(binary_form=True)


def test_emsign_ecc_root_ca_g3_removed() -> None:
    fingerprints = {hashlib.sha256(der).hexdigest() for der in _bundle_der_certs()}
    assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in fingerprints


def test_bundle_loads_with_expected_cert_count() -> None:
    assert len(_bundle_der_certs()) == EXPECTED_CERT_COUNT


def test_pem_cert_count_matches_loaded_count() -> None:
    content = certifi.contents()
    assert "emSign ECC Root CA - G3" not in content
    assert content.count("-----BEGIN CERTIFICATE-----") == EXPECTED_CERT_COUNT


# Ported from upstream certifi/tests/test_certify.py (pip does not vendor
# certifi's tests).
def test_cabundle_exists() -> None:
    assert os.path.exists(certifi.where())


def test_read_contents() -> None:
    content = certifi.contents()
    assert "-----BEGIN CERTIFICATE-----" in content


# The released wheel ships certifi's py.typed, but the Python 3.7 test session
# installs pip from an sdist built with setuptools <= 68 (the newest on 3.7),
# which only auto-includes py.typed from setuptools 69 on; package-data limits
# pip._vendor.certifi to "*.pem", so that test install lacks the file.
@pytest.mark.skipif(
    sys.version_info < (3, 8),
    reason="setuptools on Python 3.7 does not install certifi's py.typed",
)
def test_py_typed_exists() -> None:
    assert os.path.exists(os.path.join(os.path.dirname(certifi.__file__), "py.typed"))
