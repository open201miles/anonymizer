# SPDX-License-Identifier: MIT
"""Synthetic profiles only. No documents, file stores or identity lookups."""

from copy import deepcopy

import pytest

from anonymizer_modul import AnonymProfile, core


def profile(mappings):
    return AnonymProfile("test", "", "", mappings)


def test_same_pair_in_two_categories_is_idempotent_and_does_not_change_profile():
    data = {"one": {"Alpha": "Alias1"}, "two": {"Alpha": "Alias1", "Beta": "Alias12"}}
    original = deepcopy(data)
    assert profile(data).validate_reverse_mapping() is None
    assert data == original


@pytest.mark.parametrize("data", [
    {},
    {"one": {}},
    {"one": None},
    {"one": {"Alpha": None}},
    {"one": {"Alpha": " "}},
    {"one": {"": "Alias1"}},
    {"one": {"Alpha": "Alias1", "Beta": "Alias1"}},
    {"one": {"Alpha": "Alias1"}, "two": {"Beta": "Alias1"}},
    {"one": {"Alpha": "Alias1"}, "two": {"Alpha": "Alias2"}},
    {"one": {"Alpha": "Alias1", "Alias1": "Alias2"}},
    {"one": {"Alpha": "Alpha"}},
    {"one": {"Alpha": "Alias1", "Beta": "Alias1 Zwei"}},
    {"one": {"Alpha": "Alias1", "Beta Alias1": "Alias2"}},
    {"one": {"Alpha": "[ID_001_ANON]"}},
    {"one": {"Alpha": "Alias@example.test", "Beta": "alias@example.test"}},
    {"one": {"A@example.test": "Alias1", "a@example.test": "Alias2"}},
])
def test_ambiguous_or_unusable_mapping_is_rejected_without_values(data):
    with pytest.raises((TypeError, ValueError)) as exc:
        profile(data).validate_reverse_mapping()
    assert str(exc.value) == "invalid reverse mapping"


def test_plain_words_are_case_sensitive_like_the_existing_replacement():
    profile({"one": {"Alpha": "Alias", "Beta": "alias"}}).validate_reverse_mapping()


def test_generated_two_part_name_is_consistent_in_both_directions(monkeypatch):
    monkeypatch.setattr(core.DocumentAnonymizer, "_load_global_whitelist", lambda self: {})
    monkeypatch.setattr(core, "_generate_tarnname", lambda **kwargs: "Delta Echo")
    monkeypatch.setattr(core, "_generate_fake_date_same_age", lambda date: ("03.04.2001", 1))
    generated = core.DocumentAnonymizer().create_profile("Alpha Beta", "02.04.2001")
    assert {"Alpha Beta": "Delta Echo", "Alpha": "Delta", "Beta": "Echo"}.items() <= generated.mappings["names"].items()
    generated.validate_reverse_mapping()
    pairs = core._collect_replacements(generated)
    text = "Alpha Beta, Alpha, Beta"
    masked, _ = core._replace_mapped_text(text, pairs)
    assert masked == "Delta Echo, Delta, Echo"
    reverse = sorted(((v, k) for k, v in pairs), key=lambda pair: -len(pair[0]))
    assert core._replace_mapped_text(masked, reverse)[0] == text


@pytest.mark.parametrize("names", [
    {"Alpha Beta": "Delta Echo", "Alpha": "Delta"},
    {"Alpha Beta": "Delta Echo", "Alpha": "Echo", "Beta": "Delta"},
    {"Alpha Beta": "Delta Echo", "Alpha": "Delta", "Beta": "Foxtrot"},
    {"Alpha Beta": "Delta Echo", "Gamma": "Delta", "Beta": "Echo"},
    {"Alpha Zeta Beta": "Delta Echo", "Alpha": "Delta", "Beta": "Echo"},
    {"Alpha Beta": "Delta Echo", "Alpha": "Delta", "Beta": "Echo", "Delta Extra": "Omega"},
])
def test_name_parts_must_match_the_full_name_in_both_directions(names):
    with pytest.raises(ValueError, match="invalid reverse mapping"):
        profile({"names": names}).validate_reverse_mapping()
