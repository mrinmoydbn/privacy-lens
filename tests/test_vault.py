from cryptography.fernet import Fernet, InvalidToken
import pytest

from privacy_lens.detector import detect_pii
from privacy_lens.presets import get_presets
from privacy_lens.schemas import RedactionMode
from privacy_lens.storage import Database
from privacy_lens.vault import Vault


@pytest.fixture
def vault(tmp_path):
    return Vault(Database(tmp_path / "vault.sqlite"), Fernet.generate_key())


def test_round_trip_has_no_pii_in_outbound_or_database(vault):
    text = get_presets()[0].documents[0].text + "\nContact nila@example.invalid; repeat DEMPA1234Q for Nila Iyer."
    original_values = {text[s.start:s.end] for s in detect_pii(text)}
    response = vault.redact_prompt(text, "user_A")
    assert "<AADHAAR_" in response.redacted_text
    assert response.redacted_text.count("<PAN_") == 2
    assert vault.rehydrate_response(response.redacted_text, "user_A") == text
    assert vault.redact_prompt(text, "user_A") == response
    with vault.database.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM vault_entries").fetchone()[0] == len(original_values)
    for value in original_values:
        assert value not in response.redacted_text
        assert value.encode("utf-8") not in vault.database.path.read_bytes()


def test_tokens_are_principal_scoped_and_literal_tokens_round_trip(vault):
    text = "Email contact@example.invalid. Literal <PAN_" + "f" * 32 + "> and a <LITERAL_LT> marker."
    alice = vault.redact_prompt(text, "user_A").redacted_text
    bob = vault.redact_prompt(text, "user_B").redacted_text
    assert alice != bob
    assert "contact@example.invalid" not in vault.rehydrate_response(alice, "user_B")
    assert vault.rehydrate_response(alice, "user_A") == text
    assert vault.rehydrate_response(bob, "user_B") == text


def test_irreversible_masks_do_not_create_vault_entries(vault):
    text = get_presets()[0].documents[0].text
    response = vault.redact_prompt(text, "user_A", RedactionMode.IRREVERSIBLE)
    aadhaar = response.spans[1]
    assert "XXXX-XXXX-" + text[aadhaar.end - 4:aadhaar.end] in response.redacted_text
    assert "[PAN_REDACTED]" in response.redacted_text
    assert vault.rehydrate_response(response.redacted_text, "user_A") == response.redacted_text
    with vault.database.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM vault_keys").fetchone()[0] == 0


def test_purge_deletes_wrapped_key_and_ciphertext_without_touching_other_principals(vault):
    text = "Callback +91 90000 05213."
    alice = vault.redact_prompt(text, "user_A").redacted_text
    bob = vault.redact_prompt(text, "user_B").redacted_text
    assert vault.purge_principal("user_A") == 1
    assert vault.purge_principal("user_A") == 0
    with vault.database.transaction() as conn:
        assert conn.execute("SELECT principal_id FROM vault_keys").fetchall()[0][0] == "user_B"
        assert conn.execute("SELECT principal_id FROM vault_entries").fetchall()[0][0] == "user_B"
    assert vault.rehydrate_response(alice, "user_A") == alice
    assert vault.rehydrate_response(bob, "user_B") == text
    assert vault.redact_prompt(text, "user_A").redacted_text != alice
    assert vault.rehydrate_response(alice, "user_A") == alice


def test_ciphertext_requires_the_original_master_key(vault):
    text = "Email contact@example.invalid."
    outbound = vault.redact_prompt(text, "user_A").redacted_text
    other = Vault(vault.database, Fernet.generate_key())
    with pytest.raises(InvalidToken):
        other.rehydrate_response(outbound, "user_A")
