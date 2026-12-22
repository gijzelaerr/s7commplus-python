"""The V1 SessionKey handshake entry point (HarpoS7's LegacyAuthenticationScheme).

Entry point for the S7CommPlus V1 SessionKey handshake on PLCs with
firmware < 4.5. Builds the 180-byte SecurityKeyEncryptedKey blob and
derives the 24-byte session key used for packet integrity (HMAC).

Manual port of ``HarpoS7.Auth.LegacyAuthenticationScheme``.
"""

from __future__ import annotations

from .blob_metadata import ENCRYPTED_BLOB_LENGTH_REAL_PLC
from .real_plc.authenticator import RealPlcAuthenticator
from .key_derivation import derive_session_key
from .keys import KeyFamily


def authenticate_real_plc(
    challenge: bytes,
    public_key: bytes,
    key_family: KeyFamily,
    blob_key_signs: bool = False,
) -> tuple[bytes, bytes]:
    """Build the encrypted blob and derive the session key.

    Args:
        challenge: 20-byte PLC challenge from the CreateObject response.
        public_key: 40-byte PLC public key.
        key_family: KeyFamily.S7_1200 or KeyFamily.S7_1500.
        blob_key_signs: Return the key inside the blob (key2) as the session
            key instead of deriving one from it. A CPU 1215C on FW V4.0
            verifies its frames with key2 and resets on the derived key.

    Returns:
        (encrypted_blob, session_key) — 180-byte blob and 24-byte key.
    """
    if key_family not in (KeyFamily.S7_1200, KeyFamily.S7_1500):
        raise ValueError(f"Only S7_1200 and S7_1500 families are supported, got {key_family.name}")

    blob = bytearray(ENCRYPTED_BLOB_LENGTH_REAL_PLC)
    bv = memoryview(blob)

    auth = RealPlcAuthenticator()
    offset = auth.write_metadata(bv, public_key, key_family)
    offset += auth.write_seed(bv[offset:], public_key)
    offset += auth.encrypt_full_blocks(bv[offset:], challenge)
    auth.encrypt_final_block(bv[offset:])

    key2 = auth.extract_key2()
    session_key = key2[:24] if blob_key_signs else derive_session_key(key2, challenge)

    return bytes(blob), session_key


def authenticate_plcsim(challenge: bytes, public_key: bytes) -> tuple[bytes, bytes]:
    """Build the 216-byte PLCSIM blob and derive the session key (key family 03).

    Args:
        challenge: 20-byte PLC challenge from the CreateObject response.
        public_key: 64-byte family-03 public key.

    Returns:
        (encrypted_blob, session_key) — 216-byte blob and 24-byte key.
    """
    from .plcsim.authenticator import authenticate

    return authenticate(challenge, public_key)


def authenticate_session_key(
    challenge: bytes, public_key: bytes, key_family: KeyFamily, blob_key_signs: bool = False
) -> tuple[bytes, bytes]:
    """Build the blob and session key for any supported key family (``blob_key_signs``: see `authenticate_real_plc`)."""
    if key_family == KeyFamily.PLCSIM:
        return authenticate_plcsim(challenge, public_key)
    if blob_key_signs:
        return authenticate_real_plc(challenge, public_key, key_family, blob_key_signs=True)
    return authenticate_real_plc(challenge, public_key, key_family)
