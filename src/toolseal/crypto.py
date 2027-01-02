"""Ed25519 signatures and key IDs.

A signature proves who published a manifest. It does not prove the tools are safe.

Every signature covers a domain prefix plus the message. A signature made for one
purpose therefore cannot be replayed for another. Checks raise an error instead
of returning False, so a caller cannot ignore a failure by accident.
"""

import base64
import binascii
from collections.abc import Collection
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import constant_time, hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from toolseal.manifest import canonical_manifest_bytes
from toolseal.models import Manifest


class Domain(Enum):
    """What a signature is for. The zero byte ends the prefix, so no prefix starts another."""

    MANIFEST = b"toolseal-manifest-v1\x00"
    ATTESTATION = b"toolseal-attestation-v1\x00"
    TREE_HEAD = b"toolseal-tree-head-v1\x00"
    AUDIT_CHECKPOINT = b"toolseal-audit-checkpoint-v1\x00"


class SignatureError(ValueError):
    """The signature is missing, malformed or wrong. The caller must block."""


def key_id(public_key: Ed25519PublicKey) -> str:
    """Return the ID of a key: hex SHA-256 of its 32 raw bytes."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key.public_bytes_raw())
    return digest.finalize().hex()


def sign(private_key: Ed25519PrivateKey, domain: Domain, message: bytes) -> str:
    """Sign a message for one purpose. Return the signature in base64."""
    return base64.b64encode(private_key.sign(domain.value + message)).decode("ascii")


def _decode_signature(signature: str) -> bytes:
    """Decode base64, accepting only the one standard spelling of the bytes."""
    try:
        raw = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError) as error:
        raise SignatureError("signature is not valid base64") from error
    if base64.b64encode(raw).decode("ascii") != signature:
        raise SignatureError("signature is not in standard base64 form")
    return raw


def verify(public_key: Ed25519PublicKey, domain: Domain, message: bytes, signature: str) -> None:
    """Return if the signature is valid. Raise SignatureError if it is not."""
    raw = _decode_signature(signature)
    try:
        public_key.verify(raw, domain.value + message)
    except InvalidSignature as error:
        raise SignatureError("signature does not match") from error


def sign_manifest(
    manifest: Manifest, private_key: Ed25519PrivateKey, allowed_hidden: Collection[str] = ()
) -> Manifest:
    """Return a copy of the manifest with `key_id` and `signature` set for this key.

    Raises CanonicalError if the tools are not in canonical form, or if
    `merkle_root` does not match them.
    """
    unsigned = manifest.model_copy(
        update={"key_id": key_id(private_key.public_key()), "signature": None}
    )
    message = canonical_manifest_bytes(unsigned, allowed_hidden)
    return unsigned.model_copy(update={"signature": sign(private_key, Domain.MANIFEST, message)})


def verify_manifest(
    manifest: Manifest, public_key: Ed25519PublicKey, allowed_hidden: Collection[str] = ()
) -> None:
    """Return if this key signed the manifest. Raise if not.

    `public_key` must come from the user's trusted keys, never from the server
    or the manifest. Raises SignatureError, or CanonicalError if the tools are
    not in canonical form or `merkle_root` does not match them. Both mean block.
    Does not check that the live tools match the manifest.
    """
    if manifest.signature is None:
        raise SignatureError("manifest is not signed")
    if not constant_time.bytes_eq(manifest.key_id.encode(), key_id(public_key).encode()):
        raise SignatureError("manifest names a different key")
    message = canonical_manifest_bytes(manifest, allowed_hidden)
    verify(public_key, Domain.MANIFEST, message, manifest.signature)
