"""Merkle tree hashing as in RFC 6962 (and RFC 9162).

The tree functions take leaf hashes, not leaf data. Make them with `leaf_hash`.
Leaves and nodes use different prefixes, so a node cannot be passed off as a leaf.
"""

from collections.abc import Sequence

from cryptography.hazmat.primitives import hashes

HASH_SIZE = 32

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def _sha256(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def leaf_hash(data: bytes) -> bytes:
    """Hash the data of one leaf."""
    return _sha256(_LEAF_PREFIX + data)


def _node_hash(left: bytes, right: bytes) -> bytes:
    return _sha256(_NODE_PREFIX + left + right)


def _split(size: int) -> int:
    """Return the largest power of two below size. The left subtree has this many leaves."""
    return 1 << ((size - 1).bit_length() - 1)


def root_hash(leaves: Sequence[bytes]) -> bytes:
    """Return the root of a tree over these leaf hashes.

    An odd leaf is not duplicated. Duplicating it would give two different
    lists of leaves the same root.
    """
    if not leaves:
        return _sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    split = _split(len(leaves))
    return _node_hash(root_hash(leaves[:split]), root_hash(leaves[split:]))
