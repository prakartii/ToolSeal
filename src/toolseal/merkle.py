"""Merkle tree hashing as in RFC 6962 (and RFC 9162).

The tree functions take leaf hashes, not leaf data. Make them with `leaf_hash`.
Leaves and nodes use different prefixes, so a node cannot be passed off as a leaf.
"""

from collections.abc import Sequence

from cryptography.hazmat.primitives import constant_time, hashes

HASH_SIZE = 32

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


class ProofError(ValueError):
    """The proof is malformed or does not lead to the root. The caller must block."""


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


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Return the sibling hashes that connect one leaf to the root, leaf level first."""
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index is outside the tree")
    if len(leaves) == 1:
        return []
    split = _split(len(leaves))
    if index < split:
        return [*inclusion_proof(leaves[:split], index), root_hash(leaves[split:])]
    return [*inclusion_proof(leaves[split:], index - split), root_hash(leaves[:split])]


def verify_inclusion(
    leaf: bytes, index: int, size: int, proof: Sequence[bytes], root: bytes
) -> None:
    """Return if the leaf is at this index in the tree. Raise ProofError if not.

    `size` and `root` must come from a source the caller trusts, such as a tree
    head with a checked signature. Follows RFC 9162 section 2.1.3.2.
    """
    if not 0 <= index < size:
        raise ProofError("leaf index is outside the tree")
    if any(len(part) != HASH_SIZE for part in (leaf, root, *proof)):
        raise ProofError("a hash has the wrong length")
    node, last, current = index, size - 1, leaf
    for sibling in proof:
        if last == 0:
            raise ProofError("proof is too long")
        if node & 1 or node == last:
            current = _node_hash(sibling, current)
            # A node with no right sibling moves up unchanged until it has one on its left.
            while not node & 1 and node:
                node >>= 1
                last >>= 1
        else:
            current = _node_hash(current, sibling)
        node >>= 1
        last >>= 1
    if last != 0:
        raise ProofError("proof is too short")
    if not constant_time.bytes_eq(current, root):
        raise ProofError("proof does not lead to the root")
