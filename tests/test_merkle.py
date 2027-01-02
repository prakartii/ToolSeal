"""Tests for the Merkle tree.

The vectors come from testonly/constants.go in github.com/transparency-dev/merkle,
which builds trees with RFC 6962 hashing.
"""

import pytest

from toolseal.merkle import (
    ProofError,
    inclusion_proof,
    leaf_hash,
    root_hash,
    verify_inclusion,
)

LEAF_DATA = [
    bytes.fromhex(data)
    for data in (
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    )
]
LEAVES = [leaf_hash(data) for data in LEAF_DATA]

LEAF_HASHES = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
    "0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7",
    "07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7",
    "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    "4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658",
    "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
    "46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1",
]
# Index is the tree size.
ROOT_HASHES = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def test_leaf_hash_vectors() -> None:
    assert [leaf.hex() for leaf in LEAVES] == LEAF_HASHES


@pytest.mark.parametrize("size", range(9))
def test_root_hash_vectors(size: int) -> None:
    assert root_hash(LEAVES[:size]).hex() == ROOT_HASHES[size]


def test_odd_leaf_is_not_duplicated() -> None:
    assert root_hash(LEAVES[:3]) != root_hash([*LEAVES[:3], LEAVES[2]])


def test_order_changes_the_root() -> None:
    assert root_hash(LEAVES[:2]) != root_hash(LEAVES[1::-1])


def test_inner_node_is_not_a_leaf() -> None:
    """Without prefixes, two leaf hashes joined as data would hash to their parent."""
    assert leaf_hash(LEAVES[0] + LEAVES[1]) != root_hash(LEAVES[:2])


# Each proof is written with hashes from the same source, so it is checked by hand:
# (size, index, proof). NODE_45 and NODE_67 are the parents of leaves 4, 5 and 6, 7.
NODE_23 = "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"
NODE_45 = "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a"
NODE_67 = "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0"
NODE_4567 = "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"
PROOFS = [
    (1, 0, []),
    (3, 2, [ROOT_HASHES[2]]),
    (5, 1, [LEAF_HASHES[0], NODE_23, LEAF_HASHES[4]]),
    (5, 4, [ROOT_HASHES[4]]),
    (7, 6, [NODE_45, ROOT_HASHES[4]]),
    (8, 0, [LEAF_HASHES[1], NODE_23, NODE_4567]),
    (8, 5, [LEAF_HASHES[4], NODE_67, ROOT_HASHES[4]]),
]


@pytest.mark.parametrize(("size", "index", "expected"), PROOFS)
def test_inclusion_proof_vectors(size: int, index: int, expected: list[str]) -> None:
    assert [part.hex() for part in inclusion_proof(LEAVES[:size], index)] == expected


@pytest.mark.parametrize("size", range(1, 34))
def test_every_leaf_verifies_only_at_its_own_index(size: int) -> None:
    leaves = [leaf_hash(bytes([i])) for i in range(size)]
    root = root_hash(leaves)
    for index, leaf in enumerate(leaves):
        proof = inclusion_proof(leaves, index)
        verify_inclusion(leaf, index, size, proof, root)
        for wrong in {-1, size, *range(size)} - {index}:
            with pytest.raises(ProofError):
                verify_inclusion(leaf, wrong, size, proof, root)


def test_altered_inclusion_proofs_fail() -> None:
    root = root_hash(LEAVES)
    proof = inclusion_proof(LEAVES, 5)
    other = b"\x00" * 32
    cases: list[tuple[bytes, list[bytes], bytes]] = [
        (LEAVES[4], proof, root),  # wrong leaf
        (LEAVES[5], proof, other),  # wrong root
        (LEAVES[5], proof[:-1], root),  # too short
        (LEAVES[5], [*proof, other], root),  # too long
        (LEAVES[5], proof[::-1], root),  # wrong order
        (LEAVES[5], [], root),
        (LEAVES[5], [proof[0][:-1], *proof[1:]], root),  # wrong hash length
        (LEAVES[5][:-1], proof, root),
        (LEAVES[5], proof, root[:-1]),
    ]
    cases += [(LEAVES[5], [*proof[:i], other, *proof[i + 1 :]], root) for i in range(len(proof))]
    for leaf, parts, claimed_root in cases:
        with pytest.raises(ProofError):
            verify_inclusion(leaf, 5, 8, parts, claimed_root)


def test_empty_tree_contains_nothing() -> None:
    with pytest.raises(ProofError):
        verify_inclusion(LEAVES[0], 0, 0, [], root_hash([]))


@pytest.mark.parametrize("index", [-1, 8])
def test_no_proof_for_a_missing_leaf(index: int) -> None:
    with pytest.raises(IndexError):
        inclusion_proof(LEAVES, index)
