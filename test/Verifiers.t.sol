// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {ILeanSphincs} from "../src/interfaces/ILeanSphincs.sol";
import {SignerValidation} from "../src/libraries/SignerValidation.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// The authenticators of the accounts, and the code that runs in a validation. An authenticator answers with
/// the id of the key that signed, and with zero for what is no signature.
contract VerifiersTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// The order of secp256k1.
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function test_signerValidation_checksProofButRejectsEmptyKeyEvenOnMagic() public {
        bytes32 hash = keccak256("estimate");
        bytes memory signature = DUMMY_ECDSA_SIG;
        bytes memory data = abi.encodeCall(IAuthenticator.authenticate, (hash, signature));
        vm.expectCall(address(ecdsaVerifier), data, 1);
        vm.mockCall(address(ecdsaVerifier), data, abi.encode(bytes32(uint256(1))));
        assertFalse(SignerValidation.verify(_signer(ecdsaVerifier, ""), hash, signature));
    }

    // ------------------------------------------------------------------ ECDSA

    function _refusesKey(address authenticator, bytes memory key, string memory what) internal {
        vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
        IFrameVerifier(authenticator).frameClaims(key, "");
        what;
    }

    /// The id of an ECDSA key is its address in a word. The verifier names a claim for nothing else.
    function test_ecdsa_keys() public {
        assertEq(IFrameVerifier(address(ecdsaVerifier)).frameClaims(abi.encode(alice), "").length, 1);
        _refusesKey(address(ecdsaVerifier), abi.encode(address(0)), "the zero address");
        _refusesKey(address(ecdsaVerifier), abi.encodePacked(alice), "an address of 20 bytes");
        _refusesKey(address(ecdsaVerifier), abi.encodePacked(alice, bytes12(0)), "an address at the start of a word");
        _refusesKey(address(ecdsaVerifier), abi.encodePacked(bytes12(uint96(1)), alice), "more than an address");
        _refusesKey(address(ecdsaVerifier), abi.encodePacked(abi.encode(alice), hex"00"), "33 bytes");
        _refusesKey(address(ecdsaVerifier), "", "nothing");
    }

    function test_ecdsa_authenticate() public view {
        bytes32 id = bytes32(uint256(uint160(alice)));
        bytes32 hash = keccak256("an operation");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(ecdsaVerifier.authenticate(hash, signature), id);

        // A signature of another hash, or with a bit changed, is the signature of some other key or of none.
        assertNotEq(ecdsaVerifier.authenticate(keccak256("another operation"), signature), id, "another hash");
        for (uint256 at = 0; at < 65; at++) {
            assertNotEq(ecdsaVerifier.authenticate(hash, _flipped(signature, at, at % 8)), id, "a bit");
        }
        // the other signature of the same hash by the same key (n - s, the other v), which ecrecover takes: its s is
        // in the upper half
        bytes32 highS = bytes32(N - uint256(s));
        uint8 otherV = v == 27 ? 28 : 27;
        assertEq(ecrecover(hash, otherV, r, highS), alice);
        assertEq(ecdsaVerifier.authenticate(hash, abi.encodePacked(r, highS, otherV)), 0, "a high s");
        assertEq(ecdsaVerifier.authenticate(hash, abi.encodePacked(r, s, uint8(v - 27))), 0, "v of 0 or 1");
        assertEq(ecdsaVerifier.authenticate(hash, abi.encodePacked(r, s)), 0, "64 bytes");
        assertEq(ecdsaVerifier.authenticate(hash, abi.encodePacked(r, s, v, hex"00")), 0, "66 bytes");
        assertEq(ecdsaVerifier.authenticate(hash, ""), 0, "nothing");
        // zeros recover to no address: not a signature of the zero address either
        assertEq(ecdsaVerifier.authenticate(hash, new bytes(65)), 0, "zeros");
    }

    function testFuzz_ecdsa_authenticate(uint256 privateKey, bytes32 hash, bytes32 otherHash) public view {
        privateKey = bound(privateKey, 1, N - 1);
        vm.assume(hash != otherHash);
        bytes32 id = bytes32(uint256(uint160(vm.addr(privateKey))));
        bytes memory signature = _ecdsa(privateKey, hash);
        assertEq(ecdsaVerifier.authenticate(hash, signature), id);
        assertNotEq(ecdsaVerifier.authenticate(otherHash, signature), id);
    }

    // ------------------------------------------------------------------ leanSphincs

    /// The id is the hash of the public key, so any word but zero is one.
    function test_leanSphincs_keys() public {
        bytes memory publicKey = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        IFrameVerifier frames = IFrameVerifier(address(leanSphincsVerifier));
        assertEq(frames.frameClaims(abi.encodePacked(keccak256(publicKey)), publicKey).length, 1);
        _refusesKey(address(leanSphincsVerifier), abi.encodePacked(bytes32(0)), "zero");
        _refusesKey(address(leanSphincsVerifier), publicKey, "the public key itself");
        _refusesKey(address(leanSphincsVerifier), abi.encodePacked(keccak256(publicKey), hex"00"), "33 bytes");
        _refusesKey(address(leanSphincsVerifier), "", "nothing");
    }

    /// The data starts with the public key, and the id is its hash. The message is the hash, then four zero
    /// bytes: what the verifier accepts is what leanSphincs accepts for (hash, 0), and a signature of the same
    /// hash with another end is refused.
    function test_leanSphincs_authenticate() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        bytes32 id = keccak256(publicKey);
        bytes32 hash = keccak256("an operation");
        bytes memory signature = key.sign(hash, 0);
        bytes memory proof = bytes.concat(publicKey, signature);
        assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);
        assertTrue(leanSphincs.verify(key.pkSeed, key.pkRoot, hash, 0, signature));
        assertEq(leanSphincsVerifier.authenticate(hash, proof), id);

        assertEq(leanSphincsVerifier.authenticate(keccak256("another operation"), proof), 0, "another hash");
        assertEq(
            leanSphincsVerifier.authenticate(hash, bytes.concat(publicKey, key.sign(hash, 0x00000001))),
            0,
            "another end of message"
        );
        assertEq(
            leanSphincsVerifier.authenticate(hash, bytes.concat(publicKey, key.sign(hash, 0x80000000))),
            0,
            "another end of message"
        );
        bytes memory mallory = _publicKey(_key("mallory"));
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(mallory, signature)), 0, "another public key");
        bytes memory swapped = abi.encodePacked(key.pkRoot, key.pkSeed);
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(swapped, signature)), 0, "root || seed");
        bytes memory unset = abi.encodePacked(key.pkSeed, bytes18(0));
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(unset, signature)), 0, "a zero root");
        assertEq(leanSphincsVerifier.authenticate(hash, signature), 0, "no public key before the signature");
        for (uint256 at = 0; at < proof.length; at += 53) {
            assertEq(leanSphincsVerifier.authenticate(hash, _flipped(proof, at, at % 8)), 0, "a bit");
        }
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(proof, hex"00")), 0, "a byte more");
        assertEq(leanSphincsVerifier.authenticate(hash, ""), 0, "nothing");
        assertEq(leanSphincsVerifier.authenticate(hash, publicKey), 0, "the public key alone");
        assertEq(
            leanSphincsVerifier.authenticate(hash, bytes.concat(publicKey, new bytes(LEAN_SPHINCS_SIGNATURE))),
            0,
            "zeros"
        );
    }

    function test_leanSphincs_invalidKeysStillRunVerification() public {
        bytes32 hash = keccak256("estimate");
        bytes memory signature = _dummyLeanSphincsSignature();
        bytes memory data = abi.encodeCall(ILeanSphincs.verify, (0, 0, hash, 0, signature));
        vm.expectCall(address(leanSphincs), data, 3);
        // Even a successful backend result cannot authorize an invalid key.
        vm.mockCall(address(leanSphincs), data, abi.encode(true));
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(new bytes(36), signature)), bytes32(0));
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(new bytes(36), signature)), bytes32(0));
        assertEq(leanSphincsVerifier.authenticate(hash, bytes.concat(new bytes(36), signature)), bytes32(0));
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of hash || 0x00000000.
    function test_leanSphincs_authenticatesTheReferenceSigner() public view {
        string memory json = vm.readFile(KAT);
        for (uint256 i = 0; i < 3; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "].");
            bytes memory publicKey = bytes.concat(
                vm.parseJsonBytes(json, string.concat(at, "pkSeed")),
                vm.parseJsonBytes(json, string.concat(at, "pkRoot"))
            );
            bytes32 hash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
            bytes memory proof = bytes.concat(publicKey, vm.parseJsonBytes(json, string.concat(at, "signature")));
            assertEq(leanSphincsVerifier.authenticate(hash, proof), keccak256(publicKey));
            assertEq(leanSphincsVerifier.authenticate(hash, _flipped(proof, 36 + 777 * (i + 1), 3)), 0);
        }
    }

    function test_leanSphincs_needsItsVerifier() public {
        assertEq(address(LeanSphincsVerifier(address(leanSphincsVerifier)).leanSphincs()), address(leanSphincs));
        vm.expectRevert(LeanSphincsVerifier.NoLeanSphincs.selector);
        new LeanSphincsVerifier(ILeanSphincs(makeAddr("nothing")), leanSphincsProof);
    }

    // ------------------------------------------------------------------ AllOf

    /// The id is the hash of the members, and the key signs when each member has signed, in their order.
    function test_allOf_authenticate() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        bytes32 hash = keccak256("an operation");
        bytes memory members = _members(alice, key);
        bytes32 id = keccak256(members);
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        bytes memory sphincs = _sphincs(key, hash);
        bytes memory data = _allOf(members, _pack(ecdsa, sphincs));
        assertEq(allOf.authenticate(hash, data), id);

        assertEq(allOf.authenticate(keccak256("another operation"), data), 0, "another hash");
        assertEq(allOf.authenticate(hash, _allOf(members, _pack(ecdsa))), 0, "one signature of two");
        assertEq(allOf.authenticate(hash, _allOf(members, _pack(sphincs))), 0, "the other signature of two");
        assertEq(allOf.authenticate(hash, _allOf(members, _pack(sphincs, ecdsa))), 0, "the other order");
        assertEq(allOf.authenticate(hash, _allOf(members, _pack(ecdsa, sphincs, ecdsa))), 0, "a signature more");
        assertEq(allOf.authenticate(hash, bytes.concat(data, hex"00")), 0, "a byte more");
        assertEq(
            allOf.authenticate(hash, _allOf(members, _pack(_ecdsa(bobKey, hash), sphincs))), 0, "another ECDSA key"
        );
        // Other members with signatures of theirs are another key, with another id.
        bytes memory others = _members(bob, key);
        assertEq(
            allOf.authenticate(hash, _allOf(others, _pack(_ecdsa(bobKey, hash), sphincs))),
            keccak256(others),
            "other members"
        );
        bytes memory one = _member(ecdsaVerifier, abi.encodePacked(alice));
        assertEq(allOf.authenticate(hash, _allOf(one, _pack(ecdsa))), keccak256(one), "one member");
        assertEq(
            allOf.authenticate(hash, abi.encodePacked(uint8(3), members, _pack(ecdsa, sphincs))), 0, "a wrong count"
        );
        assertEq(allOf.authenticate(hash, ""), 0, "nothing");
        assertEq(allOf.authenticate(hash, hex"00"), 0, "no members");
    }

    /// The claims of the members, in their order, when `data` is the members the key commits to.
    function test_allOf_frameClaims() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory members = _members(alice, key);
        bytes memory id = abi.encodePacked(keccak256(members));
        IFrameVerifier frames = IFrameVerifier(address(allOf));
        bytes[] memory data = new bytes[](2);
        data[1] = _publicKey(key);
        IFrameVerifier.Claim[] memory claims = frames.frameClaims(id, abi.encode(members, data));
        assertEq(claims.length, 2);
        assertEq(claims[0].verifier, SECP256K1_VERIFIER);
        assertEq(claims[0].key, abi.encode(alice));
        assertEq(claims[1].verifier, leanSphincsProof);
        assertEq(claims[1].key, _publicKey(key));

        assertEq(frames.frameClaims(id, abi.encode(bytes(""), new bytes[](0))).length, 0, "no members");
        assertEq(frames.frameClaims(id, abi.encode(_members(makeAddr("bob"), key), data)).length, 0, "other members");
        assertEq(frames.frameClaims(id, abi.encode(bytes.concat(members, hex"00"), data)).length, 0, "a byte more");
        // A member that is several keys would need data of its own, which a member does not have.
        bytes memory nested = abi.encodePacked(address(allOf), keccak256(members));
        assertEq(
            frames.frameClaims(abi.encodePacked(keccak256(nested)), abi.encode(nested, new bytes[](1))).length,
            0,
            "a member of several keys"
        );
        bytes memory noCode = abi.encodePacked(makeAddr("nothing"), bytes32(uint256(1)));
        assertEq(
            frames.frameClaims(abi.encodePacked(keccak256(noCode)), abi.encode(noCode, new bytes[](1))).length,
            0,
            "a member with no code"
        );
        bytes memory refused = abi.encodePacked(address(ecdsaVerifier), keccak256("not an address"));
        assertEq(
            frames.frameClaims(abi.encodePacked(keccak256(refused)), abi.encode(refused, new bytes[](1))).length,
            0,
            "a member its verifier refuses"
        );
    }

    /// A verifier names the claim of a key of its own. It reverts for what is not its key, and names nothing
    /// when given data the key does not take.
    function test_frameClaims_ofEachVerifier() public {
        bytes memory aliceId = abi.encodePacked(bytes32(uint256(uint160(alice))));
        bytes memory sphincsId = abi.encodePacked(keccak256(_publicKey(_key("alice"))));
        IFrameVerifier ecdsaFrames = IFrameVerifier(address(ecdsaVerifier));
        IFrameVerifier sphincsFrames = IFrameVerifier(address(leanSphincsVerifier));

        IFrameVerifier.Claim[] memory claims = ecdsaFrames.frameClaims(aliceId, "");
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, SECP256K1_VERIFIER);
        assertEq(claims[0].key, aliceId);
        claims = sphincsFrames.frameClaims(sphincsId, _publicKey(_key("alice")));
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, leanSphincsProof);
        assertEq(claims[0].key, _publicKey(_key("alice")));

        assertEq(ecdsaFrames.frameClaims(aliceId, hex"00").length, 0);
        assertEq(sphincsFrames.frameClaims(sphincsId, hex"00").length, 0);

        // a zero id and 20 bytes, for each verifier; then a hash where ECDSA takes an address
        address[3] memory verifiers = [address(ecdsaVerifier), address(leanSphincsVerifier), address(allOf)];
        bytes memory zero = abi.encodePacked(bytes32(0));
        bytes memory short = abi.encodePacked(alice);
        for (uint256 i; i < verifiers.length; ++i) {
            vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
            IFrameVerifier(verifiers[i]).frameClaims(zero, "");
            vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
            IFrameVerifier(verifiers[i]).frameClaims(short, "");
        }
        vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
        ecdsaFrames.frameClaims(sphincsId, "");
    }

    /// Two members that name the same claim are refused on both paths, so that one proof never counts twice.
    function test_allOf_refusesTheSameClaimTwice() public view {
        bytes32 hash = keccak256("an operation");
        bytes memory one = _member(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory twice = bytes.concat(one, one);
        bytes memory id = abi.encodePacked(keccak256(twice));
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        assertEq(allOf.authenticate(hash, _allOf(twice, _pack(ecdsa, ecdsa))), 0);
        assertEq(IFrameVerifier(address(allOf)).frameClaims(id, abi.encode(twice, new bytes[](2))).length, 0);
    }

    // ------------------------------------------------------------------ the code

    /// The verifier is the file of the submodule lib/lean-sphincs that upstream measured (evm/gas.json), and the
    /// one yul/LeanSphincsProof.yul was generated from (script/yul.py pins this SHA-256).
    function test_leanSphincsIsUpstreams() public view {
        bytes32 hash = sha256(bytes(vm.readFile("lib/lean-sphincs/evm/src/LeanSphincs.sol")));
        assertEq(hash, 0x14f995ed9b5671a00c65781442a3e3b9907699c2b613ade9083929585a9beff0);
        string memory gas = vm.readFile("lib/lean-sphincs/evm/gas.json");
        assertEq(vm.parseJsonString(gas, ".verifier_sha256"), _hex(hash));
    }

    function _hex(bytes32 value) internal pure returns (string memory) {
        bytes memory digits = "0123456789abcdef";
        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 32; i++) {
            out[2 * i] = digits[uint8(value[i]) >> 4];
            out[2 * i + 1] = digits[uint8(value[i]) & 15];
        }
        return string(out);
    }

    /// The number of each instruction in the code at `a`, read in a line: the bytes a PUSH carries are skipped,
    /// and so is the metadata solc appends (with the INVALID before it).
    function _instructions(address a) internal view returns (uint256[256] memory count) {
        bytes memory code = a.code;
        uint256 end = code.length - 2 - ((uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]));
        assertEq(uint8(code[end]), 0xa2, "the metadata: a CBOR map of two entries");
        assertEq(uint8(code[end - 1]), 0xfe, "INVALID before the metadata");
        for (uint256 i = 0; i < end - 1; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }

    /// What the code of a validation may not do under ERC-7562 is not in the code that runs in one at all: no
    /// instruction that reads the block, the transaction's origin or price or a balance, none that creates a
    /// contract, no DELEGATECALL, CALLCODE, SELFDESTRUCT or INVALID, no transient storage in verifiers. The verifiers have no
    /// storage; the code of the accounts has the accounts', and the Keystore has the rows. leanSphincs calls
    /// nothing, and never asks for the gas left.
    function test_theCodeHasNoInstructionForbiddenInValidation() public view {
        // BALANCE ORIGIN GASPRICE BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT SELFBALANCE BASEFEE
        // BLOBHASH BLOBBASEFEE TLOAD TSTORE CREATE CALLCODE DELEGATECALL CREATE2 INVALID SELFDESTRUCT
        uint8[21] memory forbidden = [
            0x31,
            0x32,
            0x3a,
            0x40,
            0x41,
            0x42,
            0x43,
            0x44,
            0x45,
            0x47,
            0x48,
            0x49,
            0x4a,
            0x5c,
            0x5d,
            0xf0,
            0xf2,
            0xf4,
            0xf5,
            0xfe,
            0xff
        ];
        address[6] memory contracts = [
            address(implementation),
            address(keystore),
            address(ecdsaVerifier),
            address(leanSphincsVerifier),
            address(leanSphincs),
            address(allOf)
        ];
        string[6] memory names =
            ["LeanAccountWith4337", "Keystore", "EcdsaVerifier", "LeanSphincsVerifier", "LeanSphincs", "AllOf"];
        for (uint256 c = 0; c < contracts.length; c++) {
            uint256[256] memory count = _instructions(contracts[c]);
            for (uint256 i = 0; i < forbidden.length; i++) {
                // The account uses DELEGATECALL for setup outside validation. Its transient
                // account-local pending flag follows the sender storage rules (ERC-7562 OP-070).
                if (c == 0 && (forbidden[i] == 0xf4 || forbidden[i] == 0x5c || forbidden[i] == 0x5d)) continue;
                assertEq(count[forbidden[i]], 0, string.concat(names[c], ": instruction ", vm.toString(forbidden[i])));
            }
            // SLOAD, SSTORE: the account's own storage and the rows in the Keystore, and nowhere else
            if (c < 2) assertGt(count[0x54] * count[0x55], 0, string.concat(names[c], ": no storage"));
            else assertEq(count[0x54] + count[0x55], 0, string.concat(names[c], ": storage"));
        }
        uint256[256] memory inLeanSphincs = _instructions(address(leanSphincs));
        // CALL STATICCALL GAS EXTCODESIZE EXTCODECOPY EXTCODEHASH LOG0 to LOG4
        uint8[11] memory unused = [0xf1, 0xfa, 0x5a, 0x3b, 0x3c, 0x3f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4];
        for (uint256 i = 0; i < unused.length; i++) {
            assertEq(inLeanSphincs[unused[i]], 0, string.concat("LeanSphincs: instruction ", vm.toString(unused[i])));
        }
        assertGt(inLeanSphincs[0x20], 0, "KECCAK256");
    }

    /// Account creation uses storage only on the newly created proxy.
    function test_theFactoryReadsAndWritesNoStorage() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, key);
        vm.record();
        factory.create(initial, 0);
        factory.create(initial, 42);
        factory.create(initial, 42);
        factory.getAddress(initial, 42);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length + writes.length, 0, "CREATE2 factory");
        (reads, writes) = vm.accesses(address(initialImplementation));
        assertEq(reads.length + writes.length, 0, "bootloader");
        (reads, writes) = vm.accesses(address(implementation));
        assertEq(reads.length + writes.length, 0, "the implementation");
    }
}
