// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IFrameVerifier} from "./interfaces/IFrameVerifier.sol";
import {IKeystore} from "./interfaces/IKeystore.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {PortableAccountCore} from "./PortableAccountCore.sol";
import {FrameCode} from "./libraries/FrameCode.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// Shared Frames and message validation, signer rotation, delegated EOA setup and migration.
abstract contract LeanAccountBase is PortableAccountCore, IPortableImplementation, IERC1271, TokenCallbackHandler {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("AccountMessage(bytes32 hash)");

    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_SIG_HASH = 0x08;
    uint256 private constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    address public immutable frameHelper;

    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error MissingClaim(uint256 claim, address frameVerifier, bytes32 key);
    error InvalidData();
    error NothingToApprove();
    error UpdateFailed();

    constructor(address frameHelper_, IKeystore keystore_) PortableAccountCore(keystore_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
    }

    /// @notice Digest every signer signs for an ERC-1271 application hash at this account.
    /// @dev The digest binds the account and chain. Validation always uses the current signers.
    function messageHash(bytes32 hash) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(MESSAGE_TYPEHASH, hash)));
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (signature.length < 20) return 0xffffffff;
        if (bytes20(signature[:20]) == bytes20(0)) {
            if (signature.length < 52) return 0xffffffff;
            try this.validateMessageClaims(hash, bytes32(signature[20:52]), signature[52:]) returns (bytes4 result) {
                return result;
            } catch {
                return 0xffffffff;
            }
        }
        try KEYSTORE.authenticate(address(this), messageHash(hash), signature) returns (bytes32 id, bytes12 config) {
            return id != 0 && config == 0 ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
        } catch {
            return 0xffffffff;
        }
    }

    function validateMessageClaims(bytes32 hash, bytes32 id, bytes calldata data)
        external
        view
        onlySelf
        returns (bytes4)
    {
        (bytes12 config, address authenticator) = KEYSTORE.signer(address(this), id);
        require(authenticator != address(0), NoSigners());
        _requireClaims(Signer(id, config, authenticator), data, messageHash(hash));
        return IERC1271.isValidSignature.selector;
    }

    function _typedDataHash(address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice In the same atomic batch as EOA delegation, prove each incoming key in a self-call.
    ///         `data[i]` is what the authenticator of `initial[i]` needs to name its claims.
    function initialize(Signer[] calldata initial, bytes[] calldata data) external onlySelf {
        _requireUninitialized();
        require(_isDelegated(), NotPortableAccount());
        _setFrameSigners(new Signer[](0), initial, data);
    }

    /// @notice Replace the signer list in a self-call of a frame transaction, which one current signer has
    ///         approved. The same transaction must prove the claims of every signer that joins the list.
    ///         `data[i]` is what the authenticator of `signers_[i]` needs to name its claims. A signer that
    ///         stays needs none.
    function setSigners(Signer[] calldata signers_, bytes[] calldata data) external onlySelf {
        _rotate(signers_, data);
    }

    /// @notice Rotate and migrate in one SENDER self-call. Every signer that joins the list must prove its
    ///         claims in the same transaction. The destination must accept the new list.
    function setSignersAndMigrate(
        Signer[] calldata next,
        bytes[] calldata data,
        address target,
        bytes calldata initData
    ) external onlySelf {
        _rotate(next, data);
        _migrate(target, initData);
    }

    /// @notice Call the implementation directly at the start of an atomic application batch.
    ///         Skip that batch if the preceding account update failed, even after changing wallets.
    function requireUpdateSuccess() external view {
        uint256 previous = _txParam(TXPARAM_CURRENT_FRAME_INDEX) - 1;
        require(
            _frameParam(previous, FRAMEPARAM_RESOLVED_TARGET) == uint160(msg.sender)
                && _frameParam(previous, FRAMEPARAM_STATUS) == 1,
            UpdateFailed()
        );
    }

    function checkSigners(Signer[] calldata current) external view returns (address) {
        require(address(this) == IMPLEMENTATION, NotPortableAccount());
        _checkSigners(current);
        return address(KEYSTORE);
    }

    function _authorizeMigration() internal virtual override onlySelf {
        // A legacy EOA can still originate a self-call. Require a frame transaction as well: there the account
        // calls itself only after a signer has approved, and anywhere else the instruction halts.
        if (_isDelegated()) _sigHash();
    }

    /// @notice Approve execution, payment, or both, as requested by the current frame. `id` is the id of the
    ///         one signer whose claims the transaction proves, and `data` is what its authenticator needs to
    ///         name them, including key material committed by the id but not stored in the row.
    /// @dev It reads one slot of the Keystore: the row of that signer.
    function verifyFrame(bytes32 id, bytes calldata data) external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        (bytes12 config, address authenticator) = KEYSTORE.signer(address(this), id);
        require(authenticator != address(0), NoSigners());
        _requireClaims(Signer(id, config, authenticator), data, _sigHash());
        _approveFrame();
    }

    function _approveFrame() internal {
        uint256 index = _txParam(TXPARAM_CURRENT_FRAME_INDEX);
        uint256 scope = _frameParam(index, FRAMEPARAM_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    /// @notice Resolve a signer's Frames claims through its authenticator. No claims means the signer, or the
    ///         data given for it, is not supported.
    function frameClaims(Signer memory signer, bytes memory data)
        public
        view
        returns (IFrameVerifier.Claim[] memory claims)
    {
        (, claims) = _frameClaims(signer, data);
    }

    /// @dev An authenticator that does not answer with a list, even an empty one, has no Frames support.
    function _frameClaims(Signer memory signer, bytes memory data)
        private
        view
        returns (bool answered, IFrameVerifier.Claim[] memory claims)
    {
        (bool ok, bytes memory answer) = signer.authenticator
            .staticcall(abi.encodeCall(IFrameVerifier.frameClaims, (abi.encodePacked(signer.id), data)));
        if (ok && answer.length >= 64) return (true, abi.decode(answer, (IFrameVerifier.Claim[])));
    }

    function _setInitialSigners(Signer[] memory list) internal {
        _checkSigners(list);
        _replaceSigners(list);
    }

    function _checkSigners(Signer[] memory list) internal view {
        require(list.length != 0, NoSigners());
        for (uint256 i; i < list.length; ++i) {
            Signer memory signer = list[i];
            _checkKey(signer);
            // The Keystore files a row under the id, so an account has one key for an id.
            for (uint256 j; j < i; ++j) {
                require(signer.id != list[j].id, DuplicateSigner(signer.authenticator, signer.id));
            }
        }
    }

    /// @dev The data a signer needs to name its claims is not known here, so the claims are resolved when the
    ///      signer is used. Here its authenticator has to answer for the id. It reverts for an id that is not
    ///      its own.
    function _checkKey(Signer memory signer) internal view virtual {
        require(signer.authenticator.code.length != 0, NotAVerifier(signer.authenticator));
        (bool answered, IFrameVerifier.Claim[] memory claims) = _frameClaims(signer, "");
        require(answered && signer.id != 0 && signer.config == 0, InvalidKey(signer.authenticator, signer.id));
        for (uint256 i; i < claims.length; ++i) {
            _checkClaim(signer, claims[i]);
        }
    }

    function _isSigner(Signer[] memory current, Signer memory signer) internal pure returns (bool) {
        for (uint256 i; i < current.length; ++i) {
            Signer memory other = current[i];
            if (other.id == signer.id && other.authenticator == signer.authenticator && other.config == signer.config) {
                return true;
            }
        }
        return false;
    }

    /// @dev An uninitialized proxy has no list to rotate: its address still commits to the initial one.
    function _rotate(Signer[] calldata list, bytes[] calldata data) private {
        Signer[] memory current = _signers();
        require(current.length != 0, NoSigners());
        _setFrameSigners(current, list, data);
    }

    /// @dev `current` is the list the Keystore holds now. A signer that is in it stays without a proof.
    function _setFrameSigners(Signer[] memory current, Signer[] calldata list, bytes[] calldata data) internal {
        _checkSigners(list);
        require(data.length == list.length, InvalidData());
        bytes32 sigHash = _sigHash();
        for (uint256 i; i < list.length; ++i) {
            if (!_isSigner(current, list[i])) _requireClaims(list[i], data[i], sigHash);
        }
        _replaceSigners(list);
    }

    /// @dev Every claim the signer's authenticator names must hold for this transaction.
    function _requireClaims(Signer memory signer, bytes memory data, bytes32 sigHash) internal view {
        IFrameVerifier.Claim[] memory claims = frameClaims(signer, data);
        require(signer.config == 0 && claims.length != 0, InvalidKey(signer.authenticator, signer.id));
        for (uint256 i; i < claims.length; ++i) {
            IFrameVerifier.Claim memory claim = claims[i];
            _checkClaim(signer, claim);
            require(
                _hasClaim(claim.verifier, claim.key, sigHash), MissingClaim(i, claim.verifier, keccak256(claim.key))
            );
        }
    }

    function _checkClaim(Signer memory signer, IFrameVerifier.Claim memory claim) private pure {
        require(
            claim.verifier != address(0) && claim.key.length >= 32 && claim.key.length <= 64,
            InvalidKey(signer.authenticator, signer.id)
        );
        uint256 nonzero;
        for (uint256 i; i < claim.key.length; ++i) {
            nonzero |= uint8(claim.key[i]);
        }
        require(nonzero != 0, InvalidKey(signer.authenticator, signer.id));
    }

    function _txParam(uint256 param) private view returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(1), param)));
    }

    function _frameParam(uint256 index, uint256 param) private view returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(2), param, index)));
    }

    function _sigHash() internal view returns (bytes32) {
        return bytes32(_txParam(TXPARAM_SIG_HASH));
    }

    function _hasClaim(address verifier, bytes memory key, bytes32 digest) private view returns (bool) {
        // HASCLAIM compares the entire resolved claim, including both length bytes.
        // forge-lint: disable-next-line(unsafe-typecast): _requireClaims limits the key to 64 bytes.
        uint8 keyLength = uint8(key.length);
        bytes memory input = abi.encodePacked(uint8(3), uint256(uint160(verifier)), keyLength, uint8(32), key, digest);
        return _instruction(input) == bytes32(uint256(1));
    }

    function _approve(uint256 scope) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(4), scope));
    }

    function _isDelegated() internal view returns (bool) {
        if (address(this).code.length != 23) return false;
        bytes32 hash = address(this).codehash;
        return hash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION))
            || hash == keccak256(abi.encodePacked(hex"ef0101", IMPLEMENTATION));
    }

    function _migrate(address target, bytes calldata initData) internal override {
        if (!_isDelegated()) return super._migrate(target, initData);
        _prepareMigration(target, initData);
        _setSelfDelegate(target);
    }

    function _setSelfDelegate(address delegate) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(5), uint256(uint160(delegate))));
    }

    /// @dev Frame reads halt exceptionally outside Frames. Bound the loss to the helper's gas allowance.
    function _instruction(bytes memory input) internal view virtual returns (bytes32) {
        (bool ok, bytes memory output) = frameHelper.staticcall{gas: 12_000}(input);
        require(ok && output.length == 32, FrameInstructionFailed());
        return abi.decode(output, (bytes32));
    }

    /// @dev APPROVE and SETSELFDELEGATE return no data when they end the helper call. The enclosing frame
    ///      must also succeed for the protocol to retain the approval or pending delegation.
    function _terminalInstruction(bytes memory input) internal {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 0, FrameInstructionFailed());
    }
}
