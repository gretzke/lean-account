// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IKeystore} from "./interfaces/IKeystore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";
import {LeanAccountBase} from "./LeanAccountBase.sol";

/// @notice Frames account with signer rotation. The factory uses it as the initial implementation of every proxy.
///         A standalone deployment with initial signers has fixed code. An empty list creates an implementation
///         for proxies or delegated EOAs.
contract LeanAccount is LeanAccountBase {
    IUniversalAccountFactory private immutable FACTORY = IUniversalAccountFactory(msg.sender);

    bytes32 private constant MIGRATE_TYPEHASH =
        keccak256("Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)");

    error WrongInitialSigners();
    error InvalidAuthorization();

    constructor(Signer[] memory initialSigners, address frameHelper_, IKeystore keystore_)
        LeanAccountBase(frameHelper_, keystore_)
    {
        if (initialSigners.length != 0) _setInitialSigners(initialSigners);
    }

    /// @notice Check the native claims of one committed signer without writing the signer list in the
    ///         validation prefix. `signer` and `data` are those of verifyFrame.
    function verifyInitialFrame(Signer[] calldata initial, uint256 deploymentNonce, uint256 signer, bytes calldata data)
        external
    {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireInitial(initial, deploymentNonce);
        require(signer < initial.length, NoSigners());
        _requireClaims(initial[signer], data, _sigHash());
        _approveFrame();
    }

    /// @notice Anyone can supply the committed list and index after deployment, including after payment approval.
    ///         Only the signer list is stored.
    function initializeProxy(Signer[] calldata initial, uint256 deploymentNonce) external {
        _requireInitial(initial, deploymentNonce);
        if (_signers().length == 0) _replaceSigners(initial);
    }

    function _requireInitial(Signer[] memory initial, uint256 deploymentNonce) private view {
        _requireActivationOpen();
        require(FACTORY.getAddress(initial, deploymentNonce) == address(this), WrongInitialSigners());
        Signer[] memory current = _signers();
        require(
            current.length == 0 || keccak256(abi.encode(current)) == keccak256(abi.encode(initial)),
            AlreadyInitialized()
        );
    }

    function _requireActivationOpen() private view {
        // A rotation or migration permanently closes activation, even if the original keys return.
        require(updateNonce() == 0, AlreadyInitialized());
        require(ERC1967Utils.getImplementation() == IMPLEMENTATION && !_isDelegated(), NotPortableAccount());
    }

    /// @notice The proxy address binds the ordered initial signers and deployment index. Delivery is permissionless.
    function migrationHash(address account, address target, bytes calldata initData, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Bootloader"), keccak256("1"), block.chainid, account));
        bytes32 message = keccak256(abi.encode(MIGRATE_TYPEHASH, IMPLEMENTATION, target, keccak256(initData), deadline));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice The same authorization works at creation or on a previously deployed bootloader proxy.
    ///         `signature` contains a length-prefixed Keystore-format proof for each initial row.
    function migrateSigned(address target, bytes calldata initData, uint256 deadline, bytes calldata signature)
        external
    {
        bytes32 hash = _initialMigrationHash(target, initData, deadline);
        require(SignerValidation.validate(_signers(), signature, hash) == 0, InvalidAuthorization());
        // Setup sees the account itself as caller, regardless of who submitted the authorization.
        this.migrate(target, initData);
    }

    /// @notice Install a wallet using every native Frames claim of each initial signer over migrationHash.
    /// @dev The relay's transaction approval alone cannot authorize an installation.
    function migrateWithClaim(address target, bytes calldata initData, uint256 deadline, bytes[] calldata claimData)
        external
    {
        bytes32 hash = _initialMigrationHash(target, initData, deadline);
        Signer[] memory current = _signers();
        require(current.length == claimData.length, InvalidData());
        for (uint256 i; i < current.length; ++i) {
            _requireClaims(current[i], claimData[i], hash);
        }
        this.migrate(target, initData);
    }

    function _initialMigrationHash(address target, bytes calldata initData, uint256 deadline)
        private
        view
        returns (bytes32)
    {
        require(block.timestamp <= deadline, InvalidAuthorization());
        _requireActivationOpen();
        // Installation is authorized by every row currently stored at update nonce zero.
        require(_signers().length != 0, NoSigners());
        return migrationHash(address(this), target, initData, deadline);
    }
}
