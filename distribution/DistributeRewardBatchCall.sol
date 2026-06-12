// SPDX-License-Identifier: MIT
pragma solidity ^0.8.9;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {IERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/interfaces/IERC20Upgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/security/ReentrancyGuardUpgradeable.sol";
import {SafeERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/utils/SafeERC20Upgradeable.sol";

/// @title DistributeRewardBatchCall
/// @notice Upgradeable (UUPS) contract for distributing IDRX (or any ERC20)
///         rewards to many recipients in a single atomic batch.
/// @dev    Each batch is keyed by a caller-supplied idempotency key (uint256).
///         A key is consumed permanently on successful execute() and can never
///         be reused, preventing accidental double distribution.
///
///         Assumptions / by-design behaviors:
///         - The reward token is a standard ERC20 (no fee-on-transfer, no rebasing, no transfer
///           callbacks). Fee-on-transfer tokens may not deliver the exact requested amounts.
///         - A recipient may legitimately appear more than once in a batch, so
///           maxAmountPerRecipient is enforced per array entry, not per unique recipient.
/// @custom:security-contact IDRX security team
contract DistributeRewardBatchCall is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    UUPSUpgradeable
{
    using SafeERC20Upgradeable for IERC20Upgradeable;

    // ============ Roles ============
    /// @notice Role allowed to execute reward batches.
    bytes32 public constant EXECUTOR_ROLE = keccak256("EXECUTOR_ROLE");
    /// @notice Role allowed to pause and unpause reward execution.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice Role allowed to authorize UUPS implementation upgrades.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    /// @notice Role allowed to withdraw tokens held by this contract.
    bytes32 public constant TREASURER_ROLE = keccak256("TREASURER_ROLE");

    // ============ Types ============
    /// @notice Single reward transfer entry in an execution batch.
    /// @param recipient Address receiving the reward.
    /// @param amount Token amount, in the reward token's smallest unit, to send to `recipient`.
    struct Reward {
        address recipient;
        uint256 amount;
    }

    // ============ Storage ============
    /// @notice The reward token distributed by this contract (e.g. IDRX). Fixed at init.
    IERC20Upgradeable public token;

    /// @notice idempotency key => successfully executed
    mapping(uint256 => bool) private _usedIdempotencyKeys;

    /// @notice Max number of recipients allowed in a single batch. Always enforced (> 0).
    uint256 public maxBatchSize;

    /// @notice Max amount per single recipient. 0 = no per-recipient cap.
    uint256 public maxAmountPerRecipient;

    /// @dev Reserved storage to allow future upgrades without storage collisions.
    // OpenZeppelin upgradeable storage gap convention.
    // forge-lint: disable-next-line(mixed-case-variable)
    uint256[46] private __gap;

    // ============ Events ============
    /// @notice Emitted once after a reward batch is executed successfully.
    /// @param idempotencyKey Caller-supplied key consumed by this batch.
    /// @param executor Address that executed the batch and funded transfers via allowance.
    /// @param count Number of reward entries processed.
    /// @param totalAmount Sum of all reward amounts processed.
    event RewardBatchExecuted(
        uint256 indexed idempotencyKey, address indexed executor, uint256 count, uint256 totalAmount
    );

    /// @notice Emitted for each reward transfer in a successful batch.
    /// @param idempotencyKey Caller-supplied key shared by all transfers in the batch.
    /// @param recipient Address receiving the reward.
    /// @param amount Token amount transferred to `recipient`.
    event RewardTransferred(uint256 indexed idempotencyKey, address indexed recipient, uint256 amount);

    /// @notice Emitted when the maximum number of recipients per batch is updated.
    /// @param oldValue Previous maximum batch size.
    /// @param newValue New maximum batch size.
    event MaxBatchSizeUpdated(uint256 oldValue, uint256 newValue);

    /// @notice Emitted when the per-entry reward cap is updated.
    /// @param oldValue Previous maximum amount per recipient entry.
    /// @param newValue New maximum amount per recipient entry. A value of 0 disables the cap.
    event MaxAmountPerRecipientUpdated(uint256 oldValue, uint256 newValue);

    /// @notice Emitted when a treasurer withdraws tokens from this contract.
    /// @param token Token address withdrawn.
    /// @param to Recipient of the withdrawn tokens.
    /// @param amount Token amount withdrawn.
    event TokensWithdrawn(address indexed token, address indexed to, uint256 amount);

    // ============ Errors ============
    /// @notice Reverted when a required address parameter is zero.
    error ZeroAddress();
    /// @notice Reverted when the caller supplies idempotency key 0.
    error ZeroIdempotencyKey();
    /// @notice Reverted when an idempotency key has already been consumed.
    /// @param idempotencyKey The duplicated idempotency key.
    error IdempotencyKeyAlreadyUsed(uint256 idempotencyKey);
    /// @notice Reverted when a batch has no reward entries.
    error EmptyBatch();
    /// @notice Reverted when a batch exceeds `maxBatchSize`.
    /// @param count Number of entries supplied.
    /// @param maxBatchSize Current maximum allowed entries.
    error BatchTooLarge(uint256 count, uint256 maxBatchSize);
    /// @notice Reverted when a reward entry has amount 0.
    /// @param index Index of the invalid reward entry.
    /// @param recipient Recipient configured on the invalid reward entry.
    /// @param amount Amount configured on the invalid reward entry.
    error ZeroAmount(uint256 index, address recipient, uint256 amount);
    /// @notice Reverted when a reward entry exceeds `maxAmountPerRecipient`.
    /// @param index Index of the invalid reward entry.
    /// @param amount Amount configured on the invalid reward entry.
    /// @param cap Current maximum amount per reward entry.
    error AmountExceedsRecipientCap(uint256 index, uint256 amount, uint256 cap);
    /// @notice Reverted when a max batch size of 0 is supplied.
    error InvalidMaxBatchSize();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initializes the upgradeable contract.
    /// @param token_ Reward token address, typically IDRX.
    /// @param admin Address receiving DEFAULT_ADMIN_ROLE plus all operational roles.
    ///              Admin is expected to re-delegate roles to EOAs or multisigs.
    /// @param maxBatchSize_ Initial max recipients per batch. Must be greater than 0.
    /// @param maxAmountPerRecipient_ Initial per-entry amount cap. A value of 0 disables the cap.
    function initialize(address token_, address admin, uint256 maxBatchSize_, uint256 maxAmountPerRecipient_)
        public
        initializer
    {
        if (token_ == address(0) || admin == address(0)) revert ZeroAddress();
        if (maxBatchSize_ == 0) revert InvalidMaxBatchSize();

        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();

        token = IERC20Upgradeable(token_);
        maxBatchSize = maxBatchSize_;
        maxAmountPerRecipient = maxAmountPerRecipient_;

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(EXECUTOR_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(TREASURER_ROLE, admin);
    }

    // ============ Execute ============

    /// @notice Executes a reward batch by pulling funds from the caller.
    /// @param rewards Array of {recipient, amount} entries.
    /// @param idempotencyKey Unique caller-supplied uint256 key, such as a backend sequence ID.
    ///                       Must be non-zero and unused.
    /// @dev    This does not require reward tokens to be parked in this contract. It pulls
    ///         each reward with safeTransferFrom(_msgSender(), recipient, amount).
    ///         The key is marked used before transfers, and the whole call is nonReentrant.
    ///         Atomic: any failed validation or transfer reverts the batch and leaves the key
    ///         reusable because the whole transaction reverts.
    function execute(Reward[] calldata rewards, uint256 idempotencyKey)
        external
        whenNotPaused
        nonReentrant
        onlyRole(EXECUTOR_ROLE)
    {
        if (idempotencyKey == 0) revert ZeroIdempotencyKey();
        if (_usedIdempotencyKeys[idempotencyKey]) revert IdempotencyKeyAlreadyUsed(idempotencyKey);

        uint256 count = rewards.length;
        if (count == 0) revert EmptyBatch();
        if (count > maxBatchSize) revert BatchTooLarge(count, maxBatchSize);

        address sender = _msgSender();

        _usedIdempotencyKeys[idempotencyKey] = true;

        uint256 total;
        uint256 recipientCap = maxAmountPerRecipient;
        for (uint256 i; i < count; ++i) {
            Reward calldata r = rewards[i];
            if (r.recipient == address(0)) revert ZeroAddress();
            if (r.amount == 0) revert ZeroAmount(i, r.recipient, r.amount);
            if (recipientCap != 0 && r.amount > recipientCap) {
                revert AmountExceedsRecipientCap(i, r.amount, recipientCap);
            }

            total += r.amount;
            token.safeTransferFrom(sender, r.recipient, r.amount);
            emit RewardTransferred(idempotencyKey, r.recipient, r.amount);
        }

        emit RewardBatchExecuted(idempotencyKey, sender, count, total);
    }

    // ============ Admin: pause ============

    /// @notice Pauses reward execution.
    /// @dev Callable only by an account with PAUSER_ROLE.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Unpauses reward execution.
    /// @dev Callable only by an account with PAUSER_ROLE.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    // ============ Admin: adjustable caps ============

    /// @notice Updates the maximum number of reward entries allowed in a batch.
    /// @param newValue New maximum batch size. Must be greater than 0.
    /// @dev Callable only by DEFAULT_ADMIN_ROLE.
    function setMaxBatchSize(uint256 newValue) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newValue == 0) revert InvalidMaxBatchSize();
        uint256 oldValue = maxBatchSize;
        maxBatchSize = newValue;
        emit MaxBatchSizeUpdated(oldValue, newValue);
    }

    /// @notice Updates the maximum reward amount allowed per batch entry.
    /// @param newValue New per-entry amount cap. A value of 0 disables the cap.
    /// @dev Callable only by DEFAULT_ADMIN_ROLE.
    function setMaxAmountPerRecipient(uint256 newValue) external onlyRole(DEFAULT_ADMIN_ROLE) {
        uint256 oldValue = maxAmountPerRecipient;
        maxAmountPerRecipient = newValue;
        emit MaxAmountPerRecipientUpdated(oldValue, newValue);
    }

    // ============ Admin: treasury ============

    /// @notice Withdraw tokens held by this contract (e.g. surplus reward funding, or tokens
    ///         sent here by mistake). Gated by TREASURER_ROLE.
    /// @param tokenAddress Token address to withdraw.
    /// @param to Recipient of the withdrawn tokens.
    /// @param amount Token amount to withdraw.
    /// @dev    nonReentrant is applied as defense in depth (the reward token is expected to be
    ///         a standard, callback-free ERC20).
    function withdrawTokens(address tokenAddress, address to, uint256 amount)
        external
        nonReentrant
        onlyRole(TREASURER_ROLE)
    {
        if (to == address(0)) revert ZeroAddress();
        IERC20Upgradeable(tokenAddress).safeTransfer(to, amount);
        emit TokensWithdrawn(tokenAddress, to, amount);
    }

    // ============ Views ============

    /// @notice Returns whether an idempotency key has already been consumed.
    /// @param idempotencyKey Caller-supplied key to query.
    /// @return True if `idempotencyKey` has been used by a successful batch.
    function isIdempotencyKeyUsed(uint256 idempotencyKey) external view returns (bool) {
        return _usedIdempotencyKeys[idempotencyKey];
    }

    // ============ UUPS ============

    /// @notice Authorizes an implementation upgrade.
    /// @param newImplementation Address of the new implementation.
    /// @dev Callable only through the UUPS upgrade flow by UPGRADER_ROLE.
    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}
}
