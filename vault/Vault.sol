// SPDX-License-Identifier: MIT
pragma solidity ^0.8.9;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/security/ReentrancyGuardUpgradeable.sol";
import {IERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/IERC20Upgradeable.sol";
import {
    IERC20MetadataUpgradeable
} from "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/IERC20MetadataUpgradeable.sol";
import {SafeERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/utils/SafeERC20Upgradeable.sol";
import {MathUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/math/MathUpgradeable.sol";

/// @title Vault
/// @notice Upgradeable vault for swapping IDRX and IDYX with a configurable IDRX-denominated fee.
/// @dev Admins pre-stock the vault with IDYX for subscriptions and with IDRX for redemptions.
///      Fees are rounded up and sent to `adminFee` when non-zero. Conversion between IDRX and IDYX
///      uses each token's ERC20 metadata decimals.
/// @custom:security-contact IDRX security team
contract Vault is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    UUPSUpgradeable
{
    using SafeERC20Upgradeable for IERC20Upgradeable;

    // ============ Errors ============
    /// @notice Reverted when a required address parameter is zero.
    error ZeroAddress();
    /// @notice Reverted when an amount is zero or converts to a zero-value operation.
    error ZeroAmount();
    /// @notice Reverted when the configured fee percentage exceeds `FEE_SCALE`.
    error FeePercentageTooHigh();
    /// @notice Reverted when decimal conversion would overflow 10 ** decimalDifference.
    error DecimalDifferenceTooHigh();

    // ============ Roles ============
    /// @notice Role allowed to pause and unpause vault operations.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice Role allowed to authorize UUPS implementation upgrades.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    /// @notice Role allowed to manage vault liquidity, fee settings, and withdrawals.
    bytes32 public constant VAULT_ADMIN_ROLE = keccak256("VAULT_ADMIN_ROLE");

    // ============ Constants ============
    /// @notice Fixed-point denominator for `feePercentage`. 1e18 represents 100%.
    uint256 public constant FEE_SCALE = 1e18;

    // ============ Storage ============
    /// @notice IDRX token accepted for subscriptions and paid out for redemptions.
    IERC20Upgradeable public idrx;
    /// @notice IDYX token paid out for subscriptions and accepted for redemptions.
    IERC20Upgradeable public idyx;
    /// @notice Fee percentage scaled by `FEE_SCALE`.
    uint256 public feePercentage;
    /// @notice Recipient of IDRX fees.
    address public adminFee;

    // ============ Events ============
    /// @notice Emitted when a user subscribes by paying IDRX for IDYX.
    /// @param user Address that paid IDRX and received IDYX.
    /// @param amount Gross IDRX input amount supplied by `user`.
    event Subscribed(address indexed user, uint256 amount);

    /// @notice Emitted when a user redeems IDYX for IDRX.
    /// @param user Address that paid IDYX and received IDRX.
    /// @param amount Gross IDYX input amount supplied by `user`.
    event Redeemed(address indexed user, uint256 amount);

    /// @notice Emitted when a vault admin deposits IDYX liquidity.
    /// @param admin Address that supplied IDYX liquidity.
    /// @param amount IDYX amount deposited.
    event Deposited(address indexed admin, uint256 amount);

    /// @notice Emitted when a vault admin withdraws tokens.
    /// @param admin Address that initiated the withdrawal.
    /// @param token Token address withdrawn.
    /// @param amount Token amount withdrawn.
    event Withdrawn(address indexed admin, address indexed token, uint256 amount);

    /// @notice Emitted when the vault fee percentage is updated.
    /// @param admin Address that updated the fee.
    /// @param feePercentage New fee percentage scaled by `FEE_SCALE`.
    event FeePercentageUpdated(address indexed admin, uint256 feePercentage);

    /// @notice Emitted when the fee recipient is updated.
    /// @param admin Address that updated the fee recipient.
    /// @param adminFee New fee recipient.
    event AdminFeeUpdated(address indexed admin, address indexed adminFee);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initializes the upgradeable vault.
    /// @param _idrx IDRX token address.
    /// @param _idyx IDYX token address.
    /// @dev The initializer caller receives DEFAULT_ADMIN_ROLE, PAUSER_ROLE, UPGRADER_ROLE,
    ///      and VAULT_ADMIN_ROLE. The initial fee recipient is also set to the caller.
    function initialize(address _idrx, address _idyx) public initializer {
        if (_idrx == address(0) || _idyx == address(0)) revert ZeroAddress();

        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();

        idrx = IERC20Upgradeable(_idrx);
        idyx = IERC20Upgradeable(_idyx);

        address sender = _msgSender();
        adminFee = sender;

        _grantRole(DEFAULT_ADMIN_ROLE, sender);
        _grantRole(PAUSER_ROLE, sender);
        _grantRole(UPGRADER_ROLE, sender);
        _grantRole(VAULT_ADMIN_ROLE, sender);
    }

    /// @notice Pauses subscribe, redeem, deposit, and withdraw operations.
    /// @dev Callable only by PAUSER_ROLE.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Unpauses vault operations.
    /// @dev Callable only by PAUSER_ROLE.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Subscribes by paying IDRX and receiving IDYX after fees.
    /// @param amount Gross IDRX input amount paid by the caller.
    /// @dev The caller must approve this vault to spend at least `amount` IDRX.
    ///      The fee is charged in IDRX before the net amount is converted to IDYX.
    function subscribe(uint256 amount) external whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();

        address sender = _msgSender();
        (uint256 outputAmount, uint256 feeAmount) = previewSubscribe(amount);
        if (outputAmount == 0 && feeAmount == 0) revert ZeroAmount();
        address feeRecipient = _adminFeeRecipient(feeAmount);

        idrx.safeTransferFrom(sender, address(this), amount);
        if (feeAmount != 0) {
            idrx.safeTransfer(feeRecipient, feeAmount);
        }
        if (outputAmount != 0) {
            idyx.safeTransfer(sender, outputAmount);
        }

        emit Subscribed(sender, amount);
    }

    /// @notice Redeems by paying IDYX and receiving IDRX after fees.
    /// @param amount Gross IDYX input amount paid by the caller.
    /// @dev The caller must approve this vault to spend at least `amount` IDYX.
    ///      IDYX is converted to gross IDRX first, then the fee is charged in IDRX.
    function redeem(uint256 amount) external whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();

        address sender = _msgSender();
        (uint256 outputAmount, uint256 feeAmount) = previewRedeem(amount);
        if (outputAmount == 0 && feeAmount == 0) revert ZeroAmount();
        address feeRecipient = _adminFeeRecipient(feeAmount);

        idyx.safeTransferFrom(sender, address(this), amount);
        if (outputAmount != 0) idrx.safeTransfer(sender, outputAmount);
        if (feeAmount != 0) idrx.safeTransfer(feeRecipient, feeAmount);
        emit Redeemed(sender, amount);
    }

    /// @notice Deposits IDYX liquidity into the vault.
    /// @param amount IDYX amount to deposit.
    /// @dev Callable only by VAULT_ADMIN_ROLE. The caller must approve this vault first.
    function deposit(uint256 amount) external onlyRole(VAULT_ADMIN_ROLE) whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();

        address sender = _msgSender();

        idyx.safeTransferFrom(sender, address(this), amount);

        emit Deposited(sender, amount);
    }

    /// @notice Withdraws tokens held by the vault.
    /// @param token Token address to withdraw, typically IDRX or IDYX.
    /// @param amount Token amount to withdraw.
    /// @dev Callable only by VAULT_ADMIN_ROLE.
    function withdraw(address token, uint256 amount) external onlyRole(VAULT_ADMIN_ROLE) whenNotPaused nonReentrant {
        if (amount == 0) revert ZeroAmount();

        address sender = _msgSender();

        IERC20Upgradeable(token).safeTransfer(sender, amount);

        emit Withdrawn(sender, token, amount);
    }

    /// @notice Updates the vault fee percentage.
    /// @param newFeePercentage New fee percentage scaled by `FEE_SCALE`.
    /// @dev Callable only by VAULT_ADMIN_ROLE. Reverts if `newFeePercentage` is greater than 100%.
    function setFeePercentage(uint256 newFeePercentage) external onlyRole(VAULT_ADMIN_ROLE) {
        if (newFeePercentage > FEE_SCALE) revert FeePercentageTooHigh();
        feePercentage = newFeePercentage;
        emit FeePercentageUpdated(_msgSender(), newFeePercentage);
    }

    /// @notice Updates the IDRX fee recipient.
    /// @param _adminFee New fee recipient.
    /// @dev Callable only by VAULT_ADMIN_ROLE.
    function setAdminFee(address _adminFee) external onlyRole(VAULT_ADMIN_ROLE) {
        if (_adminFee == address(0)) revert ZeroAddress();
        adminFee = _adminFee;
        emit AdminFeeUpdated(_msgSender(), _adminFee);
    }

    /// @notice Backward-compatible alias for `previewSubscribe`.
    /// @param amount Gross IDRX input amount to preview.
    /// @return outputAmount IDYX amount the subscriber would receive.
    /// @return feeAmount IDRX fee amount that would be charged.
    function previewAmountAfterFee(uint256 amount) public view returns (uint256 outputAmount, uint256 feeAmount) {
        (outputAmount, feeAmount) = previewSubscribe(amount);
    }

    /// @notice Previews a subscription without modifying state.
    /// @param amount Gross IDRX input amount.
    /// @return outputAmount IDYX amount the subscriber would receive.
    /// @return feeAmount IDRX fee amount that would be charged.
    /// @dev Applies the fee to raw IDRX first, then converts the net amount to IDYX decimals.
    function previewSubscribe(uint256 amount) public view returns (uint256 outputAmount, uint256 feeAmount) {
        (uint256 netInputAmount, uint256 inputFeeAmount) = _applyFee(amount, feePercentage);
        outputAmount = _convertAmount(netInputAmount, idrx, idyx);
        feeAmount = inputFeeAmount;
    }

    /// @notice Previews a redemption without modifying state.
    /// @param amount Gross IDYX input amount.
    /// @return outputAmount IDRX amount the redeemer would receive.
    /// @return feeAmount IDRX fee amount that would be charged.
    /// @dev Converts IDYX to gross IDRX first, then applies the fee to the converted IDRX amount.
    function previewRedeem(uint256 amount) public view returns (uint256 outputAmount, uint256 feeAmount) {
        uint256 grossOutputAmount = _convertAmount(amount, idyx, idrx);
        (outputAmount, feeAmount) = _applyFee(grossOutputAmount, feePercentage);
    }

    /// @notice Authorizes an implementation upgrade.
    /// @param newImplementation Address of the new implementation.
    /// @dev Callable only through the UUPS upgrade flow by UPGRADER_ROLE.
    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}

    /// @notice Applies a scaled percentage fee to an amount.
    /// @param amount Gross amount before fee.
    /// @param appliedFeePercentage Fee percentage scaled by `FEE_SCALE`.
    /// @return outputAmount Amount after fee.
    /// @return feeAmount Fee amount rounded up.
    /// @dev Rounds the fee up so fractional smallest-unit fees are not under-collected.
    function _applyFee(uint256 amount, uint256 appliedFeePercentage)
        internal
        pure
        returns (uint256 outputAmount, uint256 feeAmount)
    {
        feeAmount = MathUpgradeable.mulDiv(amount, appliedFeePercentage, FEE_SCALE, MathUpgradeable.Rounding.Up);
        outputAmount = amount - feeAmount;
    }

    /// @notice Returns the current fee recipient when a fee is due.
    /// @param feeAmount Fee amount that may be charged.
    /// @return feeRecipient Address that should receive the fee.
    /// @dev Allows a zero fee to proceed even if `adminFee` is not configured.
    function _adminFeeRecipient(uint256 feeAmount) internal view returns (address feeRecipient) {
        feeRecipient = adminFee;
        if (feeAmount != 0 && feeRecipient == address(0)) revert ZeroAddress();
    }

    /// @notice Converts a token amount between two ERC20 decimal systems.
    /// @param amount Amount denominated in `fromToken` decimals.
    /// @param fromToken Token whose decimals currently denominate `amount`.
    /// @param toToken Token whose decimals should denominate the return value.
    /// @return convertedAmount Amount converted into `toToken` decimals.
    /// @dev Conversion rounds down when converting from higher decimals to lower decimals.
    function _convertAmount(uint256 amount, IERC20Upgradeable fromToken, IERC20Upgradeable toToken)
        internal
        view
        returns (uint256 convertedAmount)
    {
        uint8 fromDecimals = IERC20MetadataUpgradeable(address(fromToken)).decimals();
        uint8 toDecimals = IERC20MetadataUpgradeable(address(toToken)).decimals();

        if (fromDecimals == toDecimals) {
            return amount;
        }

        if (fromDecimals < toDecimals) {
            return amount * _decimalScale(toDecimals - fromDecimals);
        }

        convertedAmount = amount / _decimalScale(fromDecimals - toDecimals);
    }

    /// @notice Returns the base-10 scale for a decimal difference.
    /// @param decimalDifference Difference between two token decimal values.
    /// @return Decimal scale equal to 10 ** decimalDifference.
    /// @dev Reverts for decimal differences above 77 to avoid uint256 overflow.
    function _decimalScale(uint8 decimalDifference) internal pure returns (uint256) {
        if (decimalDifference > 77) revert DecimalDifferenceTooHigh();

        return 10 ** uint256(decimalDifference);
    }
}
