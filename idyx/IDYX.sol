// SPDX-License-Identifier: MIT
pragma solidity ^0.8.9;

import {ERC20BurnableUpgradeable} from "./ERC20BurnableUpgradeable.sol";
import {IDYXBasicToken} from "./IDYXBasicToken.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";

contract IDYX is
    Initializable,
    IDYXBasicToken,
    ERC20BurnableUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    AccessControlUpgradeable
{
    // ============ Roles ============
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 public constant BLACKLIST_ROLE = keccak256("BLACKLIST_ROLE");
    bytes32 public constant PLATFORM_FEE_SETTER_ROLE = keccak256("PLATFORM_FEE_SETTER_ROLE");

    // ============ Constants ============
    uint64 public constant MAX_PLATFORM_FEE = 1000000;

    // ============ Storage: Blacklist ============
    mapping(address => bool) public isBlackListed;

    // ============ Storage: Bridge ============
    uint256 public _bridgeNonce;
    uint64 burnBridgeFee;
    uint64 mintBridgeFee;
    address platformFeeRecipient;
    // sourceChainId => sourceChainNonce => used
    mapping(uint256 => mapping(uint256 => bool)) public fromChainNonceUsed;

    // ============ Storage: Mint Idempotency ============
    mapping(uint256 => bool) public mintIdempotencyKeyUsed;

    // ============ Storage: Burn Idempotency ============
    // Appended after existing storage to keep the upgrade slot-compatible.
    mapping(uint256 => bool) public burnIdempotencyKeyUsed;

    // ============ Storage: Mint Bridge Idempotency ============
    // Appended after existing storage to keep the upgrade slot-compatible.
    mapping(uint256 => bool) public mintBridgeIdempotencyKeyUsed;

    // ============ Events ============
    event AddedBlackList(address _user);
    event RemovedBlackList(address _user);
    event DestroyedBlackFunds(address _blackListedUser, uint256 _balance);
    event BurnWithAccountNumber(address _user, uint256 amount, string hashedAccountNumber);
    event BurnBridge(
        address _user,
        uint256 _amount,
        uint256 amountAfterCut,
        uint256 toChain,
        uint256 _bridgeNonce,
        uint256 platformFee
    );
    event MintBridge(
        address _user,
        uint256 _amount,
        uint256 amountAfterCut,
        uint256 fromChain,
        uint256 fromBridgeNonce,
        uint256 platformFee
    );
    event MintWithIdempotencyKey(address indexed to, uint256 amount, uint256 indexed idempotencyKey);
    event BurnWithIdempotencyKey(address indexed from, uint256 amount, uint256 indexed idempotencyKey);
    event MintBridgeWithIdempotencyKey(
        address indexed to,
        uint256 amount,
        uint256 amountAfterCut,
        uint256 fromChain,
        uint256 fromBridgeNonce,
        uint256 platformFee,
        uint256 indexed idempotencyKey
    );
    event PlatformFeeInfoUpdated(address _platformFeeRecipient, uint64 _burnBridgeFee, uint64 _mintBridgeFee);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize() public initializer {
        __ERC20_init("IDYX", "IDYX");
        __ERC20Burnable_init();
        __Pausable_init();
        __AccessControl_init();
        __UUPSUpgradeable_init();

        address sender = _msgSender();

        _grantRole(DEFAULT_ADMIN_ROLE, sender);
        _grantRole(PAUSER_ROLE, sender);
        _grantRole(MINTER_ROLE, sender);
        _grantRole(UPGRADER_ROLE, sender);
        _grantRole(BLACKLIST_ROLE, sender);
    }

    function pause() public onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() public onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    function mint(address to, uint256 amount) public onlyRole(MINTER_ROLE) {
        _mint(to, amount);
    }

    function mintIdempotencyKey(address to, uint256 amount, uint256 idempotencyKey) public onlyRole(MINTER_ROLE) {
        require(!mintIdempotencyKeyUsed[idempotencyKey], "idempotency key already used");
        mintIdempotencyKeyUsed[idempotencyKey] = true;
        _mint(to, amount);
        emit MintWithIdempotencyKey(to, amount, idempotencyKey);
    }

    function burnIdempotencyKey(address from, uint256 amount, uint256 idempotencyKey) public onlyRole(MINTER_ROLE) {
        require(!burnIdempotencyKeyUsed[idempotencyKey], "idempotency key already used");
        burnIdempotencyKeyUsed[idempotencyKey] = true;
        _burn(from, amount);
        emit BurnWithIdempotencyKey(from, amount, idempotencyKey);
    }

    function mintBridge(address to, uint256 amount, uint256 fromChain, uint256 fromChainBridgeNonce)
        public
        onlyRole(MINTER_ROLE)
    {
        _mintBridge(to, amount, fromChain, fromChainBridgeNonce);
    }

    function mintBridgeIdempotencyKey(
        address to,
        uint256 amount,
        uint256 fromChain,
        uint256 fromChainBridgeNonce,
        uint256 idempotencyKey
    ) public onlyRole(MINTER_ROLE) {
        require(!mintBridgeIdempotencyKeyUsed[idempotencyKey], "idempotency key already used");

        mintBridgeIdempotencyKeyUsed[idempotencyKey] = true;
        uint256 amountAfterCut = _mintBridge(to, amount, fromChain, fromChainBridgeNonce);

        emit MintBridgeWithIdempotencyKey(
            to, amount, amountAfterCut, fromChain, fromChainBridgeNonce, mintBridgeFee, idempotencyKey
        );
    }

    function burnWithAccountNumber(uint256 amount, string memory accountNumber) public virtual {
        _burn(_msgSender(), amount);

        emit BurnWithAccountNumber(_msgSender(), amount, accountNumber);
    }

    function incrementNonce() private {
        _bridgeNonce = _bridgeNonce + 1;
    }

    function burnBridge(uint256 amount, uint256 toChain) public virtual {
        require(amount >= burnBridgeFee, "not enough token");
        require(platformFeeRecipient != address(0), "platform fee recipient has not been set");

        uint256 amountAfterCut = payoutPlatformFee(burnBridgeFee, amount);
        _burn(_msgSender(), amountAfterCut);

        emit BurnBridge(_msgSender(), amount, amountAfterCut, toChain, _bridgeNonce, burnBridgeFee);
        incrementNonce();
    }

    function _beforeTokenTransfer(address from, address to, uint256 amount) internal override whenNotPaused {
        require(!isBlackListed[_msgSender()], "Blacklist: account (sender) is blacklisted");
        require(!isBlackListed[from], "Blacklist: account (from) is blacklisted");
        require(!isBlackListed[to], "Blacklist: account (to) is blacklisted");

        super._beforeTokenTransfer(from, to, amount);
    }

    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}

    function getBlackListStatus(address _maker) external view returns (bool) {
        return isBlackListed[_maker];
    }

    function addBlackList(address _evilUser) public onlyRole(BLACKLIST_ROLE) {
        require(_evilUser != address(0), "zero address cannot be blacklisted");
        isBlackListed[_evilUser] = true;
        emit AddedBlackList(_evilUser);
    }

    function removeBlackList(address _clearedUser) public onlyRole(BLACKLIST_ROLE) {
        isBlackListed[_clearedUser] = false;
        emit RemovedBlackList(_clearedUser);
    }

    function destroyBlackFunds(address _blackListedUser) public onlyRole(BLACKLIST_ROLE) {
        require(isBlackListed[_blackListedUser]);
        uint256 dirtyFunds = balanceOf(_blackListedUser);
        _balances[_blackListedUser] = 0;
        _totalSupply -= dirtyFunds;
        emit Transfer(_blackListedUser, address(0), dirtyFunds);
        emit DestroyedBlackFunds(_blackListedUser, dirtyFunds);
    }

    function setPlatformFeeInfo(address _platformFeeRecipient, uint64 _burnBridgeFee, uint64 _mintBridgeFee)
        external
        onlyRole(PLATFORM_FEE_SETTER_ROLE)
    {
        require(_platformFeeRecipient != address(0), "platform fee recipient has not been set");
        require(_burnBridgeFee <= MAX_PLATFORM_FEE, "platform fee exceeds maximum amount");
        require(_mintBridgeFee <= MAX_PLATFORM_FEE, "platform fee exceeds maximum amount");

        burnBridgeFee = _burnBridgeFee;
        mintBridgeFee = _mintBridgeFee;
        platformFeeRecipient = _platformFeeRecipient;

        emit PlatformFeeInfoUpdated(_platformFeeRecipient, _burnBridgeFee, _mintBridgeFee);
    }

    function getPlatformFeeInfo() external view returns (address, uint64, uint64) {
        return (platformFeeRecipient, burnBridgeFee, mintBridgeFee);
    }

    /// @notice Backward-compatible getter for the old public constant name.
    function maxPlatformFee() external pure returns (uint64) {
        return MAX_PLATFORM_FEE;
    }

    function payoutPlatformFee(uint64 platformFee, uint256 _totalPayoutAmount) internal returns (uint256) {
        uint256 amountAfterCut = _totalPayoutAmount - platformFee;
        transfer(platformFeeRecipient, platformFee);

        return amountAfterCut;
    }

    function _mintBridge(address to, uint256 amount, uint256 fromChain, uint256 fromChainBridgeNonce)
        internal
        returns (uint256 amountAfterCut)
    {
        require(fromChainNonceUsed[fromChain][fromChainBridgeNonce] == false, "nonce already used");
        require(amount >= mintBridgeFee, "not enough token");
        require(platformFeeRecipient != address(0), "platform fee recipient has not been set");

        amountAfterCut = amount - mintBridgeFee;

        _mint(to, amountAfterCut);
        _mint(platformFeeRecipient, mintBridgeFee);

        emit MintBridge(to, amount, amountAfterCut, fromChain, fromChainBridgeNonce, mintBridgeFee);
        fromChainNonceUsed[fromChain][fromChainBridgeNonce] = true;
    }

    function approve(address spender, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        require(!isBlackListed[owner], "Blacklist: account is blacklisted");
        _approve(owner, spender, amount);
        return true;
    }
}
