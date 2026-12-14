import "@stdlib/deploy";

message SetDailyLimits {
    newTonLimit: Int as coins;
    newUsdtLimit: Int as uint64;
}
message SetUsdtWallet { usdtWallet: Address; }
message AddWhitelist { target: Address; }
message RemoveWhitelist { target: Address; }
message AddGuardian { guardian: Address; }
message RemoveGuardian { guardian: Address; }
message ChangeHeir { newHeir: Address; }
message FreezeVault {}
message GuardianApproveUnfreeze {}
message OwnerForceUnfreeze {}
message ResetHeirTimer {}
message ClaimInheritance {}

message TransferRequest {
    to: Address;
    amount: Int as coins;
    payload: Cell?;
}

message ExecutePendingTx { txId: Int as uint64; }
message CancelPendingTx { txId: Int as uint64; }

struct PendingTx {
    to: Address;
    amount: Int as coins;
    unlockTime: Int as uint64;
    payload: Cell?;
}

contract AegisPolicyExtension with Deployable {
    owner: Address;
    heir: Address;
    usdtJettonWallet: Address?;

    isFrozen: Bool = false;
    frozenAt: Int as uint64 = 0;
    frozenByOwner: Bool = false;
    ownerFreezeCooldownUntil: Int as uint64 = 0;

    tonDailyLimit: Int as coins = ton("5");
    tonSpentInWindow: Int as coins = 0;
    tonWindowStart: Int as uint64 = 0;

    usdtDailyLimit: Int as uint64 = 50000000;
    usdtSpentInWindow: Int as uint64 = 0;
    usdtWindowStart: Int as uint64 = 0;

    whitelist: map<Address, Int as uint64>;

    guardians: map<Address, Bool>;
    guardiansCount: Int as uint8 = 0;
    unfreezeApprovals: map<Address, Bool>;
    approvalCount: Int as uint8 = 0;

    pendingTxs: map<Int as uint64, PendingTx>;
    pendingCount: Int as uint8 = 0;
    txNonce: Int as uint64 = 0;

    lastActivity: Int as uint64;
    const HEIR_TIMEOUT: Int = 15552000;
    const QUARANTINE_TIME: Int = 86400;
    const OWNER_RECOVERY_TIME: Int = 259200;
    const MIN_GAS_RESERVE: Int = ton("0.15");
    const MAX_PENDING_TXS: Int = 10;

    init(owner: Address, heir: Address, initialGuardian: Address) {
        require(owner != initialGuardian, "Owner cannot be guardian");
        require(owner != heir, "Owner cannot be heir");
        self.owner = owner;
        self.heir = heir;
        self.lastActivity = now();
        self.guardians.set(initialGuardian, true);
        self.guardiansCount = 1;
    }

    receive(msg: FreezeVault) {
        let sender: Address = sender();
        let isGuard: Bool = self.guardians.get(sender) == true;
        if (sender == self.owner) {
            require(now() >= self.ownerFreezeCooldownUntil, "Owner freeze on cooldown");
            self.frozenByOwner = true;
        } else {
            require(isGuard, "Access denied");
            self.frozenByOwner = false;
        }

        self.isFrozen = true;
        self.frozenAt = now();
        self.pendingTxs = emptyMap();
        self.pendingCount = 0;
        self.unfreezeApprovals = emptyMap();
        self.approvalCount = 0;
    }

    receive(msg: GuardianApproveUnfreeze) {
        let sender: Address = sender();
        require(self.guardians.get(sender) == true, "Only guardian");
        require(self.isFrozen, "Vault is not frozen");
        require(self.unfreezeApprovals.get(sender) == null, "Already approved");

        self.unfreezeApprovals.set(sender, true);
        self.approvalCount += 1;

        let requiredApprovals: Int = self.guardiansCount >= 2 ? 2 : 1;
        if (self.approvalCount >= requiredApprovals) {
            self.isFrozen = false;
            self.frozenByOwner = false;
            self.lastActivity = now();
            self.unfreezeApprovals = emptyMap();
            self.approvalCount = 0;
        }
    }

    receive(msg: OwnerForceUnfreeze) {
        require(sender() == self.owner, "Only owner");
        require(self.isFrozen, "Vault is not frozen");
        let waitTime: Int = (self.frozenByOwner || self.guardiansCount == 0) ? self.QUARANTINE_TIME : self.OWNER_RECOVERY_TIME;
        require(now() - self.frozenAt >= waitTime, "Recovery timelock not passed");

        self.isFrozen = false;
        self.frozenByOwner = false;
        self.unfreezeApprovals = emptyMap();
        self.approvalCount = 0;
        self.ownerFreezeCooldownUntil = now() + self.QUARANTINE_TIME;
        self.lastActivity = now();
    }
    receive(msg: SetDailyLimits) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        require(msg.newTonLimit >= 0 && msg.newUsdtLimit >= 0, "Invalid limit");
        self.tonDailyLimit = msg.newTonLimit;
        self.usdtDailyLimit = msg.newUsdtLimit;
        self.lastActivity = now();
    }

    receive(msg: SetUsdtWallet) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        self.usdtJettonWallet = msg.usdtWallet;
        self.lastActivity = now();
    }

    receive(msg: AddGuardian) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        require(msg.guardian != self.owner, "Owner cannot be guardian");
        if (self.guardians.get(msg.guardian) != true) {
            self.guardians.set(msg.guardian, true);
            self.guardiansCount += 1;
        }
        self.lastActivity = now();
    }

    receive(msg: RemoveGuardian) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        require(self.guardiansCount > 1, "Must keep at least 1 guardian");
        if (self.guardians.get(msg.guardian) == true) {
            self.guardians.set(msg.guardian, null);
            self.guardiansCount -= 1;
        }
        self.lastActivity = now();
    }

    receive(msg: ChangeHeir) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        require(msg.newHeir != self.owner, "Owner cannot be heir");
        self.heir = msg.newHeir;
        self.lastActivity = now();
    }

    receive(msg: AddWhitelist) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        self.whitelist.set(msg.target, now() + self.QUARANTINE_TIME);
        self.lastActivity = now();
    }

    receive(msg: RemoveWhitelist) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        self.whitelist.set(msg.target, null);
        self.lastActivity = now();
    }

    receive(msg: TransferRequest) {
        require(sender() == self.owner && !self.isFrozen, "Vault frozen or not owner");
        require(msg.amount > 0, "Amount must be positive");
        require(myBalance() - msg.amount >= self.MIN_GAS_RESERVE, "Keep 0.15 TON gas reserve");
        self.lastActivity = now();

        let wlTime: Int? = self.whitelist.get(msg.to);
        if (wlTime != null && now() >= wlTime!!) {
            self.executeTransfer(msg.to, msg.amount, msg.payload);
            return;
        }

        if (msg.payload != null && self.usdtJettonWallet != null && msg.to == self.usdtJettonWallet!!) {
            let slice: Slice = msg.payload!!.beginParse();
            if (slice.bits() >= 96) {
                let op: Int = slice.loadUint(32);
                if (op == 0x0f8a7ea5) {
                    slice.skipBits(64);
                    let jettonAmount: Int = slice.loadCoins();
                    if (now() - self.usdtWindowStart >= self.QUARANTINE_TIME) {
                        self.usdtWindowStart = now();
                        self.usdtSpentInWindow = 0;
                    }
                    if (self.usdtSpentInWindow + jettonAmount <= self.usdtDailyLimit && msg.amount <= ton("0.2")) {
                        self.usdtSpentInWindow += jettonAmount;
                        self.executeTransfer(msg.to, msg.amount, msg.payload);
                        return;
                    }
                }
            }
            self.enqueuePending(msg.to, msg.amount, msg.payload);
            return;
        }

        if (msg.payload != null) {
            self.enqueuePending(msg.to, msg.amount, msg.payload);
            return;
        }

        if (now() - self.tonWindowStart >= self.QUARANTINE_TIME) {
            self.tonWindowStart = now();
            self.tonSpentInWindow = 0;
        }

        if (self.tonSpentInWindow + msg.amount <= self.tonDailyLimit) {
            self.tonSpentInWindow += msg.amount;
            self.executeTransfer(msg.to, msg.amount, null);
        } else {
            self.enqueuePending(msg.to, msg.amount, null);
        }
    }

    fun enqueuePending(to: Address, amount: Int, payload: Cell?) {
        require(self.pendingCount < self.MAX_PENDING_TXS, "Pending queue full (max 10)");
        self.txNonce += 1;
        self.pendingCount += 1;
        self.pendingTxs.set(self.txNonce, PendingTx{
            to: to,
            amount: amount,
            unlockTime: now() + self.QUARANTINE_TIME,
            payload: payload
        });
    }

    receive(msg: ExecutePendingTx) {
        require(sender() == self.owner && !self.isFrozen, "Vault frozen or not owner");
        let tx: PendingTx? = self.pendingTxs.get(msg.txId);
        require(tx != null, "Transaction not found");

        let item: PendingTx = tx!!;
        require(now() >= item.unlockTime, "24h quarantine not passed");
        require(myBalance() - item.amount >= self.MIN_GAS_RESERVE, "Keep 0.15 TON gas reserve");

        self.pendingTxs.set(msg.txId, null);
        self.pendingCount -= 1;
        self.lastActivity = now();
        self.executeTransfer(item.to, item.amount, item.payload);
    }

    receive(msg: CancelPendingTx) {
        require(sender() == self.owner, "Only owner");
        require(self.pendingTxs.get(msg.txId) != null, "Transaction not found");
        self.pendingTxs.set(msg.txId, null);
        self.pendingCount -= 1;
        self.lastActivity = now();
    }

    receive(msg: ResetHeirTimer) {
        require(sender() == self.owner && !self.isFrozen, "Forbidden");
        self.lastActivity = now();
    }

    receive(msg: ClaimInheritance) {
        require(sender() == self.heir, "Only heir");
        require(now() - self.lastActivity >= self.HEIR_TIMEOUT, "180 days not passed");
        self.isFrozen = false;
        self.frozenByOwner = false;
        self.pendingTxs = emptyMap();
        self.pendingCount = 0;
        self.guardians = emptyMap();
        self.guardiansCount = 0;
        self.unfreezeApprovals = emptyMap();
        self.approvalCount = 0;
        self.owner = self.heir;
        self.lastActivity = now();
    }

    fun executeTransfer(to: Address, amount: Int, payload: Cell?) {
        send(SendParameters{
            to: to,
            value: amount,
            bounce: payload != null,
            mode: SendPayGasSeparately,
            body: payload != null ? payload!! : emptyCell()
        });
    }

    receive() {}

    get fun status(): Bool { return self.isFrozen; }
    get fun tonDailyLimit(): Int { return self.tonDailyLimit; }
    get fun usdtDailyLimit(): Int { return self.usdtDailyLimit; }
    get fun nonce(): Int { return self.txNonce; }
    get fun pendingTx(txId: Int): PendingTx? { return self.pendingTxs.get(txId); }
    get fun whitelistUnlockTime(target: Address): Int? { return self.whitelist.get(target); }
    get fun daysUntilInheritance(): Int {
        let passed: Int = now() - self.lastActivity;
        if (passed >= self.HEIR_TIMEOUT) { return 0; }
        return (self.HEIR_TIMEOUT - passed) / 86400;
    }
}
