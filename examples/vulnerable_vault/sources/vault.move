// Intentionally vulnerable Move module for MoveSentry demo audits.
// DO NOT deploy. Catalog of common Sui Move bugs:
//
//   1. Public entry function with no capability check
//   2. Coin handling without balance assertion (silent overflow potential)
//   3. Magic number used for fee math
//   4. Capability stored as `key, store, copy` (copy unsound)
//
module vulnerable_vault::vault {
    use sui::object::{Self, UID};
    use sui::tx_context::{Self, TxContext};
    use sui::transfer;
    use sui::coin::{Self, Coin};
    use sui::sui::SUI;

    // Bug #4: AdminCap is `copy` — anyone holding it can clone it.
    struct AdminCap has key, store, copy { id: UID }

    struct Vault has key {
        id: UID,
        admin: address,
        balance: u64,
        // Bug: no Coin<SUI> stored here; balance tracked separately
        //      from on-chain coin amount, easy to desync.
    }

    public entry fun init_vault(ctx: &mut TxContext) {
        let cap = AdminCap { id: object::new(ctx) };
        transfer::public_transfer(cap, tx_context::sender(ctx));
        let v = Vault {
            id: object::new(ctx),
            admin: tx_context::sender(ctx),
            balance: 0,
        };
        transfer::share_object(v);
    }

    /// Bug #1: anyone can call this entry function and drain the vault.
    /// There is no `cap: &AdminCap` parameter, no sender check.
    public entry fun withdraw_all(v: &mut Vault, ctx: &mut TxContext) {
        let amt = v.balance;
        v.balance = 0;
        // Note: also splits a fake coin out of thin air. Even worse.
        let payout = coin::zero<SUI>(ctx);
        let _ = amt; // amt is silently dropped
        transfer::public_transfer(payout, tx_context::sender(ctx));
    }

    /// Bug #2: deposit increments balance without checking that the coin
    /// value matches what is being added. Caller can pass a 1-mist coin and
    /// claim a billion-mist deposit.
    public entry fun deposit(v: &mut Vault, claimed: u64, c: Coin<SUI>, ctx: &mut TxContext) {
        v.balance = v.balance + claimed;
        coin::burn_for_testing(c);
        let _ = ctx;
    }

    /// Bug #3: 137 is a magic fee constant.
    public fun fee_for(amount: u64): u64 {
        amount * 137 / 10000
    }
}
