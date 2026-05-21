"""Test scanner against a synthetic Move project on disk."""

from __future__ import annotations

import textwrap
from pathlib import Path

from movesentry.scanner import MoveScanner


def write_demo_project(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "Move.toml").write_text(
        textwrap.dedent(
            """\
            [package]
            name = "DemoVault"
            version = "0.1.2"

            [dependencies]
            Sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/testnet" }

            [addresses]
            demo_vault = "0x0"
            """
        ),
        encoding="utf-8",
    )
    sources = root / "sources"
    sources.mkdir()
    (sources / "vault.move").write_text(
        textwrap.dedent(
            """\
            module demo_vault::vault {
                use sui::object::{Self, UID};
                use sui::tx_context::TxContext;
                use sui::transfer;

                struct AdminCap has key, store { id: UID }
                struct Vault has key { id: UID, balance: u64 }

                public entry fun init_vault(ctx: &mut TxContext) {
                    let cap = AdminCap { id: object::new(ctx) };
                    transfer::transfer(cap, sui::tx_context::sender(ctx));
                    let v = Vault { id: object::new(ctx), balance: 0 };
                    transfer::share_object(v);
                }

                public entry fun withdraw_all(v: &mut Vault, _ctx: &mut TxContext): u64 {
                    let amt = v.balance;
                    v.balance = 0;
                    amt
                }
            }
            """
        ),
        encoding="utf-8",
    )
    (sources / "math_utils.move").write_text(
        textwrap.dedent(
            """\
            module demo_vault::math_utils {
                public fun pow10(n: u8): u128 {
                    let mut r: u128 = 1;
                    let mut i: u8 = 0;
                    while (i < n) { r = r * 10; i = i + 1; };
                    r
                }
            }
            """
        ),
        encoding="utf-8",
    )


def test_scan_demo_project(tmp_path: Path):
    write_demo_project(tmp_path)
    scan = MoveScanner(tmp_path).scan()
    assert scan.package_name == "DemoVault"
    assert scan.package_version == "0.1.2"
    assert len(scan.modules) == 2

    by_name = {m.module_name: m for m in scan.modules}
    vault = by_name["vault"]
    assert vault.fqn == "DemoVault::vault"
    assert "init_vault" in vault.entry_functions
    assert "withdraw_all" in vault.entry_functions
    assert vault.line_count > 5
    assert any(name == "AdminCap" for name, _ in vault.structs)

    math = by_name["math_utils"]
    assert math.public_functions == ["pow10"]
    assert math.entry_functions == []


def test_scan_missing_manifest_raises(tmp_path: Path):
    sources = tmp_path / "sources"
    sources.mkdir()
    (sources / "x.move").write_text("module a::x {}", encoding="utf-8")
    try:
        MoveScanner(tmp_path).scan()
    except FileNotFoundError as e:
        assert "Move.toml" in str(e)
    else:
        raise AssertionError("expected FileNotFoundError when Move.toml missing")


if __name__ == "__main__":
    # Minimal runner that mimics pytest's tmp_path fixture for offline runs.
    import shutil
    import tempfile
    failures = 0
    for name, fn in list(globals().items()):
        if not (name.startswith("test_") and callable(fn)):
            continue
        if "tmp_path" not in fn.__code__.co_varnames:
            continue
        tmp = Path(tempfile.mkdtemp(prefix="movesentry-"))
        try:
            fn(tmp)
            print(f"PASS {name}")
        except AssertionError as e:
            failures += 1
            print(f"FAIL {name}: {e}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if failures:
        raise SystemExit(1)
    print("scanner tests passed")
